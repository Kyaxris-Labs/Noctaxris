package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/catalog"
	"github.com/Kyaxris-Labs/Noctaxris/internal/compute"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/identity"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
	"github.com/Kyaxris-Labs/Noctaxris/internal/validate"
	distreference "github.com/distribution/reference"
	"github.com/google/uuid"
	digestpkg "github.com/opencontainers/go-digest"
)

const (
	registryV2Prefix     = "/v2/"
	registryTokenPath    = "/v2/token"
	maxRegistryBodyBytes = 16 << 20 // lab blob/manifest limit (matches S3 PutObject)
	registryServiceName  = "ecr"

	registryManifestV2MediaType   = "application/vnd.docker.distribution.manifest.v2+json"
	registryManifestListMediaType = "application/vnd.docker.distribution.manifest.list.v2+json"
	registryOCIManifestMediaType  = "application/vnd.oci.image.manifest.v1+json"
	registryOCIIndexMediaType     = "application/vnd.oci.image.index.v1+json"
)

type registryRoute struct {
	accountID string
	repoName  string
	remainder string
}

func isRegistryV2Path(path string) bool {
	// API Gateway HTTP API control plane uses /v2/apis/... (SigV4 service apigateway).
	// Do not steal those paths for OCI Registry V2.
	if isAPIGatewayV2RESTPath(path) {
		return false
	}
	// SES v2 REST JSON uses /v2/email/... (SigV4 service ses).
	if isSESV2RESTPath(path) {
		return false
	}
	return path == "/v2" || path == "/v2/" || strings.HasPrefix(path, registryV2Prefix)
}

// isAPIGatewayV2RESTPath reports AWS API Gateway v2 control-plane REST paths.
func isAPIGatewayV2RESTPath(path string) bool {
	path = strings.TrimSuffix(path, "/")
	return path == "/v2/apis" || strings.HasPrefix(path, "/v2/apis/")
}

func (s *Server) handleRegistryV2(w http.ResponseWriter, r *http.Request) {
	if !isRegistryV2Path(r.URL.Path) {
		http.NotFound(w, r)
		return
	}

	path := r.URL.Path
	if path == "/v2" {
		path = "/v2/"
	}

	if path == "/v2/" {
		s.handleRegistryV2Root(w, r)
		return
	}
	if path == registryTokenPath || path == registryTokenPath+"/" {
		s.handleRegistryToken(w, r)
		return
	}

	scope, token, ok := s.authenticateRegistryScope(r)
	if !ok {
		s.writeRegistryUnauthorized(w)
		return
	}
	accountID := scope.AccountID
	principalARN := scope.Principal

	route, err := parseRegistryRoute(path)
	if err != nil {
		s.writeRegistryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}
	if route.accountID != accountID {
		s.writeRegistryUnauthorized(w)
		return
	}
	if err := s.storeEnsureRepository(accountID, route.repoName); err != nil {
		if errors.Is(err, store.ErrRepositoryNotFound) {
			s.writeRegistryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
			return
		}
		s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}

	action, ok := registryV2Action(r.Method, route.remainder)
	if !ok {
		s.writeRegistryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}
	// A layer-scoped token carries its own authorization for one blob read, so
	// a leaked download URL cannot be turned into a push or a broader pull. Any
	// other token is a registry credential and must pass IAM authorization.
	if strings.TrimSpace(scope.RepoName) != "" {
		if !registryScopeAllows(scope, r.Method, route.repoName, route.remainder) {
			s.writeRegistryDenied(w)
			return
		}
	} else if !s.authorizeRegistryV2(accountID, principalARN, route.repoName, action) {
		s.writeRegistryDenied(w)
		return
	}

	switch {
	case r.Method == http.MethodGet && route.remainder == "tags/list":
		s.handleRegistryListTags(w, r, accountID, route.repoName)
	case strings.HasPrefix(route.remainder, "blobs/uploads/"):
		s.handleRegistryBlobUpload(w, r, accountID, route.repoName, strings.TrimPrefix(route.remainder, "blobs/uploads/"))
	case strings.HasPrefix(route.remainder, "blobs/"):
		s.handleRegistryBlob(w, r, accountID, route.repoName, strings.TrimPrefix(route.remainder, "blobs/"))
	case strings.HasPrefix(route.remainder, "manifests/"):
		s.handleRegistryManifest(w, r, accountID, route.repoName, strings.TrimPrefix(route.remainder, "manifests/"), token)
	default:
		s.writeRegistryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
	}
}

func (s *Server) handleRegistryV2Root(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if _, _, _, ok := s.authenticateRegistry(r); !ok {
		s.writeRegistryUnauthorized(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("{}"))
	}
}

func (s *Server) handleRegistryToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	token := extractRegistryToken(r)
	if token == "" {
		s.writeRegistryTokenUnauthorized(w)
		return
	}
	_, _, expiresAt, err := s.store.ValidateAuthorizationToken(token)
	if err != nil {
		s.writeRegistryTokenUnauthorized(w)
		return
	}
	expiresIn := int(time.Until(expiresAt).Seconds())
	if expiresIn < 0 {
		expiresIn = 0
	}
	issuedAt := s.now().UTC().Format(time.RFC3339)
	payload, err := json.Marshal(map[string]any{
		"token":        token,
		"access_token": token,
		"expires_in":   expiresIn,
		"issued_at":    issuedAt,
	})
	if err != nil {
		s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (s *Server) authenticateRegistry(r *http.Request) (accountID, token, principalARN string, ok bool) {
	scope, token, ok := s.authenticateRegistryScope(r)
	return scope.AccountID, token, scope.Principal, ok
}

// authenticateRegistryScope resolves the bearer or query token to its scope.
// A scoped token (issued for one layer download) reports the repository and
// digest it may read; callers must enforce that scope on the request route.
func (s *Server) authenticateRegistryScope(r *http.Request) (store.AuthorizationTokenScope, string, bool) {
	token := extractRegistryToken(r)
	if token == "" {
		return store.AuthorizationTokenScope{}, "", false
	}
	scope, _, err := s.store.ValidateAuthorizationTokenScope(token)
	if err != nil {
		return store.AuthorizationTokenScope{}, "", false
	}
	return scope, token, true
}

// registryScopeAllows reports whether a token scope permits this registry
// request. An account-wide token (empty RepoName) is unrestricted, matching
// GetAuthorizationToken. A layer-scoped token may only read that repository's
// blob at the digest it was issued for.
func registryScopeAllows(scope store.AuthorizationTokenScope, method, repoName, remainder string) bool {
	if strings.TrimSpace(scope.RepoName) == "" {
		return true
	}
	if scope.RepoName != repoName {
		return false
	}
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	if strings.HasPrefix(remainder, "blobs/uploads/") || !strings.HasPrefix(remainder, "blobs/") {
		return false
	}
	return strings.TrimPrefix(remainder, "blobs/") == scope.LayerDigest
}

// registryV2Action maps Registry V2 methods to ECR IAM actions used by authorizeECR.
func registryV2Action(method, remainder string) (action string, ok bool) {
	switch {
	case method == http.MethodGet && remainder == "tags/list":
		return catalog.ActionECRListImages, true
	case strings.HasPrefix(remainder, "blobs/uploads/"):
		switch method {
		case http.MethodPost:
			return catalog.ActionECRInitiateLayerUpload, true
		case http.MethodPut, http.MethodPatch:
			return catalog.ActionECRUploadLayerPart, true
		default:
			return "", false
		}
	case strings.HasPrefix(remainder, "blobs/"):
		switch method {
		case http.MethodHead, http.MethodGet:
			return catalog.ActionECRBatchGetImage, true
		case http.MethodPut:
			return catalog.ActionECRUploadLayerPart, true
		default:
			return "", false
		}
	case strings.HasPrefix(remainder, "manifests/"):
		switch method {
		case http.MethodPut:
			return catalog.ActionECRPutImage, true
		case http.MethodGet, http.MethodHead:
			return catalog.ActionECRBatchGetImage, true
		default:
			return "", false
		}
	default:
		return "", false
	}
}

func (s *Server) authorizeRegistryV2(accountID, principalARN, repoName, action string) bool {
	verified := verifiedFromRegistryPrincipal(accountID, principalARN)
	if verified == nil {
		return false
	}
	policy, err := s.ecrRepositoryPolicy(accountID, repoName)
	if err != nil {
		return false
	}
	arn := store.RepositoryARN(store.DefaultECRRegion, accountID, repoName)
	return s.authorizeECR(verified, action, arn, policy)
}

func verifiedFromRegistryPrincipal(accountID, principalARN string) *authn.Verified {
	accountID = strings.TrimSpace(accountID)
	principalARN = strings.TrimSpace(principalARN)
	if accountID == "" || principalARN == "" {
		return nil
	}
	// The principal ARN carries its own account. The token account is the
	// repository owner and may differ on a cross-account pull, so resolve the
	// principal under the ARN account first and fall back to the token account.
	arnAccount := arnAccountID(principalARN)
	if arnAccount == "" {
		arnAccount = accountID
	}
	resolvedAccount := arnAccount
	p, ok := principalFromARN(arnAccount, principalARN)
	if !ok && arnAccount != accountID {
		p, ok = principalFromARN(accountID, principalARN)
		resolvedAccount = accountID
	}
	if !ok {
		return nil
	}
	return &authn.Verified{
		Principal: p,
		AccountID: resolvedAccount,
		Region:    store.DefaultECRRegion,
		Service:   registryServiceName,
	}
}

// arnAccountID extracts the account segment from a well-formed IAM or STS ARN.
func arnAccountID(arn string) string {
	parts := strings.Split(strings.TrimSpace(arn), ":")
	if len(parts) >= 5 && parts[0] == "arn" && parts[4] != "" {
		return parts[4]
	}
	return ""
}

func principalFromARN(accountID, arn string) (identity.Principal, bool) {
	rootARN := fmt.Sprintf("arn:aws:iam::%s:root", accountID)
	if arn == rootARN {
		return identity.RootPrincipal(accountID, ""), true
	}
	userPrefix := fmt.Sprintf("arn:aws:iam::%s:user/", accountID)
	if strings.HasPrefix(arn, userPrefix) {
		name := strings.TrimPrefix(arn, userPrefix)
		if name == "" || strings.Contains(name, "/") {
			return identity.Principal{}, false
		}
		return identity.UserPrincipal(accountID, name, ""), true
	}
	rolePrefix := fmt.Sprintf("arn:aws:iam::%s:role/", accountID)
	if strings.HasPrefix(arn, rolePrefix) {
		name := strings.TrimPrefix(arn, rolePrefix)
		if name == "" {
			return identity.Principal{}, false
		}
		return identity.Principal{
			Kind:      identity.KindRole,
			AccountID: accountID,
			RoleName:  name,
		}, true
	}
	assumedPrefix := fmt.Sprintf("arn:aws:sts::%s:assumed-role/", accountID)
	if strings.HasPrefix(arn, assumedPrefix) {
		rest := strings.TrimPrefix(arn, assumedPrefix)
		roleName, sessionName, found := strings.Cut(rest, "/")
		if !found || roleName == "" || sessionName == "" {
			return identity.Principal{}, false
		}
		return identity.RoleSessionPrincipal(accountID, roleName, sessionName, ""), true
	}
	fedPrefix := fmt.Sprintf("arn:aws:sts::%s:federated-user/", accountID)
	if strings.HasPrefix(arn, fedPrefix) {
		name := strings.TrimPrefix(arn, fedPrefix)
		if name == "" {
			return identity.Principal{}, false
		}
		return identity.FederatedUserPrincipal(accountID, name, ""), true
	}
	return identity.Principal{}, false
}

func extractRegistryToken(r *http.Request) string {
	if token := registryAuthorizationToken(r); token != "" {
		return token
	}
	return registryBlobQueryToken(r)
}

func registryAuthorizationToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(auth), "basic ") {
		raw, err := decodeBasicAuth(strings.TrimSpace(auth[6:]))
		if err != nil {
			return ""
		}
		user, pass, found := strings.Cut(raw, ":")
		if !found || user != "AWS" || pass == "" {
			return ""
		}
		return pass
	}
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

// registryBlobQueryToken accepts the short-lived token on a layer download URL.
// It applies only to blob GET and HEAD so the token cannot authorize uploads.
func registryBlobQueryToken(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return ""
	}
	path := r.URL.Path
	if !strings.Contains(path, "/blobs/") || strings.Contains(path, "/blobs/uploads/") {
		return ""
	}
	return strings.TrimSpace(r.URL.Query().Get("token"))
}

func decodeBasicAuth(encoded string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	return string(decoded), nil
}

func parseRegistryRoute(path string) (registryRoute, error) {
	if !strings.HasPrefix(path, registryV2Prefix) {
		return registryRoute{}, fmt.Errorf("not a registry path")
	}
	rest := strings.TrimPrefix(path, registryV2Prefix)
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return registryRoute{}, fmt.Errorf("invalid repository path")
	}
	if _, err := distreference.WithName(parts[1]); err != nil {
		return registryRoute{}, fmt.Errorf("invalid repository path")
	}
	out := registryRoute{
		accountID: parts[0],
		repoName:  parts[1],
	}
	if len(parts) == 3 {
		out.remainder = parts[2]
	}
	return out, nil
}

func (s *Server) storeEnsureRepository(accountID, repoName string) error {
	repos, err := s.store.DescribeRepositories(accountID, []string{repoName})
	if err != nil {
		return err
	}
	if len(repos) == 0 {
		return store.ErrRepositoryNotFound
	}
	return nil
}

func (s *Server) handleRegistryListTags(w http.ResponseWriter, r *http.Request, accountID, repoName string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	images, err := s.store.ListImages(accountID, repoName)
	if err != nil {
		s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}
	tagSet := make(map[string]struct{})
	for _, img := range images {
		for _, tag := range img.ImageTags {
			tagSet[tag] = struct{}{}
		}
	}
	tags := make([]string, 0, len(tagSet))
	for tag := range tagSet {
		tags = append(tags, tag)
	}
	sortStrings(tags)
	payload, _ := json.Marshal(map[string]any{
		"name": repoName,
		"tags": tags,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

// manifestReferencedDigests lists config, layer, and child-manifest digests.
// A name in the document does not by itself grant the bytes.
func manifestReferencedDigests(body []byte) []string {
	var doc struct {
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	var out []string
	if d := strings.TrimSpace(doc.Config.Digest); d != "" {
		out = append(out, d)
	}
	for _, layer := range doc.Layers {
		if d := strings.TrimSpace(layer.Digest); d != "" {
			out = append(out, d)
		}
	}
	for _, child := range doc.Manifests {
		if d := strings.TrimSpace(child.Digest); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// manifestNamesForeignBlob reports whether the manifest names a blob that was
// uploaded to a different repository. A digest with no blob yet is not foreign.
func (s *Server) manifestNamesForeignBlob(accountID, repoName string, body []byte) (bool, error) {
	for _, digest := range manifestReferencedDigests(body) {
		owned, err := s.store.RepositoryHasBlob(accountID, repoName, digest)
		if err != nil {
			return false, err
		}
		if owned {
			continue
		}
		exists, err := s.ecrLayerBlobExists(digest)
		if err != nil || !exists {
			continue
		}
		return true, nil
	}
	return false, nil
}

func (s *Server) handleRegistryBlob(w http.ResponseWriter, r *http.Request, accountID, repoName, digest string) {
	digest = strings.TrimSpace(digest)
	if digest == "" {
		s.writeRegistryError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "digest required")
		return
	}
	switch r.Method {
	case http.MethodHead, http.MethodGet:
		// Blobs share one content-addressed directory per data root, so a read
		// must prove the named repository may serve this digest. Without this, a
		// public repository can presign or fetch another repository's layer.
		if _, err := registryBlobPath(s.cfg.DataRoot, digest); err != nil {
			s.writeRegistryError(w, http.StatusBadRequest, "DIGEST_INVALID", "invalid digest")
			return
		}
		allowed, err := s.store.RepositoryHasBlob(accountID, repoName, digest)
		if err != nil || !allowed {
			s.writeRegistryError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown to registry")
			return
		}
		s.serveRegistryBlob(w, r, digest)
	case http.MethodPut:
		if err := s.writeRegistryBlobFromRequest(r, digest); err != nil {
			s.writeRegistryError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "blob upload failed")
			return
		}
		if err := s.store.RecordRepositoryBlob(accountID, repoName, digest); err != nil {
			s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "unable to record blob")
			return
		}
		loc := fmt.Sprintf("/v2/%s/%s/blobs/%s", accountID, repoName, digest)
		w.Header().Set("Location", loc)
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusCreated)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleRegistryBlobUpload(w http.ResponseWriter, r *http.Request, accountID, repoName, uploadID string) {
	switch r.Method {
	case http.MethodPost:
		if uploadID != "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		uploadID = uuid.NewString()
		if err := s.initRegistryUpload(uploadID, accountID, repoName); err != nil {
			s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
			return
		}
		loc := fmt.Sprintf("/v2/%s/%s/blobs/uploads/%s", accountID, repoName, uploadID)
		w.Header().Set("Location", loc)
		w.Header().Set("Docker-Upload-UUID", uploadID)
		w.Header().Set("Range", "0-0")
		w.WriteHeader(http.StatusAccepted)
	case http.MethodPatch:
		if uploadID == "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !s.registryUploadOwnedBy(uploadID, accountID, repoName) {
			s.writeRegistryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload unknown")
			return
		}
		size, err := s.appendRegistryUpload(uploadID, r)
		if err != nil {
			s.writeRegistryError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "chunked upload failed")
			return
		}
		loc := fmt.Sprintf("/v2/%s/%s/blobs/uploads/%s", accountID, repoName, uploadID)
		w.Header().Set("Location", loc)
		w.Header().Set("Docker-Upload-UUID", uploadID)
		if size == 0 {
			w.Header().Set("Range", "0-0")
		} else {
			w.Header().Set("Range", fmt.Sprintf("0-%d", size-1))
		}
		w.WriteHeader(http.StatusAccepted)
	case http.MethodPut:
		digest := strings.TrimSpace(r.URL.Query().Get("digest"))
		if digest == "" {
			s.writeRegistryError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "digest required")
			return
		}
		if uploadID == "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !s.registryUploadOwnedBy(uploadID, accountID, repoName) {
			s.writeRegistryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload unknown")
			return
		}
		if err := s.finalizeRegistryUpload(uploadID, r, digest); err != nil {
			s.writeRegistryError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "blob upload failed")
			return
		}
		if err := s.store.RecordRepositoryBlob(accountID, repoName, digest); err != nil {
			s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "unable to record blob")
			return
		}
		loc := fmt.Sprintf("/v2/%s/%s/blobs/%s", accountID, repoName, digest)
		w.Header().Set("Location", loc)
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusCreated)
	case http.MethodGet:
		if uploadID == "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		size, err := s.registryUploadSize(uploadID)
		if err != nil {
			s.writeRegistryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload unknown")
			return
		}
		loc := fmt.Sprintf("/v2/%s/%s/blobs/uploads/%s", accountID, repoName, uploadID)
		w.Header().Set("Location", loc)
		w.Header().Set("Docker-Upload-UUID", uploadID)
		if size == 0 {
			w.Header().Set("Range", "0-0")
		} else {
			w.Header().Set("Range", fmt.Sprintf("0-%d", size-1))
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) serveRegistryBlob(w http.ResponseWriter, r *http.Request, digest string) {
	path, err := registryBlobPath(s.cfg.DataRoot, digest)
	if err != nil {
		s.writeRegistryError(w, http.StatusBadRequest, "DIGEST_INVALID", "invalid digest")
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			s.writeRegistryError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown to registry")
			return
		}
		s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", info.Size()))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}
	defer f.Close()
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) writeRegistryBlobFromRequest(r *http.Request, digest string) error {
	path, err := registryBlobPath(s.cfg.DataRoot, digest)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".upload"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	hasher := sha256.New()
	written, err := io.Copy(f, io.TeeReader(io.LimitReader(r.Body, maxRegistryBodyBytes+1), hasher))
	_ = f.Close()
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if written > maxRegistryBodyBytes {
		_ = os.Remove(tmp)
		return fmt.Errorf("blob too large")
	}
	gotDigest := digestpkg.NewDigestFromBytes(digestpkg.SHA256, hasher.Sum(nil)).String()
	if gotDigest != digest {
		_ = os.Remove(tmp)
		return fmt.Errorf("digest mismatch")
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (s *Server) initRegistryUpload(uploadID, accountID, repoName string) error {
	path, err := registryUploadPath(s.cfg.DataRoot, uploadID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Record the account and repository that opened the session. Upload ids are
	// global, so without this a caller authorized on one repository could finish
	// a session another repository started.
	return os.WriteFile(registryUploadMetaPath(path), []byte(accountID+"\n"+repoName), 0o600)
}

func registryUploadMetaPath(uploadPath string) string {
	return uploadPath + ".meta"
}

// registryUploadOwnedBy reports whether an upload session was opened by this
// account and repository. A session with no metadata file was never initialized
// by this server, so it is not usable.
func (s *Server) registryUploadOwnedBy(uploadID, accountID, repoName string) bool {
	path, err := registryUploadPath(s.cfg.DataRoot, uploadID)
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(registryUploadMetaPath(path))
	if err != nil {
		return false
	}
	ownerAccount, ownerRepo, ok := strings.Cut(string(raw), "\n")
	if !ok {
		return false
	}
	return strings.TrimSpace(ownerAccount) == accountID && strings.TrimSpace(ownerRepo) == repoName
}

func (s *Server) appendRegistryUpload(uploadID string, r *http.Request) (int64, error) {
	path, err := registryUploadPath(s.cfg.DataRoot, uploadID)
	if err != nil {
		return 0, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	offset := info.Size()
	var expectEnd int64 = -1
	if cr := strings.TrimSpace(r.Header.Get("Content-Range")); cr != "" {
		start, end, ok := parseRegistryContentRange(cr)
		if !ok || start != offset {
			return 0, fmt.Errorf("content-range mismatch")
		}
		expectEnd = end
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	written, err := io.Copy(f, io.LimitReader(r.Body, maxRegistryBodyBytes+1))
	_ = f.Close()
	if err != nil {
		return 0, err
	}
	if offset+written > maxRegistryBodyBytes {
		_ = os.Truncate(path, offset)
		return 0, fmt.Errorf("blob too large")
	}
	if expectEnd >= 0 && (written == 0 || expectEnd != offset+written-1) {
		_ = os.Truncate(path, offset)
		return 0, fmt.Errorf("content-range length mismatch")
	}
	return offset + written, nil
}

func (s *Server) finalizeRegistryUpload(uploadID string, r *http.Request, digest string) error {
	uploadPath, err := registryUploadPath(s.cfg.DataRoot, uploadID)
	if err != nil {
		return err
	}
	info, err := os.Stat(uploadPath)
	if err != nil {
		// Monolithic PUT without a prior session file: write body directly.
		if os.IsNotExist(err) {
			return s.writeRegistryBlobFromRequest(r, digest)
		}
		return err
	}
	offset := info.Size()
	if r.Body != nil {
		f, err := os.OpenFile(uploadPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		written, copyErr := io.Copy(f, io.LimitReader(r.Body, maxRegistryBodyBytes+1))
		_ = f.Close()
		if copyErr != nil {
			return copyErr
		}
		if offset+written > maxRegistryBodyBytes {
			_ = os.Remove(uploadPath)
			return fmt.Errorf("blob too large")
		}
	}
	blobPath, err := registryBlobPath(s.cfg.DataRoot, digest)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(blobPath), 0o700); err != nil {
		return err
	}
	src, err := os.Open(uploadPath)
	if err != nil {
		return err
	}
	hasher := sha256.New()
	tmp := blobPath + ".upload"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = src.Close()
		return err
	}
	_, err = io.Copy(dst, io.TeeReader(src, hasher))
	_ = src.Close()
	_ = dst.Close()
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	gotDigest := digestpkg.NewDigestFromBytes(digestpkg.SHA256, hasher.Sum(nil)).String()
	if gotDigest != digest {
		_ = os.Remove(tmp)
		_ = os.Remove(uploadPath)
		return fmt.Errorf("digest mismatch")
	}
	if err := os.Rename(tmp, blobPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Remove(uploadPath)
	return nil
}

func (s *Server) registryUploadSize(uploadID string) (int64, error) {
	path, err := registryUploadPath(s.cfg.DataRoot, uploadID)
	if err != nil {
		return 0, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func registryUploadPath(dataRoot, uploadID string) (string, error) {
	uploadID = strings.TrimSpace(uploadID)
	if uploadID == "" || strings.Contains(uploadID, "..") || strings.ContainsAny(uploadID, `/\`) {
		return "", fmt.Errorf("invalid upload id")
	}
	root := filepath.Join(dataRoot, "ecr", "uploads")
	path := filepath.Join(root, uploadID)
	if err := ensurePathWithinRoot(root, path); err != nil {
		return "", err
	}
	return path, nil
}

// parseRegistryContentRange parses "bytes start-end/*" or "start-end" forms used by registry clients.
func parseRegistryContentRange(cr string) (start, end int64, ok bool) {
	cr = strings.TrimSpace(cr)
	cr = strings.TrimPrefix(strings.ToLower(cr), "bytes ")
	cr = strings.TrimSpace(cr)
	parts := strings.SplitN(cr, "/", 2)
	rangePart := strings.TrimSpace(parts[0])
	dash := strings.Index(rangePart, "-")
	if dash < 0 {
		return 0, 0, false
	}
	startStr := strings.TrimSpace(rangePart[:dash])
	endStr := strings.TrimSpace(rangePart[dash+1:])
	if startStr == "" || endStr == "" {
		return 0, 0, false
	}
	var err error
	start, err = parseInt64Digits(startStr)
	if err != nil {
		return 0, 0, false
	}
	end, err = parseInt64Digits(endStr)
	if err != nil || end < start {
		return 0, 0, false
	}
	return start, end, true
}

func parseInt64Digits(s string) (int64, error) {
	return strconv.ParseInt(s, 10, 64)
}

func (s *Server) handleRegistryManifest(w http.ResponseWriter, r *http.Request, accountID, repoName, reference, authToken string) {
	reference = strings.TrimSpace(reference)
	if reference == "" {
		s.writeRegistryError(w, http.StatusBadRequest, "MANIFEST_INVALID", "manifest reference required")
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.putRegistryManifest(w, r, accountID, repoName, reference, authToken)
	case http.MethodGet, http.MethodHead:
		s.getRegistryManifest(w, r, accountID, repoName, reference)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) putRegistryManifest(w http.ResponseWriter, r *http.Request, accountID, repoName, reference, authToken string) {
	body, err := readBody(r, maxRegistryBodyBytes)
	if err != nil {
		s.writeRegistryError(w, http.StatusBadRequest, "MANIFEST_INVALID", "unable to read manifest")
		return
	}
	if len(body) == 0 {
		s.writeRegistryError(w, http.StatusBadRequest, "MANIFEST_INVALID", "empty manifest")
		return
	}
	manifestDigest := digestpkg.SHA256.FromBytes(body).String()
	foreign, err := s.manifestNamesForeignBlob(accountID, repoName, body)
	if err != nil || foreign {
		s.writeRegistryError(w, http.StatusBadRequest, "BLOB_UNKNOWN", "blob unknown to repository")
		return
	}

	relPath, err := registryManifestRelPath(accountID, repoName, manifestDigest)
	if err != nil {
		s.writeRegistryError(w, http.StatusBadRequest, "MANIFEST_INVALID", "invalid manifest digest")
		return
	}
	absPath := filepath.Join(s.cfg.DataRoot, relPath)
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}
	if err := os.WriteFile(absPath, body, 0o600); err != nil {
		s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}

	var tags []string
	if !isRegistryManifestDigest(reference) {
		tags = []string{reference}
	}
	if _, err := s.store.PutImage(accountID, repoName, manifestDigest, tags, relPath); err != nil {
		s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}
	// Record only the manifest digest. Digests named inside the document stay
	// unassociated unless those blobs were uploaded to this repository.
	if err := s.store.RecordRepositoryBlob(accountID, repoName, manifestDigest); err != nil {
		s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "unable to record manifest")
		return
	}

	s.registrySyncToEngine(r.Context(), accountID, repoName, reference, authToken)

	loc := fmt.Sprintf("/v2/%s/%s/manifests/%s", accountID, repoName, manifestDigest)
	w.Header().Set("Location", loc)
	w.Header().Set("Docker-Content-Digest", manifestDigest)
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		ct = "application/vnd.docker.distribution.manifest.v2+json"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) getRegistryManifest(w http.ResponseWriter, r *http.Request, accountID, repoName, reference string) {
	var relPath string
	var digest string
	if isRegistryManifestDigest(reference) {
		digest = reference
		var err error
		relPath, err = registryManifestRelPath(accountID, repoName, digest)
		if err != nil {
			s.writeRegistryError(w, http.StatusBadRequest, "MANIFEST_INVALID", "invalid digest")
			return
		}
	} else {
		images, err := s.store.BatchGetImage(accountID, repoName, nil, []string{reference})
		if err != nil || len(images) == 0 {
			s.writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
			return
		}
		digest = images[0].ImageDigest
		relPath = images[0].ManifestPath
	}
	absPath, err := validate.ResolveUnderRoot(s.cfg.DataRoot, relPath)
	if err != nil {
		s.writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		if os.IsNotExist(err) {
			s.writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
			return
		}
		s.writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "internal error")
		return
	}
	mediaType := registryStoredManifestMediaType(data)
	if !isRegistryManifestDigest(reference) && !registryAcceptAllowsManifest(r.Header.Get("Accept"), mediaType) {
		s.writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Type", mediaType)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func registryStoredManifestMediaType(data []byte) string {
	var doc struct {
		MediaType string `json:"mediaType"`
	}
	mt := ""
	if err := json.Unmarshal(data, &doc); err == nil {
		mt = strings.TrimSpace(doc.MediaType)
	}
	return safeRegistryManifestMediaType(mt)
}

func safeRegistryManifestMediaType(mt string) string {
	switch mt {
	case registryManifestV2MediaType, registryManifestListMediaType, registryOCIManifestMediaType, registryOCIIndexMediaType,
		"application/vnd.docker.distribution.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v1+prettyjws":
		return mt
	default:
		if registryMediaTypeToken(mt) {
			return mt
		}
		return registryManifestV2MediaType
	}
}

func registryMediaTypeToken(mt string) bool {
	if mt == "" || strings.ContainsAny(mt, " \r\n\t;") {
		return false
	}
	slash := strings.Index(mt, "/")
	if slash <= 0 || slash == len(mt)-1 || strings.Count(mt, "/") != 1 {
		return false
	}
	if !strings.HasPrefix(mt, "application/vnd.") {
		return false
	}
	for _, r := range mt {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '/' || r == '.' || r == '+' || r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}

func isRegistryIndexMediaType(mt string) bool {
	return mt == registryManifestListMediaType || mt == registryOCIIndexMediaType
}

// registryAcceptAllowsManifest reports whether a tag fetch may return the stored
// manifest. An index is returned when Accept includes an index or list type.
// A platform type with a higher quality does not select a child manifest.
func registryAcceptAllowsManifest(accept, stored string) bool {
	accept = strings.TrimSpace(accept)
	if accept == "" {
		return true
	}
	if acceptIncludesMediaType(accept, "*/*") || acceptIncludesMediaType(accept, stored) {
		return true
	}
	if isRegistryIndexMediaType(stored) &&
		(acceptIncludesMediaType(accept, registryManifestListMediaType) || acceptIncludesMediaType(accept, registryOCIIndexMediaType)) {
		return true
	}
	return false
}

func acceptIncludesMediaType(accept, mediaType string) bool {
	for _, part := range strings.Split(accept, ",") {
		mt := strings.TrimSpace(part)
		if i := strings.Index(mt, ";"); i >= 0 {
			mt = strings.TrimSpace(mt[:i])
		}
		if strings.EqualFold(mt, mediaType) {
			return true
		}
	}
	return false
}

func (s *Server) registrySyncToEngine(ctx context.Context, accountID, repoName, reference, authToken string) {
	if strings.TrimSpace(s.cfg.DockerHost) == "" {
		return
	}
	if isRegistryManifestDigest(reference) {
		return
	}
	cli, err := s.computeClient()
	if err != nil {
		log.Printf("registry: DinD image sync skipped for %s/%s:%s: compute client: %v", accountID, repoName, reference, err)
		return
	}
	if cli == nil {
		return
	}
	ref := fmt.Sprintf("%s/%s/%s:%s", compute.DinDPullHost(s.cfg.ListenAddr), accountID, repoName, reference)
	if err := cli.PullLabRegistryImage(ctx, ref, "AWS", authToken); err != nil {
		log.Printf("registry: DinD image sync failed for %s: %v", ref, err)
	}
}

func registryBlobPath(dataRoot, digest string) (string, error) {
	algo, hexPart, err := parseRegistryDigest(digest)
	if err != nil {
		return "", err
	}
	root := filepath.Join(dataRoot, "ecr", "blobs")
	path := filepath.Join(root, algo, hexPart)
	if err := ensurePathWithinRoot(root, path); err != nil {
		return "", err
	}
	return path, nil
}

func registryManifestRelPath(accountID, repoName, digest string) (string, error) {
	algo, hexPart, err := parseRegistryDigest(digest)
	if err != nil {
		return "", err
	}
	if store.RepositoryNameEscapes(repoName) || store.RepositoryNameEscapes(accountID) {
		return "", fmt.Errorf("invalid repository name")
	}
	return filepath.Join("ecr", "manifests", accountID, repoName, algo, hexPart+".json"), nil
}

func isRegistryManifestDigest(ref string) bool {
	d, err := digestpkg.Parse(strings.TrimSpace(ref))
	if err != nil {
		return false
	}
	return d.Algorithm() == digestpkg.SHA256
}

func parseRegistryDigest(digestStr string) (algo, hexPart string, err error) {
	d, err := digestpkg.Parse(strings.TrimSpace(digestStr))
	if err != nil {
		return "", "", fmt.Errorf("invalid digest")
	}
	if d.Algorithm() != digestpkg.SHA256 {
		return "", "", fmt.Errorf("invalid digest")
	}
	return string(d.Algorithm()), d.Encoded(), nil
}

func ensurePathWithinRoot(root, path string) error {
	rootClean := filepath.Clean(root)
	pathClean := filepath.Clean(path)
	rel, err := filepath.Rel(rootClean, pathClean)
	if err != nil {
		return fmt.Errorf("invalid digest")
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("invalid digest")
	}
	return nil
}

func registryWWWAuthenticateHeader() string {
	return fmt.Sprintf(`Bearer realm="http://%s%s",service="%s"`, store.LabRegistryHost, registryTokenPath, registryServiceName)
}

func registryDinDPullHost(listenAddr string) string {
	return compute.DinDPullHost(listenAddr)
}

func (s *Server) writeRegistryUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", registryWWWAuthenticateHeader())
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	w.WriteHeader(http.StatusUnauthorized)
}

func (s *Server) writeRegistryDenied(w http.ResponseWriter) {
	s.writeRegistryError(w, http.StatusForbidden, "DENIED", "requested access to the resource is denied")
}

func (s *Server) writeRegistryTokenUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="noctaxris-ecr"`)
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	w.WriteHeader(http.StatusUnauthorized)
}

func (s *Server) writeRegistryError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	w.WriteHeader(status)
	payload, _ := json.Marshal(map[string]any{
		"errors": []map[string]string{
			{"code": code, "message": message},
		},
	})
	_, _ = w.Write(payload)
}

func sortStrings(ss []string) {
	for i := 0; i < len(ss); i++ {
		for j := i + 1; j < len(ss); j++ {
			if ss[j] < ss[i] {
				ss[i], ss[j] = ss[j], ss[i]
			}
		}
	}
}
