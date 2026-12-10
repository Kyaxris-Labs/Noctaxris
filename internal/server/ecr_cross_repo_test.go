package server_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A layer uploaded to one repository must not be reachable through another.
// Registry blobs live in one content-addressed directory per data root, so the
// repository association is what scopes a read.
func TestECRLayerIsNotServedFromAnotherRepository(t *testing.T) {
	srv, _, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	const (
		ownerRepo = "layer-owner"
		otherRepo = "layer-other"
	)
	for _, repo := range []string{ownerRepo, otherRepo} {
		rec := mustECRJSON(t, handler, "CreateRepository", map[string]any{
			"repositoryName": repo,
		}, now)
		if rec.Code != http.StatusOK {
			t.Fatalf("CreateRepository %s status=%d body=%q", repo, rec.Code, rec.Body.String())
		}
	}

	token := issueRegistryToken(t, handler, now)
	layer := []byte("secret internal layer bytes")
	sum := sha256.Sum256(layer)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	uploadRegistryBlob(t, handler, token, testAccountID, ownerRepo, digest, layer)

	own := mustECRJSON(t, handler, "GetDownloadUrlForLayer", map[string]any{
		"repositoryName": ownerRepo,
		"layerDigest":    digest,
	}, now)
	if own.Code != http.StatusOK {
		t.Fatalf("owner presign status=%d body=%q", own.Code, own.Body.String())
	}

	foreign := mustECRJSON(t, handler, "GetDownloadUrlForLayer", map[string]any{
		"repositoryName": otherRepo,
		"layerDigest":    digest,
	}, now)
	if foreign.Code == http.StatusOK {
		t.Fatalf("a foreign repository presigned another repository's layer: %q", foreign.Body.String())
	}
	if !strings.Contains(foreign.Body.String(), "LayersNotFoundException") {
		t.Fatalf("foreign presign status=%d body=%q", foreign.Code, foreign.Body.String())
	}

	// The registry blob route must refuse the same cross-repository read.
	foreignBlob := registryBlobGet(t, handler, testAccountID, otherRepo, digest, token)
	if foreignBlob.Code == http.StatusOK {
		t.Fatalf("foreign blob GET returned 200: %q", foreignBlob.Body.String())
	}

	// The owning repository still serves it.
	ownerBlob := registryBlobGet(t, handler, testAccountID, ownerRepo, digest, token)
	if ownerBlob.Code != http.StatusOK {
		t.Fatalf("owner blob GET status=%d body=%q", ownerBlob.Code, ownerBlob.Body.String())
	}

	// Naming the digest inside another repository's manifest does not adopt the blob.
	manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","layers":[{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","size":%d,"digest":%q}]}`, len(layer), digest)
	putReq := mustNewRequest(t, http.MethodPut, fmt.Sprintf("http://127.0.0.1:4566/v2/%s/%s/manifests/named", testAccountID, otherRepo), []byte(manifest))
	putReq.Header.Set("Authorization", registryAuthHeader(token))
	putReq.Header.Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
	putRec := httptest.NewRecorder()
	handler.ServeHTTP(putRec, putReq)
	if putRec.Code == http.StatusCreated || !strings.Contains(putRec.Body.String(), "BLOB_UNKNOWN") {
		t.Fatalf("foreign manifest status=%d body=%q", putRec.Code, putRec.Body.String())
	}
	adopt := mustECRJSON(t, handler, "PutImage", map[string]any{
		"repositoryName": otherRepo,
		"imageManifest":  manifest,
		"imageId":        map[string]any{"imageDigest": "sha256:" + strings.Repeat("cd", 32)},
	}, now)
	if adopt.Code == http.StatusOK || !strings.Contains(adopt.Body.String(), "LayersNotFoundException") {
		t.Fatalf("foreign PutImage status=%d body=%q", adopt.Code, adopt.Body.String())
	}
	stillForeign := registryBlobGet(t, handler, testAccountID, otherRepo, digest, token)
	if stillForeign.Code == http.StatusOK {
		t.Fatalf("foreign blob GET succeeded after a manifest named the digest: %q", stillForeign.Body.String())
	}
}

func registryBlobGet(t *testing.T, handler http.Handler, account, repo, digest, token string) *httptest.ResponseRecorder {
	t.Helper()
	path := fmt.Sprintf("http://127.0.0.1:4566/v2/%s/%s/blobs/%s", account, repo, digest)
	req := mustNewRequest(t, http.MethodGet, path, nil)
	req.Header.Set("Authorization", registryAuthHeader(token))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// A token minted for one layer download must not act as a registry credential.
// It may read that blob, and nothing else: not another blob, not the tag list,
// and not a manifest push.
func TestECRLayerDownloadTokenIsScopedToItsBlob(t *testing.T) {
	srv, _, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	const repo = "scoped-layer"

	if rec := mustECRJSON(t, handler, "CreateRepository", map[string]any{
		"repositoryName": repo,
	}, now); rec.Code != http.StatusOK {
		t.Fatalf("CreateRepository status=%d body=%q", rec.Code, rec.Body.String())
	}

	registryToken := issueRegistryToken(t, handler, now)
	wanted := []byte("wanted-layer")
	wantedDigest := "sha256:" + sha256Hex(wanted)
	other := []byte("other-layer")
	otherDigest := "sha256:" + sha256Hex(other)
	uploadRegistryBlob(t, handler, registryToken, testAccountID, repo, wantedDigest, wanted)
	uploadRegistryBlob(t, handler, registryToken, testAccountID, repo, otherDigest, other)

	presign := mustECRJSON(t, handler, "GetDownloadUrlForLayer", map[string]any{
		"repositoryName": repo,
		"layerDigest":    wantedDigest,
	}, now)
	if presign.Code != http.StatusOK {
		t.Fatalf("GetDownloadUrlForLayer status=%d body=%q", presign.Code, presign.Body.String())
	}
	var payload struct {
		DownloadURL string `json:"downloadUrl"`
	}
	if err := json.Unmarshal(presign.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode presign: %v", err)
	}
	parsed, err := url.Parse(payload.DownloadURL)
	if err != nil {
		t.Fatalf("parse downloadUrl: %v", err)
	}
	layerToken := parsed.Query().Get("token")
	if layerToken == "" {
		t.Fatalf("downloadUrl has no token: %s", payload.DownloadURL)
	}

	// The scoped token reads the blob it was issued for.
	if rec := registryBlobGet(t, handler, testAccountID, repo, wantedDigest, layerToken); rec.Code != http.StatusOK {
		t.Fatalf("scoped token for its own blob status=%d body=%q", rec.Code, rec.Body.String())
	}
	// It does not read a different blob in the same repository.
	if rec := registryBlobGet(t, handler, testAccountID, repo, otherDigest, layerToken); rec.Code == http.StatusOK {
		t.Fatalf("scoped token read another blob: %d body=%q", rec.Code, rec.Body.String())
	}

	// It is not a registry credential: no tag list.
	tagsReq := mustNewRequest(t, http.MethodGet, fmt.Sprintf("http://127.0.0.1:4566/v2/%s/%s/tags/list", testAccountID, repo), nil)
	tagsReq.Header.Set("Authorization", registryAuthHeader(layerToken))
	tagsRec := httptest.NewRecorder()
	handler.ServeHTTP(tagsRec, tagsReq)
	if tagsRec.Code == http.StatusOK {
		t.Fatalf("scoped token listed tags: %d body=%q", tagsRec.Code, tagsRec.Body.String())
	}

	// It is not a registry credential: no manifest push.
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json"}`)
	pushReq := mustNewRequest(t, http.MethodPut,
		fmt.Sprintf("http://127.0.0.1:4566/v2/%s/%s/manifests/pushed", testAccountID, repo), manifest)
	pushReq.Header.Set("Authorization", registryAuthHeader(layerToken))
	pushReq.Header.Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
	pushRec := httptest.NewRecorder()
	handler.ServeHTTP(pushRec, pushReq)
	if pushRec.Code == http.StatusCreated {
		t.Fatalf("scoped token pushed a manifest: %d body=%q", pushRec.Code, pushRec.Body.String())
	}
}
