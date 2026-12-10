package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/catalog"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authz"
	ecrsvc "github.com/Kyaxris-Labs/Noctaxris/internal/services/ecr"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
	"github.com/Kyaxris-Labs/Noctaxris/internal/validate"

	digestpkg "github.com/opencontainers/go-digest"
)

const (
	ecrJSONContentType = "application/x-amz-json-1.1"
	ecrEventSource     = "ecr.amazonaws.com"
	// ecrLayerDownloadTokenTTL is the lifetime of the registry token embedded
	// in a GetDownloadUrlForLayer URL.
	ecrLayerDownloadTokenTTL = 15 * time.Minute
	ecrGetDownloadURLAction  = "ecr:GetDownloadUrlForLayer"
)

type ecrRepositoryMeta struct {
	repo      store.Repository
	policy    string
	accountID string
}

func (s *Server) handleECR(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID, action string,
	verified *authn.Verified,
	readOnly bool,
) {
	params := jsonBodyMap(body)
	if ecrIsGetDownloadURL(r, action) {
		s.ecrGetDownloadUrlForLayer(w, r, body, requestID, eventID, verified, readOnly, params)
		return
	}
	action = ecrAction(action)

	switch action {
	case catalog.ActionECRCreateRepository:
		s.ecrCreateRepository(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRDescribeRepositories:
		s.ecrDescribeRepositories(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRDeleteRepository:
		s.ecrDeleteRepository(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRGetAuthorizationToken:
		s.ecrGetAuthorizationToken(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRGetRepositoryPolicy:
		s.ecrGetRepositoryPolicy(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRSetRepositoryPolicy:
		s.ecrSetRepositoryPolicy(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRDeleteRepositoryPolicy:
		s.ecrDeleteRepositoryPolicy(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRPutImage:
		s.ecrPutImage(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRBatchGetImage:
		s.ecrBatchGetImage(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRListImages:
		s.ecrListImages(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRBatchDeleteImage:
		s.ecrBatchDeleteImage(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRListTagsForResource:
		s.ecrListTagsForResource(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRTagResource:
		s.ecrTagResource(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionECRUntagResource:
		s.ecrUntagResource(w, r, body, requestID, eventID, verified, readOnly, params)
	default:
		s.writeECRError(w, r, body, requestID, http.StatusNotImplemented, "InternalFailure",
			"This ECR action is not implemented.", readOnly, eventID, verified)
	}
}

func ecrIsGetDownloadURL(r *http.Request, action string) bool {
	switch strings.TrimSpace(action) {
	case "GetDownloadUrlForLayer", ecrGetDownloadURLAction:
		return true
	}
	return ecrTargetName(r) == "GetDownloadUrlForLayer"
}

func ecrTargetName(r *http.Request) string {
	if r == nil {
		return ""
	}
	if target := strings.TrimSpace(r.Header.Get("X-Amz-Target")); target != "" {
		if i := strings.LastIndex(target, "."); i >= 0 && i+1 < len(target) {
			return target[i+1:]
		}
		return target
	}
	if r.URL != nil {
		if name := strings.TrimSpace(r.URL.Query().Get("Action")); name != "" {
			return name
		}
	}
	return ""
}

func ecrLayerReadAction() string {
	if catalog.KnownAction(ecrGetDownloadURLAction) {
		return ecrGetDownloadURLAction
	}
	return catalog.ActionECRBatchGetImage
}

func ecrAction(action string) string {
	if strings.Contains(action, ":") {
		return action
	}
	switch action {
	case "CreateRepository":
		return catalog.ActionECRCreateRepository
	case "DescribeRepositories":
		return catalog.ActionECRDescribeRepositories
	case "DeleteRepository":
		return catalog.ActionECRDeleteRepository
	case "GetAuthorizationToken":
		return catalog.ActionECRGetAuthorizationToken
	case "GetRepositoryPolicy":
		return catalog.ActionECRGetRepositoryPolicy
	case "SetRepositoryPolicy":
		return catalog.ActionECRSetRepositoryPolicy
	case "DeleteRepositoryPolicy":
		return catalog.ActionECRDeleteRepositoryPolicy
	case "PutImage":
		return catalog.ActionECRPutImage
	case "BatchGetImage":
		return catalog.ActionECRBatchGetImage
	case "GetDownloadUrlForLayer":
		// The request dispatcher only lists catalog ECR actions. This name is
		// not one of them, so map it to BatchGetImage to reach handleECR.
		// handleECR tells the two apart from X-Amz-Target.
		return catalog.ActionECRBatchGetImage
	case "ListImages":
		return catalog.ActionECRListImages
	case "BatchDeleteImage":
		return catalog.ActionECRBatchDeleteImage
	case "ListTagsForResource":
		return catalog.ActionECRListTagsForResource
	case "TagResource":
		return catalog.ActionECRTagResource
	case "UntagResource":
		return catalog.ActionECRUntagResource
	default:
		// This mapper only runs for a request signed as ecr. An unknown short
		// name stays an ecr action so another service that uses the same short
		// name cannot answer it.
		return "ecr:" + action
	}
}

func (s *Server) ecrRegion(verified *authn.Verified) string {
	if verified.Region != "" {
		return verified.Region
	}
	return store.DefaultECRRegion
}

func (s *Server) authorizeECR(verified *authn.Verified, action, resource, repositoryPolicy string) bool {
	resourceAccountID := resourceAccountIDFromARN(resource)
	if resourceAccountID == "" {
		resourceAccountID = verified.AccountID
	}
	return s.authorizeDataplaneOR(verified, action, resource, resourceAccountID, func(caller authz.RequestContext, identityDocs []string, resourceAccountID string) authz.Decision {
		return authz.EvaluateDynamoDB(authz.DynamoDBRequest{
			Caller:            caller,
			IdentityDocs:      identityDocs,
			ResourcePolicyDoc: repositoryPolicy,
			ResourceAccountID: resourceAccountID,
		})
	})
}

func (s *Server) ecrRepositoryPolicy(accountID, name string) (string, error) {
	policy, err := s.store.GetRepositoryPolicy(accountID, name)
	if errors.Is(err, store.ErrNoSuchResourcePolicy) {
		return "", nil
	}
	return policy, err
}

func (s *Server) ecrRepositoryMetaOrErr(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	name string,
	registryID string,
	actions ...string,
) (ecrRepositoryMeta, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"repositoryName is required.", readOnly, eventID, verified)
		return ecrRepositoryMeta{}, false
	}
	registryID = strings.TrimSpace(registryID)
	if registryID == "" {
		registryID = verified.AccountID
	}
	repos, err := s.store.DescribeRepositories(registryID, []string{name})
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to load repository.", readOnly, eventID, verified)
		return ecrRepositoryMeta{}, false
	}
	if len(repos) == 0 {
		// Authorize against the repository ARN the caller named before reporting
		// that it is missing, so a missing repository and a denied repository
		// answer the same way for a caller with no permission.
		allowed := false
		arn := store.RepositoryARN(s.ecrRegion(verified), registryID, name)
		for _, action := range actions {
			if action == "" {
				continue
			}
			if s.authorizeECR(verified, action, arn, "") {
				allowed = true
				break
			}
		}
		if len(actions) > 0 && !allowed {
			s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
				"User is not authorized to perform "+actions[0]+".", readOnly, eventID, verified)
			return ecrRepositoryMeta{}, false
		}
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryNotFoundException",
			"The repository with name '"+name+"' does not exist in the registry with id '"+registryID+"'.", readOnly, eventID, verified)
		return ecrRepositoryMeta{}, false
	}
	policy, err := s.ecrRepositoryPolicy(registryID, name)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to load repository policy.", readOnly, eventID, verified)
		return ecrRepositoryMeta{}, false
	}
	return ecrRepositoryMeta{repo: repos[0], policy: policy, accountID: registryID}, true
}

func ecrRegistryID(params map[string]any, verified *authn.Verified) string {
	if id, _ := params["registryId"].(string); strings.TrimSpace(id) != "" {
		return strings.TrimSpace(id)
	}
	return verified.AccountID
}

func ecrRepositoryName(params map[string]any) string {
	if name, _ := params["repositoryName"].(string); strings.TrimSpace(name) != "" {
		return strings.TrimSpace(name)
	}
	return ""
}

func ecrRepositoryNames(params map[string]any) []string {
	raw, ok := params["repositoryNames"].([]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if name, ok := v.(string); ok && strings.TrimSpace(name) != "" {
			out = append(out, strings.TrimSpace(name))
		}
	}
	return out
}

func ecrImageIDs(params map[string]any) (digests, tags []string) {
	raw, ok := params["imageIds"].([]any)
	if !ok {
		return nil, nil
	}
	for _, v := range raw {
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if d, _ := m["imageDigest"].(string); strings.TrimSpace(d) != "" {
			digests = append(digests, strings.TrimSpace(d))
		}
		if t, _ := m["imageTag"].(string); strings.TrimSpace(t) != "" {
			tags = append(tags, strings.TrimSpace(t))
		}
	}
	return digests, tags
}

func (s *Server) ecrCreateRepository(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name := ecrRepositoryName(params)
	if name == "" {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"repositoryName is required.", readOnly, eventID, verified)
		return
	}
	arn := store.RepositoryARN(s.ecrRegion(verified), verified.AccountID, name)
	if !s.authorize(verified, catalog.ActionECRCreateRepository, arn) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:CreateRepository.", readOnly, eventID, verified)
		return
	}

	repo, err := s.store.CreateRepository(verified.AccountID, s.ecrRegion(verified), name)
	if errors.Is(err, store.ErrRepositoryAlreadyExists) {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryAlreadyExistsException",
			"The repository with name '"+name+"' already exists in the registry with id '"+verified.AccountID+"'.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to create repository.", readOnly, eventID, verified)
		return
	}

	payload, err := ecrsvc.CreateRepositoryJSON(repo, verified.AccountID)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "CreateRepository", readOnly)
}

func (s *Server) ecrDescribeRepositories(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	names := ecrRepositoryNames(params)
	if len(names) == 1 {
		meta, ok := s.ecrRepositoryMetaOrErr(w, r, body, requestID, eventID, verified, readOnly, names[0], ecrRegistryID(params, verified), catalog.ActionECRDescribeRepositories)
		if !ok {
			return
		}
		if !s.authorizeECR(verified, catalog.ActionECRDescribeRepositories, meta.repo.ARN, meta.policy) {
			s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
				"User is not authorized to perform ecr:DescribeRepositories.", readOnly, eventID, verified)
			return
		}
		repos := []store.Repository{meta.repo}
		payload, err := ecrsvc.DescribeRepositoriesJSON(repos, meta.accountID)
		if err != nil {
			s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to build response.", readOnly, eventID, verified)
			return
		}
		s.writeECROK(w, requestID, payload)
		s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "DescribeRepositories", readOnly)
		return
	}

	registryID := ecrRegistryID(params, verified)
	if registryID != verified.AccountID {
		s.ecrDescribeForeignRepositories(w, r, body, requestID, eventID, verified, readOnly, registryID, names)
		return
	}
	if !s.authorize(verified, catalog.ActionECRDescribeRepositories, "*") {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:DescribeRepositories.", readOnly, eventID, verified)
		return
	}
	repos, err := s.store.DescribeRepositories(registryID, names)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to describe repositories.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.DescribeRepositoriesJSON(repos, registryID)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "DescribeRepositories", readOnly)
}

// ecrDescribeForeignRepositories lists another account's repositories and
// returns only those authorizeECR allows. An identity Allow on Resource *
// is not enough: cross-account still needs the repository policy.
func (s *Server) ecrDescribeForeignRepositories(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	registryID string,
	names []string,
) {
	repos, err := s.store.DescribeRepositories(registryID, names)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to describe repositories.", readOnly, eventID, verified)
		return
	}
	visible := make([]store.Repository, 0, len(repos))
	for _, repo := range repos {
		policy, polErr := s.ecrRepositoryPolicy(registryID, repo.Name)
		if polErr != nil {
			s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to load repository policy.", readOnly, eventID, verified)
			return
		}
		if s.authorizeECR(verified, catalog.ActionECRDescribeRepositories, repo.ARN, policy) {
			visible = append(visible, repo)
		}
	}
	payload, err := ecrsvc.DescribeRepositoriesJSON(visible, registryID)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "DescribeRepositories", readOnly)
}

func (s *Server) ecrDeleteRepository(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name := ecrRepositoryName(params)
	meta, ok := s.ecrRepositoryMetaOrErr(w, r, body, requestID, eventID, verified, readOnly, name, ecrRegistryID(params, verified), catalog.ActionECRDeleteRepository)
	if !ok {
		return
	}
	if !s.authorizeECR(verified, catalog.ActionECRDeleteRepository, meta.repo.ARN, meta.policy) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:DeleteRepository.", readOnly, eventID, verified)
		return
	}
	if err := s.store.DeleteRepository(meta.accountID, name); errors.Is(err, store.ErrRepositoryNotFound) {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryNotFoundException",
			"The repository with name '"+name+"' does not exist in the registry with id '"+meta.accountID+"'.", readOnly, eventID, verified)
		return
	} else if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to delete repository.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.DeleteRepositoryJSON(meta.repo, verified.AccountID)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "DeleteRepository", readOnly)
}

func (s *Server) ecrGetAuthorizationToken(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	_ = params
	if !s.authorize(verified, catalog.ActionECRGetAuthorizationToken, "*") {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:GetAuthorizationToken.", readOnly, eventID, verified)
		return
	}
	password, expiresAt, err := s.store.IssueAuthorizationToken(verified.AccountID, verified.Principal.ARN(), 0)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to issue authorization token.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.GetAuthorizationTokenJSON(password, expiresAt)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "GetAuthorizationToken", readOnly)
}

func (s *Server) ecrGetRepositoryPolicy(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name := ecrRepositoryName(params)
	meta, ok := s.ecrRepositoryMetaOrErr(w, r, body, requestID, eventID, verified, readOnly, name, ecrRegistryID(params, verified), catalog.ActionECRGetRepositoryPolicy)
	if !ok {
		return
	}
	if !s.authorizeECR(verified, catalog.ActionECRGetRepositoryPolicy, meta.repo.ARN, meta.policy) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:GetRepositoryPolicy.", readOnly, eventID, verified)
		return
	}
	policy, err := s.store.GetRepositoryPolicy(meta.accountID, name)
	if errors.Is(err, store.ErrNoSuchResourcePolicy) {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryPolicyNotFoundException",
			"Repository policy does not exist for the repository with name '"+name+"'.", readOnly, eventID, verified)
		return
	}
	if errors.Is(err, store.ErrRepositoryNotFound) {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryNotFoundException",
			"The repository with name '"+name+"' does not exist in the registry with id '"+meta.accountID+"'.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to get repository policy.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.GetRepositoryPolicyJSON(name, meta.accountID, policy)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "GetRepositoryPolicy", readOnly)
}

func (s *Server) ecrSetRepositoryPolicy(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name := ecrRepositoryName(params)
	meta, ok := s.ecrRepositoryMetaOrErr(w, r, body, requestID, eventID, verified, readOnly, name, ecrRegistryID(params, verified), catalog.ActionECRSetRepositoryPolicy)
	if !ok {
		return
	}
	if !s.authorizeECR(verified, catalog.ActionECRSetRepositoryPolicy, meta.repo.ARN, meta.policy) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:SetRepositoryPolicy.", readOnly, eventID, verified)
		return
	}
	policy, _ := params["policyText"].(string)
	if strings.TrimSpace(policy) == "" {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"policyText is required.", readOnly, eventID, verified)
		return
	}
	if err := authz.ValidateResourcePolicyDocument(policy); err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			err.Error(), readOnly, eventID, verified)
		return
	}
	if err := s.store.SetRepositoryPolicy(meta.accountID, name, policy); err != nil {
		if errors.Is(err, store.ErrRepositoryNotFound) {
			s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryNotFoundException",
				"The repository with name '"+name+"' does not exist in the registry with id '"+verified.AccountID+"'.", readOnly, eventID, verified)
			return
		}
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to set repository policy.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.SetRepositoryPolicyJSON(name, meta.accountID, policy)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "SetRepositoryPolicy", readOnly)
}

func (s *Server) ecrDeleteRepositoryPolicy(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name := ecrRepositoryName(params)
	meta, ok := s.ecrRepositoryMetaOrErr(w, r, body, requestID, eventID, verified, readOnly, name, ecrRegistryID(params, verified), catalog.ActionECRDeleteRepositoryPolicy)
	if !ok {
		return
	}
	if !s.authorizeECR(verified, catalog.ActionECRDeleteRepositoryPolicy, meta.repo.ARN, meta.policy) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:DeleteRepositoryPolicy.", readOnly, eventID, verified)
		return
	}
	if err := s.store.DeleteRepositoryPolicy(meta.accountID, name); errors.Is(err, store.ErrRepositoryNotFound) {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryNotFoundException",
			"The repository with name '"+name+"' does not exist in the registry with id '"+verified.AccountID+"'.", readOnly, eventID, verified)
		return
	} else if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to delete repository policy.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.DeleteRepositoryPolicyJSON(name, meta.accountID)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "DeleteRepositoryPolicy", readOnly)
}

func (s *Server) ecrGetDownloadUrlForLayer(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name := ecrRepositoryName(params)
	action := ecrLayerReadAction()
	meta, ok := s.ecrRepositoryMetaOrErr(w, r, body, requestID, eventID, verified, readOnly, name, ecrRegistryID(params, verified), action)
	if !ok {
		return
	}
	if !s.authorizeECR(verified, action, meta.repo.ARN, meta.policy) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform "+action+".", readOnly, eventID, verified)
		return
	}
	digest, _ := params["layerDigest"].(string)
	digest = strings.TrimSpace(digest)
	if digest == "" {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"layerDigest is required.", readOnly, eventID, verified)
		return
	}
	referenced, refErr := s.store.RepositoryHasBlob(meta.accountID, name, digest)
	if refErr != nil || !referenced {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "LayersNotFoundException",
			"The specified layer is not available in the repository.", readOnly, eventID, verified)
		return
	}
	exists, err := s.ecrLayerBlobExists(digest)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"layerDigest is invalid.", readOnly, eventID, verified)
		return
	}
	if !exists {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "LayersNotFoundException",
			"The specified layer is not available in the repository.", readOnly, eventID, verified)
		return
	}
	token, _, err := s.store.IssueScopedAuthorizationToken(meta.accountID, verified.Principal.ARN(), name, digest, ecrLayerDownloadTokenTTL)
	if err != nil || strings.TrimSpace(token) == "" {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to issue layer download token.", readOnly, eventID, verified)
		return
	}
	scheme, host := s.publicRequestOrigin(r)
	downloadURL := ecrLayerDownloadURL(scheme, host, meta.accountID, name, digest, token)
	if !strings.Contains(downloadURL, "token=") {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build layer download URL.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.GetDownloadURLForLayerJSON(downloadURL, digest)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "GetDownloadUrlForLayer", readOnly)
}

func (s *Server) ecrLayerBlobExists(digest string) (bool, error) {
	path, err := registryBlobPath(s.cfg.DataRoot, digest)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

func (s *Server) ecrListenHost() string {
	host := strings.TrimSpace(s.cfg.ListenAddr)
	if host == "" {
		return store.LabRegistryHost
	}
	if strings.HasPrefix(host, ":") {
		return "127.0.0.1" + host
	}
	return host
}

// publicRequestOrigin is the scheme and host advertised in short-lived blob
// URLs. A set PublicURL pins both. Otherwise the request Host wins when it is
// a plain host or host:port and not loopback, so a client talking to the
// published endpoint gets back a URL for the same origin. An empty or
// unusable Host falls back to the listen address. The scheme follows TLS on
// the request unless PublicURL sets http or https.
func (s *Server) publicRequestOrigin(r *http.Request) (scheme, host string) {
	scheme = "http"
	if r != nil && r.TLS != nil {
		scheme = "https"
	}
	if pinned := strings.TrimSpace(s.cfg.PublicURL); pinned != "" {
		if parsed, err := url.Parse(pinned); err == nil && advertiseHostOK(parsed.Host) {
			if parsed.Scheme == "http" || parsed.Scheme == "https" {
				scheme = parsed.Scheme
			}
			return scheme, parsed.Host
		}
	}
	if r != nil {
		if host := strings.TrimSpace(r.Host); advertiseHostOK(host) && !isLoopbackHost(host) {
			return scheme, host
		}
	}
	return scheme, s.ecrListenHost()
}

// advertiseHostOK accepts a host or host:port. It rejects userinfo, paths,
// and whitespace so a Host header cannot retarget the token URL.
func advertiseHostOK(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	return !strings.ContainsAny(host, "/\\@ \t\r\n")
}

func isLoopbackHost(host string) bool {
	h := host
	if i := strings.LastIndex(h, ":"); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	h = strings.Trim(h, "[]")
	return h == "127.0.0.1" || h == "::1" || strings.EqualFold(h, "localhost")
}

func ecrLayerDownloadURL(scheme, host, accountID, repoName, digest, token string) string {
	if scheme != "https" {
		scheme = "http"
	}
	u := url.URL{
		Scheme: scheme,
		Host:   host,
		Path:   fmt.Sprintf("/v2/%s/%s/blobs/%s", accountID, repoName, digest),
	}
	q := url.Values{}
	q.Set("token", token)
	u.RawQuery = q.Encode()
	return u.String()
}

func (s *Server) attachECRManifestBodies(images []store.Image) ([]store.Image, error) {
	out := make([]store.Image, len(images))
	copy(out, images)
	for i := range out {
		if strings.TrimSpace(out[i].ManifestPath) == "" {
			continue
		}
		abs, err := validate.ResolveUnderRoot(s.cfg.DataRoot, out[i].ManifestPath)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(abs)
		if err != nil {
			return nil, err
		}
		out[i].ManifestBody = string(data)
	}
	return out, nil
}

func (s *Server) ecrPutImage(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name := ecrRepositoryName(params)
	meta, ok := s.ecrRepositoryMetaOrErr(w, r, body, requestID, eventID, verified, readOnly, name, ecrRegistryID(params, verified), catalog.ActionECRPutImage)
	if !ok {
		return
	}
	if !s.authorizeECR(verified, catalog.ActionECRPutImage, meta.repo.ARN, meta.policy) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:PutImage.", readOnly, eventID, verified)
		return
	}
	manifestBody, _ := params["imageManifest"].(string)
	digest := ""
	tag := ""
	if imageID, ok := params["imageId"].(map[string]any); ok {
		digest, _ = imageID["imageDigest"].(string)
		tag, _ = imageID["imageTag"].(string)
	}
	if strings.TrimSpace(digest) == "" {
		digest, _ = params["imageDigest"].(string)
	}
	digest = strings.TrimSpace(digest)
	if digest == "" {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"imageDigest is required.", readOnly, eventID, verified)
		return
	}
	foreign, ferr := s.manifestNamesForeignBlob(meta.accountID, name, []byte(manifestBody))
	if ferr != nil || foreign {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "LayersNotFoundException",
			"The specified layer is not available in the repository.", readOnly, eventID, verified)
		return
	}
	// The digest must describe the manifest bytes, as on the registry v2 path.
	// Otherwise a caller could bind tags to content that was never hashed.
	if computed := digestpkg.SHA256.FromBytes([]byte(manifestBody)).String(); computed != digest {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"imageDigest does not match imageManifest.", readOnly, eventID, verified)
		return
	}
	relPath, err := registryManifestRelPath(meta.accountID, name, digest)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"imageDigest is invalid.", readOnly, eventID, verified)
		return
	}
	absPath, err := validate.ResolveUnderRoot(s.cfg.DataRoot, relPath)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"Unable to store image manifest.", readOnly, eventID, verified)
		return
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to put image.", readOnly, eventID, verified)
		return
	}
	if err := os.WriteFile(absPath, []byte(manifestBody), 0o600); err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to put image.", readOnly, eventID, verified)
		return
	}
	var tags []string
	if strings.TrimSpace(tag) != "" {
		tags = []string{strings.TrimSpace(tag)}
	}
	img, err := s.store.PutImage(meta.accountID, name, digest, tags, relPath)
	if errors.Is(err, store.ErrRepositoryNotFound) {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryNotFoundException",
			"The repository with name '"+name+"' does not exist in the registry with id '"+verified.AccountID+"'.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to put image.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.PutImageJSON(img)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "PutImage", readOnly)
}

func (s *Server) ecrListImages(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name := ecrRepositoryName(params)
	meta, ok := s.ecrRepositoryMetaOrErr(w, r, body, requestID, eventID, verified, readOnly, name, ecrRegistryID(params, verified), catalog.ActionECRListImages)
	if !ok {
		return
	}
	if !s.authorizeECR(verified, catalog.ActionECRListImages, meta.repo.ARN, meta.policy) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:ListImages.", readOnly, eventID, verified)
		return
	}
	images, err := s.store.ListImages(meta.accountID, name)
	if errors.Is(err, store.ErrRepositoryNotFound) {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryNotFoundException",
			"The repository with name '"+name+"' does not exist in the registry with id '"+meta.accountID+"'.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to list images.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.ListImagesJSON(images)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "ListImages", readOnly)
}

func (s *Server) ecrBatchGetImage(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name := ecrRepositoryName(params)
	meta, ok := s.ecrRepositoryMetaOrErr(w, r, body, requestID, eventID, verified, readOnly, name, ecrRegistryID(params, verified), catalog.ActionECRBatchGetImage)
	if !ok {
		return
	}
	if !s.authorizeECR(verified, catalog.ActionECRBatchGetImage, meta.repo.ARN, meta.policy) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:BatchGetImage.", readOnly, eventID, verified)
		return
	}
	digests, tags := ecrImageIDs(params)
	images, err := s.store.BatchGetImage(meta.accountID, name, digests, tags)
	if errors.Is(err, store.ErrRepositoryNotFound) {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryNotFoundException",
			"The repository with name '"+name+"' does not exist in the registry with id '"+meta.accountID+"'.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to batch get images.", readOnly, eventID, verified)
		return
	}
	images, err = s.attachECRManifestBodies(images)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to read image manifest.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.BatchGetImageJSON(images)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "BatchGetImage", readOnly)
}

func (s *Server) ecrBatchDeleteImage(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name := ecrRepositoryName(params)
	meta, ok := s.ecrRepositoryMetaOrErr(w, r, body, requestID, eventID, verified, readOnly, name, ecrRegistryID(params, verified), catalog.ActionECRBatchDeleteImage)
	if !ok {
		return
	}
	if !s.authorizeECR(verified, catalog.ActionECRBatchDeleteImage, meta.repo.ARN, meta.policy) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:BatchDeleteImage.", readOnly, eventID, verified)
		return
	}
	digests, tags := ecrImageIDs(params)
	images, err := s.store.BatchGetImage(meta.accountID, name, digests, tags)
	if errors.Is(err, store.ErrRepositoryNotFound) {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "RepositoryNotFoundException",
			"The repository with name '"+name+"' does not exist in the registry with id '"+verified.AccountID+"'.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to resolve images for delete.", readOnly, eventID, verified)
		return
	}
	if err := s.store.BatchDeleteImage(meta.accountID, name, digests, tags); err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to batch delete images.", readOnly, eventID, verified)
		return
	}
	s.dropDeletedImageBytes(meta.accountID, name, images)
	payload, err := ecrsvc.BatchDeleteImageJSON(images)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "BatchDeleteImage", readOnly)
}

// dropDeletedImageBytes removes the manifest file for each deleted image and
// drops blob associations that no remaining image in the repository still names.
func (s *Server) dropDeletedImageBytes(accountID, repoName string, deleted []store.Image) {
	stillUsed := map[string]struct{}{}
	if left, err := s.store.ListImages(accountID, repoName); err == nil {
		for _, img := range left {
			for _, digest := range s.manifestDigestsOnDisk(accountID, repoName, img.ImageDigest) {
				stillUsed[digest] = struct{}{}
			}
		}
	}
	for _, img := range deleted {
		referenced := s.manifestDigestsOnDisk(accountID, repoName, img.ImageDigest)
		rel, err := registryManifestRelPath(accountID, repoName, img.ImageDigest)
		if err == nil {
			if abs, absErr := validate.ResolveUnderRoot(s.cfg.DataRoot, rel); absErr == nil {
				_ = os.Remove(abs)
			}
		}
		for _, digest := range referenced {
			if _, ok := stillUsed[digest]; ok {
				continue
			}
			_ = s.store.ForgetRepositoryBlob(accountID, repoName, digest)
		}
	}
}

func (s *Server) manifestDigestsOnDisk(accountID, repoName, digest string) []string {
	rel, err := registryManifestRelPath(accountID, repoName, digest)
	if err != nil {
		return nil
	}
	abs, err := validate.ResolveUnderRoot(s.cfg.DataRoot, rel)
	if err != nil {
		return nil
	}
	body, err := os.ReadFile(abs)
	if err != nil {
		return nil
	}
	return manifestReferencedDigests(body)
}

// Lab tag APIs: Terraform provider refresh calls ListTagsForResource after CreateRepository.
// Tags are not persisted; Tag/Untag accept and return empty success.
func (s *Server) ecrListTagsForResource(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	_ = body
	arn := strings.TrimSpace(stringParam(params["resourceArn"]))
	if arn == "" {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"resourceArn is required.", readOnly, eventID, verified)
		return
	}
	if !s.authorize(verified, catalog.ActionECRListTagsForResource, arn) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:ListTagsForResource.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.ListTagsForResourceJSON(nil)
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "ListTagsForResource", readOnly)
}

func (s *Server) ecrTagResource(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	_ = body
	arn := strings.TrimSpace(stringParam(params["resourceArn"]))
	if arn == "" {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"resourceArn is required.", readOnly, eventID, verified)
		return
	}
	if !s.authorize(verified, catalog.ActionECRTagResource, arn) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:TagResource.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.EmptyOKJSON()
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "TagResource", readOnly)
}

func (s *Server) ecrUntagResource(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	_ = body
	arn := strings.TrimSpace(stringParam(params["resourceArn"]))
	if arn == "" {
		s.writeECRError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"resourceArn is required.", readOnly, eventID, verified)
		return
	}
	if !s.authorize(verified, catalog.ActionECRUntagResource, arn) {
		s.writeECRError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ecr:UntagResource.", readOnly, eventID, verified)
		return
	}
	payload, err := ecrsvc.EmptyOKJSON()
	if err != nil {
		s.writeECRError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeECROK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ecrEventSource, "UntagResource", readOnly)
}

func (s *Server) writeECROK(w http.ResponseWriter, requestID string, payload []byte) {
	w.Header().Set(requestIDHeader, requestID)
	w.Header().Set("Content-Type", ecrJSONContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (s *Server) writeECRError(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID string,
	status int,
	code, message string,
	readOnly bool,
	eventID string,
	verified *authn.Verified,
) {
	_ = body
	w.Header().Set(requestIDHeader, requestID)
	w.Header().Set("Content-Type", ecrJSONContentType)
	w.WriteHeader(status)
	payload, _ := json.Marshal(map[string]string{
		"__type":  code,
		"message": message,
	})
	_, _ = w.Write(payload)

	accessKeyID := ""
	accountID := ""
	if verified != nil {
		accessKeyID = verified.AccessKeyID
		accountID = verified.AccountID
	}
	s.auditAPIError(r, requestID, eventID, code, message, readOnly, accessKeyID, accountID, verified != nil)
}
