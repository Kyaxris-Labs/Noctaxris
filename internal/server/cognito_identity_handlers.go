package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/catalog"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/jwtutil"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/sts"
	cognitoidentity "github.com/Kyaxris-Labs/Noctaxris/internal/services/cognitoidentity"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

const (
	cognitoIdentityJSONContentType  = "application/x-amz-json-1.1"
	cognitoIdentityEventSource      = "cognito-identity.amazonaws.com"
	cognitoIdentityServicePrincipal = "cognito-identity.amazonaws.com"
	cognitoIdentitySessionName      = "CognitoIdentityCredentials"
	cognitoIdentityCredentialTTL    = time.Hour
)

func (s *Server) handleCognitoIdentity(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID, action string,
	verified *authn.Verified,
	readOnly bool,
) {
	params := jsonBodyMap(body)
	action = cognitoIdentityAction(action)
	switch action {
	case catalog.ActionCognitoIdentityCreateIdentityPool:
		s.cognitoIdentityCreatePool(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionCognitoIdentityDescribeIdentityPool:
		s.cognitoIdentityDescribePool(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionCognitoIdentityListIdentityPools:
		s.cognitoIdentityListPools(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionCognitoIdentityDeleteIdentityPool:
		s.cognitoIdentityDeletePool(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionCognitoIdentitySetIdentityPoolRoles:
		s.cognitoIdentitySetRoles(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionCognitoIdentityGetIdentityPoolRoles:
		s.cognitoIdentityGetRoles(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionCognitoIdentityGetId:
		s.cognitoIdentityGetID(w, r, body, requestID, eventID, verified, readOnly, params)
	case catalog.ActionCognitoIdentityGetCredentialsForIdentity:
		s.cognitoIdentityGetCredentials(w, r, body, requestID, eventID, verified, readOnly, params)
	default:
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusNotImplemented, "InvalidAction",
			"This Cognito Identity action is not implemented.", readOnly, eventID, verified)
	}
}

func cognitoIdentityAction(action string) string {
	if strings.Contains(action, ":") {
		return action
	}
	switch action {
	case "CreateIdentityPool":
		return catalog.ActionCognitoIdentityCreateIdentityPool
	case "DescribeIdentityPool":
		return catalog.ActionCognitoIdentityDescribeIdentityPool
	case "ListIdentityPools":
		return catalog.ActionCognitoIdentityListIdentityPools
	case "DeleteIdentityPool":
		return catalog.ActionCognitoIdentityDeleteIdentityPool
	case "SetIdentityPoolRoles":
		return catalog.ActionCognitoIdentitySetIdentityPoolRoles
	case "GetIdentityPoolRoles":
		return catalog.ActionCognitoIdentityGetIdentityPoolRoles
	case "GetId":
		return catalog.ActionCognitoIdentityGetId
	case "GetCredentialsForIdentity":
		return catalog.ActionCognitoIdentityGetCredentialsForIdentity
	default:
		if action == "" {
			return action
		}
		return "cognito-identity:" + action
	}
}

func cognitoIdentityManagementOK(verified *authn.Verified) bool {
	return verified != nil && verified.AccessKeyID != "" && strings.EqualFold(verified.Service, "cognito-identity")
}

func (s *Server) cognitoIdentityCreatePool(
	w http.ResponseWriter, r *http.Request, body []byte, requestID, eventID string,
	verified *authn.Verified, readOnly bool, params map[string]any,
) {
	if !s.cognitoIdentityAuthorize(w, r, body, requestID, eventID, verified, readOnly,
		catalog.ActionCognitoIdentityCreateIdentityPool, "*") {
		return
	}
	name, _ := params["IdentityPoolName"].(string)
	allow, ok := cognitoIdentityAllowUnauth(params)
	if !ok {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"AllowUnauthenticatedIdentities must be a boolean.", readOnly, eventID, verified)
		return
	}
	authRole, unauthRole, _, err := parseCognitoIdentityRoles(params)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"Roles must map authenticated and unauthenticated to role ARNs.", readOnly, eventID, verified)
		return
	}
	providers, err := s.parseCognitoIdentityProviders(verified.AccountID, params)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			err.Error(), readOnly, eventID, verified)
		return
	}
	region := verified.Region
	if region == "" {
		region = store.DefaultCognitoRegion
	}
	pool, err := s.store.CreateCognitoIdentityPool(verified.AccountID, region, name, allow, "", "", providers)
	if errors.Is(err, store.ErrCognitoIdentityBadRequest) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			err.Error(), readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to create identity pool.", readOnly, eventID, verified)
		return
	}
	if authRole != "" || unauthRole != "" {
		if err := s.checkCognitoIdentityPassRole(verified, pool.ARN, authRole, unauthRole); err != nil {
			_ = s.store.DeleteCognitoIdentityPool(verified.AccountID, pool.IdentityPoolID)
			s.writeCognitoIdentityError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
				err.Error(), readOnly, eventID, verified)
			return
		}
		pool, err = s.store.SetCognitoIdentityPoolRoles(verified.AccountID, pool.IdentityPoolID, authRole, unauthRole)
		if err != nil {
			_ = s.store.DeleteCognitoIdentityPool(verified.AccountID, pool.IdentityPoolID)
			s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
				"Unable to set identity pool roles.", readOnly, eventID, verified)
			return
		}
	}
	payload, err := cognitoidentity.CreateIdentityPoolJSON(pool)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to build CreateIdentityPool response.", readOnly, eventID, verified)
		return
	}
	s.writeCognitoIdentityOK(w, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, cognitoIdentityEventSource, "CreateIdentityPool", readOnly)
}

func (s *Server) cognitoIdentityDescribePool(
	w http.ResponseWriter, r *http.Request, body []byte, requestID, eventID string,
	verified *authn.Verified, readOnly bool, params map[string]any,
) {
	poolID, _ := params["IdentityPoolId"].(string)
	resource := cognitoIdentityResource(verified, poolID)
	if !s.cognitoIdentityAuthorize(w, r, body, requestID, eventID, verified, readOnly,
		catalog.ActionCognitoIdentityDescribeIdentityPool, resource) {
		return
	}
	pool, err := s.store.DescribeCognitoIdentityPool(verified.AccountID, poolID)
	if errors.Is(err, store.ErrCognitoIdentityBadRequest) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			err.Error(), readOnly, eventID, verified)
		return
	}
	if errors.Is(err, store.ErrCognitoIdentityNotFound) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "ResourceNotFoundException",
			"Identity pool not found.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to describe identity pool.", readOnly, eventID, verified)
		return
	}
	payload, err := cognitoidentity.DescribeIdentityPoolJSON(pool)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to build DescribeIdentityPool response.", readOnly, eventID, verified)
		return
	}
	s.writeCognitoIdentityOK(w, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, cognitoIdentityEventSource, "DescribeIdentityPool", readOnly)
}

func (s *Server) cognitoIdentityListPools(
	w http.ResponseWriter, r *http.Request, body []byte, requestID, eventID string,
	verified *authn.Verified, readOnly bool, params map[string]any,
) {
	if !s.cognitoIdentityAuthorize(w, r, body, requestID, eventID, verified, readOnly,
		catalog.ActionCognitoIdentityListIdentityPools, "*") {
		return
	}
	limit := 60
	if raw, ok := params["MaxResults"]; ok && raw != nil {
		n, ok := jsonWholeNumber(raw)
		if !ok || n < 1 || n > 60 {
			s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
				"MaxResults must be between 1 and 60.", readOnly, eventID, verified)
			return
		}
		limit = n
	}
	offset := 0
	if raw, ok := params["NextToken"]; ok && raw != nil {
		token, _ := raw.(string)
		token = strings.TrimSpace(token)
		if token != "" {
			n, err := strconv.Atoi(token)
			if err != nil || n < 0 {
				s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
					"NextToken is invalid.", readOnly, eventID, verified)
				return
			}
			offset = n
		}
	}
	pools, next, err := s.store.ListCognitoIdentityPools(verified.AccountID, limit, offset)
	if errors.Is(err, store.ErrCognitoIdentityBadRequest) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			err.Error(), readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to list identity pools.", readOnly, eventID, verified)
		return
	}
	nextToken := ""
	if next > 0 {
		nextToken = strconv.Itoa(next)
	}
	payload, err := cognitoidentity.ListIdentityPoolsJSON(pools, nextToken)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to build ListIdentityPools response.", readOnly, eventID, verified)
		return
	}
	s.writeCognitoIdentityOK(w, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, cognitoIdentityEventSource, "ListIdentityPools", readOnly)
}

func (s *Server) cognitoIdentityDeletePool(
	w http.ResponseWriter, r *http.Request, body []byte, requestID, eventID string,
	verified *authn.Verified, readOnly bool, params map[string]any,
) {
	poolID, _ := params["IdentityPoolId"].(string)
	if !s.cognitoIdentityAuthorize(w, r, body, requestID, eventID, verified, readOnly,
		catalog.ActionCognitoIdentityDeleteIdentityPool, cognitoIdentityResource(verified, poolID)) {
		return
	}
	err := s.store.DeleteCognitoIdentityPool(verified.AccountID, poolID)
	if errors.Is(err, store.ErrCognitoIdentityBadRequest) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			err.Error(), readOnly, eventID, verified)
		return
	}
	if errors.Is(err, store.ErrCognitoIdentityNotFound) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "ResourceNotFoundException",
			"Identity pool not found.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to delete identity pool.", readOnly, eventID, verified)
		return
	}
	payload, _ := cognitoidentity.DeleteIdentityPoolJSON()
	s.writeCognitoIdentityOK(w, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, cognitoIdentityEventSource, "DeleteIdentityPool", readOnly)
}

func (s *Server) cognitoIdentitySetRoles(
	w http.ResponseWriter, r *http.Request, body []byte, requestID, eventID string,
	verified *authn.Verified, readOnly bool, params map[string]any,
) {
	poolID, _ := params["IdentityPoolId"].(string)
	if !s.cognitoIdentityAuthorize(w, r, body, requestID, eventID, verified, readOnly,
		catalog.ActionCognitoIdentitySetIdentityPoolRoles, cognitoIdentityResource(verified, poolID)) {
		return
	}
	pool, err := s.store.DescribeCognitoIdentityPool(verified.AccountID, poolID)
	if errors.Is(err, store.ErrCognitoIdentityNotFound) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "ResourceNotFoundException",
			"Identity pool not found.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"IdentityPoolId is required.", readOnly, eventID, verified)
		return
	}
	authRole, unauthRole, present, err := parseCognitoIdentityRoles(params)
	if err != nil || !present {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"Roles is required.", readOnly, eventID, verified)
		return
	}
	if err := s.checkCognitoIdentityPassRole(verified, pool.ARN, authRole, unauthRole); err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			err.Error(), readOnly, eventID, verified)
		return
	}
	pool, err = s.store.SetCognitoIdentityPoolRoles(verified.AccountID, pool.IdentityPoolID, authRole, unauthRole)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to set identity pool roles.", readOnly, eventID, verified)
		return
	}
	payload, _ := cognitoidentity.SetIdentityPoolRolesJSON()
	_ = pool
	s.writeCognitoIdentityOK(w, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, cognitoIdentityEventSource, "SetIdentityPoolRoles", readOnly)
}

func (s *Server) cognitoIdentityGetRoles(
	w http.ResponseWriter, r *http.Request, body []byte, requestID, eventID string,
	verified *authn.Verified, readOnly bool, params map[string]any,
) {
	poolID, _ := params["IdentityPoolId"].(string)
	if !s.cognitoIdentityAuthorize(w, r, body, requestID, eventID, verified, readOnly,
		catalog.ActionCognitoIdentityGetIdentityPoolRoles, cognitoIdentityResource(verified, poolID)) {
		return
	}
	pool, err := s.store.DescribeCognitoIdentityPool(verified.AccountID, poolID)
	if errors.Is(err, store.ErrCognitoIdentityNotFound) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "ResourceNotFoundException",
			"Identity pool not found.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"IdentityPoolId is required.", readOnly, eventID, verified)
		return
	}
	payload, err := cognitoidentity.GetIdentityPoolRolesJSON(pool)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to build GetIdentityPoolRoles response.", readOnly, eventID, verified)
		return
	}
	s.writeCognitoIdentityOK(w, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, cognitoIdentityEventSource, "GetIdentityPoolRoles", readOnly)
}

func (s *Server) cognitoIdentityGetID(
	w http.ResponseWriter, r *http.Request, body []byte, requestID, eventID string,
	verified *authn.Verified, readOnly bool, params map[string]any,
) {
	poolID, _ := params["IdentityPoolId"].(string)
	pool, err := s.store.GetCognitoIdentityPoolByID(poolID)
	if errors.Is(err, store.ErrCognitoIdentityBadRequest) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"IdentityPoolId is required.", readOnly, eventID, verified)
		return
	}
	if errors.Is(err, store.ErrCognitoIdentityNotFound) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "ResourceNotFoundException",
			"Identity pool not found.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to load identity pool.", readOnly, eventID, verified)
		return
	}
	logins, err := parseCognitoIdentityLogins(params)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"Logins must be a map of provider name to token.", readOnly, eventID, verified)
		return
	}
	var ident store.CognitoIdentity
	if len(logins) == 0 {
		if !pool.AllowUnauth {
			s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "NotAuthorizedException",
				"Unauthenticated access is not supported for this identity pool.", readOnly, eventID, verified)
			return
		}
		ident, err = s.store.CreateCognitoUnauthIdentity(pool)
	} else {
		provider, sub, authErr := s.verifyCognitoIdentityLogin(pool, logins)
		if authErr != nil {
			s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "NotAuthorizedException",
				"Invalid login token.", readOnly, eventID, verified)
			return
		}
		ident, err = s.store.BindCognitoIdentity(pool, provider, sub)
	}
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to create identity.", readOnly, eventID, verified)
		return
	}
	payload, err := cognitoidentity.GetIDJSON(ident.IdentityID)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to build GetId response.", readOnly, eventID, verified)
		return
	}
	s.writeCognitoIdentityOK(w, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, cognitoIdentityEventSource, "GetId", readOnly)
}

func (s *Server) cognitoIdentityGetCredentials(
	w http.ResponseWriter, r *http.Request, body []byte, requestID, eventID string,
	verified *authn.Verified, readOnly bool, params map[string]any,
) {
	identityID, _ := params["IdentityId"].(string)
	identityID = strings.TrimSpace(identityID)
	if identityID == "" {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"IdentityId is required.", readOnly, eventID, verified)
		return
	}
	logins, err := parseCognitoIdentityLogins(params)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidParameterException",
			"Logins must be a map of provider name to token.", readOnly, eventID, verified)
		return
	}
	ident, err := s.store.GetCognitoIdentity(identityID)
	if errors.Is(err, store.ErrCognitoIdentityNotFound) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "ResourceNotFoundException",
			"Identity not found.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to load identity.", readOnly, eventID, verified)
		return
	}
	pool, err := s.store.GetCognitoIdentityPoolByID(ident.IdentityPoolID)
	if err != nil || pool.AccountID != ident.AccountID {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidIdentityPoolConfigurationException",
			"Invalid identity pool configuration. Check assigned IAM roles for this pool.", readOnly, eventID, verified)
		return
	}
	var roleARN string
	if len(logins) == 0 {
		if ident.Subject != "" || !pool.AllowUnauth || strings.TrimSpace(pool.UnauthRoleARN) == "" {
			s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidIdentityPoolConfigurationException",
				"Invalid identity pool configuration. Check assigned IAM roles for this pool.", readOnly, eventID, verified)
			return
		}
		roleARN = pool.UnauthRoleARN
	} else {
		provider, sub, authErr := s.verifyCognitoIdentityLogin(pool, logins)
		if authErr != nil || ident.Subject == "" || ident.Subject != sub || ident.LoginProvider != provider {
			s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "NotAuthorizedException",
				"Invalid login token.", readOnly, eventID, verified)
			return
		}
		if strings.TrimSpace(pool.AuthRoleARN) == "" {
			s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidIdentityPoolConfigurationException",
				"Invalid identity pool configuration. Check assigned IAM roles for this pool.", readOnly, eventID, verified)
			return
		}
		roleARN = pool.AuthRoleARN
	}
	canonical, okRole := s.canonicalCognitoIdentityRole(pool.AccountID, roleARN, pool.IdentityPoolID, len(logins) > 0)
	if !okRole {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusBadRequest, "InvalidIdentityPoolConfigurationException",
			"Invalid identity pool configuration. Check assigned IAM roles for this pool.", readOnly, eventID, verified)
		return
	}
	accessKeyID, secret, token, exp, err := s.mintCognitoIdentitySession(pool.AccountID, canonical)
	if err != nil {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to mint credentials.", readOnly, eventID, verified)
		return
	}
	payload, err := cognitoidentity.GetCredentialsForIdentityJSON(cognitoidentity.Credentials{
		IdentityID:   ident.IdentityID,
		AccessKeyID:  accessKeyID,
		SecretKey:    secret,
		SessionToken: token,
		Expiration:   exp,
	})
	if err != nil {
		_ = s.store.DeleteAccessKey(accessKeyID)
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusInternalServerError, "InternalErrorException",
			"Unable to build GetCredentialsForIdentity response.", readOnly, eventID, verified)
		return
	}
	s.writeCognitoIdentityOK(w, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, cognitoIdentityEventSource, "GetCredentialsForIdentity", readOnly)
}

func (s *Server) cognitoIdentityAuthorize(
	w http.ResponseWriter, r *http.Request, body []byte, requestID, eventID string,
	verified *authn.Verified, readOnly bool, action, resource string,
) bool {
	if !cognitoIdentityManagementOK(verified) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"Credential scope service must be cognito-identity.", readOnly, eventID, verified)
		return false
	}
	if !s.authorize(verified, action, resource) {
		s.writeCognitoIdentityError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform "+action+".", readOnly, eventID, verified)
		return false
	}
	return true
}

func (s *Server) checkCognitoIdentityPassRole(verified *authn.Verified, sourceARN, authRole, unauthRole string) error {
	for _, roleARN := range []string{authRole, unauthRole} {
		if strings.TrimSpace(roleARN) == "" {
			continue
		}
		if err := s.checkServicePassRole(verified, roleARN, sourceARN, cognitoIdentityServicePrincipal, "Cognito Identity", passRoleMsgs{
			InvalidARN:   "Role ARN must be a valid IAM role ARN",
			WrongAccount: "Role ARN must be in the same account",
			NotFound:     "Role ARN not found",
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) canonicalCognitoIdentityRole(accountID, roleARN, poolID string, authenticated bool) (string, bool) {
	acct, name, ok := sts.ParseRoleARN(strings.TrimSpace(roleARN))
	if !ok || acct != accountID || name == "" {
		return "", false
	}
	stored, trust, err := s.store.GetRole(acct, name)
	if err != nil || strings.TrimSpace(stored) == "" {
		return "", false
	}
	amr := "unauthenticated"
	if authenticated {
		amr = "authenticated"
	}
	// Credential mint is AssumeRoleWithWebIdentity. Re-read the trust so a
	// later denial is not ignored by the role saved at pool configuration.
	if !authz.TrustAllowsServiceWithKeys(trust, cognitoIdentityServicePrincipal, map[string]string{
		"cognito-identity.amazonaws.com:aud": poolID,
		"cognito-identity.amazonaws.com:amr": amr,
		"aws:SourceAccount":                  accountID,
	}) {
		return "", false
	}
	return stored, true
}

func (s *Server) mintCognitoIdentitySession(accountID, roleARN string) (accessKeyID, secret, sessionToken string, expires time.Time, err error) {
	expires = s.tokenExpiresAt(cognitoIdentityCredentialTTL)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		secret, err = randomSecret()
		if err != nil {
			return "", "", "", time.Time{}, err
		}
		sessionToken, err = randomSecret()
		if err != nil {
			return "", "", "", time.Time{}, err
		}
		if s.isProcessRootSecret(secret) || s.isProcessRootSecret(sessionToken) {
			lastErr = errors.New("minted secret matched the process root secret")
			continue
		}
		accessKeyID, err = s.store.MintTempCredentialsOpts(store.MintTempOpts{
			AccountID:    accountID,
			RoleARN:      roleARN,
			SessionName:  cognitoIdentitySessionName,
			Secret:       secret,
			SessionToken: sessionToken,
			Expires:      expires,
		})
		if err != nil {
			return "", "", "", time.Time{}, err
		}
		if strings.HasPrefix(accessKeyID, "ASIA") && accessKeyID != s.cfg.RootAccessKeyID {
			return accessKeyID, secret, sessionToken, expires, nil
		}
		_ = s.store.DeleteAccessKey(accessKeyID)
		lastErr = errors.New("minted key was not a temporary access key")
	}
	if lastErr == nil {
		lastErr = errors.New("unable to mint temporary credentials")
	}
	return "", "", "", time.Time{}, lastErr
}

func (s *Server) isProcessRootSecret(secret string) bool {
	if secret == "" {
		return true
	}
	if root := strings.TrimSpace(s.cfg.RootSecretAccessKey); root != "" && secretEqual(secret, root) {
		return true
	}
	if id := strings.TrimSpace(s.cfg.RootAccessKeyID); id != "" {
		_, stored, isRoot, err := s.store.LookupAccessKey(id)
		if err == nil && isRoot && stored != "" && secretEqual(secret, stored) {
			return true
		}
	}
	return false
}

func secretEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) verifyCognitoIdentityLogin(pool store.CognitoIdentityPool, logins map[string]string) (provider, sub string, err error) {
	if len(logins) != 1 {
		return "", "", store.ErrCognitoIdentityBadRequest
	}
	var key, token string
	for k, v := range logins {
		key, token = k, v
	}
	peek, err := jwtutil.PeekUnverifiedClaims(token)
	if err != nil {
		return "", "", err
	}
	iss := jwtutil.ClaimString(peek, "iss")
	if iss == "" || iss != key {
		return "", "", errors.New("issuer mismatch")
	}
	_, poolID, ok := cognitoUserPoolFromIssuer(iss)
	if !ok {
		return "", "", errors.New("unknown provider")
	}
	jwks, err := s.store.CognitoJWKSJSON(poolID)
	if err != nil {
		return "", "", err
	}
	claims, err := jwtutil.VerifyCompactRS256(token, jwks)
	if err != nil {
		return "", "", err
	}
	if jwtutil.ClaimString(claims, "iss") != key || jwtutil.ClaimString(claims, "token_use") != "id" {
		return "", "", errors.New("token rejected")
	}
	now := s.authClock()
	if jwtutil.ClaimExpired(claims, now) || jwtutil.ClaimNotYetValid(claims, now) {
		return "", "", errors.New("token expired")
	}
	sub = jwtutil.ClaimString(claims, "sub")
	aud := jwtutil.ClaimString(claims, "aud")
	if sub == "" || !cognitoIdentityProviderAccepts(pool.Providers, key, aud) {
		return "", "", errors.New("provider rejected")
	}
	return key, sub, nil
}

func cognitoIdentityProviderAccepts(providers []store.CognitoIdentityProvider, key, aud string) bool {
	for _, p := range providers {
		if p.ProviderName != key {
			continue
		}
		// A provider stored without a ClientId does not accept every audience.
		// The audience must be pinned, so a token minted for an unrelated app
		// client cannot obtain an identity.
		if strings.TrimSpace(p.ClientID) == "" {
			continue
		}
		if p.ClientID == aud {
			return true
		}
	}
	return false
}

func (s *Server) parseCognitoIdentityProviders(accountID string, params map[string]any) ([]store.CognitoIdentityProvider, error) {
	raw, ok := params["CognitoIdentityProviders"]
	if !ok || raw == nil {
		return []store.CognitoIdentityProvider{}, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, errors.New("CognitoIdentityProviders must be a list")
	}
	out := make([]store.CognitoIdentityProvider, 0, len(arr))
	seen := map[string]struct{}{}
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("CognitoIdentityProviders entry is invalid")
		}
		name, _ := m["ProviderName"].(string)
		name = strings.TrimSpace(name)
		clientID := ""
		if rawClient, exists := m["ClientId"]; exists && rawClient != nil {
			clientID, ok = rawClient.(string)
			if !ok {
				return nil, errors.New("ClientId must be a string")
			}
			clientID = strings.TrimSpace(clientID)
		}
		if _, _, ok := cognitoUserPoolFromIssuer(name); !ok {
			return nil, errors.New("CognitoIdentityProviders ProviderName is not a supported issuer")
		}
		_, userPoolID, _ := cognitoUserPoolFromIssuer(name)
		owner, userPool, err := s.store.GetCognitoUserPoolByID(userPoolID)
		if err != nil || owner != accountID || store.CognitoIssuerURL(userPool.Region, userPool.PoolID) != name {
			return nil, errors.New("CognitoIdentityProviders ProviderName is not a supported issuer")
		}
		dedupe := name + "\n" + clientID
		if _, dup := seen[dedupe]; dup {
			return nil, errors.New("CognitoIdentityProviders contains a duplicate provider")
		}
		seen[dedupe] = struct{}{}
		out = append(out, store.CognitoIdentityProvider{ProviderName: name, ClientID: clientID})
	}
	return out, nil
}

func cognitoUserPoolFromIssuer(iss string) (region, poolID string, ok bool) {
	const marker = "/cognito-idp/"
	if !strings.HasPrefix(iss, store.CognitoLabIssuerHost) {
		return "", "", false
	}
	i := strings.Index(iss, marker)
	if i < 0 {
		return "", "", false
	}
	rest := strings.Trim(iss[i+len(marker):], "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	if store.CognitoIssuerURL(parts[0], parts[1]) != iss {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func parseCognitoIdentityLogins(params map[string]any) (map[string]string, error) {
	raw, ok := params["Logins"]
	if !ok || raw == nil {
		return map[string]string{}, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("logins")
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		token, ok := v.(string)
		k = strings.TrimSpace(k)
		token = strings.TrimSpace(token)
		if !ok || k == "" || token == "" {
			return nil, errors.New("logins")
		}
		out[k] = token
	}
	return out, nil
}

func parseCognitoIdentityRoles(params map[string]any) (authRole, unauthRole string, present bool, err error) {
	raw, ok := params["Roles"]
	if !ok || raw == nil {
		return "", "", false, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return "", "", true, errors.New("roles")
	}
	for k, v := range m {
		role, ok := v.(string)
		if !ok {
			return "", "", true, errors.New("roles")
		}
		role = strings.TrimSpace(role)
		switch k {
		case "authenticated":
			authRole = role
		case "unauthenticated":
			unauthRole = role
		default:
			return "", "", true, errors.New("roles")
		}
	}
	return authRole, unauthRole, true, nil
}

func cognitoIdentityAllowUnauth(params map[string]any) (bool, bool) {
	raw, ok := params["AllowUnauthenticatedIdentities"]
	if !ok || raw == nil {
		return false, true
	}
	b, ok := raw.(bool)
	if !ok {
		return false, false
	}
	return b, true
}

func jsonWholeNumber(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		if n != float64(int(n)) {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
	default:
		return 0, false
	}
}

func cognitoIdentityResource(verified *authn.Verified, poolID string) string {
	poolID = strings.TrimSpace(poolID)
	if verified == nil || poolID == "" || verified.AccountID == "" {
		return "*"
	}
	region := verified.Region
	if region == "" {
		region = store.DefaultCognitoRegion
	}
	return store.CognitoIdentityPoolARN(region, verified.AccountID, poolID)
}

func (s *Server) writeCognitoIdentityOK(w http.ResponseWriter, payload []byte) {
	w.Header().Set("Content-Type", cognitoIdentityJSONContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (s *Server) writeCognitoIdentityError(
	w http.ResponseWriter, r *http.Request, body []byte, requestID string, status int, code, message string,
	readOnly bool, eventID string, verified *authn.Verified,
) {
	w.Header().Set("Content-Type", cognitoIdentityJSONContentType)
	w.Header().Set("x-amzn-ErrorType", code)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": code, "message": message})
	_ = body
	if verified == nil {
		verified = &authn.Verified{Service: "cognito-identity"}
	}
	s.writeSuccessAudit(r, requestID, eventID, verified, cognitoIdentityEventSource, code, readOnly)
	_ = requestID
}
