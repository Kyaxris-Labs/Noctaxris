package server

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/catalog"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/federation"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/identity"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/sts"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

const defaultSessionDuration = time.Hour

// lookupGetSessionTokenSession returns the access-key row when verified is a
// GetSessionToken-minted user/root session (not AssumeRole / federation).
func (s *Server) lookupGetSessionTokenSession(verified *authn.Verified) (store.AccessKey, bool) {
	if verified == nil || verified.SessionToken == "" {
		return store.AccessKey{}, false
	}
	if verified.Principal.Kind == identity.KindRole || verified.Principal.Kind == identity.KindFederated {
		return store.AccessKey{}, false
	}
	ak, err := s.store.LookupAccessKeyRecord(verified.AccessKeyID)
	if err != nil || ak.RoleARN != "" || ak.FederatedUser != "" {
		return store.AccessKey{}, false
	}
	return ak, true
}

// getSessionTokenSessionBlocksIAM is true when a GetSessionToken session lacks MFA
// (AWS: those credentials cannot call IAM without MFA).
func (s *Server) getSessionTokenSessionBlocksIAM(verified *authn.Verified) bool {
	ak, ok := s.lookupGetSessionTokenSession(verified)
	if !ok {
		return false
	}
	return !ak.MFAAuthenticated
}

// getSessionTokenSessionBlocksSTS is true when a GetSessionToken session cannot
// call the given STS action (AWS allows only AssumeRole and GetCallerIdentity).
func (s *Server) getSessionTokenSessionBlocksSTS(verified *authn.Verified, action string) bool {
	if _, ok := s.lookupGetSessionTokenSession(verified); !ok {
		return false
	}
	switch action {
	case catalog.ActionSTSAssumeRole, "AssumeRole",
		catalog.ActionSTSGetCallerIdentity, "GetCallerIdentity":
		return false
	default:
		return true
	}
}

func (s *Server) handleGetSessionToken(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	// AWS: GetSessionToken requires long-term credentials of an IAM user or root.
	// No IAM permission check for sts:GetSessionToken after SigV4.
	if verified.SessionToken != "" ||
		verified.Principal.Kind == identity.KindRole ||
		verified.Principal.Kind == identity.KindFederated {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"GetSessionToken must be called with long-term credentials.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	params := formParams(r, body)
	serial := params.Get("SerialNumber")
	tokenCode := params.Get("TokenCode")
	labNow := s.now().UTC()
	mfaPresent := false

	if serial != "" || tokenCode != "" {
		if serial == "" || tokenCode == "" {
			s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
				"SerialNumber and TokenCode must both be provided for MFA.", readOnly, r, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		dev, err := s.store.GetMFADevice(verified.AccountID, serial)
		if err != nil || !dev.Enabled {
			s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
				"MultiFactorAuthentication failed with invalid MFA one time pass code.", readOnly, r, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		callerUser := verified.Principal.UserName
		if !verified.Principal.IsRoot && (callerUser == "" || callerUser != dev.UserName) {
			s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
				"MultiFactorAuthentication failed with invalid MFA one time pass code.", readOnly, r, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		if !sts.ValidateLabTokenCode(dev.Seed, tokenCode, labNow, 1) {
			s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
				"MultiFactorAuthentication failed with invalid MFA one time pass code.", readOnly, r, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		mfaPresent = true
	}

	secret, err := randomSecret()
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	sessionToken, err := randomSecret()
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	expires := s.tokenExpiresAt(defaultSessionDuration)
	userName := verified.Principal.UserName
	mintOpts := store.MintTempOpts{
		AccountID:    verified.AccountID,
		SessionName:  "session",
		UserName:     userName,
		Secret:       secret,
		SessionToken: sessionToken,
		Expires:      expires,
		IsRoot:       verified.Principal.IsRoot,
	}
	if mfaPresent {
		mintOpts.MFAAuthenticated = true
		mintOpts.MFAAuthenticatedAt = labNow
	}
	accessKeyID, err := s.store.MintTempCredentialsOpts(mintOpts)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to store temporary credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	payload, err := sts.GetSessionTokenXML(sts.GetSessionTokenResult{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secret,
		SessionToken:    sessionToken,
		Expiration:      expires,
		RequestID:       requestID,
	})
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build GetSessionToken response.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	s.writeXMLOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, "sts.amazonaws.com", "GetSessionToken", false)
}

func (s *Server) handleGetFederationToken(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	if s.getSessionTokenSessionBlocksSTS(verified, catalog.ActionSTSGetFederationToken) {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Temporary credentials from GetSessionToken cannot call sts:GetFederationToken.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	params := formParams(r, body)
	name := params.Get("Name")
	if name == "" {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			"Name is required.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if !s.authorize(verified, catalog.ActionSTSGetFederationToken, "*") {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:GetFederationToken.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	sessionPolicy, policyErr := s.resolveSessionPolicyPack(params)
	if policyErr != nil {
		s.writeAWSError(w, requestID, http.StatusNotFound, "NoSuchEntity",
			"Policy ARN not found.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	secret, err := randomSecret()
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	sessionToken, err := randomSecret()
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	expires := s.tokenExpiresAt(defaultSessionDuration)
	userName := verified.Principal.UserName
	mintOpts := store.MintTempOpts{
		AccountID:     verified.AccountID,
		SessionName:   name,
		UserName:      userName,
		FederatedUser: name,
		SessionPolicy: sessionPolicy,
		Secret:        secret,
		SessionToken:  sessionToken,
		Expires:       expires,
		IsRoot:        verified.Principal.IsRoot,
	}
	accessKeyID, err := s.store.MintTempCredentialsOpts(mintOpts)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to store temporary credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	fedARN := identity.FederatedUserPrincipal(verified.AccountID, name, accessKeyID).ARN()
	fedID := fmt.Sprintf("%s:%s", verified.AccountID, name)
	payload, err := sts.GetFederationTokenXML(sts.GetFederationTokenResult{
		AccessKeyID:      accessKeyID,
		SecretAccessKey:  secret,
		SessionToken:     sessionToken,
		Expiration:       expires,
		FederatedUserARN: fedARN,
		FederatedUserID:  fedID,
		PackedPolicySize: len(sessionPolicy) * 100 / 2048,
		RequestID:        requestID,
	})
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build GetFederationToken response.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	s.writeXMLOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, "sts.amazonaws.com", "GetFederationToken", false)
}

func (s *Server) handleGetAccessKeyInfo(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	if s.getSessionTokenSessionBlocksSTS(verified, catalog.ActionSTSGetAccessKeyInfo) {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Temporary credentials from GetSessionToken cannot call sts:GetAccessKeyInfo.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if !s.authorize(verified, catalog.ActionSTSGetAccessKeyInfo, "*") {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:GetAccessKeyInfo.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	params := formParams(r, body)
	akid := params.Get("AccessKeyId")
	if akid == "" {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			"AccessKeyId is required.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	ak, err := s.store.LookupAccessKeyRecord(akid)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusNotFound, "NoSuchEntity",
			"Access key not found.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	payload, err := sts.GetAccessKeyInfoXML(ak.AccountID, requestID)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build GetAccessKeyInfo response.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	s.writeXMLOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, "sts.amazonaws.com", "GetAccessKeyInfo", true)
}

func (s *Server) handleDecodeAuthorizationMessage(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	if s.getSessionTokenSessionBlocksSTS(verified, catalog.ActionSTSDecodeAuthorizationMessage) {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Temporary credentials from GetSessionToken cannot call sts:DecodeAuthorizationMessage.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if !s.authorize(verified, catalog.ActionSTSDecodeAuthorizationMessage, "*") {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:DecodeAuthorizationMessage.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	params := formParams(r, body)
	encoded := params.Get("EncodedMessage")
	decoded, err := sts.DecodeAuthorizationMessage(encoded)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusBadRequest, sts.CodeInvalidAuthorizationMessageException,
			"The encoded authorization message was invalid.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	payload, err := sts.DecodeAuthorizationMessageXML(decoded, requestID)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build DecodeAuthorizationMessage response.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	s.writeXMLOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, "sts.amazonaws.com", "DecodeAuthorizationMessage", true)
}

func (s *Server) handleAssumeRoot(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	if s.getSessionTokenSessionBlocksSTS(verified, catalog.ActionSTSAssumeRoot) {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Temporary credentials from GetSessionToken cannot call sts:AssumeRoot.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	params := formParams(r, body)
	target := params.Get("TargetAccount")
	if target == "" {
		target = params.Get("TargetPrincipal")
	}
	if !s.store.IsManagementAccount(verified.AccountID) {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRoot.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if verified.Principal.IsRoot || !s.store.IsOrgMemberAccount(verified.AccountID, target) {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRoot.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if !s.authorize(verified, catalog.ActionSTSAssumeRoot, "*") {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRoot.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	taskARN := strings.TrimSpace(params.Get("TaskPolicyArn.arn"))
	taskDoc, taskOK := assumeRootTaskPolicy(taskARN)
	if !taskOK {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			"TaskPolicyArn must be one of the root-task managed policies.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	duration := 900 * time.Second
	if raw := strings.TrimSpace(params.Get("DurationSeconds")); raw != "" {
		secs, durErr := strconv.ParseInt(raw, 10, 64)
		if durErr != nil || secs < 0 || secs > 900 {
			s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
				"DurationSeconds must be between 0 and 900.", readOnly, r, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		if secs > 0 {
			duration = time.Duration(secs) * time.Second
		}
	}
	secret, err := randomSecret()
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	sessionToken, err := randomSecret()
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	expires := s.tokenExpiresAt(duration)
	accessKeyID, err := s.store.MintTempCredentialsOpts(store.MintTempOpts{
		AccountID:     target,
		SessionName:   "AssumeRoot",
		Secret:        secret,
		SessionToken:  sessionToken,
		Expires:       expires,
		IsRoot:        true,
		SessionPolicy: taskDoc,
	})
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to store temporary credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	payload, err := sts.AssumeRootXML(sts.AssumeRootResult{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secret,
		SessionToken:    sessionToken,
		Expiration:      expires,
		RequestID:       requestID,
	})
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build AssumeRoot response.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	s.writeXMLOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, "sts.amazonaws.com", "AssumeRoot", false)
}

func (s *Server) handleAssumeRoleWithSAML(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	params := formParams(r, body)
	roleARN := params.Get("RoleArn")
	principalARN := params.Get("PrincipalArn")
	assertion := params.Get("SAMLAssertion")
	accountID, roleName, ok := sts.ParseRoleARN(roleARN)
	if !ok || principalARN == "" || assertion == "" {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			"RoleArn, PrincipalArn, and SAMLAssertion are required.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	providerAccount, providerOK := iamPolicyArnAccount(principalARN)
	if !providerOK || providerAccount != accountID {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRoleWithSAML on the specified resource.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	idp, err := s.store.GetSAMLProvider(principalARN)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDeniedException",
				"IdP not configured", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
			return
		}
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to load SAML provider.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if err := federation.VerifySAMLAssertion(idp.MetadataXML, assertion); err != nil {
		code := federation.CodeInvalidIdentityToken
		if fe, ok := err.(*federation.Error); ok {
			code = fe.Code()
		}
		s.writeAWSError(w, requestID, http.StatusForbidden, code,
			err.Error(), readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	storedARN, trust, err := s.store.GetRole(accountID, roleName)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRoleWithSAML.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if storedARN != "" {
		roleARN = storedARN
	}
	// Trust eval uses Federated provider ARN (not account-root AWS principal over-allow).
	fedPrincipal := identity.FederatedProviderPrincipal(accountID, principalARN, "saml", verified.AccessKeyID)
	callerDocs := []string{fmt.Sprintf(
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRoleWithSAML","Resource":"%s"}]}`,
		roleARN,
	)}
	decision := authz.EvaluateCrossAccount(authz.CrossAccountRequest{
		Caller: authz.RequestContext{
			Principal: fedPrincipal,
			Action:    catalog.ActionSTSAssumeRoleWithSAML,
			Resource:  roleARN,
			Region:    verified.Region,
			ConditionKeys: map[string]string{
				"aws:PrincipalAccount":  accountID,
				"aws:RequestedRegion":   verified.Region,
				"aws:FederatedProvider": principalARN,
			},
		},
		CallerIdentityDocs: callerDocs,
		TrustPolicyDoc:     trust,
	})
	if decision != authz.Allow {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRoleWithSAML on the specified resource.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	duration, durErr := s.assumeRoleDurationForFederation(accountID, roleName, params.Get("DurationSeconds"))
	if durErr != "" {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			durErr, readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	sessionPolicy, policyErr := s.resolveSessionPolicyPack(params)
	if policyErr != nil {
		s.writeAWSError(w, requestID, http.StatusNotFound, "NoSuchEntity",
			"Policy ARN not found.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	s.mintAndWriteAssumeRole(w, r, requestID, eventID, verified, readOnly, accountID, roleName, roleARN, params.Get("RoleSessionName"), stsAssumeSAML, stsAssumeIdentity{}, duration, sessionPolicy)
}

func (s *Server) handleAssumeRoleWithWebIdentity(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	params := formParams(r, body)
	roleARN := params.Get("RoleArn")
	token := params.Get("WebIdentityToken")
	sessionName := params.Get("RoleSessionName")
	accountID, roleName, ok := sts.ParseRoleARN(roleARN)
	if !ok || token == "" {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			"RoleArn and WebIdentityToken are required.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	iss, _, err := federation.ParseJWTUnverified(token)
	if err != nil || iss == "" {
		providers, _ := s.store.ListOIDCProviders(accountID)
		if len(providers) == 0 {
			s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
				"IdP not configured", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
			return
		}
		s.writeAWSError(w, requestID, http.StatusForbidden, federation.CodeInvalidIdentityToken,
			"OIDC token is invalid", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	idp, err := s.store.GetOIDCProviderByURL(accountID, iss)
	if err != nil {
		// try trimmed / with https
		idp, err = s.store.GetOIDCProviderByURL(accountID, strings.TrimRight(iss, "/"))
		if err != nil {
			providers, _ := s.store.ListOIDCProviders(accountID)
			if len(providers) == 0 {
				s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
					"IdP not configured", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
				return
			}
			s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
				"IdP not configured", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
			return
		}
	}
	clientIDs := idp.ClientIDs
	if len(clientIDs) == 0 && idp.ClientID != "" {
		clientIDs = []string{idp.ClientID}
	}
	claims, err := federation.VerifyWebIdentityJWTClientsLocal(token, idp.URL, clientIDs, nil, federation.LocalIssuer{
		Enabled:  s.cfg.OIDCIssuerEnable,
		Issuer:   s.cfg.OIDCIssuerURL,
		DataRoot: s.cfg.DataRoot,
	})
	if err != nil {
		code := federation.CodeInvalidIdentityToken
		if fe, ok := err.(*federation.Error); ok {
			code = fe.Code()
		}
		s.writeAWSError(w, requestID, http.StatusForbidden, code,
			err.Error(), readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	storedARN, trust, err := s.store.GetRole(accountID, roleName)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRoleWithWebIdentity.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if storedARN != "" {
		roleARN = storedARN
	}
	fedPrincipal := identity.FederatedProviderPrincipal(accountID, idp.ProviderARN, "oidc", verified.AccessKeyID)
	callerDocs := []string{fmt.Sprintf(
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Resource":"%s"}]}`,
		roleARN,
	)}
	trustKeys := map[string]string{
		"aws:PrincipalAccount":  accountID,
		"aws:RequestedRegion":   verified.Region,
		"aws:FederatedProvider": idp.ProviderARN,
	}
	for k, v := range federation.WebIdentityConditionKeys(claims) {
		trustKeys[k] = v
	}
	decision := authz.EvaluateCrossAccount(authz.CrossAccountRequest{
		Caller: authz.RequestContext{
			Principal:     fedPrincipal,
			Action:        catalog.ActionSTSAssumeRoleWithWebIdentity,
			Resource:      roleARN,
			Region:        verified.Region,
			ConditionKeys: trustKeys,
		},
		CallerIdentityDocs: callerDocs,
		TrustPolicyDoc:     trust,
	})
	if decision != authz.Allow {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRoleWithWebIdentity on the specified resource.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if sessionName == "" {
		sessionName = "web-identity"
	}
	audience := ""
	if len(claims.Audience) > 0 {
		audience = claims.Audience[0]
	}
	duration, durErr := s.assumeRoleDurationForFederation(accountID, roleName, params.Get("DurationSeconds"))
	if durErr != "" {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			durErr, readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	sessionPolicy, policyErr := s.resolveSessionPolicyPack(params)
	if policyErr != nil {
		s.writeAWSError(w, requestID, http.StatusNotFound, "NoSuchEntity",
			"Policy ARN not found.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	s.mintAndWriteAssumeRole(w, r, requestID, eventID, verified, readOnly, accountID, roleName, roleARN, sessionName, stsAssumeWebIdentity, stsAssumeIdentity{
		Subject:  claims.Subject,
		Audience: audience,
		Provider: claims.Issuer,
	}, duration, sessionPolicy)
}

func (s *Server) handleGetDelegatedAccessToken(
	w http.ResponseWriter,
	r *http.Request,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	if s.getSessionTokenSessionBlocksSTS(verified, catalog.ActionSTSGetDelegatedAccessToken) {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Temporary credentials from GetSessionToken cannot call sts:GetDelegatedAccessToken.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	err := sts.GetDelegatedAccessToken()
	s.writeAWSError(w, requestID, http.StatusForbidden, sts.CodeOf(err),
		err.Error(), readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
}

func (s *Server) handleGetWebIdentityToken(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	if s.getSessionTokenSessionBlocksSTS(verified, catalog.ActionSTSGetWebIdentityToken) {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Temporary credentials from GetSessionToken cannot call sts:GetWebIdentityToken.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	providers, _ := s.store.ListOIDCProviders(verified.AccountID)
	params := formParams(r, body)
	err := sts.GetWebIdentityToken(len(providers) > 0, params.Get("Audience"))
	s.writeAWSError(w, requestID, http.StatusForbidden, sts.CodeOf(err),
		err.Error(), readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
}

type stsAssumeKind int

const (
	stsAssumeRole stsAssumeKind = iota
	stsAssumeWebIdentity
	stsAssumeSAML
)

// stsAssumeIdentity carries the verified token fields AWS returns beside the
// credentials. Empty fields are omitted from the XML.
type stsAssumeIdentity struct {
	Subject     string
	Audience    string
	Provider    string
	Issuer      string
	SubjectType string
}

// assumeRoleDurationForFederation picks the session duration for a federated
// assume. A federation call has no caller identity policy to gate, but the same
// duration rules apply as for AssumeRole: an explicit DurationSeconds must be in
// the allowed range and within the role's MaxSessionDuration, and the default is
// capped by that maximum.
func (s *Server) assumeRoleDurationForFederation(accountID, roleName, rawDuration string) (time.Duration, string) {
	maxRoleSecs := int64(3600)
	if rec, err := s.store.GetRoleRecord(accountID, roleName); err == nil && rec.MaxSessionDuration > 0 {
		maxRoleSecs = int64(rec.MaxSessionDuration)
	}
	maxAllowed := maxRoleSecs
	if maxAllowed > maxAssumeRoleSeconds {
		maxAllowed = maxAssumeRoleSeconds
	}

	duration := defaultAssumeRoleDuration
	rawDuration = strings.TrimSpace(rawDuration)
	if rawDuration == "" {
		if int64(duration/time.Second) > maxAllowed {
			return time.Duration(maxAllowed) * time.Second, ""
		}
		return duration, ""
	}
	secs, err := strconv.ParseInt(rawDuration, 10, 64)
	if err != nil || secs < minAssumeRoleSeconds || secs > maxAssumeRoleSeconds {
		return 0, "DurationSeconds must be between 900 and 43200."
	}
	if secs > maxAllowed {
		return 0, fmt.Sprintf("The requested DurationSeconds exceeds the %d second session limit for this role.", maxAllowed)
	}
	return time.Duration(secs) * time.Second, ""
}

func (s *Server) mintAndWriteAssumeRole(
	w http.ResponseWriter,
	r *http.Request,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	accountID, roleName, roleARN, sessionName string,
	kind stsAssumeKind,
	ident stsAssumeIdentity,
	duration time.Duration,
	sessionPolicy string,
) {
	if sessionName == "" {
		sessionName = "session"
	}
	secret, err := randomSecret()
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	sessionToken, err := randomSecret()
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	expires := s.tokenExpiresAt(duration)
	carriedSource := ""
	if verified != nil {
		carriedSource = verified.SourceIdentity
	}
	accessKeyID, err := s.store.MintTempCredentialsOpts(store.MintTempOpts{
		AccountID:      accountID,
		RoleARN:        roleARN,
		SessionName:    sessionName,
		Secret:         secret,
		SessionToken:   sessionToken,
		SourceIdentity: carriedSource,
		Expires:        expires,
		SessionPolicy:  sessionPolicy,
	})
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to store temporary credentials.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	assumedARN := identity.RoleSessionPrincipal(accountID, roleName, sessionName, accessKeyID).ARN()
	assumedID := fmt.Sprintf("%s:%s:%s", accountID, roleName, sessionName)
	result := sts.AssumeRoleResult{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secret,
		SessionToken:    sessionToken,
		Expiration:      expires,
		AssumedRoleARN:  assumedARN,
		AssumedRoleID:   assumedID,
		RequestID:       requestID,
		Subject:         ident.Subject,
		Audience:        ident.Audience,
		Provider:        ident.Provider,
		Issuer:          ident.Issuer,
		SubjectType:     ident.SubjectType,
	}
	build := sts.AssumeRoleXML
	action := "AssumeRole"
	switch kind {
	case stsAssumeWebIdentity:
		// The CLI and SDKs parse AssumeRoleWithWebIdentityResult, not
		// AssumeRoleResult. A shared element makes a 200 look like a parse error.
		build = sts.AssumeRoleWithWebIdentityXML
		action = "AssumeRoleWithWebIdentity"
	case stsAssumeSAML:
		build = sts.AssumeRoleWithSAMLXML
		action = "AssumeRoleWithSAML"
	case stsAssumeRole:
	}
	payload, err := build(result)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build "+action+" response.", readOnly, r, eventID, verified.AccessKeyID, verified.AccountID, true)
		return
	}
	s.writeXMLOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, "sts.amazonaws.com", action, false)
}

// assumeRootTaskPolicy returns the session document for a root-task policy.
// The action lists are the API calls the IAM user guide documents for each task.
func assumeRootTaskPolicy(arn string) (string, bool) {
	const prefix = "arn:aws:iam::aws:policy/root-task/"
	if !strings.HasPrefix(arn, prefix) {
		return "", false
	}
	actions, ok := map[string]string{
		"IAMAuditRootUserCredentials":  `["iam:GetUser","iam:GetLoginProfile","iam:ListAccessKeys","iam:ListSigningCertificates","iam:ListMFADevices","iam:GetAccessKeyLastUsed"]`,
		"IAMCreateRootUserPassword":    `["iam:GetLoginProfile","iam:CreateLoginProfile"]`,
		"IAMDeleteRootUserCredentials": `["iam:DeleteLoginProfile","iam:DeleteAccessKey","iam:DeleteSigningCertificate","iam:DeactivateMFADevice"]`,
		"S3UnlockBucketPolicy":         `["s3:ListBuckets","s3:GetBucketPolicy","s3:PutBucketPolicy","s3:DeleteBucketPolicy"]`,
		"SQSUnlockQueuePolicy":         `["sqs:ListQueues","sqs:GetQueueUrl","sqs:GetQueueAttributes","sqs:SetQueueAttributes"]`,
	}[strings.TrimPrefix(arn, prefix)]
	if !ok {
		return "", false
	}
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":` + actions + `,"Resource":"*"}]}`, true
}
