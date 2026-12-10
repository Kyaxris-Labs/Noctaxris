package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/awsprotocol"
	"github.com/Kyaxris-Labs/Noctaxris/internal/catalog"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/audit"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/identity"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/sts"
	"github.com/Kyaxris-Labs/Noctaxris/internal/services/organizations"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
	"github.com/Kyaxris-Labs/Noctaxris/internal/validate"
)

const (
	defaultAssumeRoleDuration = time.Hour
	minAssumeRoleSeconds      = 900
	maxAssumeRoleSeconds      = 43200
	maxRoleChainSeconds       = 3600
)

func (s *Server) lookupKey(accessKeyID string) (authn.ResolvedKey, error) {
	ak, err := s.store.LookupAccessKeyRecord(accessKeyID)
	if err != nil {
		return authn.ResolvedKey{}, err
	}
	return authn.ResolvedKey{
		AccountID:          ak.AccountID,
		Secret:             ak.Secret,
		IsRoot:             ak.IsRoot,
		UserName:           ak.UserName,
		Status:             ak.Status,
		SessionToken:       ak.SessionToken,
		RoleARN:            ak.RoleARN,
		SessionName:        ak.SessionName,
		FederatedUser:      ak.FederatedUser,
		SessionPolicy:      ak.SessionPolicy,
		SourceIdentity:     ak.SourceIdentity,
		ExpiresAt:          ak.ExpiresAt,
		MFAAuthenticated:   ak.MFAAuthenticated,
		MFAAuthenticatedAt: ak.MFAAuthenticatedAt,
	}, nil
}

func (s *Server) handleGetCallerIdentity(
	w http.ResponseWriter,
	r *http.Request,
	requestID, eventID string,
	verified *authn.Verified,
) {
	userID, arn := sts.RootCallerIDs(verified.AccountID)
	if verified.Principal.Kind == identity.KindRole {
		arn = verified.Principal.ARN()
		userID = fmt.Sprintf("%s:%s:%s", verified.AccountID, verified.Principal.RoleName, verified.Principal.SessionName)
	} else if verified.Principal.Kind == identity.KindFederated {
		arn = verified.Principal.ARN()
		userID = fmt.Sprintf("%s:%s", verified.AccountID, verified.Principal.SessionName)
	} else if !verified.Principal.IsRoot {
		userID = verified.AccessKeyID
		if ak, err := s.store.LookupAccessKeyRecord(verified.AccessKeyID); err == nil && ak.UserName != "" {
			if u, err := s.store.GetUser(verified.AccountID, ak.UserName); err == nil && u.UserID != "" {
				userID = u.UserID
			}
		}
		arn = verified.Principal.ARN()
		if arn == "" {
			arn = fmt.Sprintf("arn:aws:iam::%s:user/%s", verified.AccountID, verified.AccessKeyID)
		}
	}

	payload, err := sts.GetCallerIdentityXML(verified.AccountID, userID, arn, requestID)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build GetCallerIdentity response.", true, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	w.Header().Set(requestIDHeader, requestID)
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(payload)

	s.writeSuccessAudit(r, requestID, eventID, verified, "sts.amazonaws.com", "GetCallerIdentity", true)
}

func (s *Server) handleCreateAccount(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	if deny := s.authorizeOrgs(verified, catalog.ActionOrgsCreateAccount, "*"); deny != "" {
		s.writeAPIError(w, r, body, requestID, http.StatusForbidden, "AccessDenied",
			deny, readOnly, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	// Defense in depth: store also rejects non-management callers.
	if !s.store.IsManagementAccount(verified.AccountID) {
		s.writeAPIError(w, r, body, requestID, http.StatusForbidden, "AccessDenied",
			"organizations API requires management account", readOnly, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	params := requestParams(r, body)
	email := params["Email"]
	name := params["AccountName"]
	if email == "" || name == "" {
		s.writeAPIError(w, r, body, requestID, http.StatusBadRequest, "ValidationError",
			"Email and AccountName are required.", readOnly, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	createID, _, err := s.store.CreateMemberAccount(verified.AccountID, email, name)
	if err != nil {
		if validate.IsInvalid(err) {
			s.writeAPIError(w, r, body, requestID, http.StatusBadRequest, "ValidationError",
				err.Error(), readOnly, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		s.writeAPIError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to create account.", readOnly, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	if wantsJSON(r, body) {
		payload, err := json.Marshal(map[string]any{
			"CreateAccountStatus": map[string]any{
				"Id":          createID,
				"AccountName": name,
				"State":       "SUCCEEDED",
			},
		})
		if err != nil {
			s.writeAPIError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to build CreateAccount response.", readOnly, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		s.writeJSONOK(w, requestID, payload)
	} else {
		payload, err := organizations.CreateAccountXML(organizations.CreateAccountResult{
			RequestID:   requestID,
			CreateID:    createID,
			AccountName: name,
			State:       "SUCCEEDED",
		})
		if err != nil {
			s.writeAPIError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to build CreateAccount response.", readOnly, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		s.writeXMLOK(w, requestID, payload)
	}
	s.writeSuccessAudit(r, requestID, eventID, verified, "organizations.amazonaws.com", "CreateAccount", false)
}

func (s *Server) handleDescribeCreateAccountStatus(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	if deny := s.authorizeOrgs(verified, catalog.ActionOrgsDescribeCreateAccountStatus, "*"); deny != "" {
		s.writeAPIError(w, r, body, requestID, http.StatusForbidden, "AccessDenied",
			deny, readOnly, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	params := requestParams(r, body)
	createID := params["CreateAccountRequestId"]
	if createID == "" {
		s.writeAPIError(w, r, body, requestID, http.StatusBadRequest, "ValidationError",
			"CreateAccountRequestId is required.", readOnly, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	status, accountID, _, failure, requestedBy, err := s.store.DescribeCreateAccountStatus(createID)
	if err != nil {
		s.writeAPIError(w, r, body, requestID, http.StatusBadRequest, "CreateAccountStatusNotFoundException",
			"CreateAccount request not found.", readOnly, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if requestedBy != verified.AccountID && !s.store.IsManagementAccount(verified.AccountID) {
		s.writeAPIError(w, r, body, requestID, http.StatusBadRequest, "CreateAccountStatusNotFoundException",
			"CreateAccount request not found.", readOnly, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	if wantsJSON(r, body) {
		statusObj := map[string]any{
			"Id":        createID,
			"State":     status,
			"AccountId": accountID,
		}
		if failure != "" {
			statusObj["FailureReason"] = failure
		}
		payload, err := json.Marshal(map[string]any{"CreateAccountStatus": statusObj})
		if err != nil {
			s.writeAPIError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to build DescribeCreateAccountStatus response.", readOnly, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		s.writeJSONOK(w, requestID, payload)
	} else {
		payload, err := organizations.DescribeCreateAccountStatusXML(organizations.DescribeCreateAccountStatusResult{
			RequestID:     requestID,
			CreateID:      createID,
			State:         status,
			AccountID:     accountID,
			FailureReason: failure,
		})
		if err != nil {
			s.writeAPIError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to build DescribeCreateAccountStatus response.", readOnly, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		s.writeXMLOK(w, requestID, payload)
	}
	s.writeSuccessAudit(r, requestID, eventID, verified, "organizations.amazonaws.com", "DescribeCreateAccountStatus", true)
}

func (s *Server) handleAssumeRole(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	params := formParams(r, body)
	roleARN := params.Get("RoleArn")
	sessionName := params.Get("RoleSessionName")
	if roleARN == "" || sessionName == "" {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			"RoleArn and RoleSessionName are required.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	accountID, roleName, ok := sts.ParseRoleARN(roleARN)
	if !ok {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			"RoleArn is invalid.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	storedARN, trust, err := s.store.GetRole(accountID, roleName)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRole.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if storedARN != "" {
		roleARN = storedARN
	}

	// Gate caller with EvaluateFull (SCP / boundary / session) before trust eval.
	if !s.authorize(verified, catalog.ActionSTSAssumeRole, roleARN) {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRole on the specified resource.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	callerDocs, err := s.identityDocs(verified.Principal)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRole on the specified resource.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	sourceIdentity, sourceErr := s.resolveAssumeSourceIdentity(verified, params.Get("SourceIdentity"), roleARN)
	switch sourceErr {
	case sourceIdentityInvalid:
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			"SourceIdentity must be 2 to 64 characters from the set A-Z, a-z, 0-9, and =,.@-.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	case sourceIdentityMismatch, sourceIdentityDenied:
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to set sts:SourceIdentity.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	trustKeys := s.conditionKeys(verified)
	if ext := strings.TrimSpace(params.Get("ExternalId")); ext != "" {
		trustKeys["sts:ExternalId"] = ext
	}
	if sourceIdentity != "" {
		trustKeys["sts:SourceIdentity"] = sourceIdentity
		trustKeys["aws:SourceIdentity"] = sourceIdentity
	}
	decision := authz.EvaluateCrossAccount(authz.CrossAccountRequest{
		Caller: authz.RequestContext{
			Principal:     verified.Principal,
			Action:        catalog.ActionSTSAssumeRole,
			Resource:      roleARN,
			Region:        verified.Region,
			ConditionKeys: trustKeys,
		},
		CallerIdentityDocs: callerDocs,
		TrustPolicyDoc:     trust,
	})
	if decision != authz.Allow {
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to perform sts:AssumeRole on the specified resource.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	secret, err := randomSecret()
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint credentials.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	sessionToken, err := randomSecret()
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint credentials.", readOnly, r, eventID,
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

	roleRec, roleErr := s.store.GetRoleRecord(accountID, roleName)
	maxRoleSecs := int64(3600)
	if roleErr == nil && roleRec.MaxSessionDuration > 0 {
		maxRoleSecs = int64(roleRec.MaxSessionDuration)
	}
	maxAllowed := maxRoleSecs
	if maxAllowed > maxAssumeRoleSeconds {
		maxAllowed = maxAssumeRoleSeconds
	}
	if s.isRoleChainingCaller(verified) && maxAllowed > maxRoleChainSeconds {
		maxAllowed = maxRoleChainSeconds
	}

	duration := defaultAssumeRoleDuration
	if raw := strings.TrimSpace(params.Get("DurationSeconds")); raw != "" {
		secs, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || secs < minAssumeRoleSeconds || secs > maxAssumeRoleSeconds {
			s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
				"DurationSeconds must be between 900 and 43200.", readOnly, r, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		if secs > maxAllowed {
			msg := fmt.Sprintf("The requested DurationSeconds exceeds the %d second session limit for this role.", maxAllowed)
			if s.isRoleChainingCaller(verified) && secs > maxRoleChainSeconds {
				msg = "The requested DurationSeconds exceeds the 1 hour session limit for roles assumed by role chaining."
			}
			s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
				msg, readOnly, r, eventID,
				verified.AccessKeyID, verified.AccountID, true)
			return
		}
		duration = time.Duration(secs) * time.Second
	} else if int64(duration/time.Second) > maxAllowed {
		duration = time.Duration(maxAllowed) * time.Second
	}
	expires := s.tokenExpiresAt(duration)
	accessKeyID, err := s.store.MintTempCredentialsOpts(store.MintTempOpts{
		AccountID:      accountID,
		RoleARN:        roleARN,
		SessionName:    sessionName,
		Secret:         secret,
		SessionToken:   sessionToken,
		Expires:        expires,
		SessionPolicy:  sessionPolicy,
		SourceIdentity: sourceIdentity,
	})
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to store temporary credentials.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}

	assumedARN := identity.RoleSessionPrincipal(accountID, roleName, sessionName, accessKeyID).ARN()
	assumedID := fmt.Sprintf("%s:%s:%s", accountID, roleName, sessionName)
	payload, err := sts.AssumeRoleXML(sts.AssumeRoleResult{
		AccessKeyID:     accessKeyID,
		SecretAccessKey: secret,
		SessionToken:    sessionToken,
		Expiration:      expires,
		AssumedRoleARN:  assumedARN,
		AssumedRoleID:   assumedID,
		RequestID:       requestID,
	})
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build AssumeRole response.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	s.writeXMLOK(w, requestID, payload)
	durationSecs := int64(duration / time.Second)
	s.writeSuccessAudit(r, requestID, eventID, verified, "sts.amazonaws.com", "AssumeRole", false,
		WithAuditResources([]audit.Resource{{
			AccountID: accountID,
			Type:      "AWS::IAM::Role",
			ARN:       roleARN,
		}}),
		WithAuditRequestParameters(map[string]any{
			"roleArn":         roleARN,
			"roleSessionName": sessionName,
			"durationSeconds": durationSecs,
		}),
	)
}

// authorizeOrgs enforces IAM Allow plus management-account for Organizations
// mutate/list APIs. DescribeCreateAccountStatus is IAM-only here; the handler
// scopes by requester or management. Empty return means allowed.
func (s *Server) authorizeOrgs(verified *authn.Verified, action, resource string) string {
	if !s.authorize(verified, action, resource) {
		return fmt.Sprintf("User is not authorized to perform %s.", action)
	}
	if action == catalog.ActionOrgsDescribeCreateAccountStatus {
		return ""
	}
	if !s.store.IsManagementAccount(verified.AccountID) {
		return "organizations API requires management account"
	}
	return ""
}

// isRoleChainingCaller reports whether AssumeRole is called with temporary
// credentials (role session, federated session, or any SessionToken).
func (s *Server) isRoleChainingCaller(verified *authn.Verified) bool {
	if verified == nil {
		return false
	}
	if strings.TrimSpace(verified.SessionToken) != "" {
		return true
	}
	switch verified.Principal.Kind {
	case identity.KindRole, identity.KindFederated:
		return true
	default:
		return false
	}
}

const (
	sourceIdentityInvalid      = "invalid"
	sourceIdentityMismatch     = "mismatch"
	sourceIdentityDenied       = "denied"
	actionSTSSetSourceIdentity = "sts:SetSourceIdentity"
)

// resolveAssumeSourceIdentity keeps a source identity stable across role
// chaining. A new value requires sts:SetSourceIdentity on the role. A chained
// request that names a different value is denied. An omitted value keeps the
// caller's source identity.
func (s *Server) resolveAssumeSourceIdentity(verified *authn.Verified, requested, roleARN string) (string, string) {
	requested = strings.TrimSpace(requested)
	existing := ""
	if verified != nil {
		existing = strings.TrimSpace(verified.SourceIdentity)
	}
	if existing != "" {
		if requested != "" && requested != existing {
			return "", sourceIdentityMismatch
		}
		return existing, ""
	}
	if requested == "" {
		return "", ""
	}
	if !validSourceIdentity(requested) {
		return "", sourceIdentityInvalid
	}
	if !s.authorize(verified, actionSTSSetSourceIdentity, roleARN) {
		return "", sourceIdentityDenied
	}
	return requested, ""
}

func validSourceIdentity(v string) bool {
	if len(v) < 2 || len(v) > 64 {
		return false
	}
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '=', r == ',', r == '.', r == '@', r == '-':
		default:
			return false
		}
	}
	return true
}

func (s *Server) conditionKeys(verified *authn.Verified) map[string]string {
	now := s.now().UTC()
	keys := map[string]string{
		"aws:PrincipalAccount": verified.AccountID,
		"aws:RequestedRegion":  verified.Region,
		"aws:CurrentTime":      now.Format(time.RFC3339),
		"aws:EpochTime":        fmt.Sprintf("%d", now.Unix()),
		"aws:SecureTransport":  s.secureTransportValue(),
		"aws:PrincipalType":    principalTypeForCondition(verified.Principal),
	}
	if arn := principalArnForCondition(verified.Principal); arn != "" {
		keys["aws:PrincipalArn"] = arn
	}
	if verified.Principal.Kind == identity.KindUser && verified.Principal.UserName != "" {
		keys["aws:username"] = verified.Principal.UserName
		if u, err := s.store.GetUser(verified.AccountID, verified.Principal.UserName); err == nil && u.UserID != "" {
			keys["aws:userid"] = u.UserID
		}
	}
	if verified.Principal.Kind == identity.KindRole && verified.Principal.RoleName != "" {
		if r, err := s.store.GetRoleRecord(verified.AccountID, verified.Principal.RoleName); err == nil && r.RoleID != "" {
			if verified.Principal.SessionName != "" {
				keys["aws:userid"] = r.RoleID + ":" + verified.Principal.SessionName
			} else {
				keys["aws:userid"] = r.RoleID
			}
		}
	}
	if ip := strings.TrimSpace(verified.SourceIP); ip != "" {
		keys["aws:SourceIp"] = ip
	}
	if src := strings.TrimSpace(verified.SourceIdentity); src != "" {
		keys["sts:SourceIdentity"] = src
		keys["aws:SourceIdentity"] = src
	}
	if verified != nil && verified.MFAAuthenticated {
		keys["aws:MultiFactorAuthPresent"] = "true"
		if !verified.MFAAuthenticatedAt.IsZero() {
			age := int(s.now().UTC().Sub(verified.MFAAuthenticatedAt.UTC()).Seconds())
			if age < 0 {
				age = 0
			}
			keys["aws:MultiFactorAuthAge"] = fmt.Sprintf("%d", age)
		}
	}
	return keys
}

func (s *Server) secureTransportValue() string {
	if strings.TrimSpace(s.cfg.TLSCertFile) != "" && strings.TrimSpace(s.cfg.TLSKeyFile) != "" {
		return "true"
	}
	return "false"
}

func principalTypeForCondition(p identity.Principal) string {
	switch {
	case p.IsRoot || p.Kind == identity.KindRoot:
		return "Account"
	case p.Kind == identity.KindUser:
		return "User"
	case p.Kind == identity.KindRole:
		return "AssumedRole"
	case p.Kind == identity.KindFederated:
		return "FederatedUser"
	case p.Kind == identity.KindAnonymous:
		return "Anonymous"
	default:
		return "Unknown"
	}
}

// principalArnForCondition returns aws:PrincipalArn. For IAM roles AWS documents
// the role ARN (not the assumed-role session ARN).
func principalArnForCondition(p identity.Principal) string {
	if p.Kind == identity.KindRole && p.RoleName != "" {
		return fmt.Sprintf("arn:aws:iam::%s:role/%s", p.AccountID, p.RoleName)
	}
	return p.ARN()
}

func (s *Server) mergeResourceTagConditionKeys(keys map[string]string, accountID, resource string) {
	resource = strings.TrimSpace(resource)
	if keys == nil || resource == "" || resource == "*" {
		return
	}
	tagAccount := resourceAccountIDFromARN(resource)
	if tagAccount == "" {
		tagAccount = accountID
	}
	if tagAccount == "" {
		return
	}
	tags, err := s.store.ListResourceTags(tagAccount, resource)
	if err != nil || len(tags) == 0 {
		return
	}
	svcPrefix := serviceResourceTagKeyPrefix(resource)
	for _, tag := range tags {
		k := strings.TrimSpace(tag.Key)
		if k == "" {
			continue
		}
		keys["aws:ResourceTag/"+k] = tag.Value
		if svcPrefix != "" {
			keys[svcPrefix+k] = tag.Value
		}
	}
}

// serviceResourceTagKeyPrefix returns a service-specific ResourceTag key prefix
// for cataloged templates. Empty when none.
func serviceResourceTagKeyPrefix(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) < 3 {
		return ""
	}
	switch strings.ToLower(parts[2]) {
	case "ecr":
		return "ecr:ResourceTag/"
	case "ssm":
		return "ssm:resourceTag/"
	case "secretsmanager":
		return "secretsmanager:ResourceTag/"
	case "iam":
		return "iam:ResourceTag/"
	case "ecs":
		return "ecs:ResourceTag/"
	default:
		return ""
	}
}

func (s *Server) evalInputs(verified *authn.Verified) (authz.EvalInputs, bool) {
	docs, err := s.identityDocs(verified.Principal)
	if err != nil {
		return authz.EvalInputs{}, false
	}
	sessionDocs := s.sessionPolicyDocs(verified)

	boundaryDoc := ""
	boundaryUser := ""
	switch verified.Principal.Kind {
	case identity.KindUser:
		boundaryUser = verified.Principal.UserName
	case identity.KindRole:
		if verified.Principal.RoleName != "" {
			doc, ok, err := s.store.PermissionsBoundaryDoc(verified.AccountID, "role", verified.Principal.RoleName)
			if err != nil {
				return authz.EvalInputs{}, false
			}
			if ok {
				boundaryDoc = doc
			}
		}
	case identity.KindFederated:
		// GetFederationToken: identity ∩ session from calling IAM user; empty session Denies.
		// Use plumbed Verified fields only (no re-LookupAccessKeyRecord).
		if verified.FederatedUser != "" {
			if verified.UserName != "" {
				docs, err = s.identityDocs(identity.UserPrincipal(verified.AccountID, verified.UserName, verified.AccessKeyID))
				if err != nil {
					return authz.EvalInputs{}, false
				}
				boundaryUser = verified.UserName
			} else if verified.IsRoot {
				docs = []string{`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`}
			} else {
				docs = nil
			}
			if verified.SessionPolicy == "" {
				sessionDocs = []string{`{"Version":"2012-10-17","Statement":[]}`}
			}
		}
	}
	if boundaryUser != "" {
		doc, ok, err := s.store.PermissionsBoundaryDoc(verified.AccountID, "user", boundaryUser)
		if err != nil {
			return authz.EvalInputs{}, false
		}
		if ok {
			boundaryDoc = doc
		}
	}

	scpDocs, rcpDocs, err := s.store.OrgFilterDocsForAccount(verified.AccountID)
	if err != nil {
		return authz.EvalInputs{}, false
	}

	return authz.EvalInputs{
		IdentityDocs:        docs,
		BoundaryDoc:         boundaryDoc,
		SessionDocs:         sessionDocs,
		SCPDocs:             scpDocs,
		RCPDocs:             rcpDocs,
		IsManagementAccount: s.store.IsManagementAccount(verified.AccountID),
	}, true
}

func (s *Server) requestContext(verified *authn.Verified, action, resource string) authz.RequestContext {
	keys := s.conditionKeys(verified)
	s.mergeResourceTagConditionKeys(keys, verified.AccountID, resource)
	return authz.RequestContext{
		Principal:     verified.Principal,
		Action:        action,
		Resource:      resource,
		Region:        verified.Region,
		ConditionKeys: keys,
	}
}

func (s *Server) authorize(verified *authn.Verified, action, resource string) bool {
	in, ok := s.evalInputs(verified)
	if !ok {
		return false
	}
	return authz.EvaluateFull(s.requestContext(verified, action, resource), in) == authz.Allow
}

// authorizeDataplaneOR applies SCP/RCP, then a resource evaluator (S3/SQS/SNS/DynamoDB).
// Same-account: identity Allow OR resource policy Allow. Cross-account (resourceAccountID
// differs from caller): identity Allow AND resource policy Allow via EvaluateResourceAccess.
// Session and permissions-boundary explicit Deny always apply. When a session policy is
// present, its Allow set intersects even if only the resource policy granted the action
// (AWS session-policy intersection with resource-based grants that name the principal).
// Permissions-boundary Allow intersection still runs only when identity Allows.
func (s *Server) authorizeDataplaneOR(
	verified *authn.Verified,
	action, resource, resourceAccountID string,
	eval func(caller authz.RequestContext, identityDocs []string, resourceAccountID string) authz.Decision,
) bool {
	in, ok := s.evalInputs(verified)
	if !ok {
		return false
	}
	ctx := s.requestContext(verified, action, resource)
	if authz.OrgFiltersDeny(ctx, in) || s.resourceAccountRCPDenies(ctx, verified.AccountID, resourceAccountID) {
		return false
	}
	if eval(ctx, in.IdentityDocs, resourceAccountID) != authz.Allow {
		return false
	}
	if authz.SessionOrBoundaryExplicitDeny(ctx, in) {
		return false
	}
	if !authz.SessionSetAllows(ctx, in.SessionDocs) {
		return false
	}
	if authz.Evaluate(ctx, in.IdentityDocs) != authz.Allow {
		return true
	}
	if !ctx.Principal.IsRoot && strings.TrimSpace(in.BoundaryDoc) != "" {
		if authz.Evaluate(ctx, []string{in.BoundaryDoc}) != authz.Allow {
			return false
		}
	}
	return true
}

// mergeKMSResourceAliasKeys sets kms:ResourceAliases when resource is a KMS key ARN.
// Values are alias/<name> from the alias table. A key with no aliases still sets
// an empty list so ForAnyValue does not match. Other resources are left unset.
func (s *Server) mergeKMSResourceAliasKeys(keys map[string]string, resource string) error {
	accountID, keyID, ok := kmsKeyResource(resource)
	if !ok {
		return nil
	}
	if keys == nil {
		return fmt.Errorf("kms resource aliases: nil condition keys")
	}
	aliases, err := s.store.ListAliases(accountID)
	if err != nil {
		return fmt.Errorf("kms resource aliases: %w", err)
	}
	names := make([]string, 0)
	for _, a := range aliases {
		if a.TargetKeyID != keyID {
			continue
		}
		name := strings.TrimSpace(a.AliasName)
		if name == "" {
			continue
		}
		if !strings.HasPrefix(name, "alias/") {
			name = "alias/" + name
		}
		names = append(names, name)
	}
	sort.Strings(names)
	keys["kms:ResourceAliases"] = authz.FormatMultiValueConditionKey(names)
	return nil
}

func kmsKeyResource(resource string) (accountID, keyID string, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(resource), ":", 6)
	if len(parts) < 6 || parts[0] != "arn" || parts[1] != "aws" || parts[2] != "kms" {
		return "", "", false
	}
	if !strings.HasPrefix(parts[5], "key/") {
		return "", "", false
	}
	keyID = strings.TrimPrefix(parts[5], "key/")
	accountID = parts[4]
	if keyID == "" || accountID == "" {
		return "", "", false
	}
	return accountID, keyID, true
}

func mergeEncryptionContextKeys(keys map[string]string, encCtx map[string]string) {
	if keys == nil || len(encCtx) == 0 {
		return
	}
	sorted := make([]string, 0, len(encCtx))
	for k, v := range encCtx {
		keys["kms:EncryptionContext:"+k] = v
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	keys["kms:EncryptionContextKeys"] = strings.Join(sorted, ",")
}

// authorizeDataplaneKMS applies SCP/RCP, EvaluateKMS, then always intersects
// boundary (when set, non-root) and session (when present).
// encCtx populates kms:EncryptionContext:* and kms:EncryptionContextKeys.
// A KMS key ARN also sets kms:ResourceAliases from that key's aliases.
func (s *Server) authorizeDataplaneKMS(
	verified *authn.Verified,
	action, resource, keyPolicy string,
	grantSatisfied bool,
	encCtx map[string]string,
) bool {
	in, ok := s.evalInputs(verified)
	if !ok {
		return false
	}
	ctx := s.requestContext(verified, action, resource)
	if err := s.mergeKMSResourceAliasKeys(ctx.ConditionKeys, resource); err != nil {
		return false
	}
	mergeEncryptionContextKeys(ctx.ConditionKeys, encCtx)
	if authz.OrgFiltersDeny(ctx, in) || s.resourceAccountRCPDenies(ctx, verified.AccountID, kmsResourceAccount(resource)) {
		return false
	}
	if authz.EvaluateKMS(authz.KMSRequest{
		Caller:         ctx,
		IdentityDocs:   in.IdentityDocs,
		KeyPolicyDoc:   keyPolicy,
		GrantSatisfied: grantSatisfied,
	}) != authz.Allow {
		return false
	}
	if !ctx.Principal.IsRoot && strings.TrimSpace(in.BoundaryDoc) != "" {
		if authz.Evaluate(ctx, []string{in.BoundaryDoc}) != authz.Allow {
			return false
		}
	}
	if authz.SessionOrBoundaryExplicitDeny(ctx, in) {
		return false
	}
	if !authz.SessionSetAllows(ctx, in.SessionDocs) {
		return false
	}
	return true
}

func (s *Server) identityDocs(principal identity.Principal) ([]string, error) {
	if principal.Kind == identity.KindAnonymous {
		return nil, nil
	}
	if principal.Kind == identity.KindUser && principal.UserName != "" {
		docs, err := s.store.IdentityPolicyDocsForUser(principal.AccountID, principal.UserName)
		if err != nil {
			return nil, fmt.Errorf("identity docs user load account=%s user=%s: %w", principal.AccountID, principal.UserName, err)
		}
		return docs, nil
	}
	// Root (KindRoot / IsRoot): still load attachments+inline on root ARN for denyScanFull.
	// Assumed-role sessions use sts:assumed-role/... ARNs; IAM attachments live on the role ARN.
	arn := principal.ARN()
	if principal.Kind == identity.KindRole && principal.RoleName != "" {
		arn = principalArnForCondition(principal)
	}
	docs, err := s.store.ListAttachedPolicyDocuments(arn)
	if err != nil {
		return nil, fmt.Errorf("identity docs attached load arn=%s: %w", arn, err)
	}
	inline, err := s.store.ListInlinePolicies(arn)
	if err != nil {
		return nil, fmt.Errorf("identity docs inline load arn=%s: %w", arn, err)
	}
	for _, p := range inline {
		docs = append(docs, p.Document)
	}
	return docs, nil
}

func (s *Server) sessionPolicyDocs(verified *authn.Verified) []string {
	if verified == nil {
		return nil
	}
	return splitSessionPolicies(verified.SessionPolicy)
}

// resourceAccountRCPDenies applies the resource owner's RCP on a cross-account
// call. The caller account's RCP is already in evalInputs. A load error denies.
func (s *Server) resourceAccountRCPDenies(ctx authz.RequestContext, callerAccount, resourceAccount string) bool {
	resourceAccount = strings.TrimSpace(resourceAccount)
	if resourceAccount == "" || resourceAccount == callerAccount || s.store.IsManagementAccount(resourceAccount) {
		return false
	}
	_, rcp, err := s.store.OrgFilterDocsForAccount(resourceAccount)
	if err != nil {
		return true
	}
	if len(rcp) == 0 {
		return false
	}
	return authz.OrgFiltersDeny(ctx, authz.EvalInputs{RCPDocs: rcp})
}

func kmsResourceAccount(resource string) string {
	accountID, _, ok := kmsKeyResource(resource)
	if !ok {
		return ""
	}
	return accountID
}

// splitSessionPolicies reads one inline document or a JSON array of documents
// stored for an intersected session policy set.
func splitSessionPolicies(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.HasPrefix(raw, "[") {
		var docs []string
		if err := json.Unmarshal([]byte(raw), &docs); err == nil && len(docs) > 0 {
			out := make([]string, 0, len(docs))
			for _, doc := range docs {
				doc = strings.TrimSpace(doc)
				if doc != "" {
					out = append(out, doc)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return []string{raw}
}

// packSessionPolicies stores one document as itself and several as a JSON array
// so each document can be intersected later.
// resolveSessionPolicyPack loads the inline Policy and every PolicyArns member.
// The stored value is one document, or a JSON array when more than one applies.
func (s *Server) resolveSessionPolicyPack(params url.Values) (string, error) {
	var docs []string
	if policy := strings.TrimSpace(params.Get("Policy")); policy != "" {
		if unesc, err := url.QueryUnescape(policy); err == nil && strings.TrimSpace(unesc) != "" {
			policy = unesc
		}
		policy = strings.TrimSpace(policy)
		if strings.HasPrefix(policy, "arn:") {
			p, err := s.store.GetManagedPolicy(policy)
			if err != nil {
				return "", err
			}
			policy = p.Document
		}
		docs = append(docs, policy)
	}
	for i := 1; i <= 10; i++ {
		arn := strings.TrimSpace(params.Get(fmt.Sprintf("PolicyArns.member.%d.arn", i)))
		if arn == "" {
			continue
		}
		p, err := s.store.GetManagedPolicy(arn)
		if err != nil {
			return "", err
		}
		docs = append(docs, p.Document)
	}
	return packSessionPolicies(docs), nil
}

func packSessionPolicies(docs []string) string {
	cleaned := make([]string, 0, len(docs))
	for _, doc := range docs {
		doc = strings.TrimSpace(doc)
		if doc != "" {
			cleaned = append(cleaned, doc)
		}
	}
	switch len(cleaned) {
	case 0:
		return ""
	case 1:
		return cleaned[0]
	default:
		raw, err := json.Marshal(cleaned)
		if err != nil {
			return cleaned[0]
		}
		return string(raw)
	}
}

func (s *Server) writeXMLOK(w http.ResponseWriter, requestID string, payload []byte) {
	w.Header().Set(requestIDHeader, requestID)
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(payload)
}

func (s *Server) writeSuccessAudit(
	r *http.Request,
	requestID, eventID string,
	verified *authn.Verified,
	eventSource, eventName string,
	readOnly bool,
	opts ...SuccessAuditOption,
) {
	uid := map[string]any{
		"type":        "Root",
		"accountId":   verified.AccountID,
		"accessKeyId": verified.AccessKeyID,
		"arn":         verified.Principal.ARN(),
	}
	if verified.Principal.Kind == identity.KindAnonymous {
		uid["type"] = "Anonymous"
		delete(uid, "accessKeyId")
		delete(uid, "arn")
	} else if !verified.Principal.IsRoot {
		uid["type"] = "IAMUser"
	}
	if verified.Principal.Kind == identity.KindRole {
		uid["type"] = "AssumedRole"
	}
	if verified.Principal.Kind == identity.KindFederated {
		uid["type"] = "FederatedUser"
	}
	if name := auditUserName(verified); name != "" {
		uid["userName"] = name
	}
	s.enrichAuditUserSessionContext(uid, verified)
	ev := audit.Event{
		EventVersion:       eventVersion,
		EventTime:          s.now().UTC().Format(time.RFC3339),
		EventSource:        eventSource,
		EventName:          eventName,
		AWSRegion:          verified.Region,
		SourceIPAddress:    s.auditClientIP(r),
		UserAgent:          r.UserAgent(),
		RequestID:          requestID,
		EventID:            eventID,
		EventType:          "AwsApiCall",
		RecipientAccountID: verified.AccountID,
		ReadOnly:           readOnly,
		UserIdentity:       uid,
		RequestParameters:  baseAuditRequestParams(r),
	}
	defaultManagementAuditFields(&ev)
	for _, opt := range opts {
		if opt != nil {
			opt(&ev)
		}
	}
	_ = s.audit.Write(context.Background(), ev)
}

// SuccessAuditOption customizes a success audit line without breaking existing callers.
type SuccessAuditOption func(*audit.Event)

// WithAuditResources sets CloudTrail-shaped resources[] on the audit event.
func WithAuditResources(resources []audit.Resource) SuccessAuditOption {
	return func(ev *audit.Event) {
		if len(resources) == 0 {
			return
		}
		ev.Resources = append([]audit.Resource(nil), resources...)
	}
}

// WithAuditRequestParameters merges extra requestParameters (never use for secrets).
func WithAuditRequestParameters(params map[string]any) SuccessAuditOption {
	return func(ev *audit.Event) {
		if len(params) == 0 {
			return
		}
		if ev.RequestParameters == nil {
			ev.RequestParameters = map[string]any{}
		}
		for k, v := range params {
			ev.RequestParameters[k] = v
		}
	}
}

// WithAuditSessionContext merges CloudTrail-shaped sessionContext under userIdentity.
func WithAuditSessionContext(ctx map[string]any) SuccessAuditOption {
	return func(ev *audit.Event) {
		if len(ctx) == 0 {
			return
		}
		uid, ok := ev.UserIdentity.(map[string]any)
		if !ok {
			return
		}
		existing, _ := uid["sessionContext"].(map[string]any)
		if existing == nil {
			existing = map[string]any{}
		}
		for k, v := range ctx {
			existing[k] = v
		}
		uid["sessionContext"] = existing
		ev.UserIdentity = uid
	}
}

func auditBoolPtr(v bool) *bool {
	return &v
}

func defaultManagementAuditFields(ev *audit.Event) {
	if ev == nil {
		return
	}
	if ev.EventCategory == "" {
		ev.EventCategory = "Management"
	}
	if ev.ManagementEvent == nil {
		ev.ManagementEvent = auditBoolPtr(true)
	}
}

func (s *Server) enrichAuditUserSessionContext(uid map[string]any, verified *authn.Verified) {
	if s == nil || uid == nil || verified == nil {
		return
	}
	issuer := s.auditSessionIssuerLite(verified)
	if issuer == nil {
		return
	}
	sc, _ := uid["sessionContext"].(map[string]any)
	if sc == nil {
		sc = map[string]any{}
	}
	if _, ok := sc["sessionIssuer"]; !ok {
		sc["sessionIssuer"] = issuer
	}
	uid["sessionContext"] = sc
}

func (s *Server) auditSessionIssuerLite(verified *authn.Verified) map[string]any {
	if verified == nil {
		return nil
	}
	p := verified.Principal
	switch p.Kind {
	case identity.KindRole:
		if p.RoleName == "" {
			return nil
		}
		issuer := map[string]any{
			"type":      "Role",
			"accountId": p.AccountID,
			"userName":  p.RoleName,
			"arn":       fmt.Sprintf("arn:aws:iam::%s:role/%s", p.AccountID, p.RoleName),
		}
		if s != nil {
			if rec, err := s.store.GetRoleRecord(p.AccountID, p.RoleName); err == nil && rec.RoleID != "" {
				issuer["principalId"] = rec.RoleID
			}
		}
		return issuer
	case identity.KindFederated:
		if p.FederatedProviderARN != "" {
			return map[string]any{
				"type":      "IAMUser",
				"accountId": p.AccountID,
				"arn":       p.FederatedProviderARN,
			}
		}
		if p.SessionName != "" {
			return map[string]any{
				"type":      "IAMUser",
				"accountId": p.AccountID,
				"userName":  p.SessionName,
				"arn":       p.ARN(),
			}
		}
	}
	return nil
}

// auditEventSourceForRequest maps the incoming request to a CloudTrail eventSource host.
func auditEventSourceForRequest(r *http.Request, fallback string) string {
	if r == nil {
		if fallback != "" {
			return fallback
		}
		return "noctaxris.amazonaws.com"
	}
	if target := strings.TrimSpace(r.Header.Get("X-Amz-Target")); target != "" {
		if src := auditEventSourceFromJSONTarget(target); src != "" {
			return src
		}
	}
	if action := strings.TrimSpace(r.URL.Query().Get("Action")); action != "" {
		if src := auditEventSourceFromQueryAction(action); src != "" {
			return src
		}
	}
	if host := strings.TrimSpace(r.Host); strings.Contains(host, "s3") {
		return "s3.amazonaws.com"
	}
	path := strings.TrimSpace(r.URL.Path)
	if path != "" && path != "/" && r.Header.Get("X-Amz-Target") == "" && r.URL.Query().Get("Action") == "" {
		if action := rdsDataActionFromPath(path); strings.HasPrefix(action, "rds-data:") {
			return "rds-data.amazonaws.com"
		}
		if !isLambdaRESTPath(path) && !isBedrockRuntimePath(path) {
			return "s3.amazonaws.com"
		}
	}
	if fallback != "" {
		return fallback
	}
	return "noctaxris.amazonaws.com"
}

func auditEventSourceFromJSONTarget(target string) string {
	dot := strings.LastIndex(target, ".")
	if dot <= 0 {
		return ""
	}
	prefix := target[:dot]
	lower := strings.ToLower(prefix)
	switch {
	case strings.EqualFold(prefix, "TrentService"), strings.EqualFold(prefix, "AWSKMS"):
		return "kms.amazonaws.com"
	case strings.EqualFold(prefix, "AWSSecretsManager"), strings.EqualFold(prefix, "secretsmanager"):
		return "secretsmanager.amazonaws.com"
	case strings.EqualFold(prefix, "AmazonSSM"):
		return "ssm.amazonaws.com"
	case strings.EqualFold(prefix, "AWSLambda"):
		return "lambda.amazonaws.com"
	case strings.Contains(lower, "dynamodb"):
		return "dynamodb.amazonaws.com"
	case strings.HasPrefix(lower, "logs_"), strings.EqualFold(prefix, "Logs"):
		return "logs.amazonaws.com"
	case strings.Contains(lower, "cloudtrail"):
		return "cloudtrail.amazonaws.com"
	case strings.Contains(lower, "athena"), strings.EqualFold(prefix, "AmazonAthena"):
		return "athena.amazonaws.com"
	case strings.EqualFold(prefix, "AWSEvents"):
		return "events.amazonaws.com"
	case strings.EqualFold(prefix, "AmazonSNS"):
		return "sns.amazonaws.com"
	case strings.EqualFold(prefix, "AmazonSQS"):
		return "sqs.amazonaws.com"
	case strings.Contains(lower, "organizations"):
		return "organizations.amazonaws.com"
	case strings.EqualFold(prefix, "AmazonEC2"), strings.EqualFold(prefix, "AWSEC2"):
		return "ec2.amazonaws.com"
	case strings.Contains(lower, "cognito"):
		return "cognito-idp.amazonaws.com"
	case strings.Contains(lower, "apigateway"):
		return "apigateway.amazonaws.com"
	case strings.Contains(lower, "appsync"):
		return "appsync.amazonaws.com"
	case strings.Contains(lower, "elasticmapreduce"), strings.EqualFold(prefix, "ElasticMapReduce"):
		return "elasticmapreduce.amazonaws.com"
	case strings.Contains(lower, "glue"), strings.EqualFold(prefix, "AWSGlue"):
		return "glue.amazonaws.com"
	case strings.Contains(lower, "stepfunctions"), strings.EqualFold(prefix, "AWSStepFunctions"):
		return "states.amazonaws.com"
	case strings.Contains(lower, "firehose"):
		return "firehose.amazonaws.com"
	case strings.Contains(lower, "kinesis"):
		return "kinesis.amazonaws.com"
	case strings.Contains(lower, "ecs"), strings.Contains(lower, "ec2containerservice"):
		return "ecs.amazonaws.com"
	case strings.Contains(lower, "ecr"), strings.HasPrefix(lower, "amazonec2containerregistry"):
		return "ecr.amazonaws.com"
	case strings.Contains(lower, "rds"):
		return "rds.amazonaws.com"
	case strings.Contains(lower, "cloudformation"):
		return "cloudformation.amazonaws.com"
	case strings.Contains(lower, "cloudcontrol"), strings.EqualFold(prefix, "CloudApiService"):
		return "cloudcontrolapi.amazonaws.com"
	case strings.Contains(lower, "waf"):
		return "wafv2.amazonaws.com"
	case strings.Contains(lower, "config"):
		return "config.amazonaws.com"
	case strings.Contains(lower, "iam"):
		return "iam.amazonaws.com"
	case strings.Contains(lower, "sts"):
		return "sts.amazonaws.com"
	case strings.Contains(lower, "s3"):
		return "s3.amazonaws.com"
	}
	return ""
}

func auditEventSourceFromQueryAction(action string) string {
	a := strings.TrimSpace(action)
	if a == "" {
		return ""
	}
	lower := strings.ToLower(a)
	switch {
	case strings.HasPrefix(lower, "assume"), lower == "getcalleridentity", lower == "getsessiontoken",
		lower == "getfederationtoken", strings.HasPrefix(lower, "decryptauthorizationmessage"):
		return "sts.amazonaws.com"
	case strings.HasPrefix(lower, "createaccount"), strings.HasPrefix(lower, "listaccounts"),
		strings.HasPrefix(lower, "describeorganization"), strings.HasPrefix(lower, "createorganizationalunit"),
		strings.HasPrefix(lower, "enablepolicytype"), strings.HasPrefix(lower, "createpolicy"),
		strings.HasPrefix(lower, "attachpolicy"), strings.HasPrefix(lower, "detachpolicy"),
		strings.HasPrefix(lower, "describepolicy"), strings.HasPrefix(lower, "moveaccount"),
		strings.HasPrefix(lower, "listorganizationalunits"):
		return "organizations.amazonaws.com"
	case strings.HasPrefix(lower, "listbuckets"), strings.HasPrefix(lower, "createbucket"),
		strings.HasPrefix(lower, "putobject"), strings.HasPrefix(lower, "getobject"),
		strings.HasPrefix(lower, "deleteobject"), strings.HasPrefix(lower, "headbucket"):
		return "s3.amazonaws.com"
	case strings.HasPrefix(lower, "createuser"), strings.HasPrefix(lower, "listusers"),
		strings.HasPrefix(lower, "createaccesskey"), strings.HasPrefix(lower, "createrole"),
		strings.HasPrefix(lower, "attachrolepolicy"), strings.HasPrefix(lower, "putrolepolicy"):
		return "iam.amazonaws.com"
	}
	return ""
}

// writeSiblingKMSDecryptAudit writes a sibling kms.amazonaws.com Decrypt success audit line.
func (s *Server) writeSiblingKMSDecryptAudit(
	r *http.Request,
	requestID, eventID string,
	verified *authn.Verified,
	keyARN string,
	encryptionContext map[string]string,
) {
	if s == nil || verified == nil {
		return
	}
	params := map[string]any{}
	if keyARN != "" {
		params["keyId"] = keyARN
	}
	if len(encryptionContext) > 0 {
		ctx := make(map[string]any, len(encryptionContext))
		for k, v := range encryptionContext {
			ctx[k] = v
		}
		params["encryptionContext"] = ctx
	}
	var resources []audit.Resource
	if keyARN != "" {
		resources = []audit.Resource{{
			AccountID: verified.AccountID,
			Type:      "AWS::KMS::Key",
			ARN:       keyARN,
		}}
	}
	s.writeSuccessAudit(r, requestID, eventID, verified, "kms.amazonaws.com", "Decrypt", true,
		WithAuditResources(resources),
		WithAuditRequestParameters(params),
	)
}

func auditUserName(verified *authn.Verified) string {
	if verified == nil {
		return ""
	}
	p := verified.Principal
	if p.Kind == identity.KindAnonymous {
		return ""
	}
	if p.UserName != "" {
		return p.UserName
	}
	if p.IsRoot || p.Kind == identity.KindRoot {
		return "root"
	}
	if p.Kind == identity.KindRole && p.SessionName != "" {
		return p.SessionName
	}
	if p.Kind == identity.KindFederated && p.SessionName != "" {
		return p.SessionName
	}
	if p.Kind == identity.KindRole && p.RoleName != "" {
		return p.RoleName
	}
	return ""
}

func baseAuditRequestParams(r *http.Request) map[string]any {
	out := map[string]any{
		"httpMethod": r.Method,
		"path":       r.URL.Path,
	}
	if t := strings.TrimSpace(r.Header.Get("X-Amz-Target")); t != "" {
		out["xAmzTarget"] = t
	}
	if a := strings.TrimSpace(r.URL.Query().Get("Action")); a != "" {
		out["action"] = a
	}
	return out
}

func formParams(r *http.Request, body []byte) url.Values {
	vals, _ := awsprotocol.FormParams(r, body)
	return vals
}

func requestParams(r *http.Request, body []byte) map[string]string {
	out := map[string]string{}
	for k, vs := range formParams(r, body) {
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	if len(body) > 0 && (strings.Contains(r.Header.Get("Content-Type"), "json") || looksLikeJSON(body)) {
		var obj map[string]any
		if err := json.Unmarshal(body, &obj); err == nil {
			for k, v := range obj {
				switch t := v.(type) {
				case string:
					out[k] = t
				case float64:
					out[k] = fmt.Sprintf("%.0f", t)
				}
			}
		}
	}
	return out
}

func looksLikeJSON(body []byte) bool {
	b := strings.TrimSpace(string(body))
	return strings.HasPrefix(b, "{") || strings.HasPrefix(b, "[")
}

func wantsJSON(r *http.Request, body []byte) bool {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "json") {
		return true
	}
	if strings.Contains(r.Header.Get("X-Amz-Target"), "AWSOrganizations") {
		return true
	}
	return looksLikeJSON(body)
}

func (s *Server) writeJSONOK(w http.ResponseWriter, requestID string, payload []byte) {
	w.Header().Set(requestIDHeader, requestID)
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (s *Server) writeAPIError(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID string,
	status int,
	code, message string,
	readOnly bool,
	eventID, accessKeyID, accountID string,
	knownKey bool,
) {
	if wantsJSON(r, body) {
		w.Header().Set(requestIDHeader, requestID)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(status)
		payload, _ := json.Marshal(map[string]string{
			"__type":  code,
			"message": message,
		})
		_, _ = w.Write(payload)
		// still audit via writeAWSError path without rewriting body
		s.auditAPIError(r, requestID, eventID, code, message, readOnly, accessKeyID, accountID, knownKey)
		return
	}
	s.writeAWSError(w, requestID, status, code, message, readOnly, r, eventID, accessKeyID, accountID, knownKey)
}

func (s *Server) auditAPIError(
	r *http.Request,
	requestID, eventID, code, message string,
	readOnly bool,
	accessKeyID, accountID string,
	knownKey bool,
) {
	ev := audit.Event{
		EventVersion:       eventVersion,
		EventTime:          s.now().UTC().Format(time.RFC3339),
		EventSource:        auditEventSourceForRequest(r, "noctaxris.amazonaws.com"),
		EventName:          eventNameForRequest(r),
		SourceIPAddress:    s.auditClientIP(r),
		UserAgent:          r.UserAgent(),
		RequestID:          requestID,
		EventID:            eventID,
		EventType:          "AwsApiCall",
		RecipientAccountID: s.cfg.AccountID,
		ReadOnly:           readOnly,
		ErrorCode:          code,
		ErrorMessage:       message,
		RequestParameters:  baseAuditRequestParams(r),
	}
	defaultManagementAuditFields(&ev)
	if knownKey {
		recipient := s.cfg.AccountID
		if accountID != "" {
			recipient = accountID
		}
		ev.RecipientAccountID = recipient
		uid := map[string]any{
			"type":        "IAMUser",
			"accountId":   recipient,
			"accessKeyId": accessKeyID,
		}
		if accessKeyID != "" && accessKeyID == s.cfg.RootAccessKeyID {
			uid["type"] = "Root"
			uid["userName"] = "root"
		}
		ev.UserIdentity = uid
	}
	_ = s.audit.Write(context.Background(), ev)
}

func randomSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

var _ = store.OrganizationAccountAccessRoleName
