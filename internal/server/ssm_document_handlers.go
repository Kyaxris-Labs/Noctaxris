package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/catalog"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

const ssmAgentVersion = "3.3.2299.0"

// ssm-secure must be tried before ssm so the longer prefix wins.
var ssmParamRef = regexp.MustCompile(`\{\{\s*(ssm-secure|ssm):([^{}]+?)\s*\}\}`)

type ssmParameterReadError struct {
	Name string
	Code string
}

func (e *ssmParameterReadError) Error() string {
	if e == nil {
		return "unable to read parameter"
	}
	switch e.Code {
	case "ParameterNotFound":
		return "parameter " + e.Name + " not found"
	case "AccessDenied":
		return "not authorized to read parameter " + e.Name
	case "DecryptDenied":
		return "not authorized to decrypt parameter " + e.Name
	case "NotSecure":
		return "parameter " + e.Name + " is not a SecureString"
	default:
		return "unable to read parameter " + e.Name
	}
}

func (s *Server) authorizeSSMInstance(verified *authn.Verified, action, resource string, tags []store.ResourceTag) bool {
	in, ok := s.evalInputs(verified)
	if !ok {
		return false
	}
	keys := s.conditionKeys(verified)
	for _, tag := range tags {
		k := strings.TrimSpace(tag.Key)
		if k == "" {
			continue
		}
		keys["aws:ResourceTag/"+k] = tag.Value
		keys["ssm:resourceTag/"+k] = tag.Value
	}
	ctx := authz.RequestContext{
		Principal:     verified.Principal,
		Action:        action,
		Resource:      resource,
		Region:        verified.Region,
		ConditionKeys: keys,
	}
	return authz.EvaluateFull(ctx, in) == authz.Allow
}

func (s *Server) ssmCreateDocument(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name, _ := params["Name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			"Name is required.", readOnly, eventID, verified)
		return
	}
	arn := ssmDocumentARN(s.ssmRegion(verified), verified.AccountID, name)
	if !s.authorizeSSM(verified, catalog.ActionSSMCreateDocument, arn) {
		s.writeSSMError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ssm:CreateDocument.", readOnly, eventID, verified)
		return
	}
	docType, _ := params["DocumentType"].(string)
	docType = strings.TrimSpace(docType)
	if docType == "" {
		docType = store.SSMDocumentTypeCommand
	}
	if docType != store.SSMDocumentTypeCommand {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			"Only DocumentType Command is supported.", readOnly, eventID, verified)
		return
	}
	format, _ := params["DocumentFormat"].(string)
	format = strings.TrimSpace(format)
	if format == "" {
		format = store.SSMDocumentFormatJSON
	}
	if !strings.EqualFold(format, store.SSMDocumentFormatJSON) {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			"Only JSON documents are supported.", readOnly, eventID, verified)
		return
	}
	content, _ := params["Content"].(string)
	if strings.TrimSpace(content) == "" {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			"Content is required.", readOnly, eventID, verified)
		return
	}

	doc, err := s.store.CreateSSMDocument(verified.AccountID, s.ssmRegion(verified), name, content, verified.AccountID)
	if errors.Is(err, store.ErrSSMDocumentExists) {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "DocumentAlreadyExists",
			"Document "+name+" already exists.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		if strings.Contains(err.Error(), "InvalidDocumentContent") || strings.Contains(err.Error(), "ValidationException") {
			code := "InvalidDocumentContent"
			if strings.Contains(err.Error(), "ValidationException") {
				code = "ValidationException"
			}
			s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, code,
				err.Error(), readOnly, eventID, verified)
			return
		}
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to create document.", readOnly, eventID, verified)
		return
	}
	payload, err := json.Marshal(map[string]any{
		"DocumentDescription": ssmDocumentDescription(doc),
	})
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeSSMOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ssmEventSource, "CreateDocument", readOnly)
}

func (s *Server) ssmGetDocument(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name, _ := params["Name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			"Name is required.", readOnly, eventID, verified)
		return
	}
	arn := ssmDocumentARN(s.ssmRegion(verified), verified.AccountID, name)
	if !s.authorizeSSM(verified, catalog.ActionSSMGetDocument, arn) {
		s.writeSSMError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ssm:GetDocument.", readOnly, eventID, verified)
		return
	}
	doc, err := s.store.GetSSMDocument(verified.AccountID, s.ssmRegion(verified), name)
	if errors.Is(err, store.ErrSSMDocumentNotFound) {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "InvalidDocument",
			"Document "+name+" does not exist.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to get document.", readOnly, eventID, verified)
		return
	}
	out := ssmDocumentDescription(doc)
	out["Content"] = doc.Content
	payload, err := json.Marshal(out)
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeSSMOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ssmEventSource, "GetDocument", readOnly)
}

func (s *Server) ssmDescribeDocument(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name, _ := params["Name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			"Name is required.", readOnly, eventID, verified)
		return
	}
	arn := ssmDocumentARN(s.ssmRegion(verified), verified.AccountID, name)
	if !s.authorizeSSM(verified, catalog.ActionSSMDescribeDocument, arn) {
		s.writeSSMError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ssm:DescribeDocument.", readOnly, eventID, verified)
		return
	}
	doc, err := s.store.GetSSMDocument(verified.AccountID, s.ssmRegion(verified), name)
	if errors.Is(err, store.ErrSSMDocumentNotFound) {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "InvalidDocument",
			"Document "+name+" does not exist.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to describe document.", readOnly, eventID, verified)
		return
	}
	payload, err := json.Marshal(map[string]any{"Document": ssmDocumentDescription(doc)})
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeSSMOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ssmEventSource, "DescribeDocument", readOnly)
}

func (s *Server) ssmListDocuments(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	_ map[string]any,
) {
	if !s.authorizeSSM(verified, catalog.ActionSSMListDocuments, "*") {
		s.writeSSMError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ssm:ListDocuments.", readOnly, eventID, verified)
		return
	}
	list, err := s.store.ListSSMDocuments(verified.AccountID, s.ssmRegion(verified))
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to list documents.", readOnly, eventID, verified)
		return
	}
	ids := make([]map[string]any, 0, len(list))
	for _, doc := range list {
		desc := ssmDocumentDescription(doc)
		delete(desc, "Status")
		delete(desc, "CreatedDate")
		ids = append(ids, desc)
	}
	payload, err := json.Marshal(map[string]any{"DocumentIdentifiers": ids})
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeSSMOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ssmEventSource, "ListDocuments", readOnly)
}

func (s *Server) ssmDeleteDocument(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	name, _ := params["Name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			"Name is required.", readOnly, eventID, verified)
		return
	}
	arn := ssmDocumentARN(s.ssmRegion(verified), verified.AccountID, name)
	if !s.authorizeSSM(verified, catalog.ActionSSMDeleteDocument, arn) {
		s.writeSSMError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ssm:DeleteDocument.", readOnly, eventID, verified)
		return
	}
	err := s.store.DeleteSSMDocument(verified.AccountID, s.ssmRegion(verified), name)
	if errors.Is(err, store.ErrSSMBuiltinDocument) {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "InvalidDocument",
			"Document "+store.SSMDocumentRunShellScript+" cannot be deleted.", readOnly, eventID, verified)
		return
	}
	if errors.Is(err, store.ErrSSMDocumentNotFound) {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "InvalidDocument",
			"Document "+name+" does not exist.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to delete document.", readOnly, eventID, verified)
		return
	}
	s.writeSSMOK(w, requestID, []byte(`{}`))
	s.writeSuccessAudit(r, requestID, eventID, verified, ssmEventSource, "DeleteDocument", readOnly)
}

func (s *Server) ssmDescribeInstanceInformation(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	_ map[string]any,
) {
	if !s.authorizeSSM(verified, catalog.ActionSSMDescribeInstanceInformation, "*") {
		s.writeSSMError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ssm:DescribeInstanceInformation.", readOnly, eventID, verified)
		return
	}
	region := s.ssmRegion(verified)
	list, err := s.store.DescribeInstances(verified.AccountID, region, nil)
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to list instances.", readOnly, eventID, verified)
		return
	}
	entries := make([]map[string]any, 0, len(list))
	for _, inst := range list {
		tags, tagErr := s.store.ListResourceTags(verified.AccountID, store.EC2InstanceARN(region, verified.AccountID, inst.InstanceID))
		if tagErr != nil {
			s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to load instance tags.", readOnly, eventID, verified)
			return
		}
		ping := "Inactive"
		if inst.StateName == store.EC2StateRunning {
			ping = "Online"
		}
		ip := inst.PrivateIP
		if ip == "" {
			ip = inst.PublicIP
		}
		tagList := make([]map[string]string, 0, len(tags))
		for _, tag := range tags {
			tagList = append(tagList, map[string]string{"Key": tag.Key, "Value": tag.Value})
		}
		entries = append(entries, map[string]any{
			"InstanceId":   inst.InstanceID,
			"PingStatus":   ping,
			"AgentVersion": ssmAgentVersion,
			"PlatformType": "Linux",
			"ComputerName": inst.InstanceID,
			"IPAddress":    ip,
			"ResourceType": "EC2Instance",
			"Tags":         tagList,
		})
	}
	payload, err := json.Marshal(map[string]any{"InstanceInformationList": entries})
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeSSMOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ssmEventSource, "DescribeInstanceInformation", readOnly)
}

func ssmDocumentARN(region, accountID, name string) string {
	if region == "" {
		region = store.DefaultSSMRegion
	}
	return "arn:aws:ssm:" + region + ":" + accountID + ":document/" + name
}

func ssmDocumentDescription(doc store.SSMDocument) map[string]any {
	return map[string]any{
		"Name":            doc.Name,
		"DocumentVersion": doc.DocumentVersion,
		"DocumentType":    doc.DocumentType,
		"DocumentFormat":  doc.DocumentFormat,
		"Status":          doc.Status,
		"Owner":           doc.Owner,
		"CreatedDate":     ssmUnixTime(doc.CreatedAt),
		"PlatformTypes":   []string{"Linux"},
	}
}

func ssmUnixTime(raw string) float64 {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return 0
	}
	return float64(t.Unix())
}

// substituteSSMCommandTemplates replaces {{ssm:name}} and {{ssm-secure:name}}
// with Parameter Store values read as the caller. Substitution is one pass and
// literal. Parameter values are not logged.
func (s *Server) substituteSSMCommandTemplates(verified *authn.Verified, templates []string) ([]string, error) {
	if len(templates) == 0 {
		return templates, nil
	}
	type ref struct {
		kind string
		name string
	}
	cache := map[ref]string{}
	out := make([]string, len(templates))
	for i, tmpl := range templates {
		var first error
		replaced := ssmParamRef.ReplaceAllStringFunc(tmpl, func(match string) string {
			if first != nil {
				return match
			}
			parts := ssmParamRef.FindStringSubmatch(match)
			if len(parts) != 3 {
				return match
			}
			kind := parts[1]
			name := strings.TrimSpace(parts[2])
			if name == "" {
				first = &ssmParameterReadError{Name: name, Code: "ParameterNotFound"}
				return match
			}
			key := ref{kind: kind, name: name}
			if v, ok := cache[key]; ok {
				return v
			}
			v, err := s.readSSMParameterForCommand(verified, name, kind == "ssm-secure")
			if err != nil {
				first = err
				return match
			}
			cache[key] = v
			return v
		})
		if first != nil {
			return nil, first
		}
		out[i] = replaced
	}
	return out, nil
}

// readSSMParameterForCommand applies the same identity and KMS checks as GetParameter.
// secureOnly requires a SecureString. A SecureString always requires kms:Decrypt.
func (s *Server) readSSMParameterForCommand(verified *authn.Verified, name string, secureOnly bool) (string, error) {
	if verified == nil {
		return "", &ssmParameterReadError{Name: name, Code: "AccessDenied"}
	}
	sel := store.ParseParameterSelector(name, 0, "")
	arn := s.ssmParameterARN(verified, sel.Name)
	if !s.authorizeSSM(verified, catalog.ActionSSMGetParameter, arn) {
		return "", &ssmParameterReadError{Name: sel.Name, Code: "AccessDenied"}
	}
	p, err := s.store.GetParameterResolved(verified.AccountID, sel, false)
	if errors.Is(err, store.ErrParameterNotFound) || errors.Is(err, store.ErrParameterVersionNotFound) {
		return "", &ssmParameterReadError{Name: sel.Name, Code: "ParameterNotFound"}
	}
	if err != nil {
		return "", &ssmParameterReadError{Name: sel.Name, Code: "Internal"}
	}
	if secureOnly && p.Type != store.ParamTypeSecureString {
		return "", &ssmParameterReadError{Name: sel.Name, Code: "NotSecure"}
	}
	if p.Type != store.ParamTypeSecureString {
		return p.Value, nil
	}
	encCtx := store.SSMEncryptionContext(p.ARN)
	keyID, err := s.store.ResolveSSMKeyID(verified.AccountID, p.KeyID)
	if err != nil {
		return "", &ssmParameterReadError{Name: sel.Name, Code: "Internal"}
	}
	key, err := s.store.GetKey(keyID)
	if err != nil {
		return "", &ssmParameterReadError{Name: sel.Name, Code: "Internal"}
	}
	if !s.authorizeKMSOp(verified, catalog.ActionKMSDecrypt, key, encCtx) {
		return "", &ssmParameterReadError{Name: sel.Name, Code: "DecryptDenied"}
	}
	p, err = s.store.GetParameterResolved(verified.AccountID, sel, true)
	if err != nil {
		return "", &ssmParameterReadError{Name: sel.Name, Code: "Internal"}
	}
	return p.Value, nil
}
