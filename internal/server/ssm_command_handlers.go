package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/catalog"
	"github.com/Kyaxris-Labs/Noctaxris/internal/compute"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	ssmsvc "github.com/Kyaxris-Labs/Noctaxris/internal/services/ssm"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

// ssmSendCommand implements AmazonSSM.SendCommand for AWS-RunShellScript and stored Command documents.
func (s *Server) ssmSendCommand(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	documentName, _ := params["DocumentName"].(string)
	documentName = strings.TrimSpace(documentName)
	if documentName == "" {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "InvalidDocument",
			"DocumentName is required.", readOnly, eventID, verified)
		return
	}

	instanceIDs := stringSliceParam(params["InstanceIds"])
	if len(instanceIDs) == 0 {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "InvalidInstanceId",
			"At least one InstanceId is required.", readOnly, eventID, verified)
		return
	}

	timeoutSeconds := ssmIntParam(params["TimeoutSeconds"], store.SSMDefaultTimeoutSeconds)
	if timeoutSeconds < store.SSMMinTimeoutSeconds {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			fmt.Sprintf("1 validation error detected: Value '%d' at 'timeoutSeconds' failed to satisfy constraint: Member must have value greater than or equal to %d",
				timeoutSeconds, store.SSMMinTimeoutSeconds),
			readOnly, eventID, verified)
		return
	}

	region := s.ssmRegion(verified)
	type ssmSendTarget struct {
		id      string
		allowed bool
	}
	targets := make([]ssmSendTarget, 0, len(instanceIDs))
	denied := 0
	for _, id := range instanceIDs {
		_, getErr := s.store.GetEC2Instance(verified.AccountID, region, id)
		if getErr != nil && !errors.Is(getErr, store.ErrEC2NotFound) {
			s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to resolve instance.", readOnly, eventID, verified)
			return
		}
		resource := store.EC2InstanceARN(region, verified.AccountID, id)
		var tags []store.ResourceTag
		if getErr == nil {
			var tagErr error
			tags, tagErr = s.store.ListResourceTags(verified.AccountID, resource)
			if tagErr != nil {
				s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
					"Unable to load instance tags.", readOnly, eventID, verified)
				return
			}
		}
		allowed := s.authorizeSSMInstance(verified, catalog.ActionSSMSendCommand, resource, tags)
		if !allowed {
			denied++
			targets = append(targets, ssmSendTarget{id: id, allowed: false})
			continue
		}
		if getErr != nil {
			s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "InvalidInstanceId",
				"Instance "+id+" does not exist.", readOnly, eventID, verified)
			return
		}
		targets = append(targets, ssmSendTarget{id: id, allowed: true})
	}
	if denied == len(instanceIDs) {
		s.writeSSMError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ssm:SendCommand.", readOnly, eventID, verified)
		return
	}

	comment, _ := params["Comment"].(string)
	docVersion, _ := params["DocumentVersion"].(string)
	parameters := ssmParametersMap(params["Parameters"])

	doc, err := s.store.GetSSMDocument(verified.AccountID, region, documentName)
	if errors.Is(err, store.ErrSSMDocumentNotFound) {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "InvalidDocument",
			"Document "+documentName+" does not exist.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to load document.", readOnly, eventID, verified)
		return
	}
	templates, err := store.SSMDocumentShellCommands(doc.Content)
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "InvalidDocumentContent",
			err.Error(), readOnly, eventID, verified)
		return
	}
	templates, err = store.ApplySSMDocumentParameters(templates, doc.Content, parameters)
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			err.Error(), readOnly, eventID, verified)
		return
	}

	cmd, _, err := s.store.CreateSSMCommand(
		verified.AccountID, region, documentName, docVersion, comment, parameters, instanceIDs, timeoutSeconds,
	)
	if err != nil {
		if strings.Contains(err.Error(), "ValidationException") {
			s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
				err.Error(), readOnly, eventID, verified)
			return
		}
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to send command.", readOnly, eventID, verified)
		return
	}

	const deniedDetail = "not authorized to perform ssm:SendCommand for this instance"
	for _, target := range targets {
		if target.allowed {
			continue
		}
		if err := s.store.UpdateSSMCommandInvocationStatus(
			verified.AccountID, region, cmd.CommandID, target.id,
			store.SSMCommandStatusFailed, deniedDetail, "", deniedDetail, 1, "", "",
		); err != nil {
			s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
				"Unable to record command invocation.", readOnly, eventID, verified)
			return
		}
	}

	accountID := verified.AccountID
	caller := *verified
	commandID := cmd.CommandID
	for _, target := range targets {
		if !target.allowed {
			continue
		}
		id := target.id
		cmds := append([]string(nil), templates...)
		go func(instanceID string, commandTemplates []string, who authn.Verified) {
			s.runSSMDirectCommand(&who, accountID, region, commandID, instanceID, commandTemplates, timeoutSeconds)
		}(id, cmds, caller)
	}

	payload, err := ssmsvc.SendCommandJSON(cmd)
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeSSMOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ssmEventSource, "SendCommand", readOnly)
}

func (s *Server) ssmGetCommandInvocation(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	if !s.authorizeSSM(verified, catalog.ActionSSMGetCommandInvocation, "*") {
		s.writeSSMError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ssm:GetCommandInvocation.", readOnly, eventID, verified)
		return
	}

	commandID, _ := params["CommandId"].(string)
	instanceID, _ := params["InstanceId"].(string)
	if strings.TrimSpace(commandID) == "" || strings.TrimSpace(instanceID) == "" {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			"CommandId and InstanceId are required.", readOnly, eventID, verified)
		return
	}

	inv, err := s.store.GetSSMCommandInvocation(verified.AccountID, s.ssmRegion(verified), commandID, instanceID)
	if errors.Is(err, store.ErrSSMInvocationNotFound) {
		s.writeSSMError(w, r, body, requestID, http.StatusBadRequest, "InvocationDoesNotExist",
			"Command "+commandID+" on instance "+instanceID+" does not exist.", readOnly, eventID, verified)
		return
	}
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to get command invocation.", readOnly, eventID, verified)
		return
	}

	payload, err := ssmsvc.GetCommandInvocationJSON(inv)
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeSSMOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ssmEventSource, "GetCommandInvocation", readOnly)
}

func (s *Server) ssmListCommandInvocations(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	params map[string]any,
) {
	if !s.authorizeSSM(verified, catalog.ActionSSMListCommandInvocations, "*") {
		s.writeSSMError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			"User is not authorized to perform ssm:ListCommandInvocations.", readOnly, eventID, verified)
		return
	}

	commandID, _ := params["CommandId"].(string)
	instanceID, _ := params["InstanceId"].(string)
	list, err := s.store.ListSSMCommandInvocations(verified.AccountID, s.ssmRegion(verified), commandID, instanceID)
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to list command invocations.", readOnly, eventID, verified)
		return
	}

	payload, err := ssmsvc.ListCommandInvocationsJSON(list)
	if err != nil {
		s.writeSSMError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to build response.", readOnly, eventID, verified)
		return
	}
	s.writeSSMOK(w, requestID, payload)
	s.writeSuccessAudit(r, requestID, eventID, verified, ssmEventSource, "ListCommandInvocations", readOnly)
}

func (s *Server) runSSMDirectCommand(
	verified *authn.Verified,
	accountID, region, commandID, instanceID string,
	templates []string,
	timeoutSeconds int,
) {
	start := time.Now().UTC().Format(time.RFC3339)
	_ = s.store.MarkSSMCommandInvocationInProgress(accountID, region, commandID, instanceID, start)

	inst, err := s.store.GetEC2Instance(accountID, region, instanceID)
	if err != nil {
		s.finishSSMInvocation(accountID, region, commandID, instanceID, store.SSMCommandStatusFailed,
			"instance not found", "", "instance not found", 1, start)
		return
	}
	if inst.StateName == store.EC2StateStopped {
		detail := "instance is not running (state=" + inst.StateName + ")"
		s.finishSSMInvocation(accountID, region, commandID, instanceID, store.SSMCommandStatusCancelled,
			detail, "", "", -1, start)
		return
	}

	commands, err := s.substituteSSMCommandTemplates(verified, templates)
	if err != nil {
		msg := err.Error()
		s.finishSSMInvocation(accountID, region, commandID, instanceID, store.SSMCommandStatusFailed,
			msg, "", msg, 1, start)
		return
	}

	result, status, errMsg := s.execSSMShellOnInstance(accountID, region, instanceID, commands, timeoutSeconds)
	stdout := result.Stdout
	stderr := result.Stderr
	code := result.ExitCode
	if errMsg != "" && stderr == "" {
		stderr = errMsg
	}
	if status == "" {
		if code == 0 {
			status = store.SSMCommandStatusSuccess
		} else {
			status = store.SSMCommandStatusFailed
		}
	}
	detail := status
	if errMsg != "" {
		detail = errMsg
	}
	s.finishSSMInvocation(accountID, region, commandID, instanceID, status, detail, stdout, stderr, code, start)
}

func (s *Server) finishSSMInvocation(
	accountID, region, commandID, instanceID, status, detail, stdout, stderr string,
	code int, start string,
) {
	end := time.Now().UTC().Format(time.RFC3339)
	_ = s.store.UpdateSSMCommandInvocationStatus(
		accountID, region, commandID, instanceID, status, detail, stdout, stderr, code, start, end,
	)
}

func (s *Server) execSSMShellOnInstance(
	accountID, region, instanceID string,
	commands []string,
	timeoutSeconds int,
) (compute.ExecResult, string, string) {
	inst, err := s.store.GetEC2Instance(accountID, region, instanceID)
	if err != nil {
		return compute.ExecResult{ExitCode: 1}, store.SSMCommandStatusFailed, "instance not found"
	}
	if strings.TrimSpace(inst.ContainerID) == "" {
		return compute.ExecResult{ExitCode: 1}, store.SSMCommandStatusFailed,
			"instance has no nested container; start the instance before SendCommand"
	}
	if inst.StateName != store.EC2StateRunning {
		return compute.ExecResult{ExitCode: 1}, store.SSMCommandStatusFailed,
			"instance is not running (state=" + inst.StateName + ")"
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSeconds+5)*time.Second)
	defer cancel()

	if s.ssmExecHook != nil {
		res, err := s.ssmExecHook(ctx, inst.ContainerID, commands, timeoutSeconds)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return res, store.SSMCommandStatusTimedOut, "Timed out after " + fmt.Sprintf("%d", timeoutSeconds) + "s"
			}
			return compute.ExecResult{ExitCode: 1, Stderr: err.Error()}, store.SSMCommandStatusFailed, err.Error()
		}
		return res, "", ""
	}

	cli, err := s.computeClient()
	if err != nil || cli == nil {
		msg := "nested compute unavailable"
		if err != nil {
			msg = err.Error()
		}
		return compute.ExecResult{ExitCode: 1}, store.SSMCommandStatusFailed, msg
	}

	script := strings.Join(commands, "\n")
	cmd := []string{"sh", "-c", script}
	if script == "" {
		cmd = []string{"sh", "-c", "true"}
	}

	execCtx, execCancel := context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
	defer execCancel()

	res, err := cli.Exec(execCtx, compute.ExecOpts{
		ContainerID: inst.ContainerID,
		Cmd:         cmd,
	})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return res, store.SSMCommandStatusTimedOut, "Timed out after " + fmt.Sprintf("%d", timeoutSeconds) + "s"
		}
		return compute.ExecResult{ExitCode: 1, Stderr: err.Error()}, store.SSMCommandStatusFailed, err.Error()
	}
	return res, "", ""
}

func ssmParametersMap(v any) map[string][]string {
	out := map[string][]string{}
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return out
	}
	for k, raw := range m {
		out[k] = stringSliceParam(raw)
		if len(out[k]) == 0 {
			if s, ok := raw.(string); ok && s != "" {
				out[k] = []string{s}
			}
		}
	}
	return out
}

func ssmIntParam(v any, def int) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case json.Number:
		i, err := t.Int64()
		if err != nil {
			return def
		}
		return int(i)
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(t))
		if err != nil {
			return def
		}
		return i
	default:
		return def
	}
}
