package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/compute"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

const ssmShellDoc = `{
  "schemaVersion": "2.2",
  "parameters": {"msg": {"type": "String"}},
  "mainSteps": [
    {"action": "aws:runShellScript", "name": "run", "inputs": {"runCommand": ["echo {{ssm:/app/msg}}"]}}
  ]
}`

func waitSSMInvocation(
	t *testing.T,
	handler http.Handler,
	commandID, instanceID, akid, secret string,
	now time.Time,
) map[string]any {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		rec := mustSSMJSONWithCreds(t, handler, "GetCommandInvocation", map[string]any{
			"CommandId":  commandID,
			"InstanceId": instanceID,
		}, akid, secret, now)
		if rec.Code != http.StatusOK {
			t.Fatalf("GetCommandInvocation status=%d body=%q", rec.Code, rec.Body.String())
		}
		var inv map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &inv); err != nil {
			t.Fatal(err)
		}
		status, _ := inv["Status"].(string)
		switch status {
		case store.SSMCommandStatusSuccess, store.SSMCommandStatusFailed, store.SSMCommandStatusTimedOut, store.SSMCommandStatusCancelled:
			return inv
		}
		if time.Now().After(deadline) {
			t.Fatalf("invocation still %q body=%v", status, inv)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func ssmCommandID(t *testing.T, recBody []byte) string {
	t.Helper()
	var sendOut map[string]any
	if err := json.Unmarshal(recBody, &sendOut); err != nil {
		t.Fatal(err)
	}
	cmdObj, _ := sendOut["Command"].(map[string]any)
	commandID, _ := cmdObj["CommandId"].(string)
	if commandID == "" {
		t.Fatalf("missing CommandId in %s", recBody)
	}
	return commandID
}

func TestSSMDocumentCreateGetListDelete(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	createRec := mustSSMJSON(t, handler, "CreateDocument", map[string]any{
		"Name":    "RunEcho",
		"Content": ssmShellDoc,
	}, now)
	if createRec.Code != http.StatusOK {
		t.Fatalf("CreateDocument status=%d body=%q", createRec.Code, createRec.Body.String())
	}

	getRec := mustSSMJSON(t, handler, "GetDocument", map[string]any{"Name": "RunEcho"}, now)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GetDocument status=%d body=%q", getRec.Code, getRec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	content, _ := got["Content"].(string)
	if !strings.Contains(content, "aws:runShellScript") || !strings.Contains(content, "{{ssm:/app/msg}}") {
		t.Fatalf("content=%q", content)
	}

	descRec := mustSSMJSON(t, handler, "DescribeDocument", map[string]any{"Name": "RunEcho"}, now)
	if descRec.Code != http.StatusOK || !strings.Contains(descRec.Body.String(), "RunEcho") {
		t.Fatalf("DescribeDocument status=%d body=%q", descRec.Code, descRec.Body.String())
	}

	listRec := mustSSMJSON(t, handler, "ListDocuments", map[string]any{}, now)
	if listRec.Code != http.StatusOK {
		t.Fatalf("ListDocuments status=%d body=%q", listRec.Code, listRec.Body.String())
	}
	if !strings.Contains(listRec.Body.String(), "RunEcho") || !strings.Contains(listRec.Body.String(), store.SSMDocumentRunShellScript) {
		t.Fatalf("list body=%q", listRec.Body.String())
	}

	builtinRec := mustSSMJSON(t, handler, "GetDocument", map[string]any{"Name": store.SSMDocumentRunShellScript}, now)
	if builtinRec.Code != http.StatusOK || !strings.Contains(builtinRec.Body.String(), "aws:runShellScript") {
		t.Fatalf("builtin GetDocument status=%d body=%q", builtinRec.Code, builtinRec.Body.String())
	}
	delBuiltin := mustSSMJSON(t, handler, "DeleteDocument", map[string]any{"Name": store.SSMDocumentRunShellScript}, now)
	if delBuiltin.Code != http.StatusBadRequest || !strings.Contains(delBuiltin.Body.String(), "InvalidDocument") {
		t.Fatalf("delete builtin status=%d body=%q", delBuiltin.Code, delBuiltin.Body.String())
	}

	delRec := mustSSMJSON(t, handler, "DeleteDocument", map[string]any{"Name": "RunEcho"}, now)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DeleteDocument status=%d body=%q", delRec.Code, delRec.Body.String())
	}
	missing := mustSSMJSON(t, handler, "GetDocument", map[string]any{"Name": "RunEcho"}, now)
	if missing.Code != http.StatusBadRequest || !strings.Contains(missing.Body.String(), "InvalidDocument") {
		t.Fatalf("get deleted status=%d body=%q", missing.Code, missing.Body.String())
	}

	list, err := st.RunInstances(testAccountID, testRegion, store.RunInstancesInput{
		ImageID: "ami-alpine", MinCount: 1, MaxCount: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	instanceID := list[0].InstanceID
	if err := st.SetEC2ContainerID(testAccountID, testRegion, instanceID, "cid-builtin", store.EC2StateRunning); err != nil {
		t.Fatal(err)
	}
	srv.SetSSMExecHookForTest(func(_ context.Context, containerID string, commands []string, _ int) (compute.ExecResult, error) {
		if containerID != "cid-builtin" || len(commands) != 1 || commands[0] != "echo still-works" {
			t.Fatalf("builtin exec container=%s commands=%v", containerID, commands)
		}
		return compute.ExecResult{Stdout: "still-works\n", ExitCode: 0}, nil
	})
	sendRec := mustSSMJSON(t, handler, "SendCommand", map[string]any{
		"DocumentName":   store.SSMDocumentRunShellScript,
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 60,
		"Parameters":     map[string]any{"commands": []string{"echo still-works"}},
	}, now)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("SendCommand builtin status=%d body=%q", sendRec.Code, sendRec.Body.String())
	}
	inv := waitSSMInvocation(t, handler, ssmCommandID(t, sendRec.Body.Bytes()), instanceID, testAccessKey, testSecret, now)
	if inv["Status"] != store.SSMCommandStatusSuccess {
		t.Fatalf("builtin invocation=%v", inv)
	}
	if stdout, _ := inv["StandardOutputContent"].(string); !strings.Contains(stdout, "still-works") {
		t.Fatalf("stdout=%q", stdout)
	}
}

func TestSSMSendCommandCustomDocumentSubstitutesParameter(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	putRec := mustSSMJSON(t, handler, "PutParameter", map[string]any{
		"Name": "/app/msg", "Value": "hello-from-param", "Type": "String",
	}, now)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PutParameter status=%d body=%q", putRec.Code, putRec.Body.String())
	}
	createRec := mustSSMJSON(t, handler, "CreateDocument", map[string]any{
		"Name": "RunEcho", "Content": ssmShellDoc,
	}, now)
	if createRec.Code != http.StatusOK {
		t.Fatalf("CreateDocument status=%d body=%q", createRec.Code, createRec.Body.String())
	}

	list, err := st.RunInstances(testAccountID, testRegion, store.RunInstancesInput{
		ImageID: "ami-alpine", MinCount: 1, MaxCount: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	instanceID := list[0].InstanceID
	if err := st.SetEC2ContainerID(testAccountID, testRegion, instanceID, "cid-sub", store.EC2StateRunning); err != nil {
		t.Fatal(err)
	}
	srv.SetSSMExecHookForTest(func(_ context.Context, _ string, commands []string, _ int) (compute.ExecResult, error) {
		if len(commands) != 1 || commands[0] != "echo hello-from-param" {
			t.Fatalf("commands=%v", commands)
		}
		return compute.ExecResult{Stdout: "out-line\n", Stderr: "err-line\n", ExitCode: 0}, nil
	})

	sendRec := mustSSMJSON(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "RunEcho",
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 60,
	}, now)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("SendCommand status=%d body=%q", sendRec.Code, sendRec.Body.String())
	}
	inv := waitSSMInvocation(t, handler, ssmCommandID(t, sendRec.Body.Bytes()), instanceID, testAccessKey, testSecret, now)
	if inv["Status"] != store.SSMCommandStatusSuccess {
		t.Fatalf("invocation=%v", inv)
	}
	stdout, _ := inv["StandardOutputContent"].(string)
	stderr, _ := inv["StandardErrorContent"].(string)
	if stdout != "out-line\n" || stderr != "err-line\n" {
		t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestSSMSendCommandCustomDocumentParameterDenied(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	secretValue := "super-secret-value"
	putRec := mustSSMJSON(t, handler, "PutParameter", map[string]any{
		"Name": "/app/msg", "Value": secretValue, "Type": "String",
	}, now)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PutParameter status=%d body=%q", putRec.Code, putRec.Body.String())
	}
	createRec := mustSSMJSON(t, handler, "CreateDocument", map[string]any{
		"Name": "RunEcho", "Content": ssmShellDoc,
	}, now)
	if createRec.Code != http.StatusOK {
		t.Fatalf("CreateDocument status=%d body=%q", createRec.Code, createRec.Body.String())
	}

	_, userARN, err := st.CreateUser(testAccountID, "ssm-param-denied")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "ssm-param-denied")
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ssm:SendCommand","ssm:GetCommandInvocation"],"Resource":"*"}]}`
	if err := st.PutInlinePolicy(userARN, "send-only", policy); err != nil {
		t.Fatal(err)
	}

	list, err := st.RunInstances(testAccountID, testRegion, store.RunInstancesInput{
		ImageID: "ami-alpine", MinCount: 1, MaxCount: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	instanceID := list[0].InstanceID
	if err := st.SetEC2ContainerID(testAccountID, testRegion, instanceID, "cid-deny-param", store.EC2StateRunning); err != nil {
		t.Fatal(err)
	}
	var ran atomic.Bool
	srv.SetSSMExecHookForTest(func(context.Context, string, []string, int) (compute.ExecResult, error) {
		ran.Store(true)
		return compute.ExecResult{Stdout: "should-not-run\n", ExitCode: 0}, nil
	})

	sendRec := mustSSMJSONWithCreds(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "RunEcho",
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 60,
	}, akid, secret, now)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("SendCommand status=%d body=%q", sendRec.Code, sendRec.Body.String())
	}
	inv := waitSSMInvocation(t, handler, ssmCommandID(t, sendRec.Body.Bytes()), instanceID, akid, secret, now)
	if inv["Status"] != store.SSMCommandStatusFailed {
		t.Fatalf("invocation=%v", inv)
	}
	if ran.Load() {
		t.Fatal("exec ran after parameter deny")
	}
	blob := inv["StatusDetails"].(string) + inv["StandardErrorContent"].(string) + inv["StandardOutputContent"].(string)
	if strings.Contains(blob, secretValue) {
		t.Fatalf("parameter value leaked into invocation: %v", inv)
	}
	if !strings.Contains(blob, "not authorized") {
		t.Fatalf("invocation=%v", inv)
	}
}

func TestSSMSendCommandResourceTagCondition(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	createRec := mustSSMJSON(t, handler, "CreateDocument", map[string]any{
		"Name": "RunTrue",
		"Content": `{
		  "parameters": {},
		  "mainSteps": [{"type": "aws:runShellScript", "inputs": {"runCommand": ["true"]}}]
		}`,
	}, now)
	if createRec.Code != http.StatusOK {
		t.Fatalf("CreateDocument status=%d body=%q", createRec.Code, createRec.Body.String())
	}

	list, err := st.RunInstances(testAccountID, testRegion, store.RunInstancesInput{
		ImageID: "ami-alpine", MinCount: 2, MaxCount: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	prodID := list[0].InstanceID
	devID := list[1].InstanceID
	if err := st.SetEC2ContainerID(testAccountID, testRegion, prodID, "cid-prod", store.EC2StateRunning); err != nil {
		t.Fatal(err)
	}
	if err := st.SetEC2ContainerID(testAccountID, testRegion, devID, "cid-dev", store.EC2StateRunning); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TagResources(testAccountID, []string{store.EC2InstanceARN(testRegion, testAccountID, prodID)}, map[string]string{"Env": "prod"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TagResources(testAccountID, []string{store.EC2InstanceARN(testRegion, testAccountID, devID)}, map[string]string{"Env": "dev"}); err != nil {
		t.Fatal(err)
	}

	_, userARN, err := st.CreateUser(testAccountID, "ssm-tag-env")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "ssm-tag-env")
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"Version":"2012-10-17","Statement":[
	  {"Effect":"Allow","Action":"ssm:SendCommand","Resource":"*","Condition":{"StringEquals":{"ssm:resourceTag/Env":"prod"}}},
	  {"Effect":"Allow","Action":"ssm:GetCommandInvocation","Resource":"*"}
	]}`
	if err := st.PutInlinePolicy(userARN, "env-prod", policy); err != nil {
		t.Fatal(err)
	}

	var ran atomic.Int32
	srv.SetSSMExecHookForTest(func(_ context.Context, containerID string, commands []string, _ int) (compute.ExecResult, error) {
		ran.Add(1)
		if containerID != "cid-prod" {
			t.Fatalf("exec container=%s", containerID)
		}
		if len(commands) != 1 || commands[0] != "true" {
			t.Fatalf("commands=%v", commands)
		}
		return compute.ExecResult{Stdout: "prod-ok\n", ExitCode: 0}, nil
	})

	sendRec := mustSSMJSONWithCreds(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "RunTrue",
		"InstanceIds":    []string{prodID, devID},
		"TimeoutSeconds": 60,
	}, akid, secret, now)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("SendCommand status=%d body=%q", sendRec.Code, sendRec.Body.String())
	}
	commandID := ssmCommandID(t, sendRec.Body.Bytes())
	prodInv := waitSSMInvocation(t, handler, commandID, prodID, akid, secret, now)
	devInv := waitSSMInvocation(t, handler, commandID, devID, akid, secret, now)
	if prodInv["Status"] != store.SSMCommandStatusSuccess {
		t.Fatalf("prod=%v", prodInv)
	}
	if stdout, _ := prodInv["StandardOutputContent"].(string); stdout != "prod-ok\n" {
		t.Fatalf("stdout=%q", stdout)
	}
	if devInv["Status"] != store.SSMCommandStatusFailed {
		t.Fatalf("dev=%v", devInv)
	}
	if ran.Load() != 1 {
		t.Fatalf("exec count=%d", ran.Load())
	}

	onlyDev := mustSSMJSONWithCreds(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "RunTrue",
		"InstanceIds":    []string{devID},
		"TimeoutSeconds": 60,
	}, akid, secret, now)
	if onlyDev.Code != http.StatusForbidden || !strings.Contains(onlyDev.Body.String(), "AccessDeniedException") {
		t.Fatalf("untagged/other tag status=%d body=%q", onlyDev.Code, onlyDev.Body.String())
	}
	if ran.Load() != 1 {
		t.Fatalf("exec count after deny=%d", ran.Load())
	}
}

func TestSSMSendCommandStoppedInstanceDoesNotExec(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	list, err := st.RunInstances(testAccountID, testRegion, store.RunInstancesInput{
		ImageID: "ami-alpine", MinCount: 1, MaxCount: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	instanceID := list[0].InstanceID
	if err := st.SetEC2ContainerID(testAccountID, testRegion, instanceID, "cid-stopped", store.EC2StateRunning); err != nil {
		t.Fatal(err)
	}
	if err := st.SetEC2InstanceState(testAccountID, testRegion, instanceID, store.EC2StateStopped); err != nil {
		t.Fatal(err)
	}
	var ran atomic.Bool
	srv.SetSSMExecHookForTest(func(context.Context, string, []string, int) (compute.ExecResult, error) {
		ran.Store(true)
		return compute.ExecResult{ExitCode: 0}, nil
	})

	sendRec := mustSSMJSON(t, handler, "SendCommand", map[string]any{
		"DocumentName":   store.SSMDocumentRunShellScript,
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 60,
		"Parameters":     map[string]any{"commands": []string{"echo no"}},
	}, now)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("SendCommand status=%d body=%q", sendRec.Code, sendRec.Body.String())
	}
	inv := waitSSMInvocation(t, handler, ssmCommandID(t, sendRec.Body.Bytes()), instanceID, testAccessKey, testSecret, now)
	status, _ := inv["Status"].(string)
	if status != store.SSMCommandStatusCancelled && status != store.SSMCommandStatusFailed {
		t.Fatalf("status=%s inv=%v", status, inv)
	}
	detail, _ := inv["StatusDetails"].(string)
	if !strings.Contains(detail, "stopped") && !strings.Contains(detail, "not running") {
		t.Fatalf("detail=%q inv=%v", detail, inv)
	}
	if ran.Load() {
		t.Fatal("exec ran for stopped instance")
	}
}

func TestSSMSendCommandDocumentParameterInterpolates(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	content := `{
	  "parameters": {"LedgerKey": {"type": "String"}},
	  "mainSteps": [{"action": "aws:runShellScript", "inputs": {"runCommand": ["close_pass=$(echo {{LedgerKey}})"]}}]
	}`
	createRec := mustSSMJSON(t, handler, "CreateDocument", map[string]any{
		"Name": "MonthPack", "Content": content,
	}, now)
	if createRec.Code != http.StatusOK {
		t.Fatalf("CreateDocument status=%d body=%q", createRec.Code, createRec.Body.String())
	}
	list, err := st.RunInstances(testAccountID, testRegion, store.RunInstancesInput{
		ImageID: "ami-alpine", MinCount: 1, MaxCount: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	instanceID := list[0].InstanceID
	if err := st.SetEC2ContainerID(testAccountID, testRegion, instanceID, "cid-param", store.EC2StateRunning); err != nil {
		t.Fatal(err)
	}
	var ran atomic.Bool
	srv.SetSSMExecHookForTest(func(_ context.Context, _ string, commands []string, _ int) (compute.ExecResult, error) {
		ran.Store(true)
		if len(commands) != 1 || commands[0] != "close_pass=$(echo kept; token)" {
			t.Fatalf("commands=%v", commands)
		}
		return compute.ExecResult{Stdout: "ok\n", ExitCode: 0}, nil
	})

	missing := mustSSMJSON(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "MonthPack",
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 60,
	}, now)
	if missing.Code != http.StatusBadRequest || !strings.Contains(missing.Body.String(), "LedgerKey") {
		t.Fatalf("missing parameter status=%d body=%q", missing.Code, missing.Body.String())
	}
	if ran.Load() {
		t.Fatal("missing parameter executed")
	}

	sendRec := mustSSMJSON(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "MonthPack",
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 60,
		"Parameters":     map[string]any{"LedgerKey": []string{"kept; token"}},
	}, now)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("SendCommand status=%d body=%q", sendRec.Code, sendRec.Body.String())
	}
	inv := waitSSMInvocation(t, handler, ssmCommandID(t, sendRec.Body.Bytes()), instanceID, testAccessKey, testSecret, now)
	if inv["Status"] != store.SSMCommandStatusSuccess {
		t.Fatalf("invocation=%v", inv)
	}
	if stdout, _ := inv["StandardOutputContent"].(string); strings.Contains(stdout, "kept; token") {
		t.Fatalf("parameter value echoed in output %q", stdout)
	}

	var sawInjected string
	srv.SetSSMExecHookForTest(func(_ context.Context, _ string, commands []string, _ int) (compute.ExecResult, error) {
		if len(commands) != 1 {
			t.Fatalf("commands=%v", commands)
		}
		sawInjected = commands[0]
		return compute.ExecResult{Stdout: "close file sealed\n", Stderr: "period-code\n", ExitCode: 0}, nil
	})
	inject := mustSSMJSON(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "MonthPack",
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 60,
		"Parameters":     map[string]any{"LedgerKey": []string{"x; cat /srv/ledger/close.txt >&2"}},
	}, now)
	if inject.Code != http.StatusOK {
		t.Fatalf("inject status=%d body=%q", inject.Code, inject.Body.String())
	}
	got := waitSSMInvocation(t, handler, ssmCommandID(t, inject.Body.Bytes()), instanceID, testAccessKey, testSecret, now)
	if sawInjected != "close_pass=$(echo x; cat /srv/ledger/close.txt >&2)" {
		t.Fatalf("injected command=%q", sawInjected)
	}
	stdout, _ := got["StandardOutputContent"].(string)
	stderr, _ := got["StandardErrorContent"].(string)
	if stdout != "close file sealed\n" || stderr != "period-code\n" {
		t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
	}
	if strings.Contains(stdout, "period-code") || strings.Contains(stderr, "x; cat") {
		t.Fatalf("streams mixed stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestSSMDescribeInstanceInformation(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	list, err := st.RunInstances(testAccountID, testRegion, store.RunInstancesInput{
		ImageID: "ami-alpine", MinCount: 2, MaxCount: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	upID := list[0].InstanceID
	downID := list[1].InstanceID
	if err := st.SetEC2ContainerID(testAccountID, testRegion, upID, "cid-up", store.EC2StateRunning); err != nil {
		t.Fatal(err)
	}
	if err := st.SetEC2InstanceState(testAccountID, testRegion, downID, store.EC2StateStopped); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TagResources(testAccountID, []string{store.EC2InstanceARN(testRegion, testAccountID, upID)}, map[string]string{"Env": "prod"}); err != nil {
		t.Fatal(err)
	}

	rec := mustSSMJSON(t, handler, "DescribeInstanceInformation", map[string]any{}, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	rows, _ := out["InstanceInformationList"].([]any)
	byID := map[string]map[string]any{}
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		id, _ := row["InstanceId"].(string)
		byID[id] = row
	}
	up := byID[upID]
	down := byID[downID]
	if up == nil || down == nil {
		t.Fatalf("rows=%v", out)
	}
	if up["PingStatus"] != "Online" || down["PingStatus"] != "Inactive" {
		t.Fatalf("up=%v down=%v", up, down)
	}
	if up["AgentVersion"] == "" || up["PlatformType"] != "Linux" {
		t.Fatalf("up=%v", up)
	}
	if up["ComputerName"] == "" || up["IPAddress"] == "" {
		t.Fatalf("up=%v", up)
	}
	tags, _ := up["Tags"].([]any)
	if len(tags) != 1 {
		t.Fatalf("tags=%v", up["Tags"])
	}

	_, userARN, err := st.CreateUser(testAccountID, "ssm-info-denied")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "ssm-info-denied")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutInlinePolicy(userARN, "none", `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"ssm:DescribeInstanceInformation","Resource":"*"}]}`); err != nil {
		t.Fatal(err)
	}
	denied := mustSSMJSONWithCreds(t, handler, "DescribeInstanceInformation", map[string]any{}, akid, secret, now)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "AccessDeniedException") {
		t.Fatalf("denied status=%d body=%q", denied.Code, denied.Body.String())
	}
}
