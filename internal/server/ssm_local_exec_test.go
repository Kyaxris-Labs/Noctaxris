package server_test

import (
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func TestSSMSendCommandLocalExecRunsOnStatelessInstance(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh is not available on this host")
	}
	t.Setenv("NOCTAXRIS_ROOT_SECRET_ACCESS_KEY", "local-exec-secret")
	srv, st, _ := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.SSMLocalExec = true
	})
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	list, err := st.RunInstances(testAccountID, testRegion, store.RunInstancesInput{
		ImageID: "ami-alpine", MinCount: 1, MaxCount: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	instanceID := list[0].InstanceID

	// Engine-less start with local exec promotes the instance to running.
	startRec := mustEC2Query(t, handler, "Action=StartInstances&Version=2016-11-15&InstanceId.1="+instanceID, now)
	if startRec.Code != http.StatusOK {
		t.Fatalf("StartInstances status=%d body=%q", startRec.Code, startRec.Body.String())
	}
	if !strings.Contains(startRec.Body.String(), "running") {
		t.Fatalf("StartInstances did not promote to running: %q", startRec.Body.String())
	}

	sendRec := mustSSMJSON(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "AWS-RunShellScript",
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 30,
		"Parameters": map[string]any{
			"commands": []string{"echo local-exec-ok", "printenv NOCTAXRIS_ROOT_SECRET_ACCESS_KEY || true"},
		},
	}, now)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("SendCommand status=%d body=%q", sendRec.Code, sendRec.Body.String())
	}
	var sendOut map[string]any
	if err := json.Unmarshal(sendRec.Body.Bytes(), &sendOut); err != nil {
		t.Fatal(err)
	}
	cmdObj, _ := sendOut["Command"].(map[string]any)
	commandID, _ := cmdObj["CommandId"].(string)

	var invOut map[string]any
	deadline := time.Now().Add(3 * time.Second)
	for {
		getRec := mustSSMJSON(t, handler, "GetCommandInvocation", map[string]any{
			"CommandId":  commandID,
			"InstanceId": instanceID,
		}, now)
		if getRec.Code != http.StatusOK {
			t.Fatalf("GetCommandInvocation status=%d body=%q", getRec.Code, getRec.Body.String())
		}
		if err := json.Unmarshal(getRec.Body.Bytes(), &invOut); err != nil {
			t.Fatal(err)
		}
		status, _ := invOut["Status"].(string)
		if status == store.SSMCommandStatusSuccess || status == store.SSMCommandStatusFailed || status == store.SSMCommandStatusTimedOut {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("invocation still %q body=%v", status, invOut)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if invOut["Status"] != store.SSMCommandStatusSuccess {
		t.Fatalf("Status=%v body=%v", invOut["Status"], invOut)
	}
	stdout, _ := invOut["StandardOutputContent"].(string)
	if !strings.Contains(stdout, "local-exec-ok") {
		t.Fatalf("stdout=%q", stdout)
	}
	if strings.Contains(stdout, "local-exec-secret") {
		t.Fatalf("local exec exported the server environment: %q", stdout)
	}
}

func TestSSMSendCommandLocalExecStillRejectsStoppedInstance(t *testing.T) {
	srv, st, _ := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.SSMLocalExec = true
	})
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	list, err := st.RunInstances(testAccountID, testRegion, store.RunInstancesInput{
		ImageID: "ami-alpine", MinCount: 1, MaxCount: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	instanceID := list[0].InstanceID
	if err := st.SetEC2InstanceState(testAccountID, testRegion, instanceID, store.EC2StateStopped); err != nil {
		t.Fatal(err)
	}

	sendRec := mustSSMJSON(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "AWS-RunShellScript",
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 30,
		"Parameters": map[string]any{
			"commands": []string{"echo nope"},
		},
	}, now)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("SendCommand status=%d body=%q", sendRec.Code, sendRec.Body.String())
	}
	inv := waitSSMInvocation(t, handler, ssmCommandID(t, sendRec.Body.Bytes()), instanceID, testAccessKey, testSecret, now)
	status, _ := inv["Status"].(string)
	if status != store.SSMCommandStatusCancelled {
		t.Fatalf("stopped instance Status=%v body=%v", status, inv)
	}
	stdout, _ := inv["StandardOutputContent"].(string)
	if strings.Contains(stdout, "nope") {
		t.Fatalf("stopped instance ran the script: %q", stdout)
	}
	detail, _ := inv["StatusDetails"].(string)
	if !strings.Contains(detail, "stopped") {
		t.Fatalf("detail=%q body=%v", detail, inv)
	}
}

func TestSSMSendCommandLocalExecRejectsPendingInstance(t *testing.T) {
	srv, st, _ := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.SSMLocalExec = true
	})
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	list, err := st.RunInstances(testAccountID, testRegion, store.RunInstancesInput{
		ImageID: "ami-alpine", MinCount: 1, MaxCount: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	instanceID := list[0].InstanceID

	sendRec := mustSSMJSON(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "AWS-RunShellScript",
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 30,
		"Parameters": map[string]any{
			"commands": []string{"echo nope"},
		},
	}, now)
	if sendRec.Code != http.StatusOK {
		t.Fatalf("SendCommand status=%d body=%q", sendRec.Code, sendRec.Body.String())
	}
	inv := waitSSMInvocation(t, handler, ssmCommandID(t, sendRec.Body.Bytes()), instanceID, testAccessKey, testSecret, now)
	status, _ := inv["Status"].(string)
	if status != store.SSMCommandStatusFailed {
		t.Fatalf("pending instance Status=%v body=%v", status, inv)
	}
	stdout, _ := inv["StandardOutputContent"].(string)
	if strings.Contains(stdout, "nope") {
		t.Fatalf("pending instance ran the script: %q", stdout)
	}
	detail, _ := inv["StatusDetails"].(string)
	if !strings.Contains(detail, "not running") {
		t.Fatalf("detail=%q body=%v", detail, inv)
	}
}
