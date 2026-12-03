package server_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func TestSSMSendCommandDocumentDenyBlocksBuiltInDocument(t *testing.T) {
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
	if instanceID == "" {
		t.Fatalf("RunInstances returned an empty instance id: %+v", list[0])
	}
	startRec := mustEC2Query(t, handler, "Action=StartInstances&Version=2016-11-15&InstanceId.1="+instanceID, now)
	if startRec.Code != http.StatusOK {
		t.Fatalf("StartInstances status=%d body=%q", startRec.Code, startRec.Body.String())
	}

	// Allowed on the instance, and explicitly denied the built-in document.
	_, userARN, err := st.CreateUser(testAccountID, "docs-deny")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "docs-deny")
	if err != nil {
		t.Fatal(err)
	}
	callerARN := userARN
	policy := `{"Version":"2012-10-17","Statement":[
	  {"Effect":"Allow","Action":"ssm:SendCommand","Resource":"*"},
	  {"Effect":"Deny","Action":"ssm:SendCommand","Resource":"arn:aws:ssm:*:*:document/AWS-RunShellScript"},
	  {"Effect":"Allow","Action":"ssm:GetCommandInvocation","Resource":"*"}
	]}`
	if err := st.PutInlinePolicy(callerARN, "send-docs", policy); err != nil {
		t.Fatal(err)
	}

	denied := mustSSMJSONWithCreds(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "AWS-RunShellScript",
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 30,
		"Parameters":     map[string]any{"commands": []string{"echo nope"}},
	}, akid, secret, now)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "AccessDeniedException") {
		t.Fatalf("built-in document SendCommand status=%d body=%q", denied.Code, denied.Body.String())
	}

	// A custom document (created by root) stays sendable under the same policy.
	docRec := mustSSMJSON(t, handler, "CreateDocument", map[string]any{
		"Name":           "CustomPing",
		"DocumentType":   "Command",
		"DocumentFormat": "JSON",
		"Content":        `{"schemaVersion":"1.2","description":"ping","parameters":{},"mainSteps":[{"action":"aws:runShellScript","name":"run","inputs":{"runCommand":["echo ping-ok"]}}]}`,
	}, now)
	if docRec.Code != http.StatusOK {
		t.Fatalf("CreateDocument status=%d body=%q", docRec.Code, docRec.Body.String())
	}
	allowed := mustSSMJSONWithCreds(t, handler, "SendCommand", map[string]any{
		"DocumentName":   "CustomPing",
		"InstanceIds":    []string{instanceID},
		"TimeoutSeconds": 30,
	}, akid, secret, now)
	if allowed.Code != http.StatusOK {
		t.Fatalf("custom document SendCommand status=%d body=%q", allowed.Code, allowed.Body.String())
	}
}
