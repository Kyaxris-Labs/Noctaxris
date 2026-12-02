package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func mustEventsJSONWithCreds(
	t *testing.T,
	handler http.Handler,
	target string,
	payload map[string]any,
	akid, secret string,
	now time.Time,
) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", raw)
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AWSEvents."+target)
	signHeader(t, req, raw, akid, secret, testRegion, "events", now)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestEventBridgeSameAccountDescribeRule(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	eventsPutRule(t, handler, "same-acct-rule", `{"source":["demo.source"]}`, now)
	rec := mustEventsJSON(t, handler, "DescribeRule", map[string]any{"Name": "same-acct-rule"}, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("DescribeRule status=%d body=%q", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["Name"] != "same-acct-rule" {
		t.Fatalf("Name=%v", out["Name"])
	}

	ruleARN := store.EventRuleARN(testRegion, testAccountID, "default", "same-acct-rule")
	byARN := mustEventsJSON(t, handler, "DescribeRule", map[string]any{"Name": ruleARN}, now)
	if byARN.Code != http.StatusOK || !strings.Contains(byARN.Body.String(), "same-acct-rule") {
		t.Fatalf("DescribeRule ARN status=%d body=%q", byARN.Code, byARN.Body.String())
	}

	missing := mustEventsJSON(t, handler, "DescribeRule", map[string]any{"Name": "missing-rule"}, now)
	if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("missing rule status=%d body=%q", missing.Code, missing.Body.String())
	}
}

func TestEventBridgeCrossAccountDescribeRuleAndListTargets(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	const (
		callerAccount = "482915736014"
		callerKey     = "AKIARULEXA210987654"
		callerSecret  = "secret-caller-rule"
		otherAccount  = "918273645019"
	)
	if err := st.EnsureRoot(callerAccount, callerKey, callerSecret); err != nil {
		t.Fatal(err)
	}

	createBus := mustEventsJSON(t, handler, "CreateEventBus", map[string]any{"Name": "shared-bus"}, now)
	if createBus.Code != http.StatusOK {
		t.Fatalf("CreateEventBus status=%d body=%q", createBus.Code, createBus.Body.String())
	}
	putRule := mustEventsJSON(t, handler, "PutRule", map[string]any{
		"Name":         "shared-rule",
		"EventBusName": "shared-bus",
		"EventPattern": `{"source":["demo.source"]}`,
		"State":        "ENABLED",
	}, now)
	if putRule.Code != http.StatusOK {
		t.Fatalf("PutRule status=%d body=%q", putRule.Code, putRule.Body.String())
	}
	targetARN := "arn:aws:sqs:" + testRegion + ":" + testAccountID + ":shared-rule-q"
	putTargets := mustEventsJSON(t, handler, "PutTargets", map[string]any{
		"Rule":         "shared-rule",
		"EventBusName": "shared-bus",
		"Targets":      []map[string]any{{"Id": "t1", "Arn": targetARN}},
	}, now)
	if putTargets.Code != http.StatusOK {
		t.Fatalf("PutTargets status=%d body=%q", putTargets.Code, putTargets.Body.String())
	}

	busARN := store.EventBusARN(testRegion, testAccountID, "shared-bus")
	ruleARN := store.EventRuleARN(testRegion, testAccountID, "shared-bus", "shared-rule")
	principal := "arn:aws:iam::" + callerAccount + ":root"
	rulePolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":["events:DescribeRule","events:ListTargetsByRule"],"Resource":"` + ruleARN + `"}]}`
	if err := st.PutEventBusPolicy(testAccountID, "shared-bus", rulePolicy); err != nil {
		t.Fatal(err)
	}

	desc := mustEventsJSONWithCreds(t, handler, "DescribeRule", map[string]any{"Name": ruleARN}, callerKey, callerSecret, now)
	if desc.Code != http.StatusOK || !strings.Contains(desc.Body.String(), "shared-rule") {
		t.Fatalf("cross-account DescribeRule status=%d body=%q", desc.Code, desc.Body.String())
	}

	busPolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":["events:DescribeRule","events:ListTargetsByRule"],"Resource":"` + busARN + `"}]}`
	if err := st.PutEventBusPolicy(testAccountID, "shared-bus", busPolicy); err != nil {
		t.Fatal(err)
	}
	listed := mustEventsJSONWithCreds(t, handler, "ListTargetsByRule", map[string]any{
		"Rule":         "shared-rule",
		"EventBusName": busARN,
	}, callerKey, callerSecret, now)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), "t1") {
		t.Fatalf("cross-account ListTargetsByRule status=%d body=%q", listed.Code, listed.Body.String())
	}

	otherPrincipal := "arn:aws:iam::" + otherAccount + ":root"
	wrongPrincipal := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + otherPrincipal + `"},"Action":["events:DescribeRule","events:ListTargetsByRule"],"Resource":"` + ruleARN + `"}]}`
	if err := st.PutEventBusPolicy(testAccountID, "shared-bus", wrongPrincipal); err != nil {
		t.Fatal(err)
	}
	deniedRule := mustEventsJSONWithCreds(t, handler, "DescribeRule", map[string]any{"Name": ruleARN}, callerKey, callerSecret, now)
	if deniedRule.Code != http.StatusForbidden || !strings.Contains(deniedRule.Body.String(), "AccessDeniedException") {
		t.Fatalf("wrong principal status=%d body=%q", deniedRule.Code, deniedRule.Body.String())
	}
	if strings.Contains(deniedRule.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("deny must not confirm the rule, body=%q", deniedRule.Body.String())
	}

	wrongSource := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["events:DescribeRule","events:ListTargetsByRule"],"Resource":"` + busARN + `","Condition":{"StringEquals":{"aws:SourceAccount":"` + otherAccount + `"}}}]}`
	if err := st.PutEventBusPolicy(testAccountID, "shared-bus", wrongSource); err != nil {
		t.Fatal(err)
	}
	deniedList := mustEventsJSONWithCreds(t, handler, "ListTargetsByRule", map[string]any{"Rule": ruleARN}, callerKey, callerSecret, now)
	if deniedList.Code != http.StatusForbidden || !strings.Contains(deniedList.Body.String(), "AccessDeniedException") {
		t.Fatalf("wrong source account status=%d body=%q", deniedList.Code, deniedList.Body.String())
	}

	missingARN := store.EventRuleARN(testRegion, testAccountID, "shared-bus", "missing-rule")
	hidden := mustEventsJSONWithCreds(t, handler, "DescribeRule", map[string]any{"Name": missingARN}, callerKey, callerSecret, now)
	if hidden.Code != http.StatusForbidden || !strings.Contains(hidden.Body.String(), "AccessDeniedException") || strings.Contains(hidden.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("denied missing rule status=%d body=%q", hidden.Code, hidden.Body.String())
	}

	allowSource := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["events:DescribeRule","events:ListTargetsByRule"],"Resource":"` + ruleARN + `","Condition":{"StringEquals":{"aws:SourceAccount":"` + callerAccount + `"}}}]}`
	if err := st.PutEventBusPolicy(testAccountID, "shared-bus", allowSource); err != nil {
		t.Fatal(err)
	}
	// The allow names the existing rule ARN only, so a different rule is not granted and must not 404.
	stillDenied := mustEventsJSONWithCreds(t, handler, "DescribeRule", map[string]any{"Name": missingARN}, callerKey, callerSecret, now)
	if stillDenied.Code != http.StatusForbidden || strings.Contains(stillDenied.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("ungranted missing rule status=%d body=%q", stillDenied.Code, stillDenied.Body.String())
	}

	allowBus := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["events:DescribeRule","events:ListTargetsByRule"],"Resource":"` + busARN + `","Condition":{"StringEquals":{"aws:SourceAccount":"` + callerAccount + `"}}}]}`
	if err := st.PutEventBusPolicy(testAccountID, "shared-bus", allowBus); err != nil {
		t.Fatal(err)
	}
	found := mustEventsJSONWithCreds(t, handler, "DescribeRule", map[string]any{"Name": ruleARN}, callerKey, callerSecret, now)
	if found.Code != http.StatusOK || !strings.Contains(found.Body.String(), "shared-rule") {
		t.Fatalf("source account allow status=%d body=%q", found.Code, found.Body.String())
	}
	missing := mustEventsJSONWithCreds(t, handler, "DescribeRule", map[string]any{"Name": missingARN}, callerKey, callerSecret, now)
	if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("allowed missing rule status=%d body=%q", missing.Code, missing.Body.String())
	}
}

func TestEventBridgePutPermissionRejectsPublicPrincipal(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	createBus := mustEventsJSON(t, handler, "CreateEventBus", map[string]any{"Name": "pub-bus"}, now)
	if createBus.Code != http.StatusOK {
		t.Fatalf("CreateEventBus status=%d body=%q", createBus.Code, createBus.Body.String())
	}
	rec := mustEventsJSON(t, handler, "PutPermission", map[string]any{
		"EventBusName": "pub-bus",
		"StatementId":  "public",
		"Principal":    "*",
		"Action":       "events:PutEvents",
	}, now)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "PublicPolicyException") {
		t.Fatalf("PutPermission status=%d body=%q", rec.Code, rec.Body.String())
	}
	bus, err := st.DescribeEventBus(testAccountID, "pub-bus")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(bus.Policy) != "" {
		t.Fatalf("public policy must not be stored, policy=%s", bus.Policy)
	}

	okRec := mustEventsJSON(t, handler, "PutPermission", map[string]any{
		"EventBusName": "pub-bus",
		"StatementId":  "limited",
		"Principal":    "*",
		"Action":       "events:PutEvents",
		"Condition": map[string]any{
			"StringEquals": map[string]any{"aws:SourceAccount": "123456789012"},
		},
	}, now)
	if okRec.Code != http.StatusOK {
		t.Fatalf("conditioned PutPermission status=%d body=%q", okRec.Code, okRec.Body.String())
	}
	bus, err = st.DescribeEventBus(testAccountID, "pub-bus")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bus.Policy, "aws:SourceAccount") || !strings.Contains(bus.Policy, "123456789012") {
		t.Fatalf("conditioned policy not stored: %s", bus.Policy)
	}
}
