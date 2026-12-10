package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDescribeSecretAuthHidesExistenceAndKeepsResourceDeny(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	create := mustSecretsJSON(t, handler, "CreateSecret", map[string]any{
		"Name":         "listed",
		"SecretString": "value",
	}, now)
	if create.Code != http.StatusOK {
		t.Fatalf("CreateSecret status=%d body=%q", create.Code, create.Body.String())
	}
	exact := mustSecretsJSON(t, handler, "CreateSecret", map[string]any{
		"Name":         "exactname",
		"SecretString": "value",
	}, now)
	if exact.Code != http.StatusOK {
		t.Fatalf("CreateSecret exact status=%d body=%q", exact.Code, exact.Body.String())
	}
	deniedSecret := mustSecretsJSON(t, handler, "CreateSecret", map[string]any{
		"Name":         "hidden",
		"SecretString": "value",
	}, now)
	if deniedSecret.Code != http.StatusOK {
		t.Fatalf("CreateSecret hidden status=%d body=%q", deniedSecret.Code, deniedSecret.Body.String())
	}

	_, readerARN, err := st.CreateUser(testAccountID, "secret-reader")
	if err != nil {
		t.Fatal(err)
	}
	readerKey, readerSecret, err := st.CreateUserAccessKey(testAccountID, "secret-reader")
	if err != nil {
		t.Fatal(err)
	}
	prefix := "arn:aws:secretsmanager:" + testRegion + ":" + testAccountID + ":secret:listed-*"
	exactARN := "arn:aws:secretsmanager:" + testRegion + ":" + testAccountID + ":secret:exactname"
	readerPolicy := fmt.Sprintf(`{
		"Version":"2012-10-17",
		"Statement":[
			{"Effect":"Allow","Action":"secretsmanager:DescribeSecret","Resource":"%s"},
			{"Effect":"Allow","Action":"secretsmanager:DescribeSecret","Resource":"%s"}
		]
	}`, prefix, exactARN)
	if err := st.PutInlinePolicy(readerARN, "describe-scope", readerPolicy); err != nil {
		t.Fatal(err)
	}

	_, broadARN, err := st.CreateUser(testAccountID, "secret-broad")
	if err != nil {
		t.Fatal(err)
	}
	broadKey, broadSecret, err := st.CreateUserAccessKey(testAccountID, "secret-broad")
	if err != nil {
		t.Fatal(err)
	}
	broadPolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"secretsmanager:DescribeSecret","Resource":"*"}]}`
	if err := st.PutInlinePolicy(broadARN, "describe-all", broadPolicy); err != nil {
		t.Fatal(err)
	}

	_, blockedARN, err := st.CreateUser(testAccountID, "secret-blocked")
	if err != nil {
		t.Fatal(err)
	}
	blockedKey, blockedSecret, err := st.CreateUserAccessKey(testAccountID, "secret-blocked")
	if err != nil {
		t.Fatal(err)
	}
	blockedPolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"secretsmanager:ListSecrets","Resource":"*"}]}`
	if err := st.PutInlinePolicy(blockedARN, "list-only", blockedPolicy); err != nil {
		t.Fatal(err)
	}

	assertSingle := func(recBody string, status int, wantType string) {
		t.Helper()
		dec := json.NewDecoder(strings.NewReader(recBody))
		var body map[string]string
		if err := dec.Decode(&body); err != nil {
			t.Fatalf("decode %q: %v", recBody, err)
		}
		if dec.More() {
			t.Fatalf("response has a second JSON value: %q", recBody)
		}
		if body["__type"] != wantType {
			t.Fatalf("status %d type=%q want %s body=%q", status, body["__type"], wantType, recBody)
		}
	}

	described := mustSecretsJSONWithCreds(t, handler, "DescribeSecret", map[string]any{"SecretId": "listed"}, readerKey, readerSecret, now)
	if described.Code != http.StatusOK || !strings.Contains(described.Body.String(), "listed-") {
		t.Fatalf("prefix describe status=%d body=%q", described.Code, described.Body.String())
	}

	exactDenied := mustSecretsJSONWithCreds(t, handler, "DescribeSecret", map[string]any{"SecretId": "exactname"}, readerKey, readerSecret, now)
	if exactDenied.Code != http.StatusForbidden {
		t.Fatalf("unsuffixed exact ARN status=%d body=%q", exactDenied.Code, exactDenied.Body.String())
	}
	assertSingle(exactDenied.Body.String(), exactDenied.Code, "AccessDeniedException")

	missingAllowed := mustSecretsJSONWithCreds(t, handler, "DescribeSecret", map[string]any{"SecretId": "other-missing"}, readerKey, readerSecret, now)
	if missingAllowed.Code != http.StatusForbidden {
		t.Fatalf("missing name outside wildcard status=%d body=%q", missingAllowed.Code, missingAllowed.Body.String())
	}
	assertSingle(missingAllowed.Body.String(), missingAllowed.Code, "AccessDeniedException")
	if strings.Contains(missingAllowed.Body.String(), "can't find") {
		t.Fatalf("denied missing secret leaked existence: %q", missingAllowed.Body.String())
	}

	missingBroad := mustSecretsJSONWithCreds(t, handler, "DescribeSecret", map[string]any{"SecretId": "no-such-secret"}, broadKey, broadSecret, now)
	if missingBroad.Code != http.StatusBadRequest {
		t.Fatalf("allowed missing status=%d body=%q", missingBroad.Code, missingBroad.Body.String())
	}
	assertSingle(missingBroad.Body.String(), missingBroad.Code, "ResourceNotFoundException")

	hidden := mustSecretsJSONWithCreds(t, handler, "DescribeSecret", map[string]any{"SecretId": "hidden"}, blockedKey, blockedSecret, now)
	if hidden.Code != http.StatusForbidden {
		t.Fatalf("existing denied status=%d body=%q", hidden.Code, hidden.Body.String())
	}
	assertSingle(hidden.Body.String(), hidden.Code, "AccessDeniedException")
	if strings.Contains(hidden.Body.String(), "can't find") {
		t.Fatalf("existing secret leaked not-found: %q", hidden.Body.String())
	}

	absent := mustSecretsJSONWithCreds(t, handler, "DescribeSecret", map[string]any{"SecretId": "also-missing"}, blockedKey, blockedSecret, now)
	if absent.Code != http.StatusForbidden {
		t.Fatalf("missing denied status=%d body=%q", absent.Code, absent.Body.String())
	}
	assertSingle(absent.Body.String(), absent.Code, "AccessDeniedException")
	if strings.Contains(absent.Body.String(), "can't find") {
		t.Fatalf("missing secret leaked not-found: %q", absent.Body.String())
	}

	denyPolicy := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"%s"},"Action":"secretsmanager:DescribeSecret","Resource":"*"}]}`, broadARN)
	putPol := mustSecretsJSON(t, handler, "PutResourcePolicy", map[string]any{
		"SecretId":       "hidden",
		"ResourcePolicy": denyPolicy,
	}, now)
	if putPol.Code != http.StatusOK {
		t.Fatalf("PutResourcePolicy status=%d body=%q", putPol.Code, putPol.Body.String())
	}
	resourceDenied := mustSecretsJSONWithCreds(t, handler, "DescribeSecret", map[string]any{"SecretId": "hidden"}, broadKey, broadSecret, now)
	if resourceDenied.Code != http.StatusForbidden {
		t.Fatalf("resource Deny status=%d body=%q", resourceDenied.Code, resourceDenied.Body.String())
	}
	assertSingle(resourceDenied.Body.String(), resourceDenied.Code, "AccessDeniedException")
}

// TestGetSecretValueAuthHidesExistence covers the same ordering for a value
// read: a caller without permission on the name gets AccessDenied whether or
// not the secret exists.
func TestGetSecretValueAuthHidesExistence(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	create := mustSecretsJSON(t, handler, "CreateSecret", map[string]any{
		"Name":         "value-hidden",
		"SecretString": "value",
	}, now)
	if create.Code != http.StatusOK {
		t.Fatalf("CreateSecret status=%d body=%q", create.Code, create.Body.String())
	}

	_, readerARN, err := st.CreateUser(testAccountID, "value-denied")
	if err != nil {
		t.Fatal(err)
	}
	readerKey, readerSecret, err := st.CreateUserAccessKey(testAccountID, "value-denied")
	if err != nil {
		t.Fatal(err)
	}
	// DescribeSecret only: enough to know the name, not enough to read it.
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"secretsmanager:DescribeSecret","Resource":"*"}]}`
	if err := st.PutInlinePolicy(readerARN, "describe-only", policy); err != nil {
		t.Fatal(err)
	}

	existing := mustSecretsJSONWithCreds(t, handler, "GetSecretValue", map[string]any{"SecretId": "value-hidden"}, readerKey, readerSecret, now)
	if existing.Code != http.StatusForbidden || !strings.Contains(existing.Body.String(), "AccessDeniedException") {
		t.Fatalf("existing secret status=%d body=%q", existing.Code, existing.Body.String())
	}
	missing := mustSecretsJSONWithCreds(t, handler, "GetSecretValue", map[string]any{"SecretId": "value-missing"}, readerKey, readerSecret, now)
	if missing.Code != http.StatusForbidden || !strings.Contains(missing.Body.String(), "AccessDeniedException") {
		t.Fatalf("missing secret status=%d body=%q", missing.Code, missing.Body.String())
	}
	if strings.Contains(missing.Body.String(), "can't find") {
		t.Fatalf("missing secret leaked not-found: %q", missing.Body.String())
	}
}
