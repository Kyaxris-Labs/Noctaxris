package server_test

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A caller without permission must not be able to tell a missing resource from
// a denied one. Each API below authorizes against the ARN named in the request
// before it reports that the resource does not exist.

func TestLambdaMissingFunctionHidesExistence(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	_, callerARN, err := st.CreateUser(testAccountID, "lambda-no-read")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "lambda-no-read")
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately no lambda:GetFunction, so both names must deny.
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"lambda:ListFunctions","Resource":"*"}]}`
	if err := st.PutInlinePolicy(callerARN, "list-only", policy); err != nil {
		t.Fatal(err)
	}

	missing := mustLambdaJSONWithCreds(t, handler, "GetFunction", map[string]any{
		"FunctionName": "definitely-absent",
	}, akid, secret, now)
	if missing.Code != http.StatusForbidden || !strings.Contains(missing.Body.String(), "AccessDeniedException") {
		t.Fatalf("missing function status=%d body=%q", missing.Code, missing.Body.String())
	}
	if strings.Contains(missing.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("missing function leaked existence: %q", missing.Body.String())
	}
}

func TestDynamoTableHidesExistence(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	_, callerARN, err := st.CreateUser(testAccountID, "ddb-no-item")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "ddb-no-item")
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:ListTables","Resource":"*"}]}`
	if err := st.PutInlinePolicy(callerARN, "list-only", policy); err != nil {
		t.Fatal(err)
	}

	missing := mustDynamoJSONWithCreds(t, handler, "GetItem", map[string]any{
		"TableName": "absent-table",
		"Key":       map[string]any{"pk": map[string]any{"S": "x"}},
	}, akid, secret, now)
	if missing.Code != http.StatusForbidden || !strings.Contains(missing.Body.String(), "AccessDeniedException") {
		t.Fatalf("missing table status=%d body=%q", missing.Code, missing.Body.String())
	}
	if strings.Contains(missing.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("missing table leaked existence: %q", missing.Body.String())
	}
}

func TestSQSQueueHidesExistence(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	_, callerARN, err := st.CreateUser(testAccountID, "sqs-no-receive")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "sqs-no-receive")
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:ListQueues","Resource":"*"}]}`
	if err := st.PutInlinePolicy(callerARN, "list-only", policy); err != nil {
		t.Fatal(err)
	}

	missing := mustSQSJSONWithCreds(t, handler, "ReceiveMessage", map[string]any{
		"QueueUrl": "http://127.0.0.1:4566/" + testAccountID + "/absent-queue",
	}, akid, secret, now)
	if missing.Code != http.StatusForbidden {
		t.Fatalf("missing queue status=%d body=%q", missing.Code, missing.Body.String())
	}
	if strings.Contains(missing.Body.String(), "NonExistentQueue") {
		t.Fatalf("missing queue leaked existence: %q", missing.Body.String())
	}
}

func TestKMSKeyHidesExistence(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	_, callerARN, err := st.CreateUser(testAccountID, "kms-no-key")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "kms-no-key")
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kms:ListKeys","Resource":"*"}]}`
	if err := st.PutInlinePolicy(callerARN, "list-only", policy); err != nil {
		t.Fatal(err)
	}

	missing := mustKMSJSONWithCreds(t, handler, "DescribeKey", map[string]any{
		"KeyId": "00000000-0000-0000-0000-000000000000",
	}, akid, secret, now)
	if missing.Code != http.StatusForbidden || !strings.Contains(missing.Body.String(), "AccessDeniedException") {
		t.Fatalf("missing key status=%d body=%q", missing.Code, missing.Body.String())
	}
	if strings.Contains(missing.Body.String(), "NotFoundException") {
		t.Fatalf("missing key leaked existence: %q", missing.Body.String())
	}
}

func TestECRRepositoryHidesExistence(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	_, callerARN, err := st.CreateUser(testAccountID, "ecr-no-repo")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "ecr-no-repo")
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ecr:DescribeRepositories","Resource":"*"}]}`
	if err := st.PutInlinePolicy(callerARN, "describe-only", policy); err != nil {
		t.Fatal(err)
	}

	missing := mustECRJSONWithCreds(t, handler, "PutImage", map[string]any{
		"repositoryName": "absent-repo",
		"imageManifest":  `{"schemaVersion":2}`,
		"imageId":        map[string]any{"imageDigest": "sha256:" + strings.Repeat("ab", 32)},
	}, akid, secret, now)
	if missing.Code != http.StatusForbidden || !strings.Contains(missing.Body.String(), "AccessDeniedException") {
		t.Fatalf("missing repo status=%d body=%q", missing.Code, missing.Body.String())
	}
	if strings.Contains(missing.Body.String(), "RepositoryNotFoundException") {
		t.Fatalf("missing repo leaked existence: %q", missing.Body.String())
	}
}
