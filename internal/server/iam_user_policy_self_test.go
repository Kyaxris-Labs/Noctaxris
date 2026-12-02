package server_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIAMUserReadsOwnPolicies(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	_, userARN, err := st.CreateUser(testAccountID, "self-reader")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "self-reader")
	if err != nil {
		t.Fatal(err)
	}
	narrow := fmt.Sprintf(`{
		"Version":"2012-10-17",
		"Statement":[{"Effect":"Allow","Action":"iam:GetUser","Resource":"%s"}]
	}`, userARN)
	if err := st.PutInlinePolicy(userARN, "self-read", narrow); err != nil {
		t.Fatal(err)
	}

	iamPost := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", []byte(body))
		signHeader(t, req, []byte(body), akid, secret, testRegion, "iam", now)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := iamPost("Action=GetUserPolicy&Version=2010-05-08&UserName=self-reader&PolicyName=self-read")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "AccessDenied") {
		t.Fatalf("GetUserPolicy without permission want 403 AccessDenied got status=%d body=%q", rec.Code, rec.Body.String())
	}
	rec = iamPost("Action=ListUserPolicies&Version=2010-05-08&UserName=self-reader")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "AccessDenied") {
		t.Fatalf("ListUserPolicies without permission want 403 AccessDenied got status=%d body=%q", rec.Code, rec.Body.String())
	}

	allow := fmt.Sprintf(`{
		"Version":"2012-10-17",
		"Statement":[{"Effect":"Allow","Action":["iam:GetUserPolicy","iam:ListUserPolicies"],"Resource":"%s"}]
	}`, userARN)
	if err := st.PutInlinePolicy(userARN, "self-read", allow); err != nil {
		t.Fatal(err)
	}

	rec = iamPost("Action=GetUserPolicy&Version=2010-05-08&UserName=self-reader&PolicyName=self-read")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<PolicyName>self-read</PolicyName>") {
		t.Fatalf("GetUserPolicy self want 200 got status=%d body=%q", rec.Code, rec.Body.String())
	}
	rec = iamPost("Action=ListUserPolicies&Version=2010-05-08&UserName=self-reader")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "self-read") {
		t.Fatalf("ListUserPolicies self want 200 got status=%d body=%q", rec.Code, rec.Body.String())
	}
}
