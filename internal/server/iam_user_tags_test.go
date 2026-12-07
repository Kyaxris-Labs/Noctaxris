package server_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIAMUserTagsRoundTripAndDeny(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	_, userARN, err := st.CreateUser(testAccountID, "tagged-user")
	if err != nil {
		t.Fatal(err)
	}
	_, actorARN, err := st.CreateUser(testAccountID, "tag-admin")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(testAccountID, "tag-admin")
	if err != nil {
		t.Fatal(err)
	}
	allow := fmt.Sprintf(`{
		"Version":"2012-10-17",
		"Statement":[
			{"Effect":"Allow","Action":["iam:TagUser","iam:UntagUser","iam:ListUserTags"],"Resource":"*"},
			{"Effect":"Deny","Action":"iam:TagUser","Resource":"%s"}
		]
	}`, userARN)
	if err := st.PutInlinePolicy(actorARN, "tag-scope", allow); err != nil {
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

	denied := iamPost("Action=TagUser&Version=2010-05-08&UserName=tagged-user&Tags.member.1.Key=env&Tags.member.1.Value=lab")
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "AccessDenied") {
		t.Fatalf("denied TagUser status=%d body=%q", denied.Code, denied.Body.String())
	}

	rootPost := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", []byte(body))
		signHeader(t, req, []byte(body), testAccessKey, testSecret, testRegion, "iam", now)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	tagged := rootPost("Action=TagUser&Version=2010-05-08&UserName=tagged-user&Tags.member.1.Key=env&Tags.member.1.Value=lab&Tags.member.2.Key=owner&Tags.member.2.Value=desk")
	if tagged.Code != http.StatusOK || !strings.Contains(tagged.Body.String(), "TagUserResponse") {
		t.Fatalf("TagUser status=%d body=%q", tagged.Code, tagged.Body.String())
	}

	listed := rootPost("Action=ListUserTags&Version=2010-05-08&UserName=tagged-user")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), "<Key>env</Key>") || !strings.Contains(listed.Body.String(), "<Key>owner</Key>") {
		t.Fatalf("ListUserTags status=%d body=%q", listed.Code, listed.Body.String())
	}

	reserved := rootPost("Action=TagUser&Version=2010-05-08&UserName=tagged-user&Tags.member.1.Key=aws:owner&Tags.member.1.Value=lab")
	if reserved.Code != http.StatusBadRequest || !strings.Contains(reserved.Body.String(), "ValidationError") {
		t.Fatalf("reserved tag status=%d body=%q", reserved.Code, reserved.Body.String())
	}

	missing := rootPost("Action=TagUser&Version=2010-05-08&UserName=no-such-user&Tags.member.1.Key=env&Tags.member.1.Value=lab")
	if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), "NoSuchEntity") {
		t.Fatalf("missing user status=%d body=%q", missing.Code, missing.Body.String())
	}

	untagged := rootPost("Action=UntagUser&Version=2010-05-08&UserName=tagged-user&TagKeys.member.1=env")
	if untagged.Code != http.StatusOK || !strings.Contains(untagged.Body.String(), "UntagUserResponse") {
		t.Fatalf("UntagUser status=%d body=%q", untagged.Code, untagged.Body.String())
	}
	after := rootPost("Action=ListUserTags&Version=2010-05-08&UserName=tagged-user")
	if after.Code != http.StatusOK || strings.Contains(after.Body.String(), "<Key>env</Key>") || !strings.Contains(after.Body.String(), "<Key>owner</Key>") {
		t.Fatalf("ListUserTags after untag status=%d body=%q", after.Code, after.Body.String())
	}
}
