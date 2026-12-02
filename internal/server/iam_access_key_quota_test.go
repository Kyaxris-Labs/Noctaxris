package server_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIAMAccessKeyQuota(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	iamPost := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", []byte(body))
		signHeader(t, req, []byte(body), testAccessKey, testSecret, testRegion, "iam", now)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := iamPost("Action=CreateUser&Version=2010-05-08&UserName=key-holder")
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateUser status=%d body=%q", rec.Code, rec.Body.String())
	}

	createKey := func() (id string, rec *httptest.ResponseRecorder) {
		t.Helper()
		rec = iamPost("Action=CreateAccessKey&Version=2010-05-08&UserName=key-holder")
		if rec.Code == http.StatusOK {
			id = xmlTag(t, rec.Body.String(), "AccessKeyId")
		}
		return id, rec
	}

	key1, rec := createKey()
	if rec.Code != http.StatusOK || key1 == "" {
		t.Fatalf("first CreateAccessKey status=%d body=%q", rec.Code, rec.Body.String())
	}
	key2, rec := createKey()
	if rec.Code != http.StatusOK || key2 == "" || key2 == key1 {
		t.Fatalf("second CreateAccessKey status=%d body=%q", rec.Code, rec.Body.String())
	}

	rec = iamPost("Action=UpdateAccessKey&Version=2010-05-08&UserName=key-holder&AccessKeyId=" + key2 + "&Status=Inactive")
	if rec.Code != http.StatusOK {
		t.Fatalf("UpdateAccessKey status=%d body=%q", rec.Code, rec.Body.String())
	}

	_, rec = createKey()
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "LimitExceeded") {
		t.Fatalf("third CreateAccessKey want 409 LimitExceeded got status=%d body=%q", rec.Code, rec.Body.String())
	}
	rec = iamPost("Action=ListAccessKeys&Version=2010-05-08&UserName=key-holder")
	if rec.Code != http.StatusOK || strings.Count(rec.Body.String(), "<AccessKeyId>") != 2 {
		t.Fatalf("ListAccessKeys after quota want 2 keys got status=%d body=%q", rec.Code, rec.Body.String())
	}

	rec = iamPost("Action=DeleteAccessKey&Version=2010-05-08&UserName=key-holder&AccessKeyId=" + key1)
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteAccessKey status=%d body=%q", rec.Code, rec.Body.String())
	}
	key3, rec := createKey()
	if rec.Code != http.StatusOK || key3 == "" {
		t.Fatalf("CreateAccessKey after delete status=%d body=%q", rec.Code, rec.Body.String())
	}
	rec = iamPost("Action=ListAccessKeys&Version=2010-05-08&UserName=key-holder")
	if rec.Code != http.StatusOK || strings.Count(rec.Body.String(), "<AccessKeyId>") != 2 || !strings.Contains(rec.Body.String(), key3) {
		t.Fatalf("ListAccessKeys after refill want 2 keys including %s got status=%d body=%q", key3, rec.Code, rec.Body.String())
	}
}
