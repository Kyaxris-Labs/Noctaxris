package server_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestQueryProtocolRejectsServiceScopeMismatch(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	// CreateUser remaps to iam:CreateUser; signing as s3 must fail closed.
	body := "Action=CreateUser&Version=2010-05-08&UserName=scope-mismatch-user"
	req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", []byte(body))
	signHeader(t, req, []byte(body), testAccessKey, testSecret, testRegion, "s3", now)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mismatched Query scope status=%d want 403 body=%q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Credential should be scoped to correct service") &&
		!strings.Contains(rec.Body.String(), "SignatureDoesNotMatch") {
		t.Fatalf("body=%q", rec.Body.String())
	}
}

func TestQueryProtocolRejectsNonIAMShortNameServiceMismatch(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	// CreateCacheCluster stays a short name; signing as s3 must not reach ElastiCache.
	body := "Action=CreateCacheCluster&Version=2015-02-02&CacheClusterId=scope-mismatch&Engine=redis"
	req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", []byte(body))
	signHeader(t, req, []byte(body), testAccessKey, testSecret, testRegion, "s3", now)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mismatched ElastiCache Query status=%d want 403 body=%q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Credential should be scoped to correct service") &&
		!strings.Contains(rec.Body.String(), "SignatureDoesNotMatch") {
		t.Fatalf("body=%q", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "CacheCluster") && strings.Contains(rec.Body.String(), "CreateCacheClusterResponse") {
		t.Fatalf("s3-scoped CreateCacheCluster must not run ElastiCache body=%q", rec.Body.String())
	}
}

func TestECRSignedDescribeImagesDoesNotReachEC2(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	body := []byte(`{}`)
	req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", body)
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.DescribeImages")
	signHeader(t, req, body, testAccessKey, testSecret, testRegion, "ecr", now)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("ecr DescribeImages status=%d body=%q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "DescribeImagesResponse") || strings.Contains(rec.Body.String(), "imageSet") {
		t.Fatalf("ecr DescribeImages answered by another service: %q", rec.Body.String())
	}

	query := "Action=DescribeImages&Version=2016-11-15"
	qreq := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", []byte(query))
	signHeader(t, qreq, []byte(query), testAccessKey, testSecret, testRegion, "ecr", now)
	qrec := httptest.NewRecorder()
	handler.ServeHTTP(qrec, qreq)
	if qrec.Code != http.StatusNotImplemented || strings.Contains(qrec.Body.String(), "DescribeImagesResponse") {
		t.Fatalf("ecr query DescribeImages status=%d body=%q", qrec.Code, qrec.Body.String())
	}
}

func TestUnmodelledServiceShortActionIsNotImplemented(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	body := "Action=ListBuckets&Version=2006-03-01"
	req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", []byte(body))
	signHeader(t, req, []byte(body), testAccessKey, testSecret, testRegion, "not-a-service", now)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented || !strings.Contains(rec.Body.String(), "NotImplemented") {
		t.Fatalf("unmodelled service status=%d body=%q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SignatureDoesNotMatch") {
		t.Fatalf("unmodelled service blamed the credential scope: %q", rec.Body.String())
	}
}

func TestQueryProtocolAllowsMatchingServiceScope(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	body := "Action=DescribeDBClusters&Version=2014-10-31"
	req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", []byte(body))
	signHeader(t, req, []byte(body), testAccessKey, testSecret, testRegion, "neptune", now)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), "Credential should be scoped") {
		t.Fatalf("matching neptune Query must not fail SigV4 scope body=%q", rec.Body.String())
	}
}
