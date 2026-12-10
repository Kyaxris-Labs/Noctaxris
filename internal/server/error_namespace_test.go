package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/config"
)

func TestAWSErrorNamespaceProductKeepsBranding(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4566/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned GET / status=%d body=%q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "http://noctaxris.amazonaws.com/doc/2026-07-18/") {
		t.Fatalf("product namespace missing: %q", rec.Body.String())
	}
}

func TestAWSErrorNamespaceStrippedIsNeutral(t *testing.T) {
	srv, _, _ := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.StripProduct = true
	})
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4566/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned GET / status=%d body=%q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "noctaxris") {
		t.Fatalf("stripped error body leaks the product name: %q", body)
	}
	if !strings.Contains(body, "https://aws.amazonaws.com/doc/2026-07-18/") {
		t.Fatalf("neutral namespace missing: %q", body)
	}
}

func TestAWSErrorNamespaceStrippedFollowsAPIGatewayPath(t *testing.T) {
	srv, _, _ := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.StripProduct = true
	})
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4566/restapis", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned POST /restapis status=%d body=%q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "noctaxris") {
		t.Fatalf("stripped apigateway error leaks the product name: %q", body)
	}
	if !strings.Contains(body, "https://apigateway.amazonaws.com/doc/2026-07-18/") {
		t.Fatalf("apigateway namespace missing: %q", body)
	}
}

func TestAWSErrorNamespaceStrippedFollowsLambdaPath(t *testing.T) {
	srv, _, _ := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.StripProduct = true
	})
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4566/2018-10-31/functions", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unsigned POST lambda functions status=%d body=%q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "noctaxris") {
		t.Fatalf("stripped lambda error leaks the product name: %q", body)
	}
	if !strings.Contains(body, "https://lambda.amazonaws.com/doc/2026-07-18/") {
		t.Fatalf("lambda namespace missing: %q", body)
	}
}

func TestAPIGatewayRESTTestInvokeMethod(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	create := mustAPIGatewayREST(t, handler, http.MethodPost, "/restapis", map[string]any{
		"name": "lab-rest-testinvoke",
	}, now)
	if create.Code != http.StatusOK {
		t.Fatalf("CreateRestApi status=%d body=%q", create.Code, create.Body.String())
	}
	var apiResp map[string]any
	_ = json.Unmarshal(create.Body.Bytes(), &apiResp)
	apiID, _ := apiResp["id"].(string)
	rootID, _ := apiResp["rootResourceId"].(string)
	if apiID == "" || rootID == "" {
		t.Fatalf("missing api fields: %v", apiResp)
	}

	resRec := mustAPIGatewayREST(t, handler, http.MethodPost, "/restapis/"+apiID+"/resources/"+rootID, map[string]any{
		"pathPart": "sealed",
	}, now)
	if resRec.Code != http.StatusOK {
		t.Fatalf("CreateResource status=%d body=%q", resRec.Code, resRec.Body.String())
	}
	var resResp map[string]any
	_ = json.Unmarshal(resRec.Body.Bytes(), &resResp)
	resourceID, _ := resResp["id"].(string)

	methodRec := mustAPIGatewayREST(t, handler, http.MethodPut,
		"/restapis/"+apiID+"/resources/"+resourceID+"/methods/POST",
		map[string]any{"authorizationType": "NONE"}, now)
	if methodRec.Code != http.StatusCreated {
		t.Fatalf("PutMethod status=%d body=%q", methodRec.Code, methodRec.Body.String())
	}

	intRec := mustAPIGatewayREST(t, handler, http.MethodPut,
		"/restapis/"+apiID+"/resources/"+resourceID+"/methods/POST/integration",
		map[string]any{
			"type": "MOCK",
			"requestTemplates": map[string]any{
				"application/json": `{"sealed":true}`,
			},
		}, now)
	if intRec.Code != http.StatusCreated {
		t.Fatalf("PutIntegration status=%d body=%q", intRec.Code, intRec.Body.String())
	}

	invoke := mustAPIGatewayREST(t, handler, http.MethodPost,
		"/restapis/"+apiID+"/resources/"+resourceID+"/methods/POST", nil, now)
	if invoke.Code != http.StatusOK {
		t.Fatalf("TestInvokeMethod status=%d body=%q", invoke.Code, invoke.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(invoke.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode test-invoke response: %v", err)
	}
	if doc["body"] != `{"sealed":true}` {
		t.Fatalf("test-invoke body=%v", doc["body"])
	}
	if status, ok := doc["statusCode"].(float64); !ok || int(status) != http.StatusOK {
		t.Fatalf("test-invoke statusCode=%v", doc["statusCode"])
	}
	if _, ok := doc["log"].([]any); !ok {
		t.Fatalf("test-invoke log missing: %v", doc["log"])
	}

	// A method without an integration is a not-found, not a test failure.
	method2 := mustAPIGatewayREST(t, handler, http.MethodPut,
		"/restapis/"+apiID+"/resources/"+resourceID+"/methods/GET",
		map[string]any{"authorizationType": "NONE"}, now)
	if method2.Code != http.StatusCreated {
		t.Fatalf("PutMethod GET status=%d body=%q", method2.Code, method2.Body.String())
	}
	missing := mustAPIGatewayREST(t, handler, http.MethodPost,
		"/restapis/"+apiID+"/resources/"+resourceID+"/methods/GET", nil, now)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("test-invoke without integration status=%d body=%q", missing.Code, missing.Body.String())
	}

	// A non-mock integration cannot be tested without a deployment.
	proxyRec := mustAPIGatewayREST(t, handler, http.MethodPut,
		"/restapis/"+apiID+"/resources/"+resourceID+"/methods/GET/integration",
		map[string]any{
			"type":                  "AWS_PROXY",
			"integrationHttpMethod": "POST",
			"uri":                   "arn:aws:lambda:us-east-1:" + testAccountID + ":function:lab-fn",
		},
		now)
	if proxyRec.Code != http.StatusCreated {
		t.Fatalf("PutIntegration AWS_PROXY status=%d body=%q", proxyRec.Code, proxyRec.Body.String())
	}
	nonMock := mustAPIGatewayREST(t, handler, http.MethodPost,
		"/restapis/"+apiID+"/resources/"+resourceID+"/methods/GET", nil, now)
	if nonMock.Code != http.StatusBadRequest {
		t.Fatalf("non-mock test-invoke status=%d body=%q", nonMock.Code, nonMock.Body.String())
	}
}
