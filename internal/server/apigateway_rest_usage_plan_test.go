package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAPIGatewayRESTUsagePlanThrottleAndQuota(t *testing.T) {
	srv, _, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	apiID, resourceID := mustCreateRESTMockAPI(t, handler, "rest-usage-meter", "paid", now)
	mustAPIGatewayREST(t, handler, http.MethodPut,
		"/restapis/"+apiID+"/resources/"+resourceID+"/methods/GET",
		map[string]any{"authorizationType": "NONE", "apiKeyRequired": true}, now)
	mustAPIGatewayREST(t, handler, http.MethodPut,
		"/restapis/"+apiID+"/resources/"+resourceID+"/methods/GET/integration",
		map[string]any{"type": "MOCK", "requestTemplates": map[string]any{"application/json": `{"message":"keyed"}`}}, now)
	mustAPIGatewayREST(t, handler, http.MethodPost, "/restapis/"+apiID+"/deployments", map[string]any{
		"stageName": "dev",
	}, now)
	mustAPIGatewayREST(t, handler, http.MethodPost, "/restapis/"+apiID+"/deployments", map[string]any{
		"stageName": "prod",
	}, now)

	missing := invokeRESTWithAPIKey(handler, apiID, "dev", "")
	assertRestInvokeJSON(t, missing, http.StatusForbidden, `{"message":"Forbidden"}`)

	bad := invokeRESTWithAPIKey(handler, apiID, "dev", "not-a-real-key")
	assertRestInvokeJSON(t, bad, http.StatusForbidden, `{"message":"Forbidden"}`)

	openKeyID, openKeyValue := mustCreateRESTAPIKey(t, handler, "open-key", now)
	openPlan := mustCreateRESTUsagePlan(t, handler, map[string]any{
		"name":      "open",
		"apiStages": []map[string]any{{"apiId": apiID, "stage": "dev"}},
	}, now)
	mustBindRESTUsagePlanKey(t, handler, openPlan, openKeyID, now)
	for i := 0; i < 3; i++ {
		rec := invokeRESTWithAPIKey(handler, apiID, "dev", openKeyValue)
		if rec.Code != http.StatusOK {
			t.Fatalf("unlimited plan call %d status=%d body=%q", i, rec.Code, rec.Body.String())
		}
	}

	quotaKeyID, quotaKeyValue := mustCreateRESTAPIKey(t, handler, "quota-key", now)
	quotaPlan := mustCreateRESTUsagePlan(t, handler, map[string]any{
		"name":      "quota",
		"apiStages": []map[string]any{{"apiId": apiID, "stage": "dev"}},
		"quota":     map[string]any{"limit": 2, "period": "DAY"},
	}, now)
	gotPlan := mustAPIGatewayREST(t, handler, http.MethodGet, "/usageplans/"+quotaPlan, nil, now)
	if gotPlan.Code != http.StatusOK {
		t.Fatalf("GetUsagePlan status=%d body=%q", gotPlan.Code, gotPlan.Body.String())
	}
	var planBody map[string]any
	if err := json.Unmarshal(gotPlan.Body.Bytes(), &planBody); err != nil {
		t.Fatal(err)
	}
	quota, _ := planBody["quota"].(map[string]any)
	if quota["period"] != "DAY" || quota["limit"] != float64(2) {
		t.Fatalf("quota not stored: %#v", planBody["quota"])
	}
	patched := mustAPIGatewayREST(t, handler, http.MethodPatch, "/usageplans/"+quotaPlan, map[string]any{
		"patchOperations": []map[string]any{
			{"op": "replace", "path": "/quota/limit", "value": "1"},
		},
	}, now)
	if patched.Code != http.StatusOK {
		t.Fatalf("UpdateUsagePlan status=%d body=%q", patched.Code, patched.Body.String())
	}
	mustBindRESTUsagePlanKey(t, handler, quotaPlan, quotaKeyID, now)
	first := invokeRESTWithAPIKey(handler, apiID, "dev", quotaKeyValue)
	if first.Code != http.StatusOK {
		t.Fatalf("under quota status=%d body=%q", first.Code, first.Body.String())
	}
	second := invokeRESTWithAPIKey(handler, apiID, "dev", quotaKeyValue)
	assertRestInvokeJSON(t, second, http.StatusTooManyRequests, `{"message":"Limit Exceeded"}`)
	third := invokeRESTWithAPIKey(handler, apiID, "dev", quotaKeyValue)
	assertRestInvokeJSON(t, third, http.StatusTooManyRequests, `{"message":"Limit Exceeded"}`)

	burstKeyID, burstKeyValue := mustCreateRESTAPIKey(t, handler, "burst-key", now)
	burstPlan := mustCreateRESTUsagePlan(t, handler, map[string]any{
		"name":      "burst",
		"apiStages": []map[string]any{{"apiId": apiID, "stage": "dev"}},
		"throttle":  map[string]any{"rateLimit": 0.0001, "burstLimit": 1},
	}, now)
	mustBindRESTUsagePlanKey(t, handler, burstPlan, burstKeyID, now)
	burstOK := invokeRESTWithAPIKey(handler, apiID, "dev", burstKeyValue)
	if burstOK.Code != http.StatusOK {
		t.Fatalf("burst allow status=%d body=%q", burstOK.Code, burstOK.Body.String())
	}
	burstDeny := invokeRESTWithAPIKey(handler, apiID, "dev", burstKeyValue)
	assertRestInvokeJSON(t, burstDeny, http.StatusTooManyRequests, `{"message":"Limit Exceeded"}`)

	otherKeyID, otherKeyValue := mustCreateRESTAPIKey(t, handler, "prod-key", now)
	otherPlan := mustCreateRESTUsagePlan(t, handler, map[string]any{
		"name":      "prod-plan",
		"apiStages": []map[string]any{{"apiId": apiID, "stage": "prod"}},
	}, now)
	mustBindRESTUsagePlanKey(t, handler, otherPlan, otherKeyID, now)
	for i := 0; i < 3; i++ {
		rec := invokeRESTWithAPIKey(handler, apiID, "prod", otherKeyValue)
		if rec.Code != http.StatusOK {
			t.Fatalf("other stage call %d status=%d body=%q", i, rec.Code, rec.Body.String())
		}
	}
	freshKeyID, freshKeyValue := mustCreateRESTAPIKey(t, handler, "fresh-dev", now)
	freshPlan := mustCreateRESTUsagePlan(t, handler, map[string]any{
		"name":      "fresh-quota",
		"apiStages": []map[string]any{{"apiId": apiID, "stage": "dev"}},
		"quota":     map[string]any{"limit": 1, "period": "DAY"},
	}, now)
	mustBindRESTUsagePlanKey(t, handler, freshPlan, freshKeyID, now)
	fresh := invokeRESTWithAPIKey(handler, apiID, "dev", freshKeyValue)
	if fresh.Code != http.StatusOK {
		t.Fatalf("other stage consumed this quota status=%d body=%q", fresh.Code, fresh.Body.String())
	}
}

func invokeRESTWithAPIKey(handler http.Handler, apiID, stage, apiKey string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4566/restapis/"+apiID+"/"+stage+"/_user_request_/paid", nil)
	if apiKey != "" {
		req.Header.Set("x-api-key", apiKey)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func assertRestInvokeJSON(t *testing.T, rec *httptest.ResponseRecorder, status int, body string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status=%d want %d body=%q", rec.Code, status, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("content-type=%q", got)
	}
	if rec.Body.String() != body {
		t.Fatalf("body=%q want %q", rec.Body.String(), body)
	}
}

func mustCreateRESTAPIKey(t *testing.T, handler http.Handler, name string, now time.Time) (id, value string) {
	t.Helper()
	rec := mustAPIGatewayREST(t, handler, http.MethodPost, "/apikeys", map[string]any{
		"name": name, "enabled": true,
	}, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateApiKey status=%d body=%q", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	id, _ = resp["id"].(string)
	value, _ = resp["value"].(string)
	if id == "" || value == "" {
		t.Fatalf("api key fields: %#v", resp)
	}
	return id, value
}

func mustCreateRESTUsagePlan(t *testing.T, handler http.Handler, payload map[string]any, now time.Time) string {
	t.Helper()
	rec := mustAPIGatewayREST(t, handler, http.MethodPost, "/usageplans", payload, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateUsagePlan status=%d body=%q", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	id, _ := resp["id"].(string)
	if id == "" {
		t.Fatalf("usage plan id missing: %#v", resp)
	}
	return id
}

func mustBindRESTUsagePlanKey(t *testing.T, handler http.Handler, planID, keyID string, now time.Time) {
	t.Helper()
	rec := mustAPIGatewayREST(t, handler, http.MethodPost, "/usageplans/"+planID+"/keys", map[string]any{
		"keyId": keyID, "keyType": "API_KEY",
	}, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateUsagePlanKey status=%d body=%q", rec.Code, rec.Body.String())
	}
}
