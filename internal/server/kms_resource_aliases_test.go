package server_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestKMSResourceAliasesCondition(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	_, readerARN, err := st.CreateUser(testAccountID, "alias-reader")
	if err != nil {
		t.Fatal(err)
	}
	readerKey, readerSecret, err := st.CreateUserAccessKey(testAccountID, "alias-reader")
	if err != nil {
		t.Fatal(err)
	}
	readerPolicy := `{
		"Version":"2012-10-17",
		"Statement":[{
			"Effect":"Allow",
			"Action":"kms:DescribeKey",
			"Resource":"*",
			"Condition":{"ForAnyValue:StringLike":{"kms:ResourceAliases":"alias/floor-*"}}
		}]
	}`
	if err := st.PutInlinePolicy(readerARN, "alias-cond", readerPolicy); err != nil {
		t.Fatal(err)
	}

	_, plainARN, err := st.CreateUser(testAccountID, "plain-reader")
	if err != nil {
		t.Fatal(err)
	}
	plainKey, plainSecret, err := st.CreateUserAccessKey(testAccountID, "plain-reader")
	if err != nil {
		t.Fatal(err)
	}
	plainPolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kms:DescribeKey","Resource":"*"}]}`
	if err := st.PutInlinePolicy(plainARN, "plain", plainPolicy); err != nil {
		t.Fatal(err)
	}

	createKey := func() string {
		t.Helper()
		rec := mustKMSJSON(t, handler, "CreateKey", map[string]any{}, now)
		if rec.Code != http.StatusOK {
			t.Fatalf("CreateKey status=%d body=%q", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		meta, _ := out["KeyMetadata"].(map[string]any)
		keyID, _ := meta["KeyId"].(string)
		if keyID == "" {
			t.Fatalf("missing KeyId in %s", rec.Body.String())
		}
		return keyID
	}
	alias := func(name, keyID string) {
		t.Helper()
		rec := mustKMSJSON(t, handler, "CreateAlias", map[string]any{
			"AliasName":   name,
			"TargetKeyId": keyID,
		}, now)
		if rec.Code != http.StatusOK {
			t.Fatalf("CreateAlias %s status=%d body=%q", name, rec.Code, rec.Body.String())
		}
	}
	describe := func(akid, secret, keyID string) int {
		t.Helper()
		rec := mustKMSJSONWithCreds(t, handler, "DescribeKey", map[string]any{"KeyId": keyID}, akid, secret, now)
		return rec.Code
	}

	floorKey := createKey()
	alias("alias/aaa-kept", floorKey)
	alias("alias/floor-scanner", floorKey)
	otherKey := createKey()
	alias("alias/other", otherKey)
	bareKey := createKey()

	if code := describe(readerKey, readerSecret, floorKey); code != http.StatusOK {
		t.Fatalf("DescribeKey with alias/floor-scanner want 200 got %d", code)
	}
	if code := describe(readerKey, readerSecret, otherKey); code != http.StatusForbidden {
		t.Fatalf("DescribeKey with only alias/other want 403 got %d", code)
	}
	if code := describe(readerKey, readerSecret, bareKey); code != http.StatusForbidden {
		t.Fatalf("DescribeKey with no alias want 403 got %d", code)
	}
	if code := describe(plainKey, plainSecret, bareKey); code != http.StatusOK {
		t.Fatalf("DescribeKey without the condition key want 200 got %d", code)
	}
}
