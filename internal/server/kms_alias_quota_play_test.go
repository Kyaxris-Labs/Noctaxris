package server_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAccessKeyQuotaAndAliasKeyPolicy(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	account := testAccountID

	suite, err := st.SeedStandaloneAccount("quota-suite", testSecret)
	if err != nil {
		t.Fatal(err)
	}
	if suite.AccountID == account || suite.SecretAccessKey == "" || suite.SecretAccessKey == testSecret {
		t.Fatalf("suite account=%s", suite.AccountID)
	}

	users := []string{"key-admin", "worker-full", "worker-alias", "worker-open", "queue-reader"}
	for _, name := range users {
		if _, _, err := st.CreateUser(account, name); err != nil {
			t.Fatal(err)
		}
	}
	adminKey, adminSecret, err := st.CreateUserAccessKey(account, "key-admin")
	if err != nil {
		t.Fatal(err)
	}
	aliasKey, aliasSecret, err := st.CreateUserAccessKey(account, "worker-alias")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, _, err := st.CreateUserAccessKey(account, "worker-full"); err != nil {
			t.Fatal(err)
		}
	}

	adminDoc := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":["iam:ListUsers","iam:GetUserPolicy","iam:ListUserPolicies"],"Resource":"*"},` +
		`{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"arn:aws:iam::` + account + `:user/worker-*"},` +
		`{"Effect":"Deny","Action":"kms:Decrypt","Resource":"*"}]}`
	aliasDoc := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":["kms:ListAliases","kms:GetKeyPolicy","kms:DescribeKey"],"Resource":"*"},` +
		`{"Effect":"Allow","Action":"kms:PutKeyPolicy","Resource":"*","Condition":{"ForAnyValue:StringLike":{"kms:ResourceAliases":"alias/app-*"}}},` +
		`{"Effect":"Deny","Action":"kms:Decrypt","Resource":"*"},` +
		`{"Effect":"Allow","Action":["iam:GetUserPolicy","iam:ListUserPolicies"],"Resource":"arn:aws:iam::` + account + `:user/worker-alias"}]}`
	denyDoc := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"kms:Decrypt","Resource":"*"}]}`
	readerDoc := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":"sqs:ReceiveMessage","Resource":"arn:aws:sqs:` + testRegion + `:` + account + `:label-noise"},` +
		`{"Effect":"Deny","Action":"kms:Decrypt","Resource":"*"}]}`
	for _, row := range []struct{ user, name, doc string }{
		{"key-admin", "admin", adminDoc},
		{"worker-alias", "alias", aliasDoc},
		{"worker-full", "deny", denyDoc},
		{"worker-open", "deny", denyDoc},
		{"queue-reader", "reader", readerDoc},
	} {
		arn := "arn:aws:iam::" + account + ":user/" + row.user
		if err := st.PutInlinePolicy(arn, row.name, row.doc); err != nil {
			t.Fatal(err)
		}
	}

	iamPost := func(key, secret, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", []byte(body))
		signHeader(t, req, []byte(body), key, secret, testRegion, "iam", now)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	full := iamPost(adminKey, adminSecret, "Action=CreateAccessKey&Version=2010-05-08&UserName=worker-full")
	if full.Code != http.StatusConflict || !strings.Contains(full.Body.String(), "LimitExceeded") {
		t.Fatalf("quota status=%d body=%q", full.Code, full.Body.String())
	}
	reader := iamPost(adminKey, adminSecret, "Action=CreateAccessKey&Version=2010-05-08&UserName=queue-reader")
	if reader.Code != http.StatusForbidden {
		t.Fatalf("reader mint status=%d body=%q", reader.Code, reader.Body.String())
	}
	aliasMint := iamPost(adminKey, adminSecret, "Action=CreateAccessKey&Version=2010-05-08&UserName=worker-alias")
	if aliasMint.Code != http.StatusOK || !strings.Contains(aliasMint.Body.String(), "<AccessKeyId>") {
		t.Fatalf("alias mint status=%d body=%q", aliasMint.Code, aliasMint.Body.String())
	}
	openMint := iamPost(adminKey, adminSecret, "Action=CreateAccessKey&Version=2010-05-08&UserName=worker-open")
	if openMint.Code != http.StatusOK {
		t.Fatalf("open mint status=%d body=%q", openMint.Code, openMint.Body.String())
	}

	self := iamPost(aliasKey, aliasSecret, "Action=GetUserPolicy&Version=2010-05-08&UserName=worker-alias&PolicyName=alias")
	if self.Code != http.StatusOK || !strings.Contains(self.Body.String(), "PutKeyPolicy") || !strings.Contains(self.Body.String(), "alias/app-") {
		t.Fatalf("self policy status=%d body=%q", self.Code, self.Body.String())
	}

	openKey := createAliasedKey(t, handler, "alias/app-open", now)
	waitKey := createAliasedKey(t, handler, "alias/app-wait", now)
	otherKey := createAliasedKey(t, handler, "alias/other-box", now)
	openBlob := encryptPlaintext(t, handler, openKey, `{"record":"open"}`, now)
	waitBlob := encryptPlaintext(t, handler, waitKey, `{"record":"held"}`, now)

	aliases := mustKMSJSONWithCreds(t, handler, "ListAliases", map[string]any{}, aliasKey, aliasSecret, now)
	if aliases.Code != http.StatusOK || !strings.Contains(aliases.Body.String(), "alias/app-open") || !strings.Contains(aliases.Body.String(), "alias/other-box") {
		t.Fatalf("ListAliases status=%d body=%q", aliases.Code, aliases.Body.String())
	}

	denied := mustKMSJSONWithCreds(t, handler, "Decrypt", map[string]any{
		"KeyId":          "alias/app-open",
		"CiphertextBlob": openBlob,
	}, aliasKey, aliasSecret, now)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "AccessDeniedException") {
		t.Fatalf("alias decrypt status=%d body=%q", denied.Code, denied.Body.String())
	}

	otherPut := putSuiteDecrypt(t, handler, otherKey, aliasKey, aliasSecret, suite.AccountID, now)
	if otherPut.Code != http.StatusForbidden {
		t.Fatalf("unmatched alias PutKeyPolicy status=%d body=%q", otherPut.Code, otherPut.Body.String())
	}
	for _, keyID := range []string{openKey, waitKey} {
		okPut := putSuiteDecrypt(t, handler, keyID, aliasKey, aliasSecret, suite.AccountID, now)
		if okPut.Code != http.StatusOK {
			t.Fatalf("PutKeyPolicy %s status=%d body=%q", keyID, okPut.Code, okPut.Body.String())
		}
	}

	stillDenied := mustKMSJSONWithCreds(t, handler, "Decrypt", map[string]any{
		"CiphertextBlob": openBlob,
	}, aliasKey, aliasSecret, now)
	if stillDenied.Code != http.StatusForbidden || !strings.Contains(stillDenied.Body.String(), "AccessDeniedException") {
		t.Fatalf("alias decrypt after grant status=%d body=%q", stillDenied.Code, stillDenied.Body.String())
	}
	adminDenied := mustKMSJSONWithCreds(t, handler, "Decrypt", map[string]any{
		"CiphertextBlob": openBlob,
	}, adminKey, adminSecret, now)
	if adminDenied.Code != http.StatusForbidden || !strings.Contains(adminDenied.Body.String(), "AccessDeniedException") {
		t.Fatalf("admin decrypt status=%d body=%q", adminDenied.Code, adminDenied.Body.String())
	}

	opened := decryptPlain(t, handler, suite.AccessKeyID, suite.SecretAccessKey, map[string]any{"CiphertextBlob": openBlob}, now)
	if opened.plain != `{"record":"open"}` || !strings.Contains(opened.keyID, openKey) {
		t.Fatalf("open record plain=%q key=%q", opened.plain, opened.keyID)
	}
	waiting := decryptPlain(t, handler, suite.AccessKeyID, suite.SecretAccessKey, map[string]any{"CiphertextBlob": waitBlob}, now)
	if waiting.plain != `{"record":"held"}` || !strings.Contains(waiting.keyID, waitKey) {
		t.Fatalf("held record plain=%q key=%q", waiting.plain, waiting.keyID)
	}
	wrong := mustKMSJSONWithCreds(t, handler, "Decrypt", map[string]any{
		"KeyId":          waitKey,
		"CiphertextBlob": openBlob,
	}, suite.AccessKeyID, suite.SecretAccessKey, now)
	if wrong.Code != http.StatusBadRequest || !strings.Contains(wrong.Body.String(), "IncorrectKeyException") {
		t.Fatalf("wrong key status=%d body=%q", wrong.Code, wrong.Body.String())
	}
}

func createAliasedKey(t *testing.T, handler http.Handler, alias string, now time.Time) string {
	t.Helper()
	rec := mustKMSJSON(t, handler, "CreateKey", map[string]any{}, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateKey status=%d body=%q", rec.Code, rec.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	meta, _ := created["KeyMetadata"].(map[string]any)
	keyID, _ := meta["KeyId"].(string)
	if keyID == "" {
		t.Fatalf("missing KeyId in %s", rec.Body.String())
	}
	aliasRec := mustKMSJSON(t, handler, "CreateAlias", map[string]any{
		"AliasName":   alias,
		"TargetKeyId": keyID,
	}, now)
	if aliasRec.Code != http.StatusOK {
		t.Fatalf("CreateAlias %s status=%d body=%q", alias, aliasRec.Code, aliasRec.Body.String())
	}
	return keyID
}

func encryptPlaintext(t *testing.T, handler http.Handler, keyID, plain string, now time.Time) string {
	t.Helper()
	rec := mustKMSJSON(t, handler, "Encrypt", map[string]any{
		"KeyId":     keyID,
		"Plaintext": base64.StdEncoding.EncodeToString([]byte(plain)),
	}, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("Encrypt status=%d body=%q", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	blob, _ := out["CiphertextBlob"].(string)
	if blob == "" {
		t.Fatalf("missing CiphertextBlob in %s", rec.Body.String())
	}
	return blob
}

func putSuiteDecrypt(t *testing.T, handler http.Handler, keyID, key, secret, suiteAccount string, now time.Time) *httptest.ResponseRecorder {
	t.Helper()
	got := mustKMSJSONWithCreds(t, handler, "GetKeyPolicy", map[string]any{
		"KeyId":      keyID,
		"PolicyName": "default",
	}, key, secret, now)
	if got.Code != http.StatusOK {
		t.Fatalf("GetKeyPolicy status=%d body=%q", got.Code, got.Body.String())
	}
	var wrap struct {
		Policy string `json:"Policy"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &wrap); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(wrap.Policy), &doc); err != nil {
		t.Fatal(err)
	}
	stmts, _ := doc["Statement"].([]any)
	stmts = append(stmts, map[string]any{
		"Sid":       "SuiteDecrypt",
		"Effect":    "Allow",
		"Principal": map[string]any{"AWS": "arn:aws:iam::" + suiteAccount + ":root"},
		"Action":    "kms:Decrypt",
		"Resource":  "*",
	})
	doc["Statement"] = stmts
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return mustKMSJSONWithCreds(t, handler, "PutKeyPolicy", map[string]any{
		"KeyId":      keyID,
		"PolicyName": "default",
		"Policy":     string(raw),
	}, key, secret, now)
}

type decryptedTicket struct {
	plain string
	keyID string
}

func decryptPlain(t *testing.T, handler http.Handler, key, secret string, payload map[string]any, now time.Time) decryptedTicket {
	t.Helper()
	rec := mustKMSJSONWithCreds(t, handler, "Decrypt", payload, key, secret, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("Decrypt status=%d body=%q", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	b64, _ := out["Plaintext"].(string)
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	keyID, _ := out["KeyId"].(string)
	return decryptedTicket{plain: string(raw), keyID: keyID}
}
