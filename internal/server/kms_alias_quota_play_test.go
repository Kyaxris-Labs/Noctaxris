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

	suite, err := st.SeedStandaloneAccount("route-suite", testSecret)
	if err != nil {
		t.Fatal(err)
	}
	if suite.AccountID == account || suite.SecretAccessKey == "" || suite.SecretAccessKey == testSecret {
		t.Fatalf("suite account=%s", suite.AccountID)
	}

	users := []string{"clerk", "scanner-dock", "scanner-floor", "scanner-yard", "bot-labels"}
	for _, name := range users {
		if _, _, err := st.CreateUser(account, name); err != nil {
			t.Fatal(err)
		}
	}
	clerkKey, clerkSecret, err := st.CreateUserAccessKey(account, "clerk")
	if err != nil {
		t.Fatal(err)
	}
	floorKey, floorSecret, err := st.CreateUserAccessKey(account, "scanner-floor")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, _, err := st.CreateUserAccessKey(account, "scanner-dock"); err != nil {
			t.Fatal(err)
		}
	}

	clerkDoc := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":["iam:ListUsers","iam:GetUserPolicy","iam:ListUserPolicies"],"Resource":"*"},` +
		`{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"arn:aws:iam::` + account + `:user/scanner-*"},` +
		`{"Effect":"Deny","Action":"kms:Decrypt","Resource":"*"}]}`
	floorDoc := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":["kms:ListAliases","kms:GetKeyPolicy","kms:DescribeKey"],"Resource":"*"},` +
		`{"Effect":"Allow","Action":"kms:PutKeyPolicy","Resource":"*","Condition":{"ForAnyValue:StringLike":{"kms:ResourceAliases":"alias/route-*"}}},` +
		`{"Effect":"Deny","Action":"kms:Decrypt","Resource":"*"},` +
		`{"Effect":"Allow","Action":["iam:GetUserPolicy","iam:ListUserPolicies"],"Resource":"arn:aws:iam::` + account + `:user/scanner-floor"}]}`
	denyDoc := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"kms:Decrypt","Resource":"*"}]}`
	botDoc := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":"sqs:ReceiveMessage","Resource":"arn:aws:sqs:` + testRegion + `:` + account + `:label-noise"},` +
		`{"Effect":"Deny","Action":"kms:Decrypt","Resource":"*"}]}`
	for _, row := range []struct{ user, name, doc string }{
		{"clerk", "clerk", clerkDoc},
		{"scanner-floor", "scanner", floorDoc},
		{"scanner-dock", "deny", denyDoc},
		{"scanner-yard", "deny", denyDoc},
		{"bot-labels", "labels", botDoc},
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

	dock := iamPost(clerkKey, clerkSecret, "Action=CreateAccessKey&Version=2010-05-08&UserName=scanner-dock")
	if dock.Code != http.StatusConflict || !strings.Contains(dock.Body.String(), "LimitExceeded") {
		t.Fatalf("dock quota status=%d body=%q", dock.Code, dock.Body.String())
	}
	bot := iamPost(clerkKey, clerkSecret, "Action=CreateAccessKey&Version=2010-05-08&UserName=bot-labels")
	if bot.Code != http.StatusForbidden {
		t.Fatalf("bot mint status=%d body=%q", bot.Code, bot.Body.String())
	}
	floorMint := iamPost(clerkKey, clerkSecret, "Action=CreateAccessKey&Version=2010-05-08&UserName=scanner-floor")
	if floorMint.Code != http.StatusOK || !strings.Contains(floorMint.Body.String(), "<AccessKeyId>") {
		t.Fatalf("floor mint status=%d body=%q", floorMint.Code, floorMint.Body.String())
	}
	yardMint := iamPost(clerkKey, clerkSecret, "Action=CreateAccessKey&Version=2010-05-08&UserName=scanner-yard")
	if yardMint.Code != http.StatusOK {
		t.Fatalf("yard mint status=%d body=%q", yardMint.Code, yardMint.Body.String())
	}

	self := iamPost(floorKey, floorSecret, "Action=GetUserPolicy&Version=2010-05-08&UserName=scanner-floor&PolicyName=scanner")
	if self.Code != http.StatusOK || !strings.Contains(self.Body.String(), "PutKeyPolicy") || !strings.Contains(self.Body.String(), "alias/route-") {
		t.Fatalf("self policy status=%d body=%q", self.Code, self.Body.String())
	}

	openKey := createAliasedKey(t, handler, "alias/route-floor", now)
	waitKey := createAliasedKey(t, handler, "alias/route-dock", now)
	otherKey := createAliasedKey(t, handler, "alias/other-box", now)
	openBlob := encryptTicket(t, handler, openKey, `{"case_number":"CM-18420-OPEN"}`, now)
	waitBlob := encryptTicket(t, handler, waitKey, `{"case_number":"CM-18420-WAIT"}`, now)

	aliases := mustKMSJSONWithCreds(t, handler, "ListAliases", map[string]any{}, floorKey, floorSecret, now)
	if aliases.Code != http.StatusOK || !strings.Contains(aliases.Body.String(), "alias/route-floor") || !strings.Contains(aliases.Body.String(), "alias/other-box") {
		t.Fatalf("ListAliases status=%d body=%q", aliases.Code, aliases.Body.String())
	}

	denied := mustKMSJSONWithCreds(t, handler, "Decrypt", map[string]any{
		"KeyId":          "alias/route-floor",
		"CiphertextBlob": openBlob,
	}, floorKey, floorSecret, now)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "AccessDeniedException") {
		t.Fatalf("floor decrypt status=%d body=%q", denied.Code, denied.Body.String())
	}

	otherPut := putSuiteDecrypt(t, handler, otherKey, floorKey, floorSecret, suite.AccountID, now)
	if otherPut.Code != http.StatusForbidden {
		t.Fatalf("unmatched alias PutKeyPolicy status=%d body=%q", otherPut.Code, otherPut.Body.String())
	}
	for _, keyID := range []string{openKey, waitKey} {
		okPut := putSuiteDecrypt(t, handler, keyID, floorKey, floorSecret, suite.AccountID, now)
		if okPut.Code != http.StatusOK {
			t.Fatalf("PutKeyPolicy %s status=%d body=%q", keyID, okPut.Code, okPut.Body.String())
		}
	}

	stillDenied := mustKMSJSONWithCreds(t, handler, "Decrypt", map[string]any{
		"CiphertextBlob": openBlob,
	}, floorKey, floorSecret, now)
	if stillDenied.Code != http.StatusForbidden || !strings.Contains(stillDenied.Body.String(), "AccessDeniedException") {
		t.Fatalf("floor decrypt after grant status=%d body=%q", stillDenied.Code, stillDenied.Body.String())
	}
	clerkDenied := mustKMSJSONWithCreds(t, handler, "Decrypt", map[string]any{
		"CiphertextBlob": openBlob,
	}, clerkKey, clerkSecret, now)
	if clerkDenied.Code != http.StatusForbidden || !strings.Contains(clerkDenied.Body.String(), "AccessDeniedException") {
		t.Fatalf("clerk decrypt status=%d body=%q", clerkDenied.Code, clerkDenied.Body.String())
	}

	opened := decryptPlain(t, handler, suite.AccessKeyID, suite.SecretAccessKey, map[string]any{"CiphertextBlob": openBlob}, now)
	if opened.plain != `{"case_number":"CM-18420-OPEN"}` || !strings.Contains(opened.keyID, openKey) {
		t.Fatalf("open ticket plain=%q key=%q", opened.plain, opened.keyID)
	}
	waiting := decryptPlain(t, handler, suite.AccessKeyID, suite.SecretAccessKey, map[string]any{"CiphertextBlob": waitBlob}, now)
	if waiting.plain != `{"case_number":"CM-18420-WAIT"}` || !strings.Contains(waiting.keyID, waitKey) {
		t.Fatalf("waiting ticket plain=%q key=%q", waiting.plain, waiting.keyID)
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

func encryptTicket(t *testing.T, handler http.Handler, keyID, plain string, now time.Time) string {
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
