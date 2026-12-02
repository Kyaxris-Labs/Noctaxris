package server_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/jwtutil"
	"github.com/Kyaxris-Labs/Noctaxris/internal/oidcissuer"
)

const oidcTestIssuer = "https://ci.example/"

func TestOIDCIssuerDisabledIsNotFoundAndRejectsForeignToken(t *testing.T) {
	srv, st, auditDir := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.OIDCIssuerEnable = false
		cfg.OIDCIssuerURL = oidcTestIssuer
	})
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	for _, path := range []string{
		"/.well-known/openid-configuration",
		"/.well-known/jwks.json",
		"/token",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4566"+path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status=%d want 404 body=%q", path, rec.Code, rec.Body.String())
		}
	}
	mintBody := []byte(`{"sub":"pipeline-bot","aud":"sts.amazonaws.com"}`)
	signed := postOIDCMint(t, handler, testAccessKey, testSecret, mintBody, now)
	if signed.Code != http.StatusNotFound {
		t.Fatalf("signed mint status=%d want 404 body=%q", signed.Code, signed.Body.String())
	}
	if strings.Contains(signed.Body.String(), "AccessDenied") || strings.Contains(signed.Body.String(), "id_token") {
		t.Fatalf("disabled mint must stay unregistered body=%q", signed.Body.String())
	}
	keyPath := filepath.Join(filepath.Dir(auditDir), oidcissuer.FileName)
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("disabled issuer created a key: %v", err)
	}

	provARN, err := st.PutOIDCProvider(testAccountID, oidcTestIssuer, "sts.amazonaws.com")
	if err != nil {
		t.Fatal(err)
	}
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + provARN + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"ci.example:sub":"pipeline-*"}}}]}`
	roleARN, err := st.CreateRole(testAccountID, "oidc-off-role", trust)
	if err != nil {
		t.Fatal(err)
	}
	forged := signForeignOIDC(t, oidcTestIssuer, "pipeline-bot", "sts.amazonaws.com")
	rec := postWebIdentity(t, handler, roleARN, forged)
	if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "<AccessKeyId>") {
		t.Fatalf("foreign token accepted while issuer is off: %s", rec.Body.String())
	}

	privARN, err := st.PutOIDCProvider(testAccountID, "http://10.9.8.7/idp", "sts.amazonaws.com")
	if err != nil {
		t.Fatal(err)
	}
	privTrust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + privARN + `"},"Action":"sts:AssumeRoleWithWebIdentity"}]}`
	privRole, err := st.CreateRole(testAccountID, "oidc-private-role", privTrust)
	if err != nil {
		t.Fatal(err)
	}
	privTok := signForeignOIDC(t, "http://10.9.8.7/idp", "pipeline-bot", "sts.amazonaws.com")
	privRec := postWebIdentity(t, handler, privRole, privTok)
	if privRec.Code == http.StatusOK || strings.Contains(privRec.Body.String(), "<AccessKeyId>") {
		t.Fatalf("private-host token accepted with empty JWKS allowlist: %s", privRec.Body.String())
	}
}

func TestOIDCIssuerEnabledMintAndWebIdentity(t *testing.T) {
	srv, st, auditDir := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.OIDCIssuerEnable = true
		cfg.OIDCIssuerURL = oidcTestIssuer
	})
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	discReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4566/.well-known/openid-configuration", nil)
	discRec := httptest.NewRecorder()
	handler.ServeHTTP(discRec, discReq)
	if discRec.Code != http.StatusOK {
		t.Fatalf("discovery status=%d body=%q", discRec.Code, discRec.Body.String())
	}
	var disc map[string]any
	if err := json.Unmarshal(discRec.Body.Bytes(), &disc); err != nil {
		t.Fatal(err)
	}
	if disc["issuer"] != oidcTestIssuer {
		t.Fatalf("issuer=%v", disc["issuer"])
	}
	if disc["jwks_uri"] != "https://ci.example/.well-known/jwks.json" || disc["token_endpoint"] != "https://ci.example/token" {
		t.Fatalf("discovery=%v", disc)
	}
	if strings.Contains(discRec.Body.String(), "PRIVATE KEY") {
		t.Fatal("discovery leaked a private key")
	}

	jwksReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4566/.well-known/jwks.json", nil)
	jwksRec := httptest.NewRecorder()
	handler.ServeHTTP(jwksRec, jwksReq)
	if jwksRec.Code != http.StatusOK {
		t.Fatalf("jwks status=%d body=%q", jwksRec.Code, jwksRec.Body.String())
	}
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(jwksRec.Body.Bytes(), &jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0]["kty"] != "RSA" {
		t.Fatalf("jwks=%s", jwksRec.Body.String())
	}
	if _, hasD := jwks.Keys[0]["d"]; hasD {
		t.Fatal("jwks included a private exponent")
	}

	keyPath := filepath.Join(filepath.Dir(auditDir), oidcissuer.FileName)
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Logf("windows oidc issuer key mode=%04o", info.Mode().Perm())
	} else if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode=%04o want 0600", info.Mode().Perm())
	}

	if _, _, err := st.CreateUser(testAccountID, "oidc-minter"); err != nil {
		t.Fatal(err)
	}
	userKey, userSecret, err := st.CreateUserAccessKey(testAccountID, "oidc-minter")
	if err != nil {
		t.Fatal(err)
	}
	deniedUser := postOIDCMint(t, handler, userKey, userSecret, []byte(`{"sub":"pipeline-bot","aud":"sts.amazonaws.com"}`), now)
	if deniedUser.Code != http.StatusForbidden || !strings.Contains(deniedUser.Body.String(), "AccessDenied") {
		t.Fatalf("user mint status=%d body=%q", deniedUser.Code, deniedUser.Body.String())
	}

	_, memberID, err := st.CreateMemberAccount(testAccountID, "oidc-member@example.com", "OIDCMember")
	if err != nil {
		t.Fatal(err)
	}
	const memberKey = "AKIAOIDCMEMBER001"
	const memberSecret = "secret-member-oidc-1"
	if err := st.EnsureRoot(memberID, memberKey, memberSecret); err != nil {
		t.Fatal(err)
	}
	deniedMember := postOIDCMint(t, handler, memberKey, memberSecret, []byte(`{"sub":"pipeline-bot","aud":"sts.amazonaws.com"}`), now)
	if deniedMember.Code != http.StatusForbidden || !strings.Contains(deniedMember.Body.String(), "AccessDenied") {
		t.Fatalf("member root mint status=%d body=%q", deniedMember.Code, deniedMember.Body.String())
	}

	unsigned := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4566/token", strings.NewReader(`{"sub":"pipeline-bot","aud":"sts.amazonaws.com"}`))
	unsigned.Header.Set("Content-Type", "application/json")
	unsignedRec := httptest.NewRecorder()
	handler.ServeHTTP(unsignedRec, unsigned)
	if unsignedRec.Code != http.StatusForbidden || !strings.Contains(unsignedRec.Body.String(), "MissingAuthenticationToken") {
		t.Fatalf("unsigned mint status=%d body=%q", unsignedRec.Code, unsignedRec.Body.String())
	}

	bad := postOIDCMint(t, handler, testAccessKey, testSecret, []byte(`{"sub":"bad sub","aud":"sts.amazonaws.com"}`), now)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("bad sub status=%d body=%q", bad.Code, bad.Body.String())
	}

	mint := postOIDCMint(t, handler, testAccessKey, testSecret, []byte(`{"sub":"pipeline-bot","aud":"sts.amazonaws.com","iss":"https://evil.example"}`), now)
	if mint.Code != http.StatusOK {
		t.Fatalf("mint status=%d body=%q", mint.Code, mint.Body.String())
	}
	if strings.Contains(mint.Body.String(), "PRIVATE KEY") {
		t.Fatal("mint response leaked a private key")
	}
	var minted struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(mint.Body.Bytes(), &minted); err != nil {
		t.Fatal(err)
	}
	if minted.IDToken == "" || minted.AccessToken == "" || minted.IDToken == minted.AccessToken || minted.ExpiresIn != 3600 {
		t.Fatalf("minted=%+v", minted)
	}
	claims, err := jwtutil.PeekUnverifiedClaims(minted.IDToken)
	if err != nil {
		t.Fatal(err)
	}
	if jwtutil.ClaimString(claims, "iss") != oidcTestIssuer || jwtutil.ClaimString(claims, "sub") != "pipeline-bot" {
		t.Fatalf("claims=%v", claims)
	}
	exp, ok := claims["exp"].(float64)
	if !ok || exp < float64(time.Now().UTC().Unix()+3500) || exp > float64(time.Now().UTC().Unix()+3700) {
		t.Fatalf("exp=%v", claims["exp"])
	}

	provARN, err := st.PutOIDCProvider(testAccountID, oidcTestIssuer, "sts.amazonaws.com")
	if err != nil {
		t.Fatal(err)
	}
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + provARN + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"ci.example:sub":"pipeline-*"}}}]}`
	roleARN, err := st.CreateRole(testAccountID, "oidc-on-role", trust)
	if err != nil {
		t.Fatal(err)
	}
	okRec := postWebIdentity(t, handler, roleARN, minted.IDToken)
	if okRec.Code != http.StatusOK || !strings.Contains(okRec.Body.String(), "<AccessKeyId>") {
		t.Fatalf("assume status=%d body=%q", okRec.Code, okRec.Body.String())
	}

	wrongAud := postOIDCMint(t, handler, testAccessKey, testSecret, []byte(`{"sub":"pipeline-bot","aud":"other-aud"}`), now)
	if wrongAud.Code != http.StatusOK {
		t.Fatalf("wrong aud mint status=%d body=%q", wrongAud.Code, wrongAud.Body.String())
	}
	var wrong struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(wrongAud.Body.Bytes(), &wrong); err != nil {
		t.Fatal(err)
	}
	deniedAud := postWebIdentity(t, handler, roleARN, wrong.IDToken)
	if deniedAud.Code == http.StatusOK {
		t.Fatalf("wrong aud accepted: %s", deniedAud.Body.String())
	}

	wrongSub := postOIDCMint(t, handler, testAccessKey, testSecret, []byte(`{"sub":"other-bot","aud":"sts.amazonaws.com"}`), now)
	if wrongSub.Code != http.StatusOK {
		t.Fatalf("wrong sub mint status=%d body=%q", wrongSub.Code, wrongSub.Body.String())
	}
	var other struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(wrongSub.Body.Bytes(), &other); err != nil {
		t.Fatal(err)
	}
	deniedSub := postWebIdentity(t, handler, roleARN, other.IDToken)
	if deniedSub.Code == http.StatusOK {
		t.Fatalf("sub outside StringLike accepted: %s", deniedSub.Body.String())
	}

	tampered := tamperJWT(minted.IDToken)
	deniedSig := postWebIdentity(t, handler, roleARN, tampered)
	if deniedSig.Code == http.StatusOK {
		t.Fatalf("tampered token accepted: %s", deniedSig.Body.String())
	}

	getToken := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4566/token", nil)
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getToken)
	if getRec.Code != http.StatusNotFound {
		t.Fatalf("GET /token status=%d want 404 body=%q", getRec.Code, getRec.Body.String())
	}
}

func TestOIDCCIMintIssuesConfiguredSubjectOnly(t *testing.T) {
	const (
		ciSub = "repo:pipeline/www:ref:refs/heads/main"
		ciAud = "sts.amazonaws.com"
	)
	srv, st, _ := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.OIDCIssuerEnable = true
		cfg.OIDCIssuerURL = oidcTestIssuer
		cfg.OIDCCIMint = true
		cfg.OIDCCISub = ciSub
		cfg.OIDCCIAud = ciAud
	})
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	emptyReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4566/token", nil)
	emptyRec := httptest.NewRecorder()
	handler.ServeHTTP(emptyRec, emptyReq)
	if emptyRec.Code != http.StatusOK {
		t.Fatalf("empty mint status=%d body=%q", emptyRec.Code, emptyRec.Body.String())
	}
	var minted struct {
		IDToken   string `json:"id_token"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.Unmarshal(emptyRec.Body.Bytes(), &minted); err != nil {
		t.Fatal(err)
	}
	claims, err := jwtutil.PeekUnverifiedClaims(minted.IDToken)
	if err != nil {
		t.Fatal(err)
	}
	if jwtutil.ClaimString(claims, "sub") != ciSub || jwtutil.ClaimString(claims, "aud") != ciAud || jwtutil.ClaimString(claims, "iss") != oidcTestIssuer || minted.ExpiresIn != 3600 {
		t.Fatalf("claims=%v expires=%d", claims, minted.ExpiresIn)
	}
	if strings.Contains(emptyRec.Body.String(), "PRIVATE KEY") {
		t.Fatal("mint response leaked a private key")
	}

	forged := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4566/token", strings.NewReader(`{"sub":"repo:pipeline/other:ref:refs/heads/main","aud":"sts.amazonaws.com"}`))
	forged.Header.Set("Content-Type", "application/json")
	forgedRec := httptest.NewRecorder()
	handler.ServeHTTP(forgedRec, forged)
	if forgedRec.Code != http.StatusBadRequest || !strings.Contains(forgedRec.Body.String(), "invalid_request") || strings.Contains(forgedRec.Body.String(), "id_token") {
		t.Fatalf("forged sub status=%d body=%q", forgedRec.Code, forgedRec.Body.String())
	}

	root := postOIDCMint(t, handler, testAccessKey, testSecret, []byte(`{"sub":"pipeline-bot","aud":"sts.amazonaws.com"}`), now)
	if root.Code != http.StatusOK {
		t.Fatalf("root mint status=%d body=%q", root.Code, root.Body.String())
	}
	var rootTok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(root.Body.Bytes(), &rootTok); err != nil {
		t.Fatal(err)
	}
	rootClaims, err := jwtutil.PeekUnverifiedClaims(rootTok.IDToken)
	if err != nil {
		t.Fatal(err)
	}
	if jwtutil.ClaimString(rootClaims, "sub") != "pipeline-bot" {
		t.Fatalf("root mint sub=%v", rootClaims["sub"])
	}

	provARN, err := st.PutOIDCProvider(testAccountID, oidcTestIssuer, ciAud)
	if err != nil {
		t.Fatal(err)
	}
	loose := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + provARN + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"ci.example:aud":"` + ciAud + `"},"StringLike":{"ci.example:sub":"repo:pipeline/*"}}}]}`
	looseARN, err := st.CreateRole(testAccountID, "ci-publish", loose)
	if err != nil {
		t.Fatal(err)
	}
	okRec := postWebIdentity(t, handler, looseARN, minted.IDToken)
	if okRec.Code != http.StatusOK || !strings.Contains(okRec.Body.String(), "<AccessKeyId>") {
		t.Fatalf("loose assume status=%d body=%q", okRec.Code, okRec.Body.String())
	}
	strict := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + provARN + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"ci.example:aud":"` + ciAud + `","ci.example:sub":"repo:pipeline/other:ref:refs/heads/main"}}}]}`
	strictARN, err := st.CreateRole(testAccountID, "ci-strict", strict)
	if err != nil {
		t.Fatal(err)
	}
	denied := postWebIdentity(t, handler, strictARN, minted.IDToken)
	if denied.Code == http.StatusOK {
		t.Fatalf("strict role accepted the configured subject: %s", denied.Body.String())
	}
}

func TestAssumeRolePrincipalArnStringLikeRoleChain(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	allowTrust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`
	allowIdent := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}]}`
	okARN, err := st.CreateRole(testAccountID, "chain-ok-worker", allowTrust)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutInlinePolicy(okARN, "assume", allowIdent); err != nil {
		t.Fatal(err)
	}
	noARN, err := st.CreateRole(testAccountID, "chain-no-worker", allowTrust)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutInlinePolicy(noARN, "assume", allowIdent); err != nil {
		t.Fatal(err)
	}
	targetTrust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringLike":{"aws:PrincipalArn":"arn:aws:iam::` + testAccountID + `:role/chain-ok-*"}}}]}`
	targetARN, err := st.CreateRole(testAccountID, "chain-target", targetTrust)
	if err != nil {
		t.Fatal(err)
	}

	rootDirect := assumeRoleCall(t, handler, targetARN, "root", testAccessKey, testSecret, "", now)
	if rootDirect.Code == http.StatusOK {
		t.Fatalf("root session matched chain-ok-* trust: %s", rootDirect.Body.String())
	}

	okSess := assumeRoleCall(t, handler, okARN, "ok", testAccessKey, testSecret, "", now)
	if okSess.Code != http.StatusOK {
		t.Fatalf("assume ok role status=%d body=%q", okSess.Code, okSess.Body.String())
	}
	noSess := assumeRoleCall(t, handler, noARN, "no", testAccessKey, testSecret, "", now)
	if noSess.Code != http.StatusOK {
		t.Fatalf("assume no role status=%d body=%q", noSess.Code, noSess.Body.String())
	}
	okChain := assumeRoleCall(t, handler, targetARN, "chained",
		xmlTag(t, okSess.Body.String(), "AccessKeyId"),
		xmlTag(t, okSess.Body.String(), "SecretAccessKey"),
		xmlTag(t, okSess.Body.String(), "SessionToken"),
		now)
	if okChain.Code != http.StatusOK || !strings.Contains(okChain.Body.String(), "<AccessKeyId>") {
		t.Fatalf("matching PrincipalArn status=%d body=%q", okChain.Code, okChain.Body.String())
	}
	noChain := assumeRoleCall(t, handler, targetARN, "chained",
		xmlTag(t, noSess.Body.String(), "AccessKeyId"),
		xmlTag(t, noSess.Body.String(), "SecretAccessKey"),
		xmlTag(t, noSess.Body.String(), "SessionToken"),
		now)
	if noChain.Code == http.StatusOK {
		t.Fatalf("non-matching PrincipalArn accepted: %s", noChain.Body.String())
	}
}

func postOIDCMint(t *testing.T, handler http.Handler, akid, secret string, body []byte, now time.Time) *httptest.ResponseRecorder {
	t.Helper()
	req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/token", body)
	req.Header.Set("Content-Type", "application/json")
	signHeader(t, req, body, akid, secret, testRegion, "iam", now)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func postWebIdentity(t *testing.T, handler http.Handler, roleARN, token string) *httptest.ResponseRecorder {
	t.Helper()
	body := []byte("Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn=" + url.QueryEscape(roleARN) +
		"&RoleSessionName=wid&WebIdentityToken=" + url.QueryEscape(token))
	req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", body)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func assumeRoleCall(t *testing.T, handler http.Handler, roleARN, session, akid, secret, token string, now time.Time) *httptest.ResponseRecorder {
	t.Helper()
	body := []byte("Action=AssumeRole&Version=2011-06-15&RoleArn=" + url.QueryEscape(roleARN) +
		"&RoleSessionName=" + url.QueryEscape(session) + "&DurationSeconds=900")
	req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", body)
	signHeader(t, req, body, akid, secret, testRegion, "sts", now)
	if token != "" {
		req.Header.Set("X-Amz-Security-Token", token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func signForeignOIDC(t *testing.T, iss, sub, aud string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"iss": iss,
		"sub": sub,
		"aud": aud,
		"exp": time.Now().UTC().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwtutil.SignRS256(payload, key, "foreign-kid")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func tamperJWT(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[2]) < 2 {
		return token + "x"
	}
	sig := []byte(parts[2])
	// Flip an early character. The final base64 character can be unused padding bits.
	if sig[0] == 'A' {
		sig[0] = 'B'
	} else {
		sig[0] = 'A'
	}
	parts[2] = string(sig)
	return strings.Join(parts, ".")
}
