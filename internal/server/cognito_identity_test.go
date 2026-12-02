package server_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/jwtutil"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

const cognitoIdentityTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRole"}]}`

func TestCognitoIdentityDefaultPoolRejectsUnauthenticated(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	before, err := st.AccessKeyCount()
	if err != nil {
		t.Fatal(err)
	}

	poolID := createCognitoIdentityPool(t, handler, now, map[string]any{
		"IdentityPoolName": "default-pool",
	})
	desc := mustJSONTarget(t, handler, "AWSCognitoIdentityService.DescribeIdentityPool", "cognito-identity", map[string]any{
		"IdentityPoolId": poolID,
	}, now)
	if desc.Code != http.StatusOK || !strings.Contains(desc.Body.String(), `"AllowUnauthenticatedIdentities":false`) {
		t.Fatalf("describe status=%d body=%s", desc.Code, desc.Body.String())
	}

	getID := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": poolID,
	})
	if getID.Code != http.StatusBadRequest || !strings.Contains(getID.Body.String(), "NotAuthorizedException") {
		t.Fatalf("GetId status=%d body=%s", getID.Code, getID.Body.String())
	}

	creds := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetCredentialsForIdentity", map[string]any{
		"IdentityId": poolID,
	})
	if creds.Code != http.StatusBadRequest || !strings.Contains(creds.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("GetCredentials status=%d body=%s", creds.Code, creds.Body.String())
	}
	if strings.Contains(creds.Body.String(), "AccessKeyId") || strings.Contains(creds.Body.String(), "SecretKey") {
		t.Fatalf("credentials leaked: %s", creds.Body.String())
	}
	after, err := st.AccessKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("access keys %d want %d", after, before)
	}

	del := mustJSONTarget(t, handler, "AWSCognitoIdentityService.DeleteIdentityPool", "cognito-identity", map[string]any{
		"IdentityPoolId": poolID,
	}, now)
	if del.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", del.Code, del.Body.String())
	}
	missing := mustJSONTarget(t, handler, "AWSCognitoIdentityService.DescribeIdentityPool", "cognito-identity", map[string]any{
		"IdentityPoolId": poolID,
	}, now)
	if missing.Code == http.StatusOK || !strings.Contains(missing.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("describe deleted status=%d body=%s", missing.Code, missing.Body.String())
	}
}

func TestCognitoIdentityUnauthRoleMintsCallerIdentity(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	roleARN := createCognitoIdentityRole(t, st, "idpool-unauth")
	poolID := createCognitoIdentityPool(t, handler, now, map[string]any{
		"IdentityPoolName":               "open-pool",
		"AllowUnauthenticatedIdentities": true,
		"Roles":                          map[string]any{"unauthenticated": roleARN},
	})

	first := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": poolID,
	})
	second := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": poolID,
	})
	id1 := cognitoIdentityIDFrom(t, first)
	id2 := cognitoIdentityIDFrom(t, second)
	if id1 == id2 {
		t.Fatalf("unauthenticated GetId reused %s", id1)
	}
	assertRandomIdentityID(t, id1)
	assertRandomIdentityID(t, id2)

	creds := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetCredentialsForIdentity", map[string]any{
		"IdentityId": id1,
	})
	accessKey, secret, token, gotID := cognitoIdentityCredsFrom(t, creds)
	if gotID != id1 {
		t.Fatalf("IdentityId %s want %s", gotID, id1)
	}
	if !strings.HasPrefix(accessKey, "ASIA") || secret == testSecret || token == "" {
		t.Fatalf("key=%s secret leaked or empty token", accessKey)
	}
	ak, err := st.LookupAccessKeyRecord(accessKey)
	if err != nil {
		t.Fatal(err)
	}
	if ak.RoleARN != roleARN || ak.SessionName != "CognitoIdentityCredentials" || ak.IsRoot {
		t.Fatalf("key record role=%s session=%s root=%v", ak.RoleARN, ak.SessionName, ak.IsRoot)
	}
	caller := accessKeyCacheGCI(t, handler, accessKey, secret, token, now)
	if caller.Code != http.StatusOK {
		t.Fatalf("GetCallerIdentity status=%d body=%s", caller.Code, caller.Body.String())
	}
	wantARN := "arn:aws:sts::" + testAccountID + ":assumed-role/idpool-unauth/CognitoIdentityCredentials"
	if !strings.Contains(caller.Body.String(), wantARN) {
		t.Fatalf("caller body=%s", caller.Body.String())
	}
	if strings.Contains(caller.Body.String(), ":root") || strings.Contains(caller.Body.String(), ":user/") {
		t.Fatalf("caller is not the identity pool role: %s", caller.Body.String())
	}
}

func TestCognitoIdentityUnauthFlagWithoutRoleMintsNothing(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	otherARN := createCognitoIdentityRole(t, st, "idpool-other")
	_ = createCognitoIdentityPool(t, handler, now, map[string]any{
		"IdentityPoolName":               "other-pool",
		"AllowUnauthenticatedIdentities": true,
		"Roles":                          map[string]any{"unauthenticated": otherARN},
	})
	poolID := createCognitoIdentityPool(t, handler, now, map[string]any{
		"IdentityPoolName":               "flag-only",
		"AllowUnauthenticatedIdentities": true,
	})
	before, err := st.AccessKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	getID := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": poolID,
	})
	identityID := cognitoIdentityIDFrom(t, getID)
	creds := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetCredentialsForIdentity", map[string]any{
		"IdentityId": identityID,
	})
	if creds.Code != http.StatusBadRequest || !strings.Contains(creds.Body.String(), "InvalidIdentityPoolConfigurationException") {
		t.Fatalf("status=%d body=%s", creds.Code, creds.Body.String())
	}
	if strings.Contains(creds.Body.String(), otherARN) || strings.Contains(creds.Body.String(), "AccessKeyId") {
		t.Fatalf("minted another pool role: %s", creds.Body.String())
	}
	after, err := st.AccessKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("access keys %d want %d", after, before)
	}
}

func TestCognitoIdentityForgedLoginDenied(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	issuer, clientID, _ := cognitoIdentityUserToken(t, handler, now, "forged-pool", "ada")
	roleARN := createCognitoIdentityRole(t, st, "idpool-auth-forged")
	poolID := createCognitoIdentityPool(t, handler, now, map[string]any{
		"IdentityPoolName": "forged-id",
		"CognitoIdentityProviders": []any{map[string]any{
			"ProviderName": issuer,
			"ClientId":     clientID,
		}},
		"Roles": map[string]any{"authenticated": roleARN},
	})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	claims, _ := json.Marshal(map[string]any{
		"sub":       "6f1c0a3e-9b24-4c7d-8e11-2a5d6b7c8e90",
		"iss":       issuer,
		"aud":       clientID,
		"token_use": "id",
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
	})
	forged, err := jwtutil.SignRS256(claims, key, "forged-kid")
	if err != nil {
		t.Fatal(err)
	}
	before, err := st.AccessKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{forged, "not-a-token"} {
		got := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
			"IdentityPoolId": poolID,
			"Logins":         map[string]any{issuer: token},
		})
		if got.Code != http.StatusBadRequest || !strings.Contains(got.Body.String(), "NotAuthorizedException") {
			t.Fatalf("token %q status=%d body=%s", token, got.Code, got.Body.String())
		}
	}
	after, err := st.AccessKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("access keys %d want %d", after, before)
	}
}

func TestCognitoIdentityUserPoolTokenMintsAuthenticatedRole(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	issuer, clientID, idToken := cognitoIdentityUserToken(t, handler, now, "auth-pool", "bea")
	roleARN := createCognitoIdentityRole(t, st, "idpool-auth")
	poolID := createCognitoIdentityPool(t, handler, now, map[string]any{
		"IdentityPoolName": "auth-id",
		"CognitoIdentityProviders": []any{map[string]any{
			"ProviderName": issuer,
			"ClientId":     clientID,
		}},
		"Roles": map[string]any{"authenticated": roleARN},
	})
	logins := map[string]any{issuer: idToken}
	first := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": poolID,
		"Logins":         logins,
	})
	second := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": poolID,
		"Logins":         logins,
	})
	id1 := cognitoIdentityIDFrom(t, first)
	id2 := cognitoIdentityIDFrom(t, second)
	if id1 != id2 {
		t.Fatalf("login binding %s then %s", id1, id2)
	}
	assertRandomIdentityID(t, id1)
	creds := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetCredentialsForIdentity", map[string]any{
		"IdentityId": id1,
		"Logins":     logins,
	})
	accessKey, secret, token, gotID := cognitoIdentityCredsFrom(t, creds)
	if gotID != id1 || !strings.HasPrefix(accessKey, "ASIA") || secret == testSecret {
		t.Fatalf("creds id=%s key=%s", gotID, accessKey)
	}
	ak, err := st.LookupAccessKeyRecord(accessKey)
	if err != nil {
		t.Fatal(err)
	}
	if ak.RoleARN != roleARN || ak.SessionName != "CognitoIdentityCredentials" {
		t.Fatalf("role=%s session=%s", ak.RoleARN, ak.SessionName)
	}
	caller := accessKeyCacheGCI(t, handler, accessKey, secret, token, now)
	wantARN := "arn:aws:sts::" + testAccountID + ":assumed-role/idpool-auth/CognitoIdentityCredentials"
	if caller.Code != http.StatusOK || !strings.Contains(caller.Body.String(), wantARN) {
		t.Fatalf("caller status=%d body=%s", caller.Code, caller.Body.String())
	}
}

func TestCognitoIdentityDifferentPoolAndUnknownProviderDenied(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	issuerA, clientA, tokenA := cognitoIdentityUserToken(t, handler, now, "pool-a", "cara")
	issuerB, _, tokenB := cognitoIdentityUserToken(t, handler, now, "pool-b", "dora")
	roleRich := createCognitoIdentityRole(t, st, "idpool-rich")
	openID := createCognitoIdentityPool(t, handler, now, map[string]any{
		"IdentityPoolName": "open-auth",
		"CognitoIdentityProviders": []any{map[string]any{
			"ProviderName": issuerA,
			"ClientId":     clientA,
		}},
	})
	richID := createCognitoIdentityPool(t, handler, now, map[string]any{
		"IdentityPoolName": "rich-auth",
		"CognitoIdentityProviders": []any{map[string]any{
			"ProviderName": issuerA,
			"ClientId":     clientA,
		}},
		"Roles": map[string]any{"authenticated": roleRich},
	})
	before, err := st.AccessKeyCount()
	if err != nil {
		t.Fatal(err)
	}

	unknown := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": openID,
		"Logins":         map[string]any{issuerB: tokenB},
	})
	if unknown.Code != http.StatusBadRequest || !strings.Contains(unknown.Body.String(), "NotAuthorizedException") {
		t.Fatalf("unknown provider status=%d body=%s", unknown.Code, unknown.Body.String())
	}
	mismatch := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": openID,
		"Logins":         map[string]any{issuerA: tokenB},
	})
	if mismatch.Code != http.StatusBadRequest || !strings.Contains(mismatch.Body.String(), "NotAuthorizedException") {
		t.Fatalf("cross token status=%d body=%s", mismatch.Code, mismatch.Body.String())
	}

	openIdent := cognitoIdentityIDFrom(t, mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": openID,
		"Logins":         map[string]any{issuerA: tokenA},
	}))
	richIdent := cognitoIdentityIDFrom(t, mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": richID,
		"Logins":         map[string]any{issuerA: tokenA},
	}))
	if openIdent == richIdent {
		t.Fatal("pools shared an identity id")
	}
	denied := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetCredentialsForIdentity", map[string]any{
		"IdentityId": openIdent,
		"Logins":     map[string]any{issuerA: tokenA},
	})
	if denied.Code != http.StatusBadRequest || !strings.Contains(denied.Body.String(), "InvalidIdentityPoolConfigurationException") {
		t.Fatalf("missing role status=%d body=%s", denied.Code, denied.Body.String())
	}
	mid, err := st.AccessKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if mid != before {
		t.Fatalf("access keys %d want %d after denied mint", mid, before)
	}
	creds := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetCredentialsForIdentity", map[string]any{
		"IdentityId": richIdent,
		"Logins":     map[string]any{issuerA: tokenA},
	})
	accessKey, _, _, gotID := cognitoIdentityCredsFrom(t, creds)
	if gotID != richIdent {
		t.Fatalf("IdentityId %s want %s", gotID, richIdent)
	}
	ak, err := st.LookupAccessKeyRecord(accessKey)
	if err != nil {
		t.Fatal(err)
	}
	if ak.RoleARN != roleRich {
		t.Fatalf("role %s want %s", ak.RoleARN, roleRich)
	}
}

func TestCognitoIdentityBoundaryAndPermission(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	empty := mustJSONTarget(t, handler, "AWSCognitoIdentityService.CreateIdentityPool", "cognito-identity", map[string]any{
		"IdentityPoolName": " ",
	}, now)
	if empty.Code != http.StatusBadRequest || !strings.Contains(empty.Body.String(), "InvalidParameterException") {
		t.Fatalf("empty name status=%d body=%s", empty.Code, empty.Body.String())
	}
	badMax := mustJSONTarget(t, handler, "AWSCognitoIdentityService.ListIdentityPools", "cognito-identity", map[string]any{
		"MaxResults": 0,
	}, now)
	if badMax.Code != http.StatusBadRequest || !strings.Contains(badMax.Body.String(), "InvalidParameterException") {
		t.Fatalf("MaxResults status=%d body=%s", badMax.Code, badMax.Body.String())
	}
	wrongScope := mustJSONTarget(t, handler, "AWSCognitoIdentityService.CreateIdentityPool", "s3", map[string]any{
		"IdentityPoolName": "scoped",
	}, now)
	if wrongScope.Code == http.StatusOK || !strings.Contains(wrongScope.Body.String(), "SignatureDoesNotMatch") {
		t.Fatalf("wrong scope status=%d body=%s", wrongScope.Code, wrongScope.Body.String())
	}

	issuer, clientID, idToken := cognitoIdentityUserToken(t, handler, now, "boundary-pool", "eve")
	auth := mustJSONTarget(t, handler, "AWSCognitoIdentityProviderService.InitiateAuth", "cognito-idp", map[string]any{
		"ClientId": clientID,
		"AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]any{
			"USERNAME": "eve",
			"PASSWORD": "Secret3!",
		},
	}, now)
	var authResp map[string]any
	if err := json.Unmarshal(auth.Body.Bytes(), &authResp); err != nil {
		t.Fatal(err)
	}
	result, _ := authResp["AuthenticationResult"].(map[string]any)
	accessToken, _ := result["AccessToken"].(string)
	if accessToken == "" {
		t.Fatalf("missing access token: %s", auth.Body.String())
	}
	roleARN := createCognitoIdentityRole(t, st, "idpool-boundary")
	poolID := createCognitoIdentityPool(t, handler, now, map[string]any{
		"IdentityPoolName": "boundary-id",
		"CognitoIdentityProviders": []any{
			map[string]any{"ProviderName": issuer, "ClientId": "not-the-client"},
		},
		"Roles": map[string]any{"authenticated": roleARN},
	})
	before, err := st.AccessKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{accessToken, idToken} {
		got := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
			"IdentityPoolId": poolID,
			"Logins":         map[string]any{issuer: token},
		})
		if got.Code != http.StatusBadRequest || !strings.Contains(got.Body.String(), "NotAuthorizedException") {
			t.Fatalf("token rejected status=%d body=%s", got.Code, got.Body.String())
		}
	}
	after, err := st.AccessKeyCount()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("access keys %d want %d", after, before)
	}

	if _, _, err := st.CreateUser(testAccountID, "id-pool-denied"); err != nil {
		t.Fatal(err)
	}
	userKey, userSecret, err := st.CreateUserAccessKey(testAccountID, "id-pool-denied")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"IdentityPoolName": "denied-pool"})
	req := mustNewRequest(t, http.MethodPost, "http://127.0.0.1:4566/", raw)
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AWSCognitoIdentityService.CreateIdentityPool")
	signHeader(t, req, raw, userKey, userSecret, testRegion, "cognito-identity", now)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "AccessDeniedException") {
		t.Fatalf("deny status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func createCognitoIdentityPool(t *testing.T, handler http.Handler, now time.Time, payload map[string]any) string {
	t.Helper()
	rec := mustJSONTarget(t, handler, "AWSCognitoIdentityService.CreateIdentityPool", "cognito-identity", payload, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("CreateIdentityPool status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	id, _ := body["IdentityPoolId"].(string)
	if id == "" {
		t.Fatalf("missing pool id: %s", rec.Body.String())
	}
	if _, ok := body["AllowUnauthenticatedIdentities"].(bool); !ok {
		t.Fatalf("missing allow flag: %s", rec.Body.String())
	}
	return id
}

func createCognitoIdentityRole(t *testing.T, st *store.Store, name string) string {
	t.Helper()
	roleARN, err := st.CreateRole(testAccountID, name, cognitoIdentityTrust)
	if err != nil {
		t.Fatal(err)
	}
	return roleARN
}

func cognitoIdentityUserToken(t *testing.T, handler http.Handler, now time.Time, poolName, username string) (issuer, clientID, idToken string) {
	t.Helper()
	createPool := mustJSONTarget(t, handler, "AWSCognitoIdentityProviderService.CreateUserPool", "cognito-idp", map[string]any{
		"PoolName": poolName,
	}, now)
	if createPool.Code != http.StatusOK {
		t.Fatalf("CreateUserPool status=%d body=%s", createPool.Code, createPool.Body.String())
	}
	var poolResp map[string]any
	_ = json.Unmarshal(createPool.Body.Bytes(), &poolResp)
	up, _ := poolResp["UserPool"].(map[string]any)
	poolID, _ := up["Id"].(string)
	createClient := mustJSONTarget(t, handler, "AWSCognitoIdentityProviderService.CreateUserPoolClient", "cognito-idp", map[string]any{
		"UserPoolId": poolID,
		"ClientName": poolName + "-client",
	}, now)
	if createClient.Code != http.StatusOK {
		t.Fatalf("CreateUserPoolClient status=%d body=%s", createClient.Code, createClient.Body.String())
	}
	var clientResp map[string]any
	_ = json.Unmarshal(createClient.Body.Bytes(), &clientResp)
	upc, _ := clientResp["UserPoolClient"].(map[string]any)
	clientID, _ = upc["ClientId"].(string)
	admin := mustJSONTarget(t, handler, "AWSCognitoIdentityProviderService.AdminCreateUser", "cognito-idp", map[string]any{
		"UserPoolId":        poolID,
		"Username":          username,
		"TemporaryPassword": "Secret3!",
	}, now)
	if admin.Code != http.StatusOK {
		t.Fatalf("AdminCreateUser status=%d body=%s", admin.Code, admin.Body.String())
	}
	auth := mustJSONTarget(t, handler, "AWSCognitoIdentityProviderService.InitiateAuth", "cognito-idp", map[string]any{
		"ClientId": clientID,
		"AuthFlow": "USER_PASSWORD_AUTH",
		"AuthParameters": map[string]any{
			"USERNAME": username,
			"PASSWORD": "Secret3!",
		},
	}, now)
	if auth.Code != http.StatusOK {
		t.Fatalf("InitiateAuth status=%d body=%s", auth.Code, auth.Body.String())
	}
	var authResp map[string]any
	_ = json.Unmarshal(auth.Body.Bytes(), &authResp)
	result, _ := authResp["AuthenticationResult"].(map[string]any)
	idToken, _ = result["IdToken"].(string)
	if idToken == "" || clientID == "" || poolID == "" {
		t.Fatalf("missing token material: %s", auth.Body.String())
	}
	return store.CognitoIssuerURL("us-east-1", poolID), clientID, idToken
}

func mustUnsignedTarget(t *testing.T, handler http.Handler, target string, payload map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4566/", strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", target)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func cognitoIdentityIDFrom(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("GetId status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	id, _ := body["IdentityId"].(string)
	if id == "" {
		t.Fatalf("missing IdentityId: %s", rec.Body.String())
	}
	return id
}

func cognitoIdentityCredsFrom(t *testing.T, rec *httptest.ResponseRecorder) (accessKey, secret, token, identityID string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("GetCredentials status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	identityID, _ = body["IdentityId"].(string)
	creds, _ := body["Credentials"].(map[string]any)
	if creds == nil {
		t.Fatalf("missing credentials: %s", rec.Body.String())
	}
	accessKey, _ = creds["AccessKeyId"].(string)
	secret, _ = creds["SecretKey"].(string)
	token, _ = creds["SessionToken"].(string)
	if accessKey == "" || secret == "" || token == "" || identityID == "" {
		t.Fatalf("incomplete credentials: %s", rec.Body.String())
	}
	return accessKey, secret, token, identityID
}

func assertRandomIdentityID(t *testing.T, id string) {
	t.Helper()
	region, uuidPart, ok := strings.Cut(id, ":")
	if !ok || region != testRegion || len(uuidPart) != 36 || strings.Count(uuidPart, "-") != 4 {
		t.Fatalf("identity id %s", id)
	}
	if strings.Contains(uuidPart, "00000000") || strings.Contains(id, "00000000-0000-0000-0000-000000000001") {
		t.Fatalf("placeholder identity id %s", id)
	}
}
