package server_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCognitoIdentityUnauthRoleReadsOwnIAMPolicy(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	roleARN := createCognitoIdentityRole(t, st, "idpool-self-read")
	poolID := createCognitoIdentityPool(t, handler, now, map[string]any{
		"IdentityPoolName":               "self-read-pool",
		"AllowUnauthenticatedIdentities": true,
		"Roles":                          map[string]any{"unauthenticated": roleARN},
	})
	policy := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:GetRole","iam:GetRolePolicy","iam:ListRolePolicies"],"Resource":"%s"}]}`, roleARN)
	if err := st.PutInlinePolicy(roleARN, "self-read", policy); err != nil {
		t.Fatal(err)
	}

	getID := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetId", map[string]any{
		"IdentityPoolId": poolID,
	})
	identityID := cognitoIdentityIDFrom(t, getID)
	creds := mustUnsignedTarget(t, handler, "AWSCognitoIdentityService.GetCredentialsForIdentity", map[string]any{
		"IdentityId": identityID,
	})
	accessKey, secret, token, _ := cognitoIdentityCredsFrom(t, creds)

	list := iamQueryWithSession(t, handler,
		"Action=ListRolePolicies&Version=2010-05-08&RoleName="+url.QueryEscape("idpool-self-read"),
		accessKey, secret, token, now)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "self-read") {
		t.Fatalf("ListRolePolicies status=%d body=%s", list.Code, list.Body.String())
	}
	get := iamQueryWithSession(t, handler,
		"Action=GetRolePolicy&Version=2010-05-08&RoleName="+url.QueryEscape("idpool-self-read")+"&PolicyName=self-read",
		accessKey, secret, token, now)
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "self-read") {
		t.Fatalf("GetRolePolicy status=%d body=%s", get.Code, get.Body.String())
	}
}
