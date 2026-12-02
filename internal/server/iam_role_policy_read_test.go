package server_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAssumedRoleReadsOwnRolePolicies(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	const roleName = "self-role-reader"
	roleARN := "arn:aws:iam::" + testAccountID + ":role/" + roleName
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + testAccountID + `:root"},"Action":"sts:AssumeRole"}]}`
	mustCreateIAMRole(t, handler, roleName, trust, now)

	narrow := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:GetRole","Resource":"%s"}]}`, roleARN)
	if err := st.PutInlinePolicy(roleARN, "self-read", narrow); err != nil {
		t.Fatal(err)
	}
	policyARN, err := st.CreateManagedPolicy(testAccountID, "self-attached",
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AttachRolePolicy(testAccountID, roleName, policyARN); err != nil {
		t.Fatal(err)
	}

	akid, secret, token := assumeRoleSession(t, handler, roleARN, "self-reader", now)
	ak, err := st.LookupAccessKeyRecord(akid)
	if err != nil {
		t.Fatal(err)
	}
	if ak.RoleARN != roleARN {
		t.Fatalf("temporary key RoleARN=%q want %q", ak.RoleARN, roleARN)
	}

	getDenied := iamQueryWithSession(t, handler,
		"Action=GetRolePolicy&Version=2010-05-08&RoleName="+url.QueryEscape(roleName)+"&PolicyName=self-read",
		akid, secret, token, now)
	if getDenied.Code != http.StatusForbidden || !strings.Contains(getDenied.Body.String(), "AccessDenied") {
		t.Fatalf("GetRolePolicy without permission status=%d body=%q", getDenied.Code, getDenied.Body.String())
	}
	listDenied := iamQueryWithSession(t, handler,
		"Action=ListAttachedRolePolicies&Version=2010-05-08&RoleName="+url.QueryEscape(roleName),
		akid, secret, token, now)
	if listDenied.Code != http.StatusForbidden || !strings.Contains(listDenied.Body.String(), "AccessDenied") {
		t.Fatalf("ListAttachedRolePolicies without permission status=%d body=%q", listDenied.Code, listDenied.Body.String())
	}

	allow := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:GetRolePolicy","iam:ListAttachedRolePolicies"],"Resource":"%s"}]}`, roleARN)
	if err := st.PutInlinePolicy(roleARN, "self-read", allow); err != nil {
		t.Fatal(err)
	}

	getOK := iamQueryWithSession(t, handler,
		"Action=GetRolePolicy&Version=2010-05-08&RoleName="+url.QueryEscape(roleName)+"&PolicyName=self-read",
		akid, secret, token, now)
	if getOK.Code != http.StatusOK || !strings.Contains(getOK.Body.String(), "<PolicyName>self-read</PolicyName>") {
		t.Fatalf("GetRolePolicy self status=%d body=%q", getOK.Code, getOK.Body.String())
	}
	listOK := iamQueryWithSession(t, handler,
		"Action=ListAttachedRolePolicies&Version=2010-05-08&RoleName="+url.QueryEscape(roleName),
		akid, secret, token, now)
	if listOK.Code != http.StatusOK || !strings.Contains(listOK.Body.String(), "self-attached") {
		t.Fatalf("ListAttachedRolePolicies self status=%d body=%q", listOK.Code, listOK.Body.String())
	}
}
