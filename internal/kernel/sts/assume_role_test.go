package sts

import (
	"strings"
	"testing"
	"time"
)

func TestParseRoleARN(t *testing.T) {
	acct, name, ok := ParseRoleARN("arn:aws:iam::000000000002:role/OrganizationAccountAccessRole")
	if !ok || acct != "000000000002" || name != "OrganizationAccountAccessRole" {
		t.Fatalf("got %q %q %v", acct, name, ok)
	}
	if _, _, ok := ParseRoleARN("bad"); ok {
		t.Fatal("expected false")
	}
}

func TestAssumeRoleXML(t *testing.T) {
	exp := time.Date(2026, 7, 19, 13, 0, 0, 0, time.UTC)
	raw, err := AssumeRoleXML(AssumeRoleResult{
		AccessKeyID:     "ASIAEXAMPLE",
		SecretAccessKey: "secret",
		SessionToken:    "token",
		Expiration:      exp,
		AssumedRoleARN:  "arn:aws:sts::000000000002:assumed-role/OrganizationAccountAccessRole/admin",
		AssumedRoleID:   "000000000002:OrganizationAccountAccessRole:admin",
		RequestID:       "req-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, want := range []string{
		"AssumeRoleResponse",
		"AssumeRoleResult",
		"ASIAEXAMPLE",
		"SessionToken",
		"AssumedRoleUser",
		"req-1",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
}

func TestAssumeRoleWithWebIdentityXMLUsesItsOwnResultElement(t *testing.T) {
	// The AWS CLI and SDKs parse AssumeRoleWithWebIdentityResult. Emitting
	// AssumeRoleResult turns a successful exchange into a parse error.
	exp := time.Date(2026, 7, 19, 13, 0, 0, 0, time.UTC)
	raw, err := AssumeRoleWithWebIdentityXML(AssumeRoleResult{
		AccessKeyID:     "ASIAWEBIDENTITY",
		SecretAccessKey: "secret",
		SessionToken:    "token",
		Expiration:      exp,
		AssumedRoleARN:  "arn:aws:sts::000000000002:assumed-role/ci-deploy/web-identity",
		AssumedRoleID:   "000000000002:ci-deploy:web-identity",
		RequestID:       "req-2",
		Subject:         "repo:org/app:ref:refs/heads/main",
		Audience:        "sts.amazonaws.com",
		Provider:        "https://token.example/oidc",
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, want := range []string{
		"AssumeRoleWithWebIdentityResponse",
		"AssumeRoleWithWebIdentityResult",
		"ASIAWEBIDENTITY",
		"AssumedRoleUser",
		"req-2",
		"SubjectFromWebIdentityToken",
		"repo:org/app:ref:refs/heads/main",
		"sts.amazonaws.com",
		"https://token.example/oidc",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	if strings.Contains(body, "<AssumeRoleResult>") {
		t.Fatalf("web identity response reused the AssumeRole element: %s", body)
	}
}

func TestAssumeRoleWithSAMLXMLUsesItsOwnResultElement(t *testing.T) {
	exp := time.Date(2026, 7, 19, 13, 0, 0, 0, time.UTC)
	raw, err := AssumeRoleWithSAMLXML(AssumeRoleResult{
		AccessKeyID:     "ASIASAML",
		SecretAccessKey: "secret",
		SessionToken:    "token",
		Expiration:      exp,
		AssumedRoleARN:  "arn:aws:sts::000000000002:assumed-role/saml-role/saml-session",
		AssumedRoleID:   "000000000002:saml-role:saml-session",
		RequestID:       "req-3",
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, want := range []string{
		"AssumeRoleWithSAMLResponse",
		"AssumeRoleWithSAMLResult",
		"ASIASAML",
		"AssumedRoleUser",
		"req-3",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	if strings.Contains(body, "<AssumeRoleResult>") || strings.Contains(body, "AssumeRoleWithWebIdentityResult") {
		t.Fatalf("SAML response reused another operation element: %s", body)
	}
}
