package jwksfetch_test

import (
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/jwksfetch"
)

func TestOptInIssuerSkipsRemoteJWKS(t *testing.T) {
	t.Setenv(jwksfetch.EnvAllowRemote, "")
	t.Setenv(jwksfetch.EnvHostAllowlist, "")
	t.Setenv(jwksfetch.EnvOIDCIssuerEnable, "1")
	t.Setenv(jwksfetch.EnvOIDCIssuerURL, "https://ci.example/")

	if err := jwksfetch.ValidateIssuerForConfig("https://ci.example/"); err != nil {
		t.Fatalf("opt-in issuer: %v", err)
	}
	_, err := jwksfetch.FetchRemoteJWKS("https://ci.example", nil)
	if err == nil || !strings.Contains(err.Error(), "in-process") {
		t.Fatalf("fetch opt-in issuer err=%v", err)
	}
	if err := jwksfetch.ValidateIssuerForConfig("https://evil.example"); err == nil {
		t.Fatal("unrelated issuer must stay on remote JWKS rules")
	}
	if jwksfetch.IsOptInIssuer("https://evil.example/", "https://ci.example/", true) {
		t.Fatal("evil.example matched the configured issuer")
	}
	if jwksfetch.IsOptInIssuer("https://ci.example/", "https://ci.example/", false) {
		t.Fatal("disabled flag matched")
	}
}

func TestRemoteJWKSPrivateHostEmptyAllowlist(t *testing.T) {
	t.Setenv(jwksfetch.EnvAllowRemote, "1")
	t.Setenv(jwksfetch.EnvHostAllowlist, "")
	t.Setenv(jwksfetch.EnvOIDCIssuerEnable, "")
	t.Setenv(jwksfetch.EnvOIDCIssuerURL, "")

	for _, issuer := range []string{
		"https://10.9.8.7/idp",
		"http://192.168.1.10/jwks",
	} {
		err := jwksfetch.ValidateIssuerForConfig(issuer)
		if err == nil {
			t.Fatalf("validate %s accepted with empty allowlist", issuer)
		}
		_, err = jwksfetch.FetchRemoteJWKS(issuer, nil)
		if err == nil {
			t.Fatalf("fetch %s accepted with empty allowlist", issuer)
		}
	}
}
