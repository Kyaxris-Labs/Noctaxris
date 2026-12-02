package config_test

import (
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris/internal/config"
)

func TestLoadFromEnvOIDCIssuerEnable(t *testing.T) {
	quietOIDCEnv(t)

	t.Setenv("NOCTAXRIS_OIDC_ISSUER_ENABLE", "")
	t.Setenv("NOCTAXRIS_OIDC_ISSUER_URL", "https://ci.example/")
	t.Setenv("NOCTAXRIS_OIDC_CLIENT_ID", "")
	if _, err := config.LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "NOCTAXRIS_OIDC_CLIENT_ID") {
		t.Fatalf("url without client id: %v", err)
	}

	t.Setenv("NOCTAXRIS_OIDC_ISSUER_ENABLE", "1")
	t.Setenv("NOCTAXRIS_OIDC_ISSUER_URL", "")
	if _, err := config.LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "NOCTAXRIS_OIDC_ISSUER_URL") {
		t.Fatalf("enable without url: %v", err)
	}

	t.Setenv("NOCTAXRIS_OIDC_ISSUER_URL", "https://ci.example/")
	cfg, err := config.LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.OIDCIssuerEnable || cfg.OIDCIssuerURL != "https://ci.example/" {
		t.Fatalf("cfg enable=%v url=%q", cfg.OIDCIssuerEnable, cfg.OIDCIssuerURL)
	}

	t.Setenv("NOCTAXRIS_OIDC_ISSUER_ENABLE", "true")
	t.Setenv("NOCTAXRIS_OIDC_ISSUER_URL", "https://ci.example/../admin")
	if _, err := config.LoadFromEnv(); err == nil {
		t.Fatal("path .. accepted")
	}

	t.Setenv("NOCTAXRIS_OIDC_ISSUER_URL", "https://ci.example/")
	t.Setenv("NOCTAXRIS_OIDC_CI_MINT", "1")
	if _, err := config.LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "NOCTAXRIS_OIDC_CI_SUB") {
		t.Fatalf("mint without claims: %v", err)
	}
	t.Setenv("NOCTAXRIS_OIDC_ISSUER_ENABLE", "")
	t.Setenv("NOCTAXRIS_OIDC_CI_SUB", "repo:pipeline/www:ref:refs/heads/main")
	t.Setenv("NOCTAXRIS_OIDC_CI_AUD", "sts.amazonaws.com")
	if _, err := config.LoadFromEnv(); err == nil || !strings.Contains(err.Error(), "NOCTAXRIS_OIDC_ISSUER_ENABLE") {
		t.Fatalf("mint without issuer: %v", err)
	}
	t.Setenv("NOCTAXRIS_OIDC_ISSUER_ENABLE", "1")
	cfg, err = config.LoadFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.OIDCCIMint || cfg.OIDCCISub != "repo:pipeline/www:ref:refs/heads/main" || cfg.OIDCCIAud != "sts.amazonaws.com" {
		t.Fatalf("ci mint cfg=%+v", cfg)
	}
}

func quietOIDCEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"NOCTAXRIS_DATA_ROOT",
		"NOCTAXRIS_MASTER_KEY_FILE",
		"NOCTAXRIS_TLS_CERT",
		"NOCTAXRIS_TLS_KEY",
		"NOCTAXRIS_ROOT_ACCESS_KEY_ID",
		"NOCTAXRIS_ROOT_SECRET_ACCESS_KEY",
		"NOCTAXRIS_DOCKER_HOST",
		"NOCTAXRIS_DOCKER_CERT_PATH",
		"NOCTAXRIS_COMPUTE_RUNTIME",
		"NOCTAXRIS_SAML_IDP_METADATA",
		"NOCTAXRIS_SAML_IDP_NAME",
		"NOCTAXRIS_SHARED_KAFKA",
		"NOCTAXRIS_SHARED_MQTT",
		"NOCTAXRIS_TRUSTED_PROXIES",
		"NOCTAXRIS_IOT_TLS_LISTEN",
		"NOCTAXRIS_IOT_ENDPOINT_HOST",
		"NOCTAXRIS_ALLOW_NONLOOPBACK_LISTEN",
		"NOCTAXRIS_LAMBDA_ENDPOINT_URL",
		"NOCTAXRIS_OIDC_ISSUER_ENABLE",
		"NOCTAXRIS_OIDC_ISSUER_URL",
		"NOCTAXRIS_OIDC_CLIENT_ID",
		"NOCTAXRIS_OIDC_CI_MINT",
		"NOCTAXRIS_OIDC_CI_SUB",
		"NOCTAXRIS_OIDC_CI_AUD",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("NOCTAXRIS_LISTEN", "127.0.0.1:4566")
	t.Setenv("NOCTAXRIS_ACCOUNT_ID", "000000000001")
}
