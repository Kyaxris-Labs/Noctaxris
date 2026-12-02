package oidcissuer_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/jwtutil"
	"github.com/Kyaxris-Labs/Noctaxris/internal/oidcissuer"
)

func TestKeyModeReuseAndNoPrivateMaterialInErrors(t *testing.T) {
	dir := t.TempDir()
	first, err := oidcissuer.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, oidcissuer.FileName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	mode := info.Mode().Perm()
	if runtime.GOOS == "windows" {
		t.Logf("windows oidc issuer key mode=%04o (ACL model; chmod best-effort)", mode)
	} else if mode != 0o600 {
		t.Fatalf("mode=%04o want 0600", mode)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("empty key file")
	}

	second, err := oidcissuer.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.KeyID() == "" || first.KeyID() != second.KeyID() {
		t.Fatalf("kid first=%q second=%q", first.KeyID(), second.KeyID())
	}
	exp := time.Now().UTC().Add(time.Hour).Unix()
	tok, err := first.SignClaims(map[string]any{
		"iss": "https://ci.example/",
		"sub": "pipeline-bot",
		"aud": "sts.amazonaws.com",
		"exp": exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := second.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jwtutil.VerifyCompactRS256(tok, jwks); err != nil {
		t.Fatal(err)
	}
	pub := string(jwks)
	if strings.Contains(pub, "PRIVATE KEY") || strings.Contains(pub, `"d"`) {
		t.Fatalf("jwks contains private key material")
	}

	marker := "NOT-A-KEY-MARKER-XYZ"
	if err := os.WriteFile(path, []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = oidcissuer.Open(dir)
	if err == nil {
		t.Fatal("expected corrupt key reject")
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Fatalf("error leaked key file bytes: %v", err)
	}
}
