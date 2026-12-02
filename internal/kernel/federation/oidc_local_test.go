package federation

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/oidcissuer"
)

func TestVerifyWebIdentityUsesInProcessIssuer(t *testing.T) {
	dir := t.TempDir()
	signer, err := oidcissuer.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	const iss = "https://ci.example/"
	const aud = "sts.amazonaws.com"
	tok, err := signer.SignClaims(map[string]any{
		"iss": iss,
		"sub": "pipeline-bot",
		"aud": aud,
		"exp": time.Now().UTC().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: denyRemoteJWKS{t: t}}
	local := LocalIssuer{Enabled: true, Issuer: iss, DataRoot: dir}
	got, err := VerifyWebIdentityJWTClientsLocal(tok, iss, []string{aud}, client, local)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.Subject != "pipeline-bot" {
		t.Fatalf("sub=%q", got.Subject)
	}

	if _, err := VerifyWebIdentityJWTClientsLocal(tamperLocalJWT(tok), iss, []string{aud}, client, local); err == nil {
		t.Fatal("tampered token accepted")
	}
	if _, err := VerifyWebIdentityJWTClientsLocal(tok, iss, []string{"other-aud"}, client, local); err == nil {
		t.Fatal("wrong aud accepted")
	}

	_, err = VerifyWebIdentityJWTClientsLocal(tok, "https://10.9.8.7/idp", []string{aud}, client, local)
	if err == nil {
		t.Fatal("private issuer accepted")
	}
	if !strings.Contains(err.Error(), "JWKS") && !strings.Contains(err.Error(), "InvalidIdentityToken") {
		t.Fatalf("private issuer error=%v", err)
	}
}

type denyRemoteJWKS struct{ t *testing.T }

func (d denyRemoteJWKS) RoundTrip(*http.Request) (*http.Response, error) {
	d.t.Fatal("remote JWKS fetch")
	return nil, fmt.Errorf("remote JWKS fetch")
}

func tamperLocalJWT(token string) string {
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
