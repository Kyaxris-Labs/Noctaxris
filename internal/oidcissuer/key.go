// Package oidcissuer holds the opt-in in-process OIDC signing key.
// Tokens are signed only through jwtutil. This package does not call go-jose.
package oidcissuer

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/jwtutil"
)

// FileName is the PKCS8 PEM written under the data root. Mode is 0600.
const FileName = "oidc-issuer.pem"

// Signer is one RSA key for a data root.
type Signer struct {
	key *rsa.PrivateKey
	kid string
}

var openMu sync.Mutex

// Open loads the data-root key, or generates it once and stores it.
// The private key is not included in errors.
func Open(dataRoot string) (*Signer, error) {
	openMu.Lock()
	defer openMu.Unlock()

	path, err := keyPath(dataRoot)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err == nil {
		if err := ensureKeyMode(path); err != nil {
			return nil, err
		}
		return readSigner(path)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("oidc issuer: stat key: %w", err)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("oidc issuer: generate key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("oidc issuer: marshal key: %w", err)
	}
	body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			if err := ensureKeyMode(path); err != nil {
				return nil, err
			}
			return readSigner(path)
		}
		return nil, fmt.Errorf("oidc issuer: create key: %w", err)
	}
	_, werr := f.Write(body)
	cerr := f.Close()
	if werr != nil {
		return nil, fmt.Errorf("oidc issuer: write key: %w", werr)
	}
	if cerr != nil {
		return nil, fmt.Errorf("oidc issuer: close key: %w", cerr)
	}
	if err := ensureKeyMode(path); err != nil {
		return nil, err
	}
	return signerFromKey(key)
}

// SignClaims RS256-signs claims. The private key is not returned or logged.
func (s *Signer) SignClaims(claims map[string]any) (string, error) {
	if s == nil || s.key == nil {
		return "", fmt.Errorf("oidc issuer: signing key unavailable")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("oidc issuer: marshal claims: %w", err)
	}
	tok, err := jwtutil.SignRS256(payload, s.key, s.kid)
	if err != nil {
		return "", fmt.Errorf("oidc issuer: sign: %w", err)
	}
	return tok, nil
}

// PublicJWKS is the public key set for this signer.
func (s *Signer) PublicJWKS() ([]byte, error) {
	if s == nil || s.key == nil {
		return nil, fmt.Errorf("oidc issuer: signing key unavailable")
	}
	out, err := jwtutil.MarshalJWKS(&s.key.PublicKey, s.kid)
	if err != nil {
		return nil, fmt.Errorf("oidc issuer: jwks: %w", err)
	}
	return out, nil
}

// KeyID is the public key id.
func (s *Signer) KeyID() string {
	if s == nil {
		return ""
	}
	return s.kid
}

func keyPath(dataRoot string) (string, error) {
	root := strings.TrimSpace(dataRoot)
	if root == "" {
		return "", fmt.Errorf("oidc issuer: data root required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("oidc issuer: data root: %w", err)
	}
	return filepath.Join(abs, FileName), nil
}

func readSigner(path string) (*Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("oidc issuer: read key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("oidc issuer: private key file is not PKCS8 PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("oidc issuer: parse key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("oidc issuer: signing key is not RSA")
	}
	return signerFromKey(key)
}

func signerFromKey(key *rsa.PrivateKey) (*Signer, error) {
	kid, err := keyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Signer{key: key, kid: kid}, nil
}

func keyID(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("oidc issuer: public key: %w", err)
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func ensureKeyMode(path string) error {
	if runtime.GOOS == "windows" {
		_ = os.Chmod(path, 0o600)
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("oidc issuer: stat key: %w", err)
	}
	mode := info.Mode().Perm()
	if mode != 0o600 {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("oidc issuer: chmod 0600: %w", err)
		}
		info, err = os.Stat(path)
		if err != nil {
			return fmt.Errorf("oidc issuer: stat key: %w", err)
		}
		mode = info.Mode().Perm()
		if mode != 0o600 {
			return fmt.Errorf("oidc issuer: key mode %04o after chmod 0600", mode)
		}
	}
	return nil
}
