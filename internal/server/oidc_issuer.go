package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris/internal/oidcissuer"
)

const oidcTokenTTL = time.Hour

type oidcKeyCache struct {
	mu     sync.Mutex
	signer *oidcissuer.Signer
}

type oidcDiscovery struct {
	Issuer                           string   `json:"issuer"`
	JWKSURI                          string   `json:"jwks_uri"`
	TokenEndpoint                    string   `json:"token_endpoint"`
	ResponseTypesSupported           []string `json:"response_types_supported"`
	SubjectTypesSupported            []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported"`
}

// serveOIDCIssuerEarly serves public discovery and JWKS, and 404s the issuer
// paths when the flag is off. An unsigned POST /token is handled here only when
// the CI mint flag is on. A request that carries Authorization returns false so
// SigV4 and the root mint can run.
func (s *Server) serveOIDCIssuerEarly(w http.ResponseWriter, r *http.Request) bool {
	disc, jwks, token, ok := s.oidcIssuerPaths()
	if !ok || (r.URL.Path != disc && r.URL.Path != jwks && r.URL.Path != token) {
		return false
	}
	if !s.cfg.OIDCIssuerEnable {
		http.NotFound(w, r)
		return true
	}
	if r.Method == http.MethodGet && (r.URL.Path == disc || r.URL.Path == jwks) {
		s.handleOIDCIssuerPublic(w, r, r.URL.Path == disc)
		return true
	}
	if r.Method == http.MethodPost && r.URL.Path == token {
		if s.cfg.OIDCCIMint && strings.TrimSpace(r.Header.Get("Authorization")) == "" {
			s.handleOIDCCIMint(w, r)
			return true
		}
		return false
	}
	http.NotFound(w, r)
	return true
}

func (s *Server) isOIDCIssuerMint(r *http.Request) bool {
	if !s.cfg.OIDCIssuerEnable || r.Method != http.MethodPost {
		return false
	}
	_, _, token, ok := s.oidcIssuerPaths()
	return ok && r.URL.Path == token
}

func (s *Server) oidcIssuerPaths() (discovery, jwks, token string, ok bool) {
	raw := strings.TrimSpace(s.cfg.OIDCIssuerURL)
	if raw == "" {
		return "", "", "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", "", false
	}
	if strings.Contains(u.Path, "..") {
		return "", "", "", false
	}
	base := strings.TrimRight(u.Path, "/")
	return base + "/.well-known/openid-configuration",
		base + "/.well-known/jwks.json",
		base + "/token",
		true
}

func (s *Server) oidcIssuerBase() string {
	return strings.TrimRight(strings.TrimSpace(s.cfg.OIDCIssuerURL), "/")
}

func (s *Server) oidcSigningKey() (*oidcissuer.Signer, error) {
	s.oidcKeys.mu.Lock()
	defer s.oidcKeys.mu.Unlock()
	if s.oidcKeys.signer != nil {
		return s.oidcKeys.signer, nil
	}
	signer, err := oidcissuer.Open(s.cfg.DataRoot)
	if err != nil {
		return nil, err
	}
	s.oidcKeys.signer = signer
	return signer, nil
}

func (s *Server) handleOIDCIssuerPublic(w http.ResponseWriter, r *http.Request, discovery bool) {
	signer, err := s.oidcSigningKey()
	if err != nil {
		writeOIDCIssuerUnavailable(w)
		return
	}
	var body []byte
	if discovery {
		iss := strings.TrimSpace(s.cfg.OIDCIssuerURL)
		base := s.oidcIssuerBase()
		body, err = json.Marshal(oidcDiscovery{
			Issuer:                           iss,
			JWKSURI:                          base + "/.well-known/jwks.json",
			TokenEndpoint:                    base + "/token",
			ResponseTypesSupported:           []string{"id_token"},
			SubjectTypesSupported:            []string{"public"},
			IDTokenSigningAlgValuesSupported: []string{"RS256"},
		})
		if err != nil {
			writeOIDCIssuerUnavailable(w)
			return
		}
	} else {
		body, err = signer.PublicJWKS()
		if err != nil {
			writeOIDCIssuerUnavailable(w)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) handleOIDCIssuerMint(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
) {
	if verified == nil || !verified.Principal.IsRoot || !s.store.IsManagementAccount(verified.AccountID) {
		accountID := ""
		accessKeyID := ""
		if verified != nil {
			accountID = verified.AccountID
			accessKeyID = verified.AccessKeyID
		}
		s.writeAWSError(w, requestID, http.StatusForbidden, "AccessDenied",
			"Not authorized to mint OIDC tokens.", readOnly, r, eventID,
			accessKeyID, accountID, verified != nil)
		return
	}
	var req struct {
		Sub string `json:"sub"`
		Aud string `json:"aud"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "InvalidRequest",
			"Request body must be a JSON object.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	if !validOIDCClaim(req.Sub) || !validOIDCClaim(req.Aud) {
		s.writeAWSError(w, requestID, http.StatusBadRequest, "ValidationError",
			"sub and aud must be 1 to 128 characters from A-Za-z0-9_.:@/-.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	idTok, accessTok, err := s.issueOIDCTokenPair(req.Sub, req.Aud)
	if err != nil {
		s.writeAWSError(w, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to mint OIDC tokens.", readOnly, r, eventID,
			verified.AccessKeyID, verified.AccountID, true)
		return
	}
	w.Header().Set(requestIDHeader, requestID)
	writeOIDCTokenResponse(w, idTok, accessTok)
}

// handleOIDCCIMint issues only the configured subject and audience.
// A body that names a different sub or aud is rejected and nothing is signed.
func (s *Server) handleOIDCCIMint(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		writeOIDCRequestError(w, "invalid_request")
		return
	}
	sub := s.cfg.OIDCCISub
	aud := s.cfg.OIDCCIAud
	if strings.TrimSpace(string(body)) != "" {
		var req struct {
			Sub string `json:"sub"`
			Aud string `json:"aud"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeOIDCRequestError(w, "invalid_request")
			return
		}
		if (req.Sub != "" && req.Sub != sub) || (req.Aud != "" && req.Aud != aud) {
			writeOIDCRequestError(w, "invalid_request")
			return
		}
	}
	idTok, accessTok, err := s.issueOIDCTokenPair(sub, aud)
	if err != nil {
		writeOIDCIssuerUnavailable(w)
		return
	}
	writeOIDCTokenResponse(w, idTok, accessTok)
}

func (s *Server) issueOIDCTokenPair(sub, aud string) (string, string, error) {
	signer, err := s.oidcSigningKey()
	if err != nil {
		return "", "", err
	}
	// Wall clock. A clock override must not extend these tokens.
	now := time.Now().UTC()
	exp := now.Add(oidcTokenTTL).Unix()
	iss := strings.TrimSpace(s.cfg.OIDCIssuerURL)
	idTok, err := signer.SignClaims(map[string]any{
		"iss":       iss,
		"sub":       sub,
		"aud":       aud,
		"iat":       now.Unix(),
		"exp":       exp,
		"token_use": "id",
	})
	if err != nil {
		return "", "", err
	}
	accessTok, err := signer.SignClaims(map[string]any{
		"iss":       iss,
		"sub":       sub,
		"aud":       aud,
		"iat":       now.Unix(),
		"exp":       exp,
		"token_use": "access",
	})
	if err != nil {
		return "", "", err
	}
	return idTok, accessTok, nil
}

func writeOIDCTokenResponse(w http.ResponseWriter, idTok, accessTok string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id_token":     idTok,
		"access_token": accessTok,
		"token_type":   "Bearer",
		"expires_in":   int(oidcTokenTTL / time.Second),
	})
}

func writeOIDCRequestError(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func validOIDCClaim(v string) bool {
	if len(v) < 1 || len(v) > 128 {
		return false
	}
	for _, r := range v {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == ':' || r == '@' || r == '/' || r == '-':
		default:
			return false
		}
	}
	return true
}

func writeOIDCIssuerUnavailable(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(`{"error":"issuer_unavailable"}`))
}
