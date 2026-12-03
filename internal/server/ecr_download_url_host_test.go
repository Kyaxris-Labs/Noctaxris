package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/config"
)

// ecrJSONWithHost clones mustECRJSON with a custom request Host so the
// public-origin behavior can be exercised.
func ecrJSONWithHost(
	t *testing.T,
	handler http.Handler,
	host string,
	target string,
	payload map[string]any,
	now time.Time,
) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://"+host+"/", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921."+target)
	signHeader(t, req, raw, testAccessKey, testSecret, testRegion, "ecr", now)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestECRLayerDownloadURLFollowsRequestHost(t *testing.T) {
	srv, _, _ := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.PublicURL = ""
	})
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	repo := "host-follow"

	if rec := mustECRJSON(t, handler, "CreateRepository", map[string]any{
		"repositoryName": repo,
	}, now); rec.Code != http.StatusOK {
		t.Fatalf("CreateRepository status=%d body=%q", rec.Code, rec.Body.String())
	}
	token := issueRegistryToken(t, handler, now)
	layer := []byte("host-follow-layer")
	layerDigest := "sha256:" + sha256Hex(layer)
	uploadRegistryBlob(t, handler, token, testAccountID, repo, layerDigest, layer)

	// A non-loopback request Host is echoed back so the URL is usable.
	rec := ecrJSONWithHost(t, handler, "registry.example:9999", "GetDownloadUrlForLayer", map[string]any{
		"repositoryName": repo,
		"layerDigest":    layerDigest,
	}, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("GetDownloadUrlForLayer status=%d body=%q", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	downloadURL, _ := out["downloadUrl"].(string)
	parsed, err := url.Parse(downloadURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Host != "registry.example:9999" {
		t.Fatalf("downloadUrl host=%q want registry.example:9999", parsed.Host)
	}
	if parsed.Query().Get("token") == "" {
		t.Fatalf("downloadUrl missing token: %q", downloadURL)
	}

	// A loopback request Host falls back to the listen address.
	recLoop := ecrJSONWithHost(t, handler, "127.0.0.1:4566", "GetDownloadUrlForLayer", map[string]any{
		"repositoryName": repo,
		"layerDigest":    layerDigest,
	}, now)
	if recLoop.Code != http.StatusOK {
		t.Fatalf("loopback GetDownloadUrlForLayer status=%d body=%q", recLoop.Code, recLoop.Body.String())
	}
	var outLoop map[string]any
	if err := json.Unmarshal(recLoop.Body.Bytes(), &outLoop); err != nil {
		t.Fatal(err)
	}
	loopURL, _ := outLoop["downloadUrl"].(string)
	parsedLoop, err := url.Parse(loopURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsedLoop.Host == "registry.example:9999" {
		t.Fatalf("loopback host must not keep the foreign host: %q", loopURL)
	}
}

func TestECRLayerDownloadURLPinnedByPublicURL(t *testing.T) {
	srv, _, _ := newTestServerStoreWith(t, func(cfg *config.Config) {
		cfg.PublicURL = "https://downloads.example:4700"
	})
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	repo := "pinned"

	if rec := mustECRJSON(t, handler, "CreateRepository", map[string]any{
		"repositoryName": repo,
	}, now); rec.Code != http.StatusOK {
		t.Fatalf("CreateRepository status=%d body=%q", rec.Code, rec.Body.String())
	}
	token := issueRegistryToken(t, handler, now)
	layer := []byte("pinned-layer")
	layerDigest := "sha256:" + sha256Hex(layer)
	uploadRegistryBlob(t, handler, token, testAccountID, repo, layerDigest, layer)

	rec := ecrJSONWithHost(t, handler, "registry.example:9999", "GetDownloadUrlForLayer", map[string]any{
		"repositoryName": repo,
		"layerDigest":    layerDigest,
	}, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("GetDownloadUrlForLayer status=%d body=%q", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	downloadURL, _ := out["downloadUrl"].(string)
	parsed, err := url.Parse(downloadURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scheme != "https" || parsed.Host != "downloads.example:4700" {
		t.Fatalf("downloadUrl=%q want https://downloads.example:4700", downloadURL)
	}
}
