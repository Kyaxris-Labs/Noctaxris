package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func seedECRPullPolicy(t *testing.T, handler http.Handler, repo string, now time.Time) {
	t.Helper()
	if rec := mustECRJSON(t, handler, "CreateRepository", map[string]any{
		"repositoryName": repo,
	}, now); rec.Code != http.StatusOK {
		t.Fatalf("CreateRepository %s status=%d body=%q", repo, rec.Code, rec.Body.String())
	}
	policy := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":[`+
		`"ecr:DescribeRepositories","ecr:GetRepositoryPolicy","ecr:ListImages","ecr:BatchGetImage",`+
		`"ecr:GetDownloadUrlForLayer"],"Resource":"arn:aws:ecr:us-east-1:%s:repository/%s"}]}`, testAccountID, repo)
	setRec := mustECRJSON(t, handler, "SetRepositoryPolicy", map[string]any{
		"repositoryName": repo,
		"policyText":     policy,
	}, now)
	if setRec.Code != http.StatusOK {
		t.Fatalf("SetRepositoryPolicy %s status=%d body=%q", repo, setRec.Code, setRec.Body.String())
	}
}

func suiteECRJSON(t *testing.T, handler http.Handler, suiteAK, suiteSK string, target string, payload map[string]any, now time.Time) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4566/", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921."+target)
	signHeader(t, req, raw, suiteAK, suiteSK, testRegion, "ecr", now)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestECRCrossAccountPullSurface(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	suite, err := st.SeedStandaloneAccount("ecr-xa", testSecret)
	if err != nil {
		t.Fatal(err)
	}
	repo := "shared-layers"
	seedECRPullPolicy(t, handler, repo, now)

	token := issueRegistryToken(t, handler, now)
	layer := []byte("cross-account-layer")
	layerDigest := "sha256:" + sha256Hex(layer)
	uploadRegistryBlob(t, handler, token, testAccountID, repo, layerDigest, layer)

	// A repository with no policy must not appear in the foreign listing.
	if rec := mustECRJSON(t, handler, "CreateRepository", map[string]any{
		"repositoryName": "private-layers",
	}, now); rec.Code != http.StatusOK {
		t.Fatalf("CreateRepository private status=%d body=%q", rec.Code, rec.Body.String())
	}

	// Listing with registryId returns only repositories the caller may see.
	list := suiteECRJSON(t, handler, suite.AccessKeyID, suite.SecretAccessKey, "DescribeRepositories", map[string]any{
		"registryId": testAccountID,
	}, now)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), repo) {
		t.Fatalf("suite DescribeRepositories status=%d body=%q", list.Code, list.Body.String())
	}
	if strings.Contains(list.Body.String(), "private-layers") {
		t.Fatalf("foreign list included a repository with no policy: %s", list.Body.String())
	}

	// Policy read with registryId returns the pull policy.
	pol := suiteECRJSON(t, handler, suite.AccessKeyID, suite.SecretAccessKey, "GetRepositoryPolicy", map[string]any{
		"registryId":     testAccountID,
		"repositoryName": repo,
	}, now)
	if pol.Code != http.StatusOK || !strings.Contains(pol.Body.String(), "ecr:BatchGetImage") {
		t.Fatalf("suite GetRepositoryPolicy status=%d body=%q", pol.Code, pol.Body.String())
	}

	// A presigned URL minted for the suite caller fetches without credentials.
	urlRec := suiteECRJSON(t, handler, suite.AccessKeyID, suite.SecretAccessKey, "GetDownloadUrlForLayer", map[string]any{
		"registryId":     testAccountID,
		"repositoryName": repo,
		"layerDigest":    layerDigest,
	}, now)
	if urlRec.Code != http.StatusOK {
		t.Fatalf("suite GetDownloadUrlForLayer status=%d body=%q", urlRec.Code, urlRec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(urlRec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	downloadURL, _ := out["downloadUrl"].(string)
	parsed, err := url.Parse(downloadURL)
	if err != nil {
		t.Fatal(err)
	}
	bare := httptest.NewRequest(http.MethodGet, parsed.Scheme+"://"+parsed.Host+parsed.Path+"?"+parsed.RawQuery, nil)
	got := httptest.NewRecorder()
	handler.ServeHTTP(got, bare)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), layer) {
		t.Fatalf("cross-account blob GET status=%d body=%q want %q", got.Code, got.Body.String(), layer)
	}
}
