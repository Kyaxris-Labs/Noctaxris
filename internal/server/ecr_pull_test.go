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

func TestECRGetDownloadUrlForLayer(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	repo := "layer-pull"

	createRec := mustECRJSON(t, handler, "CreateRepository", map[string]any{
		"repositoryName": repo,
	}, now)
	if createRec.Code != http.StatusOK {
		t.Fatalf("CreateRepository status=%d body=%q", createRec.Code, createRec.Body.String())
	}

	token := issueRegistryToken(t, handler, now)
	layer := []byte("layer-bytes-for-download-url")
	layerDigest := "sha256:" + sha256Hex(layer)
	uploadRegistryBlob(t, handler, token, testAccountID, repo, layerDigest, layer)

	rec := mustECRJSON(t, handler, "GetDownloadUrlForLayer", map[string]any{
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
	if out["layerDigest"] != layerDigest {
		t.Fatalf("layerDigest=%v", out["layerDigest"])
	}
	downloadURL, _ := out["downloadUrl"].(string)
	parsed, err := url.Parse(downloadURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Scheme != "http" || parsed.Host != "127.0.0.1:0" {
		t.Fatalf("downloadUrl=%q", downloadURL)
	}
	wantPath := fmt.Sprintf("/v2/%s/%s/blobs/%s", testAccountID, repo, layerDigest)
	if parsed.Path != wantPath && parsed.EscapedPath() != wantPath {
		t.Fatalf("path=%q escaped=%q want %q", parsed.Path, parsed.EscapedPath(), wantPath)
	}
	queryToken := parsed.Query().Get("token")
	if queryToken == "" {
		t.Fatalf("downloadUrl missing token: %q", downloadURL)
	}

	bare := httptest.NewRequest(http.MethodGet, parsed.Scheme+"://"+parsed.Host+parsed.Path, nil)
	bareRec := httptest.NewRecorder()
	handler.ServeHTTP(bareRec, bare)
	if bareRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated blob status=%d body=%q", bareRec.Code, bareRec.Body.String())
	}

	got := httptest.NewRequest(http.MethodGet, downloadURL, nil)
	gotRec := httptest.NewRecorder()
	handler.ServeHTTP(gotRec, got)
	if gotRec.Code != http.StatusOK {
		t.Fatalf("token blob status=%d body=%q", gotRec.Code, gotRec.Body.String())
	}
	if !bytes.Equal(gotRec.Body.Bytes(), layer) {
		t.Fatalf("blob=%q", gotRec.Body.Bytes())
	}

	put := httptest.NewRequest(http.MethodPut, downloadURL, bytes.NewReader(layer))
	putRec := httptest.NewRecorder()
	handler.ServeHTTP(putRec, put)
	if putRec.Code != http.StatusUnauthorized {
		t.Fatalf("query token must not authorize blob PUT status=%d body=%q", putRec.Code, putRec.Body.String())
	}

	missingDigest := "sha256:" + sha256Hex([]byte("missing-layer"))
	missing := mustECRJSON(t, handler, "GetDownloadUrlForLayer", map[string]any{
		"repositoryName": repo,
		"layerDigest":    missingDigest,
	}, now)
	if missing.Code != http.StatusBadRequest || !strings.Contains(missing.Body.String(), "LayersNotFoundException") || strings.Contains(missing.Body.String(), "downloadUrl") {
		t.Fatalf("missing layer status=%d body=%q", missing.Code, missing.Body.String())
	}

	_, _, err = st.CreateUser(testAccountID, "ecr-pull-denied")
	if err != nil {
		t.Fatal(err)
	}
	denyKey, denySecret, err := st.CreateUserAccessKey(testAccountID, "ecr-pull-denied")
	if err != nil {
		t.Fatal(err)
	}
	denied := mustECRJSONWithCreds(t, handler, "GetDownloadUrlForLayer", map[string]any{
		"repositoryName": repo,
		"layerDigest":    layerDigest,
	}, denyKey, denySecret, now)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "AccessDeniedException") || strings.Contains(denied.Body.String(), "downloadUrl") {
		t.Fatalf("denied download status=%d body=%q", denied.Code, denied.Body.String())
	}
}

func TestECRMultiArchManifestMediaTypes(t *testing.T) {
	srv, _, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	repo := "multi-arch"

	createRec := mustECRJSON(t, handler, "CreateRepository", map[string]any{
		"repositoryName": repo,
	}, now)
	if createRec.Code != http.StatusOK {
		t.Fatalf("CreateRepository status=%d body=%q", createRec.Code, createRec.Body.String())
	}
	token := issueRegistryToken(t, handler, now)

	cases := []struct {
		tag       string
		indexType string
		childType string
	}{
		{
			tag:       "multi",
			indexType: "application/vnd.docker.distribution.manifest.list.v2+json",
			childType: "application/vnd.docker.distribution.manifest.v2+json",
		},
		{
			tag:       "oci",
			indexType: "application/vnd.oci.image.index.v1+json",
			childType: "application/vnd.oci.image.manifest.v1+json",
		},
	}
	for _, tc := range cases {
		t.Run(tc.tag, func(t *testing.T) {
			child := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":2,"digest":"sha256:0000000000000000000000000000000000000000000000000000000000000001"},"layers":[],"marker":"platform-child-%s"}`, tc.childType, tc.tag)
			childDigest := "sha256:" + sha256Hex([]byte(child))
			putECRManifest(t, handler, repo, child, childDigest, "", now)

			index := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[{"mediaType":%q,"size":%d,"digest":%q,"platform":{"architecture":"amd64","os":"linux"}}],"marker":"index-%s"}`, tc.indexType, tc.childType, len(child), childDigest, tc.tag)
			indexDigest := "sha256:" + sha256Hex([]byte(index))
			putECRManifest(t, handler, repo, index, indexDigest, tc.tag, now)

			preferPlatform := tc.childType + ", " + tc.indexType + ";q=0.2"
			tagRec := registryGetManifest(t, handler, token, testAccountID, repo, tc.tag, preferPlatform)
			if tagRec.Code != http.StatusOK {
				t.Fatalf("tag status=%d body=%q", tagRec.Code, tagRec.Body.String())
			}
			if tagRec.Header().Get("Content-Type") != tc.indexType {
				t.Fatalf("tag content-type=%q want %q", tagRec.Header().Get("Content-Type"), tc.indexType)
			}
			if strings.TrimSpace(tagRec.Body.String()) != index {
				t.Fatalf("tag body=%q", tagRec.Body.String())
			}
			if strings.Contains(tagRec.Body.String(), "platform-child-") {
				t.Fatal("tag fetch returned a platform manifest")
			}

			platformOnly := registryGetManifest(t, handler, token, testAccountID, repo, tc.tag, tc.childType)
			if platformOnly.Code != http.StatusNotFound {
				t.Fatalf("platform-only status=%d body=%q", platformOnly.Code, platformOnly.Body.String())
			}
			if strings.Contains(platformOnly.Body.String(), "platform-child-") || strings.Contains(platformOnly.Body.String(), "index-") {
				t.Fatalf("platform-only leaked a manifest: %q", platformOnly.Body.String())
			}

			childRec := registryGetManifest(t, handler, token, testAccountID, repo, childDigest, tc.indexType)
			if childRec.Code != http.StatusOK {
				t.Fatalf("child status=%d body=%q", childRec.Code, childRec.Body.String())
			}
			if childRec.Header().Get("Content-Type") != tc.childType {
				t.Fatalf("child content-type=%q want %q", childRec.Header().Get("Content-Type"), tc.childType)
			}
			if strings.TrimSpace(childRec.Body.String()) != child {
				t.Fatalf("child body=%q", childRec.Body.String())
			}

			byTag := mustECRJSON(t, handler, "BatchGetImage", map[string]any{
				"repositoryName": repo,
				"imageIds":       []map[string]any{{"imageTag": tc.tag}},
			}, now)
			assertBatchManifest(t, byTag, index, indexDigest, tc.tag)
			byDigest := mustECRJSON(t, handler, "BatchGetImage", map[string]any{
				"repositoryName": repo,
				"imageIds":       []map[string]any{{"imageDigest": childDigest}},
			}, now)
			assertBatchManifest(t, byDigest, child, childDigest, "")
		})
	}
}

func TestECRDescribeRepositoriesCrossAccount(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)
	repo := "cross-acct-repo"

	createRec := mustECRJSON(t, handler, "CreateRepository", map[string]any{
		"repositoryName": repo,
	}, now)
	if createRec.Code != http.StatusOK {
		t.Fatalf("CreateRepository status=%d body=%q", createRec.Code, createRec.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	createdRepo, _ := created["repository"].(map[string]any)
	repoARN, _ := createdRepo["repositoryArn"].(string)
	if repoARN == "" {
		t.Fatalf("missing repositoryArn in %q", createRec.Body.String())
	}

	const accountA = "482915736014"
	if err := st.EnsureRoot(accountA, "AKIAECRXA210987654", "secret-ecr-account-a"); err != nil {
		t.Fatal(err)
	}
	_, userARN, err := st.CreateUser(accountA, "ecr-reader")
	if err != nil {
		t.Fatal(err)
	}
	akid, secret, err := st.CreateUserAccessKey(accountA, "ecr-reader")
	if err != nil {
		t.Fatal(err)
	}

	describe := func() *httptest.ResponseRecorder {
		t.Helper()
		return mustECRJSONWithCreds(t, handler, "DescribeRepositories", map[string]any{
			"registryId":      testAccountID,
			"repositoryNames": []string{repo},
		}, akid, secret, now)
	}

	denied := describe()
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "AccessDeniedException") {
		t.Fatalf("no grant status=%d body=%q", denied.Code, denied.Body.String())
	}

	identity := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ecr:DescribeRepositories","Resource":"%s"}]}`, repoARN)
	if err := st.PutInlinePolicy(userARN, "read-repos", identity); err != nil {
		t.Fatal(err)
	}
	identityOnly := describe()
	if identityOnly.Code != http.StatusForbidden || !strings.Contains(identityOnly.Body.String(), "AccessDeniedException") {
		t.Fatalf("identity only status=%d body=%q", identityOnly.Code, identityOnly.Body.String())
	}

	if err := st.DeleteInlinePolicy(userARN, "read-repos"); err != nil {
		t.Fatal(err)
	}
	repoPolicy := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"%s"},"Action":"ecr:DescribeRepositories","Resource":"*"}]}`, userARN)
	setPol := mustECRJSON(t, handler, "SetRepositoryPolicy", map[string]any{
		"repositoryName": repo,
		"policyText":     repoPolicy,
	}, now)
	if setPol.Code != http.StatusOK {
		t.Fatalf("SetRepositoryPolicy status=%d body=%q", setPol.Code, setPol.Body.String())
	}
	policyOnly := describe()
	if policyOnly.Code != http.StatusForbidden || !strings.Contains(policyOnly.Body.String(), "AccessDeniedException") {
		t.Fatalf("repository policy only status=%d body=%q", policyOnly.Code, policyOnly.Body.String())
	}

	if err := st.PutInlinePolicy(userARN, "read-repos", identity); err != nil {
		t.Fatal(err)
	}
	allowed := describe()
	if allowed.Code != http.StatusOK || !strings.Contains(allowed.Body.String(), repo) {
		t.Fatalf("both grants status=%d body=%q", allowed.Code, allowed.Body.String())
	}
}

func uploadRegistryBlob(t *testing.T, handler http.Handler, token, account, repo, digest string, payload []byte) {
	t.Helper()
	auth := registryAuthHeader(token)
	uploadReq := httptest.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:4566/v2/%s/%s/blobs/uploads/", account, repo), nil)
	uploadReq.Header.Set("Authorization", auth)
	uploadRec := httptest.NewRecorder()
	handler.ServeHTTP(uploadRec, uploadReq)
	if uploadRec.Code != http.StatusAccepted {
		t.Fatalf("blob upload start status=%d body=%q", uploadRec.Code, uploadRec.Body.String())
	}
	location := uploadRec.Header().Get("Location")
	if location == "" {
		t.Fatal("missing upload Location")
	}
	putReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:4566"+location+"?digest="+digest, bytes.NewReader(payload))
	putReq.Header.Set("Authorization", auth)
	putRec := httptest.NewRecorder()
	handler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusCreated {
		t.Fatalf("blob put status=%d body=%q", putRec.Code, putRec.Body.String())
	}
}

func putECRManifest(t *testing.T, handler http.Handler, repo, manifest, digest, tag string, now time.Time) {
	t.Helper()
	imageID := map[string]any{"imageDigest": digest}
	if tag != "" {
		imageID["imageTag"] = tag
	}
	rec := mustECRJSON(t, handler, "PutImage", map[string]any{
		"repositoryName": repo,
		"imageManifest":  manifest,
		"imageId":        imageID,
	}, now)
	if rec.Code != http.StatusOK {
		t.Fatalf("PutImage tag=%q status=%d body=%q", tag, rec.Code, rec.Body.String())
	}
}

func registryGetManifest(t *testing.T, handler http.Handler, token, account, repo, reference, accept string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:4566/v2/%s/%s/manifests/%s", account, repo, reference), nil)
	req.Header.Set("Authorization", registryAuthHeader(token))
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func assertBatchManifest(t *testing.T, rec *httptest.ResponseRecorder, manifest, digest, tag string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("BatchGetImage status=%d body=%q", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	images, _ := out["images"].([]any)
	if len(images) != 1 {
		t.Fatalf("images=%v", out["images"])
	}
	entry, _ := images[0].(map[string]any)
	if entry["imageManifest"] != manifest {
		t.Fatalf("imageManifest=%q", entry["imageManifest"])
	}
	id, _ := entry["imageId"].(map[string]any)
	if id["imageDigest"] != digest {
		t.Fatalf("imageDigest=%v want %s", id["imageDigest"], digest)
	}
	if tag == "" {
		if _, ok := id["imageTag"]; ok {
			t.Fatalf("untagged imageId=%v", id)
		}
		return
	}
	if id["imageTag"] != tag {
		t.Fatalf("imageTag=%v want %s", id["imageTag"], tag)
	}
}
