package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/server"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func TestMatchCodeBuildWebhookFilters(t *testing.T) {
	t.Parallel()

	pushMainSrc := store.CodeBuildWebhookEvent{
		Event:     "PUSH",
		HeadRef:   "refs/heads/main",
		FilePaths: []string{"src/app.go", "README.md"},
	}
	prFeature := store.CodeBuildWebhookEvent{
		Event:     "PULL_REQUEST_CREATED",
		HeadRef:   "refs/heads/feature/x",
		FilePaths: []string{"docs/note.md"},
	}

	cases := []struct {
		name    string
		filters string
		ev      store.CodeBuildWebhookEvent
		want    bool
	}{
		{
			name:    "empty groups match all",
			filters: `[]`,
			ev:      pushMainSrc,
			want:    true,
		},
		{
			name: "event match",
			filters: `[
			  [{"type":"EVENT","pattern":"PUSH"}]
			]`,
			ev:   pushMainSrc,
			want: true,
		},
		{
			name: "event mismatch",
			filters: `[
			  [{"type":"EVENT","pattern":"PUSH"}]
			]`,
			ev:   prFeature,
			want: false,
		},
		{
			name: "head_ref match",
			filters: `[
			  [
			    {"type":"EVENT","pattern":"PUSH"},
			    {"type":"HEAD_REF","pattern":"^refs/heads/main$"}
			  ]
			]`,
			ev:   pushMainSrc,
			want: true,
		},
		{
			name: "head_ref mismatch",
			filters: `[
			  [
			    {"type":"EVENT","pattern":"PUSH"},
			    {"type":"HEAD_REF","pattern":"^refs/heads/main$"}
			  ]
			]`,
			ev: store.CodeBuildWebhookEvent{
				Event:   "PUSH",
				HeadRef: "refs/heads/dev",
			},
			want: false,
		},
		{
			name: "file_path match",
			filters: `[
			  [
			    {"type":"EVENT","pattern":"PUSH"},
			    {"type":"FILE_PATH","pattern":"^src/"}
			  ]
			]`,
			ev:   pushMainSrc,
			want: true,
		},
		{
			name: "file_path mismatch",
			filters: `[
			  [
			    {"type":"EVENT","pattern":"PUSH"},
			    {"type":"FILE_PATH","pattern":"^src/"}
			  ]
			]`,
			ev: store.CodeBuildWebhookEvent{
				Event:     "PUSH",
				HeadRef:   "refs/heads/main",
				FilePaths: []string{"docs/only.md"},
			},
			want: false,
		},
		{
			name: "or across groups",
			filters: `[
			  [{"type":"EVENT","pattern":"PUSH"},{"type":"HEAD_REF","pattern":"^refs/heads/main$"}],
			  [{"type":"EVENT","pattern":"PULL_REQUEST_CREATED"}]
			]`,
			ev:   prFeature,
			want: true,
		},
		{
			name: "excludeMatchedPattern inverts file_path",
			filters: `[
			  [
			    {"type":"EVENT","pattern":"PUSH"},
			    {"type":"FILE_PATH","pattern":"^docs/","excludeMatchedPattern":true}
			  ]
			]`,
			ev:   pushMainSrc,
			want: true,
		},
		{
			name: "actor account unanchored and anded with event",
			filters: `[
			  [
			    {"type":"EVENT","pattern":"PULL_REQUEST_CREATED"},
			    {"type":"ACTOR_ACCOUNT_ID","pattern":"88887777"}
			  ]
			]`,
			ev: store.CodeBuildWebhookEvent{
				Event:        "PULL_REQUEST_CREATED",
				ActorAccount: "999988887777",
			},
			want: true,
		},
		{
			name: "actor account mismatch fails the group",
			filters: `[
			  [
			    {"type":"EVENT","pattern":"PULL_REQUEST_CREATED"},
			    {"type":"ACTOR_ACCOUNT_ID","pattern":"88887777"}
			  ]
			]`,
			ev: store.CodeBuildWebhookEvent{
				Event:        "PULL_REQUEST_CREATED",
				ActorAccount: "111122223333",
			},
			want: false,
		},
		{
			name: "excludeMatchedPattern rejects docs-only push",
			filters: `[
			  [
			    {"type":"EVENT","pattern":"PUSH"},
			    {"type":"FILE_PATH","pattern":"^docs/","excludeMatchedPattern":true}
			  ]
			]`,
			ev: store.CodeBuildWebhookEvent{
				Event:     "PUSH",
				HeadRef:   "refs/heads/main",
				FilePaths: []string{"docs/only.md"},
			},
			want: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := store.MatchCodeBuildWebhookFilters(tc.filters, tc.ev)
			if err != nil {
				t.Fatalf("MatchCodeBuildWebhookFilters: %v", err)
			}
			if got != tc.want {
				t.Fatalf("matched=%v want %v", got, tc.want)
			}
		})
	}
}

func TestLabCodeBuildWebhookHTTPWithoutDocker(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	mustCreateIAMRole(t, handler, "cb-wh", codebuildTrustOK, now)
	roleARN := "arn:aws:iam::" + testAccountID + ":role/cb-wh"

	create := mustCodeBuildJSON(t, handler, "CreateProject", map[string]any{
		"name":        "wh-proj",
		"serviceRole": roleARN,
		"source": map[string]any{
			"type":      "NO_SOURCE",
			"buildspec": `{"version":"0.2","phases":{"build":{"commands":["echo hi"]}}}`,
		},
		"environment": map[string]any{
			"type":  "LINUX_CONTAINER",
			"image": "alpine:3.20",
		},
		"artifacts": map[string]any{"type": "NO_ARTIFACTS"},
	}, now)
	if create.Code != http.StatusOK {
		t.Fatalf("CreateProject status=%d body=%q", create.Code, create.Body.String())
	}

	filters := `[
	  [
	    {"type":"EVENT","pattern":"PUSH"},
	    {"type":"HEAD_REF","pattern":"^refs/heads/main$"},
	    {"type":"FILE_PATH","pattern":"^src/"}
	  ]
	]`
	if _, err := st.UpsertCodeBuildWebhook(testAccountID, store.CodeBuildWebhook{
		ProjectName:      "wh-proj",
		FilterGroupsJSON: filters,
		Secret:           "lab-secret",
	}); err != nil {
		t.Fatal(err)
	}

	path := store.LabCodeBuildWebhookPathPrefix + "/" + testAccountID + "/wh-proj"

	// Missing secret -> 401
	{
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"event":"PUSH","head_ref":"refs/heads/main","file_paths":["src/a.go"]}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("missing secret status=%d body=%q", rec.Code, rec.Body.String())
		}
	}

	// Filter mismatch -> 200 triggered:false (no StartBuild)
	{
		body := `{"event":"PUSH","headRef":"refs/heads/dev","filePaths":["src/a.go"]}`
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(server.LabCodeBuildWebhookSecretHeader, "lab-secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("mismatch status=%d body=%q", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out["triggered"] != false {
			t.Fatalf("mismatch response=%v", out)
		}
	}

	// Filter match without DockerHost -> 503 (same as StartBuild), no build row
	{
		body := `{"event":"PUSH","head_ref":"refs/heads/main","file_paths":["src/a.go"]}`
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(server.LabCodeBuildWebhookSecretHeader, "lab-secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("match status=%d want 503 body=%q", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "compute unavailable") {
			t.Fatalf("body=%q", rec.Body.String())
		}
		ids, err := st.ListCodeBuildBuilds(testAccountID, "wh-proj")
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) != 0 {
			t.Fatalf("expected no builds without DockerHost, got %v", ids)
		}
	}

	// Unknown webhook path -> 404
	{
		req := httptest.NewRequest(http.MethodPost, store.LabCodeBuildWebhookPathPrefix+"/"+testAccountID+"/missing", strings.NewReader(`{"event":"PUSH"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("missing webhook status=%d body=%q", rec.Code, rec.Body.String())
		}
	}
}

func TestLabCodeBuildPullRequestWebhookWithoutDocker(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	mustCreateIAMRole(t, handler, "cb-pr-wh", codebuildTrustOK, now)
	roleARN := "arn:aws:iam::" + testAccountID + ":role/cb-pr-wh"
	create := mustCodeBuildJSON(t, handler, "CreateProject", map[string]any{
		"name":        "pr-wh-proj",
		"serviceRole": roleARN,
		"source": map[string]any{
			"type":      "NO_SOURCE",
			"buildspec": `{"version":"0.2","phases":{"install":{"commands":["echo project-install"]}}}`,
		},
		"environment": map[string]any{
			"type":  "LINUX_CONTAINER",
			"image": "alpine:3.20",
		},
		"artifacts": map[string]any{"type": "NO_ARTIFACTS"},
	}, now)
	if create.Code != http.StatusOK {
		t.Fatalf("CreateProject status=%d body=%q", create.Code, create.Body.String())
	}

	badFilter := mustCodeBuildJSON(t, handler, "CreateWebhook", map[string]any{
		"projectName": "pr-wh-proj",
		"secret":      "lab-secret",
		"filterGroups": []any{
			[]any{map[string]any{"type": "ACTOR_ACCOUNT_ID", "pattern": "("}},
		},
	}, now)
	if badFilter.Code != http.StatusBadRequest {
		t.Fatalf("invalid actor regex status=%d body=%q", badFilter.Code, badFilter.Body.String())
	}

	filters := `[[{"type":"EVENT","pattern":"PULL_REQUEST_CREATED,PULL_REQUEST_UPDATED"},{"type":"ACTOR_ACCOUNT_ID","pattern":"88887777"}]]`
	if _, err := st.UpsertCodeBuildWebhook(testAccountID, store.CodeBuildWebhook{
		ProjectName:      "pr-wh-proj",
		FilterGroupsJSON: filters,
		Secret:           "lab-secret",
	}); err != nil {
		t.Fatal(err)
	}
	path := store.LabCodeBuildWebhookPathPrefix + "/" + testAccountID + "/pr-wh-proj"
	prSpec := `{"version":"0.2","phases":{"install":{"commands":["echo install-skip"]},"build":{"commands":["echo pr-build"]}}}`

	post := func(body, secret string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if secret != "" {
			req.Header.Set(server.LabCodeBuildWebhookSecretHeader, secret)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	missing := post(`{"event":"PULL_REQUEST_CREATED","actorAccount":"999988887777","headSha":"abc123","buildspec":`+jsonString(t, prSpec)+`}`, "")
	if missing.Code != http.StatusUnauthorized {
		t.Fatalf("missing secret status=%d body=%q", missing.Code, missing.Body.String())
	}

	mismatch := post(`{"event":"PULL_REQUEST_CREATED","actor_account":"111122223333","buildspec":`+jsonString(t, prSpec)+`}`, "lab-secret")
	if mismatch.Code != http.StatusOK || !strings.Contains(mismatch.Body.String(), `"triggered":false`) {
		t.Fatalf("actor mismatch status=%d body=%q", mismatch.Code, mismatch.Body.String())
	}

	noSpec := post(`{"event":"PULL_REQUEST_UPDATED","actorAccount":"999988887777","headSha":"def456"}`, "lab-secret")
	if noSpec.Code != http.StatusServiceUnavailable || !strings.Contains(noSpec.Body.String(), "compute unavailable") {
		t.Fatalf("pr without buildspec status=%d body=%q", noSpec.Code, noSpec.Body.String())
	}
	ids, err := st.ListCodeBuildBuilds(testAccountID, "pr-wh-proj")
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 0 {
		t.Fatalf("buildspec-less pull request created a build: %v", ids)
	}

	body := `{"event":"PULL_REQUEST_CREATED","actorAccount":"999988887777","headSha":"abc123","buildspec":` + jsonString(t, prSpec) + `}`
	got := post(body, "lab-secret")
	if got.Code != http.StatusServiceUnavailable || !strings.Contains(got.Body.String(), "compute unavailable") {
		t.Fatalf("pr build status=%d body=%q", got.Code, got.Body.String())
	}
	if !strings.Contains(got.Body.String(), `"buildStatus":"FAILED"`) {
		t.Fatalf("want FAILED build status body=%q", got.Body.String())
	}
	updated := post(`{"event":"PULL_REQUEST_UPDATED","actor_account":"999988887777","head_sha":"def456","buildspec":`+jsonString(t, prSpec)+`}`, "lab-secret")
	if updated.Code != http.StatusServiceUnavailable || !strings.Contains(updated.Body.String(), `"buildStatus":"FAILED"`) {
		t.Fatalf("updated pr status=%d body=%q", updated.Code, updated.Body.String())
	}

	ids, err = st.ListCodeBuildBuilds(testAccountID, "pr-wh-proj")
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 {
		t.Fatalf("builds=%v", ids)
	}
	builds, err := st.BatchGetCodeBuildBuilds(testAccountID, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(builds) != 2 {
		t.Fatalf("loaded=%d", len(builds))
	}
	for _, b := range builds {
		if b.BuildStatus != store.CodeBuildStatusFailed {
			t.Fatalf("status=%s id=%s", b.BuildStatus, b.ID)
		}
		if !strings.Contains(b.Buildspec, "echo pr-build") || strings.Contains(b.Buildspec, "install-skip") || strings.Contains(b.Buildspec, "project-install") {
			t.Fatalf("buildspec=%s", b.Buildspec)
		}
	}
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
