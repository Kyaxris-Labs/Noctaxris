package store_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func TestCodeBuildWebhookCRUDAndFilterValidation(t *testing.T) {
	st := openCodeBuildStore(t)
	account := "000000000001"
	region := store.DefaultCodeBuildRegion

	if err := store.EnsureCodeBuildWebhookSchema(nil); err == nil {
		t.Fatal("nil db must fail")
	}

	_, err := st.CreateCodeBuildProject(account, region, store.CreateCodeBuildProjectInput{
		Name:        "wh-proj",
		ServiceRole: "arn:aws:iam::" + account + ":role/CodeBuildRole",
		SourceType:  "NO_SOURCE",
		Buildspec:   "echo ok",
		Image:       "alpine:3.20",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = st.UpsertCodeBuildWebhook("", store.CodeBuildWebhook{ProjectName: "wh-proj"})
	if !errors.Is(err, store.ErrCodeBuildInvalidInput) {
		t.Fatalf("empty account err=%v", err)
	}
	_, err = st.UpsertCodeBuildWebhook(account, store.CodeBuildWebhook{ProjectName: ""})
	if !errors.Is(err, store.ErrCodeBuildInvalidInput) {
		t.Fatalf("empty project err=%v", err)
	}
	_, err = st.UpsertCodeBuildWebhook(account, store.CodeBuildWebhook{ProjectName: "missing-proj"})
	if err == nil {
		t.Fatal("missing project must fail")
	}
	_, err = st.UpsertCodeBuildWebhook(account, store.CodeBuildWebhook{
		ProjectName:      "wh-proj",
		FilterGroupsJSON: `{bad`,
	})
	if !errors.Is(err, store.ErrCodeBuildInvalidInput) {
		t.Fatalf("bad filters err=%v", err)
	}
	_, err = st.UpsertCodeBuildWebhook(account, store.CodeBuildWebhook{
		ProjectName:      "wh-proj",
		FilterGroupsJSON: `[[{"type":"BRANCH","pattern":"main"}]]`,
	})
	if !errors.Is(err, store.ErrCodeBuildInvalidInput) {
		t.Fatalf("bad type err=%v", err)
	}
	_, err = st.UpsertCodeBuildWebhook(account, store.CodeBuildWebhook{
		ProjectName:      "wh-proj",
		FilterGroupsJSON: `[[{"type":"EVENT","pattern":""}]]`,
	})
	if !errors.Is(err, store.ErrCodeBuildInvalidInput) {
		t.Fatalf("empty pattern err=%v", err)
	}
	_, err = st.UpsertCodeBuildWebhook(account, store.CodeBuildWebhook{
		ProjectName:      "wh-proj",
		FilterGroupsJSON: `[[{"type":"HEAD_REF","pattern":"("}]]`,
	})
	if !errors.Is(err, store.ErrCodeBuildInvalidInput) {
		t.Fatalf("bad regex err=%v", err)
	}
	_, err = st.UpsertCodeBuildWebhook(account, store.CodeBuildWebhook{
		ProjectName:      "wh-proj",
		FilterGroupsJSON: `[[{"type":"ACTOR_ACCOUNT_ID","pattern":"("}]]`,
		Secret:           "lab-secret",
	})
	if !errors.Is(err, store.ErrCodeBuildInvalidInput) {
		t.Fatalf("bad actor regex err=%v", err)
	}
	_, err = st.UpsertCodeBuildWebhook(account, store.CodeBuildWebhook{
		ProjectName:      "wh-proj",
		FilterGroupsJSON: `[[{"type":"EVENT","pattern":"PUSH"}]]`,
		Secret:           "",
	})
	if !errors.Is(err, store.ErrCodeBuildInvalidInput) {
		t.Fatalf("empty secret err=%v", err)
	}
	_, err = st.UpsertCodeBuildWebhook(account, store.CodeBuildWebhook{
		ProjectName: "wh-proj",
		Secret:      "   ",
	})
	if !errors.Is(err, store.ErrCodeBuildInvalidInput) {
		t.Fatalf("whitespace secret err=%v", err)
	}

	filters := `[[{"type":"EVENT","pattern":"PUSH"},{"type":"HEAD_REF","pattern":"^refs/heads/main$"}],[{"type":"FILE_PATH","pattern":"^src/.*"}]]`
	wh, err := st.UpsertCodeBuildWebhook(account, store.CodeBuildWebhook{
		ProjectName:      "wh-proj",
		FilterGroupsJSON: filters,
		Secret:           "lab-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if wh.PayloadJSON != "{}" || wh.Secret != "lab-secret" {
		t.Fatalf("wh=%+v", wh)
	}
	got, err := st.GetCodeBuildWebhook(account, "wh-proj")
	if err != nil || got.FilterGroupsJSON != filters {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	_, err = st.GetCodeBuildWebhook(account, "nope")
	if !errors.Is(err, store.ErrCodeBuildWebhookNotFound) {
		t.Fatalf("get missing err=%v", err)
	}

	list, err := st.ListCodeBuildWebhooks(account)
	if err != nil || len(list) != 1 {
		t.Fatalf("list=%v err=%v", list, err)
	}
	if err := st.DeleteCodeBuildWebhook(account, "wh-proj"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteCodeBuildWebhook(account, "wh-proj"); !errors.Is(err, store.ErrCodeBuildWebhookNotFound) {
		t.Fatalf("delete missing err=%v", err)
	}
}

func TestMatchCodeBuildWebhookFilters(t *testing.T) {
	ok, err := store.MatchCodeBuildWebhookFilters("", store.CodeBuildWebhookEvent{Event: "PUSH"})
	if err != nil || !ok {
		t.Fatalf("empty groups ok=%v err=%v", ok, err)
	}
	ok, err = store.MatchCodeBuildWebhookFilters("[]", store.CodeBuildWebhookEvent{Event: "PUSH"})
	if err != nil || !ok {
		t.Fatalf("empty array ok=%v err=%v", ok, err)
	}
	_, err = store.MatchCodeBuildWebhookFilters("{bad", store.CodeBuildWebhookEvent{})
	if err == nil {
		t.Fatal("bad json must fail")
	}

	ev := store.CodeBuildWebhookEvent{
		Event:     "PUSH",
		HeadRef:   "refs/heads/main",
		FilePaths: []string{"docs/readme.md"},
	}
	ok, err = store.MatchCodeBuildWebhookFilters(
		`[[{"type":"EVENT","pattern":"PUSH,PULL_REQUEST_CREATED"},{"type":"HEAD_REF","pattern":"^refs/heads/main$"}]]`,
		ev,
	)
	if err != nil || !ok {
		t.Fatalf("and-group ok=%v err=%v", ok, err)
	}
	ok, err = store.MatchCodeBuildWebhookFilters(
		`[[{"type":"FILE_PATH","pattern":"^src/"}],[{"type":"EVENT","pattern":"PUSH"}]]`,
		ev,
	)
	if err != nil || !ok {
		t.Fatalf("or-group ok=%v err=%v", ok, err)
	}
	ok, err = store.MatchCodeBuildWebhookFilters(
		`[[{"type":"EVENT","pattern":"PUSH","excludeMatchedPattern":true}]]`,
		ev,
	)
	if err != nil || ok {
		t.Fatalf("exclude ok=%v err=%v", ok, err)
	}
	ok, err = store.MatchCodeBuildWebhookFilters(
		`[[{"type":"FILE_PATH","pattern":"^src/"}]]`,
		ev,
	)
	if err != nil || ok {
		t.Fatalf("file miss ok=%v err=%v", ok, err)
	}
	_, err = store.MatchCodeBuildWebhookFilters(
		`[[{"type":"WEIRD","pattern":"x"}]]`,
		ev,
	)
	if err == nil {
		t.Fatal("unsupported type must fail at match")
	}

	ev.ActorAccount = "111122223333"
	ok, err = store.MatchCodeBuildWebhookFilters(
		`[[{"type":"EVENT","pattern":"PUSH"},{"type":"ACTOR_ACCOUNT_ID","pattern":"22223333"}]]`,
		ev,
	)
	if err != nil || !ok {
		t.Fatalf("actor substring ok=%v err=%v", ok, err)
	}
	ok, err = store.MatchCodeBuildWebhookFilters(
		`[[{"type":"EVENT","pattern":"PUSH"},{"type":"ACTOR_ACCOUNT_ID","pattern":"^9999"}]]`,
		ev,
	)
	if err != nil || ok {
		t.Fatalf("actor miss ok=%v err=%v", ok, err)
	}
}

func TestCodeBuildPullRequestBuildspecPrefersBuildPhase(t *testing.T) {
	jsonSpec := `{"version":"0.2","phases":{"install":{"commands":["echo install-skip"]},"build":{"commands":["echo pr-build","echo pr-second"]}}}`
	got := store.CodeBuildPullRequestBuildspec(jsonSpec)
	cmds := store.ExtractBuildspecCommands(got)
	if len(cmds) != 2 || cmds[0] != "echo pr-build" || cmds[1] != "echo pr-second" {
		t.Fatalf("json cmds=%q spec=%s", cmds, got)
	}
	if strings.Contains(got, "install-skip") {
		t.Fatalf("install phase leaked into %s", got)
	}

	yamlSpec := "version: 0.2\nphases:\n  install:\n    commands:\n      - echo install-skip\n  build:\n    commands:\n      - echo yaml-build\n  post_build:\n    commands:\n      - echo post-skip\n"
	got = store.CodeBuildPullRequestBuildspec(yamlSpec)
	cmds = store.ExtractBuildspecCommands(got)
	if len(cmds) != 1 || cmds[0] != "echo yaml-build" {
		t.Fatalf("yaml cmds=%q spec=%s", cmds, got)
	}

	installOnly := `{"version":"0.2","phases":{"install":{"commands":["echo install-only"]}}}`
	got = store.CodeBuildPullRequestBuildspec(installOnly)
	cmds = store.ExtractBuildspecCommands(got)
	if len(cmds) != 1 || cmds[0] != "echo install-only" {
		t.Fatalf("fallback cmds=%q spec=%s", cmds, got)
	}
}
