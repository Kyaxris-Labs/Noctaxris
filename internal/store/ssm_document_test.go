package store_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func TestSSMDocumentStoreRoundTrip(t *testing.T) {
	st := openSSMCommandStore(t)
	account := "000000000001"
	region := "us-east-1"
	content := `{
	  "parameters": {"msg": {"type": "String", "default": "hi"}},
	  "mainSteps": [{"action": "aws:runShellScript", "inputs": {"runCommand": ["echo {{ssm:/app/msg}}"]}}]
	}`

	doc, err := st.CreateSSMDocument(account, region, "RunEcho", content, account)
	if err != nil {
		t.Fatal(err)
	}
	if doc.DocumentVersion != "1" || doc.Content == "" {
		t.Fatalf("doc=%+v", doc)
	}
	cmds, err := store.SSMDocumentShellCommands(doc.Content)
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 1 || !strings.Contains(cmds[0], "{{ssm:/app/msg}}") {
		t.Fatalf("commands=%v", cmds)
	}

	got, err := st.GetSSMDocument(account, region, "RunEcho")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "RunEcho" || got.Owner != account {
		t.Fatalf("got=%+v", got)
	}

	builtin, err := st.GetSSMDocument(account, region, store.SSMDocumentRunShellScript)
	if err != nil {
		t.Fatal(err)
	}
	if !builtin.Builtin || builtin.Owner != store.SSMDocumentOwnerAmazon {
		t.Fatalf("builtin=%+v", builtin)
	}

	list, err := st.ListSSMDocuments(account, region)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, d := range list {
		names[d.Name] = true
	}
	if !names["RunEcho"] || !names[store.SSMDocumentRunShellScript] {
		t.Fatalf("names=%v", names)
	}

	if err := st.DeleteSSMDocument(account, region, store.SSMDocumentRunShellScript); !errors.Is(err, store.ErrSSMBuiltinDocument) {
		t.Fatalf("delete builtin err=%v", err)
	}
	if err := st.DeleteSSMDocument(account, region, "RunEcho"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetSSMDocument(account, region, "RunEcho"); !errors.Is(err, store.ErrSSMDocumentNotFound) {
		t.Fatalf("get after delete err=%v", err)
	}
	if _, err := st.CreateSSMDocument(account, region, store.SSMDocumentRunShellScript, content, account); !errors.Is(err, store.ErrSSMDocumentExists) {
		t.Fatalf("create builtin err=%v", err)
	}
}

func TestSSMDocumentContentRejectsBadShape(t *testing.T) {
	if _, err := store.SSMDocumentShellCommands(`{"parameters":{},"mainSteps":[]}`); err == nil {
		t.Fatal("expected invalid content")
	}
	if _, err := store.SSMDocumentShellCommands(`{"parameters":{"p":{"type":"SecureString"}},"mainSteps":[{"action":"aws:runShellScript","inputs":{"runCommand":["true"]}}]}`); err == nil {
		t.Fatal("expected type rejection")
	}
}

func TestApplySSMDocumentParameters(t *testing.T) {
	content := `{
	  "parameters": {
	    "LedgerKey": {"type": "String"},
	    "notes": {"type": "StringList", "default": ["one", "two"]},
	    "label": {"type": "String", "default": "kept"}
	  },
	  "mainSteps": [{"action": "aws:runShellScript", "inputs": {"runCommand": ["true"]}}]
	}`
	cmds := []string{
		"close_pass=$(echo {{LedgerKey}})",
		"{{ notes }}",
		"echo {{label}} {{ssm:/app/msg}}",
	}
	got, err := store.ApplySSMDocumentParameters(cmds, content, map[string][]string{
		"LedgerKey": {"kept; token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("lines=%v", got)
	}
	if got[0] != "close_pass=$(echo kept; token)" {
		t.Fatalf("embedded=%q", got[0])
	}
	if got[1] != "one" || got[2] != "two" {
		t.Fatalf("list=%v", got)
	}
	if got[3] != "echo kept {{ssm:/app/msg}}" {
		t.Fatalf("default and parameter store ref=%q", got[3])
	}

	if _, err := store.ApplySSMDocumentParameters(cmds, content, nil); err == nil || !strings.Contains(err.Error(), "LedgerKey") {
		t.Fatalf("missing required err=%v", err)
	}
	if _, err := store.ApplySSMDocumentParameters(cmds, content, map[string][]string{
		"LedgerKey": {"x"},
		"extra":     {"y"},
	}); err == nil || !strings.Contains(err.Error(), "unknown parameter") {
		t.Fatalf("unknown err=%v", err)
	}
	joined, err := store.ApplySSMDocumentParameters([]string{"echo {{notes}}"}, content, map[string][]string{
		"LedgerKey": {"x"},
	})
	if err != nil || len(joined) != 1 || joined[0] != "echo one,two" {
		t.Fatalf("joined=%v err=%v", joined, err)
	}
}
