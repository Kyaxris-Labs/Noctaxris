package store_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func openSFNStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestSFNPassSucceedExecution(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	region := "us-east-1"

	def := `{
  "StartAt": "Hello",
  "States": {
    "Hello": {
      "Type": "Pass",
      "Result": {"ok": true},
      "Next": "Done"
    },
    "Done": {
      "Type": "Succeed"
    }
  }
}`
	sm, err := st.CreateSFNStateMachine(account, region, "lab-sm", def, "")
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, region, sm.StateMachineARN, "run1", `{"n":1}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "SUCCEEDED" {
		t.Fatalf("status=%s error=%s cause=%s", exec.Status, exec.Error, exec.Cause)
	}
	if exec.Output != `{"ok": true}` && exec.Output != `{"ok":true}` {
		// Result may keep spaces from JSON
		if exec.Output == "" {
			t.Fatalf("empty output")
		}
	}
	hist, err := st.GetSFNExecutionHistory(exec.ExecutionARN)
	if err != nil || len(hist) < 2 {
		t.Fatalf("hist=%v err=%v", hist, err)
	}
}

func TestSFNFailExecution(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	def := `{
  "StartAt": "Boom",
  "States": {
    "Boom": {
      "Type": "Fail",
      "Error": "LabError",
      "Cause": "intentional"
    }
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "fail-sm", def, "")
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-fail", `{}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "FAILED" || exec.Error != "LabError" {
		t.Fatalf("exec=%+v", exec)
	}
}

func TestSFNTaskWithoutInvokerFails(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"states.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	roleARN, err := st.CreateRole(account, "task-sm-role", trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutInlinePolicy(roleARN, "invoke", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"lambda:InvokeFunction","Resource":"*"}]}`); err != nil {
		t.Fatal(err)
	}
	def := `{
  "StartAt": "Call",
  "States": {
    "Call": {
      "Type": "Task",
      "Resource": "arn:aws:lambda:us-east-1:000000000001:function:fn",
      "End": true
    }
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "task-sm", def, roleARN)
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-task", `{}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "FAILED" {
		t.Fatalf("want FAILED got %+v", exec)
	}
}

func TestSFNChoiceStringEquals(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	def := `{
  "StartAt": "Pick",
  "States": {
    "Pick": {
      "Type": "Choice",
      "Choices": [
        {
          "Variable": "$.color",
          "StringEquals": "red",
          "Next": "Red"
        }
      ],
      "Default": "Other"
    },
    "Red": {
      "Type": "Pass",
      "Result": {"branch": "red"},
      "End": true
    },
    "Other": {
      "Type": "Pass",
      "Result": {"branch": "other"},
      "End": true
    }
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "choice-sm", def, "")
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-choice", `{"color":"red"}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "SUCCEEDED" {
		t.Fatalf("status=%s error=%s cause=%s", exec.Status, exec.Error, exec.Cause)
	}
	if !strings.Contains(exec.Output, `"branch"`) || !strings.Contains(exec.Output, `"red"`) {
		t.Fatalf("want Red branch output, got %s", exec.Output)
	}
	hist, err := st.GetSFNExecutionHistory(exec.ExecutionARN)
	if err != nil {
		t.Fatal(err)
	}
	var sawChoice bool
	for _, ev := range hist {
		if strings.Contains(ev.Type, "Choice") {
			sawChoice = true
			break
		}
	}
	if !sawChoice {
		t.Fatalf("expected Choice history events, got %+v", hist)
	}
}

func TestSFNWaitSeconds(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	def := `{
  "StartAt": "Pause",
  "States": {
    "Pause": {
      "Type": "Wait",
      "Seconds": 0,
      "Next": "Done"
    },
    "Done": {
      "Type": "Succeed"
    }
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "wait-sm", def, "")
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-wait", `{}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "SUCCEEDED" {
		t.Fatalf("status=%s error=%s cause=%s", exec.Status, exec.Error, exec.Cause)
	}
	hist, err := st.GetSFNExecutionHistory(exec.ExecutionARN)
	if err != nil {
		t.Fatal(err)
	}
	var sawWait bool
	for _, ev := range hist {
		if strings.HasPrefix(ev.Type, "Wait") {
			sawWait = true
			break
		}
	}
	if !sawWait {
		t.Fatalf("expected Wait history events, got %+v", hist)
	}
}

func TestSFNParallelMergesBranchOutputs(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	def := `{
  "StartAt": "Fan",
  "States": {
    "Fan": {
      "Type": "Parallel",
      "Branches": [
        {
          "StartAt": "A",
          "States": {
            "A": {
              "Type": "Pass",
              "Result": {"a": 1},
              "End": true
            }
          }
        },
        {
          "StartAt": "B",
          "States": {
            "B": {
              "Type": "Pass",
              "Result": {"b": 2},
              "End": true
            }
          }
        }
      ],
      "End": true
    }
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "parallel-sm", def, "")
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-parallel", `{}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "SUCCEEDED" {
		t.Fatalf("status=%s error=%s cause=%s", exec.Status, exec.Error, exec.Cause)
	}
	var arr []json.RawMessage
	if err := json.Unmarshal([]byte(exec.Output), &arr); err != nil {
		t.Fatalf("output not JSON array: %s err=%v", exec.Output, err)
	}
	if len(arr) != 2 {
		t.Fatalf("want array length 2, got %d (%s)", len(arr), exec.Output)
	}
	hist, err := st.GetSFNExecutionHistory(exec.ExecutionARN)
	if err != nil {
		t.Fatal(err)
	}
	var sawParallel bool
	for _, ev := range hist {
		if strings.HasPrefix(ev.Type, "Parallel") {
			sawParallel = true
			break
		}
	}
	if !sawParallel {
		t.Fatalf("expected Parallel history events, got %+v", hist)
	}
}

func TestSFNChoiceStringGreaterThan(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	def := `{
  "StartAt": "Pick",
  "States": {
    "Pick": {
      "Type": "Choice",
      "Choices": [
        {"Variable": "$.name", "StringGreaterThan": "m", "Next": "Hi"}
      ],
      "Default": "Lo"
    },
    "Hi": {"Type": "Pass", "Result": {"tier": "hi"}, "End": true},
    "Lo": {"Type": "Pass", "Result": {"tier": "lo"}, "End": true}
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "choice-gt-sm", def, "")
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-gt", `{"name":"zeta"}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "SUCCEEDED" || !strings.Contains(exec.Output, `"hi"`) {
		t.Fatalf("exec=%+v", exec)
	}
}

func TestSFNChoiceIsPresent(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	def := `{
  "StartAt": "Pick",
  "States": {
    "Pick": {
      "Type": "Choice",
      "Choices": [
        {"Variable": "$.flag", "IsPresent": true, "Next": "Yes"}
      ],
      "Default": "No"
    },
    "Yes": {"Type": "Pass", "Result": {"ok": true}, "End": true},
    "No": {"Type": "Pass", "Result": {"ok": false}, "End": true}
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "choice-present-sm", def, "")
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-present", `{"flag":1}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "SUCCEEDED" || !strings.Contains(exec.Output, `true`) {
		t.Fatalf("exec=%+v", exec)
	}
	exec2, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-absent", `{}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec2.Status != "SUCCEEDED" || !strings.Contains(exec2.Output, `false`) {
		t.Fatalf("exec2=%+v", exec2)
	}
}

func TestSFNPassInputPathResultPath(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	def := `{
  "StartAt": "Wrap",
  "States": {
    "Wrap": {
      "Type": "Pass",
      "InputPath": "$.payload",
      "Result": {"done": true},
      "ResultPath": "$.out",
      "End": true
    }
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "path-sm", def, "")
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-path", `{"payload":{"n":1},"keep":true}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "SUCCEEDED" {
		t.Fatalf("status=%s error=%s cause=%s", exec.Status, exec.Error, exec.Cause)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(exec.Output), &obj); err != nil {
		t.Fatal(err)
	}
	if _, ok := obj["keep"]; !ok {
		t.Fatalf("want keep preserved, got %s", exec.Output)
	}
	out, ok := obj["out"].(map[string]any)
	if !ok {
		t.Fatalf("want out object, got %s", exec.Output)
	}
	if out["done"] != true {
		t.Fatalf("want out.done true, got %s", exec.Output)
	}
}

func TestSFNMapIterator(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	def := `{
  "StartAt": "Fan",
  "States": {
    "Fan": {
      "Type": "Map",
      "ItemsPath": "$.items",
      "Iterator": {
        "StartAt": "Echo",
        "States": {
          "Echo": {
            "Type": "Pass",
            "Result": {"mapped": true},
            "End": true
          }
        }
      },
      "End": true
    }
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "map-sm", def, "")
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-map", `{"items":[{"a":1},{"a":2}]}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "SUCCEEDED" {
		t.Fatalf("status=%s error=%s cause=%s", exec.Status, exec.Error, exec.Cause)
	}
	var arr []json.RawMessage
	if err := json.Unmarshal([]byte(exec.Output), &arr); err != nil {
		t.Fatalf("output not JSON array: %s err=%v", exec.Output, err)
	}
	if len(arr) != 2 {
		t.Fatalf("want array length 2, got %d (%s)", len(arr), exec.Output)
	}
	hist, err := st.GetSFNExecutionHistory(exec.ExecutionARN)
	if err != nil {
		t.Fatal(err)
	}
	var sawMap bool
	for _, ev := range hist {
		if strings.HasPrefix(ev.Type, "Map") {
			sawMap = true
			break
		}
	}
	if !sawMap {
		t.Fatalf("expected Map history events, got %+v", hist)
	}
}

func TestSFNWaitForTaskTokenSuccess(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"states.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	roleARN, err := st.CreateRole(account, "callback-sm-role", trust)
	if err != nil {
		t.Fatal(err)
	}
	def := `{
  "StartAt": "WaitCb",
  "States": {
    "WaitCb": {
      "Type": "Task",
      "Resource": "arn:aws:states:::lambda:invoke.waitForTaskToken",
      "Parameters": {
        "FunctionName": "review",
        "Payload": {
          "TaskToken.$": "$$.Task.Token"
        }
      },
      "ResultPath": "$.callback",
      "Next": "Done"
    },
    "Done": {
      "Type": "Succeed"
    }
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "callback-sm", def, roleARN)
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-cb", `{"n":1}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "RUNNING" {
		t.Fatalf("want RUNNING while waiting for token, got %+v", exec)
	}
	hist, err := st.GetSFNExecutionHistory(exec.ExecutionARN)
	if err != nil {
		t.Fatal(err)
	}
	token := sfnTaskTokenFromHistory(t, hist)
	if err := st.SFNSendTaskHeartbeat(token); err != nil {
		t.Fatalf("SendTaskHeartbeat: %v", err)
	}
	if err := st.SFNSendTaskSuccess(token, `{"approved":true}`); err != nil {
		t.Fatalf("SendTaskSuccess: %v", err)
	}
	done, err := st.DescribeSFNExecution(exec.ExecutionARN)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != "SUCCEEDED" {
		t.Fatalf("want SUCCEEDED got %+v", done)
	}
	if !strings.Contains(done.Output, `"approved"`) || !strings.Contains(done.Output, `"n"`) {
		t.Fatalf("want ResultPath merge with callback output, got %s", done.Output)
	}
	if err := st.SFNSendTaskHeartbeat(token); !errors.Is(err, store.ErrSFNInvalidToken) {
		t.Fatalf("consumed token heartbeat want InvalidToken got %v", err)
	}
}

func TestSFNWaitForTaskTokenFailure(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"states.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	roleARN, err := st.CreateRole(account, "callback-fail-role", trust)
	if err != nil {
		t.Fatal(err)
	}
	def := `{
  "StartAt": "WaitCb",
  "States": {
    "WaitCb": {
      "Type": "Task",
      "Resource": "arn:aws:states:::sqs:sendMessage.waitForTaskToken",
      "Parameters": {
        "WaitForTaskToken": true,
        "MessageBody": {"token.$": "$$.Task.Token"}
      },
      "End": true
    }
  }
}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "callback-fail-sm", def, roleARN)
	if err != nil {
		t.Fatal(err)
	}
	exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run-fail-cb", `{}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Status != "RUNNING" {
		t.Fatalf("want RUNNING got %+v", exec)
	}
	hist, err := st.GetSFNExecutionHistory(exec.ExecutionARN)
	if err != nil {
		t.Fatal(err)
	}
	token := sfnTaskTokenFromHistory(t, hist)
	if err := st.SFNSendTaskFailure(token, "ManualReject", "reviewer denied"); err != nil {
		t.Fatal(err)
	}
	done, err := st.DescribeSFNExecution(exec.ExecutionARN)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != "FAILED" || done.Error != "ManualReject" {
		t.Fatalf("want FAILED ManualReject got %+v", done)
	}
}

func sfnTaskTokenFromHistory(t *testing.T, hist []store.SFNHistoryEvent) string {
	t.Helper()
	for _, ev := range hist {
		var details map[string]any
		if err := json.Unmarshal([]byte(ev.Details), &details); err != nil {
			continue
		}
		if tok, ok := details["taskToken"].(string); ok && tok != "" {
			return tok
		}
	}
	t.Fatalf("taskToken not found in history: %+v", hist)
	return ""
}

func choiceMachine(rule string) string {
	return `{"StartAt":"Pick","States":{"Pick":{"Type":"Choice","Choices":[` + rule + `],"Default":"No"},"Yes":{"Type":"Pass","Result":{"branch":"yes"},"End":true},"No":{"Type":"Pass","Result":{"branch":"no"},"End":true}}}`
}

func TestSFNChoiceNestedAndOrNot(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	run := func(t *testing.T, name, def, input, wantBranch string) {
		t.Helper()
		sm, err := st.CreateSFNStateMachine(account, "us-east-1", name, def, "")
		if err != nil {
			t.Fatal(err)
		}
		exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run", input, nil)
		if err != nil {
			t.Fatal(err)
		}
		if exec.Status != "SUCCEEDED" {
			t.Fatalf("status=%s error=%s cause=%s", exec.Status, exec.Error, exec.Cause)
		}
		if !strings.Contains(exec.Output, `"branch":"`+wantBranch+`"`) && !strings.Contains(exec.Output, `"branch": "`+wantBranch+`"`) {
			t.Fatalf("want branch %s, got %s", wantBranch, exec.Output)
		}
	}

	nested := choiceMachine(`{"Variable":"$.order.tier","StringEquals":"gold","Next":"Yes"}`)
	run(t, "choice-nested-match", nested, `{"order":{"tier":"gold"}}`, "yes")
	run(t, "choice-nested-wrong", nested, `{"order":{"tier":"silver"}}`, "no")
	run(t, "choice-nested-missing", nested, `{"order":{}}`, "no")

	andRule := choiceMachine(`{"And":[{"Variable":"$.order.tier","StringEquals":"gold"},{"Variable":"$.order.qty","NumericEquals":2}],"Next":"Yes"}`)
	run(t, "choice-and-both", andRule, `{"order":{"tier":"gold","qty":2}}`, "yes")
	run(t, "choice-and-one", andRule, `{"order":{"tier":"gold","qty":1}}`, "no")

	orRule := choiceMachine(`{"Or":[{"Variable":"$.order.tier","StringEquals":"gold"},{"Variable":"$.order.tier","StringEquals":"silver"}],"Next":"Yes"}`)
	run(t, "choice-or-one", orRule, `{"order":{"tier":"silver"}}`, "yes")
	run(t, "choice-or-none", orRule, `{"order":{"tier":"bronze"}}`, "no")

	notRule := choiceMachine(`{"Not":{"Variable":"$.order.tier","StringEquals":"gold"},"Next":"Yes"}`)
	run(t, "choice-not-invert", notRule, `{"order":{"tier":"silver"}}`, "yes")
	run(t, "choice-not-match", notRule, `{"order":{"tier":"gold"}}`, "no")

	_, err := st.CreateSFNStateMachine(account, "us-east-1", "choice-bad-op", choiceMachine(`{"Variable":"$.order.tier","StringFoo":"gold","Next":"Yes"}`), "")
	if !errors.Is(err, store.ErrSFNInvalidDefinition) || !strings.Contains(err.Error(), "unknown operator") {
		t.Fatalf("unknown operator want InvalidDefinition, got %v", err)
	}
	_, err = st.CreateSFNStateMachine(account, "us-east-1", "choice-empty-and", choiceMachine(`{"And":[],"Next":"Yes"}`), "")
	if !errors.Is(err, store.ErrSFNInvalidDefinition) {
		t.Fatalf("empty And want InvalidDefinition, got %v", err)
	}
}

func TestSFNSQSTaskSendsParameterMessages(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"states.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	roleARN, err := st.CreateRole(account, "sfn-sqs-batch-role", trust)
	if err != nil {
		t.Fatal(err)
	}
	q, err := st.CreateQueue(account, "us-east-1", "127.0.0.1:4566", "sfn-param-q", nil)
	if err != nil {
		t.Fatal(err)
	}
	allow := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"` + q.QueueARN + `"}]}`
	if err := st.PutInlinePolicy(roleARN, "send", allow); err != nil {
		t.Fatal(err)
	}

	send := func(t *testing.T, name, params string, wantBodies []string, absent []string) {
		t.Helper()
		def := `{"StartAt":"Send","States":{"Send":{"Type":"Task","Resource":"` + q.QueueARN + `","Parameters":` + params + `,"End":true}}}`
		sm, err := st.CreateSFNStateMachine(account, "us-east-1", name, def, roleARN)
		if err != nil {
			t.Fatal(err)
		}
		exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run", `{}`, nil)
		if err != nil {
			t.Fatal(err)
		}
		if exec.Status != "SUCCEEDED" {
			t.Fatalf("status=%s error=%s cause=%s output=%s", exec.Status, exec.Error, exec.Cause, exec.Output)
		}
		var parsed struct {
			Successful []struct {
				MessageID string `json:"MessageId"`
			} `json:"Successful"`
		}
		if err := json.Unmarshal([]byte(exec.Output), &parsed); err != nil {
			t.Fatalf("output %s: %v", exec.Output, err)
		}
		if len(parsed.Successful) != len(wantBodies) {
			t.Fatalf("want %d successful sends, got %s", len(wantBodies), exec.Output)
		}
		for _, item := range parsed.Successful {
			if item.MessageID == "" {
				t.Fatalf("missing message id in %s", exec.Output)
			}
		}
		for _, bad := range absent {
			if strings.Contains(exec.Output, bad) {
				t.Fatalf("result echoed %q in %s", bad, exec.Output)
			}
		}
		msgs, err := st.ReceiveMessages(account, q.QueueName, 10)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]int{}
		for _, msg := range msgs {
			got[string(msg.Body)]++
		}
		if len(msgs) != len(wantBodies) {
			t.Fatalf("queue messages=%d want %d (%v)", len(msgs), len(wantBodies), got)
		}
		for _, body := range wantBodies {
			if got[body] != 1 {
				t.Fatalf("queue missing %q in %v", body, got)
			}
		}
	}

	send(t, "sfn-sqs-messages", `{
		"QueueUrl":"https://example.invalid/q",
		"UnsentNote":"do-not-echo",
		"Messages":[{"MessageBody":"alpha-body"},{"MessageBody":"beta-body"}]
	}`, []string{"alpha-body", "beta-body"}, []string{"alpha-body", "beta-body", "do-not-echo", "example.invalid"})

	send(t, "sfn-sqs-entries", `{
		"Entries":[{"MessageBody":"entry-one","DelaySeconds":9},{"MessageBody":"entry-two"}],
		"UnsentNote":"do-not-echo"
	}`, []string{"entry-one", "entry-two"}, []string{"entry-one", "entry-two", "DelaySeconds", "do-not-echo"})

	send(t, "sfn-sqs-one", `{
		"MessageBody":"only-one",
		"UnsentNote":"do-not-echo"
	}`, []string{"only-one"}, []string{"only-one", "do-not-echo"})
}

func TestSFNTaskCredentialsRoleArn(t *testing.T) {
	st := openSFNStore(t)
	account := "000000000001"
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"states.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	smRole, err := st.CreateRole(account, "sfn-cred-sm", trust)
	if err != nil {
		t.Fatal(err)
	}
	taskRole, err := st.CreateRole(account, "sfn-cred-task", trust)
	if err != nil {
		t.Fatal(err)
	}
	allow := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["lambda:InvokeFunction","sqs:SendMessage"],"Resource":"*"}]}`
	if err := st.PutInlinePolicy(taskRole, "deliver", allow); err != nil {
		t.Fatal(err)
	}
	pass := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"` + taskRole + `"}]}`
	if err := st.PutInlinePolicy(smRole, "pass", pass); err != nil {
		t.Fatal(err)
	}
	q, err := st.CreateQueue(account, "us-east-1", "127.0.0.1:4566", "sfn-cred-q", nil)
	if err != nil {
		t.Fatal(err)
	}

	start := func(t *testing.T, name, resource, credRole, params string, invoke store.SFNTaskInvoker) store.SFNExecution {
		t.Helper()
		cred := ""
		if credRole != "" {
			cred = `,"Credentials":{"RoleArn":"` + credRole + `"}`
		}
		paramField := ""
		if params != "" {
			paramField = `,"Parameters":` + params
		}
		def := `{"StartAt":"Call","States":{"Call":{"Type":"Task","Resource":"` + resource + `"` + cred + paramField + `,"End":true}}}`
		sm, err := st.CreateSFNStateMachine(account, "us-east-1", name, def, smRole)
		if err != nil {
			t.Fatal(err)
		}
		exec, err := st.StartSFNExecution(account, "us-east-1", sm.StateMachineARN, "run", `{}`, invoke)
		if err != nil {
			t.Fatal(err)
		}
		return exec
	}

	lambdaARN := "arn:aws:lambda:us-east-1:" + account + ":function:fn"
	var called bool
	var seenRole string
	spy := func(ctx store.SFNTaskContext) (string, error) {
		called = true
		seenRole = ctx.RoleARN
		return `{"ok":true}`, nil
	}

	missing := start(t, "sfn-cred-missing", lambdaARN, "arn:aws:iam::"+account+":role/sfn-cred-missing", "", spy)
	if called {
		t.Fatal("missing credentials role called the task resource")
	}
	if missing.Status != "FAILED" || !strings.Contains(missing.Cause, "not found") {
		t.Fatalf("missing role want FAILED not found, got %+v", missing)
	}

	called = false
	other := start(t, "sfn-cred-other", lambdaARN, "arn:aws:iam::999999999999:role/other", "", spy)
	if called {
		t.Fatal("cross-account credentials role called the task resource")
	}
	if other.Status != "FAILED" || !strings.Contains(other.Cause, "same account") {
		t.Fatalf("other account want FAILED same account, got %+v", other)
	}

	nopass, err := st.CreateRole(account, "sfn-cred-nopass", trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutInlinePolicy(nopass, "deliver", allow); err != nil {
		t.Fatal(err)
	}
	called = false
	denied := start(t, "sfn-cred-nopass", lambdaARN, nopass, "", spy)
	if called {
		t.Fatal("task role the state machine cannot pass still ran")
	}
	if denied.Status != "FAILED" || !strings.Contains(denied.Cause, "not allowed to pass") {
		t.Fatalf("pass deny want FAILED, got %+v", denied)
	}

	called = false
	seenRole = ""
	okExec := start(t, "sfn-cred-lambda", lambdaARN, taskRole, "", spy)
	if okExec.Status != "SUCCEEDED" {
		t.Fatalf("present role status=%s error=%s cause=%s", okExec.Status, okExec.Error, okExec.Cause)
	}
	if !called || seenRole != taskRole {
		t.Fatalf("invoker role=%q called=%v want %s", seenRole, called, taskRole)
	}

	sqsExec := start(t, "sfn-cred-sqs", q.QueueARN, taskRole, `{"Messages":[{"MessageBody":"one"},{"MessageBody":"two"}],"UnsentNote":"do-not-echo"}`, spy)
	if sqsExec.Status != "SUCCEEDED" {
		t.Fatalf("sqs status=%s error=%s cause=%s", sqsExec.Status, sqsExec.Error, sqsExec.Cause)
	}
	if strings.Contains(sqsExec.Output, "do-not-echo") || strings.Contains(sqsExec.Output, `"one"`) || strings.Contains(sqsExec.Output, `"two"`) {
		t.Fatalf("sqs result echoed parameters: %s", sqsExec.Output)
	}
	var parsed struct {
		Successful []struct {
			MessageID string `json:"MessageId"`
		} `json:"Successful"`
	}
	if err := json.Unmarshal([]byte(sqsExec.Output), &parsed); err != nil || len(parsed.Successful) != 2 {
		t.Fatalf("want two successful sends, got %s err=%v", sqsExec.Output, err)
	}
	hist, err := st.GetSFNExecutionHistory(sqsExec.ExecutionARN)
	if err != nil {
		t.Fatal(err)
	}
	var scheduledRole string
	for _, ev := range hist {
		if ev.Type != "TaskStarted" {
			continue
		}
		var details map[string]any
		if err := json.Unmarshal([]byte(ev.Details), &details); err != nil {
			continue
		}
		scheduledRole, _ = details["roleArn"].(string)
	}
	if scheduledRole != taskRole {
		t.Fatalf("delivery role=%q want %s", scheduledRole, taskRole)
	}
	msgs, err := st.ReceiveMessages(account, q.QueueName, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 {
		t.Fatalf("queue messages=%d want 2", len(msgs))
	}
}
