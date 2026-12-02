package store_test

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func openEventsStore(t *testing.T) *store.Store {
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

func TestPutRuleCreatesRuleOnDefaultBus(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	pattern := `{"source":["noctaxris.lab"]}`

	rule, err := st.PutRule(account, "us-east-1", "default", "lab-rule", pattern, "lab rule", store.RuleStateEnabled)
	if err != nil {
		t.Fatal(err)
	}
	wantARN := "arn:aws:events:us-east-1:000000000001:rule/lab-rule"
	if rule.ARN != wantARN {
		t.Fatalf("arn=%q want %q", rule.ARN, wantARN)
	}
	if rule.Pattern != pattern || rule.State != store.RuleStateEnabled {
		t.Fatalf("rule=%+v", rule)
	}

	described, err := st.DescribeRule(account, "default", "lab-rule")
	if err != nil {
		t.Fatal(err)
	}
	if described.Name != "lab-rule" || described.BusName != "default" {
		t.Fatalf("described=%+v", described)
	}

	rules, err := st.ListRules(account, "default")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].Name != "lab-rule" {
		t.Fatalf("rules=%+v", rules)
	}
}

func TestPutTargetsPersistsTargets(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.PutRule(account, "us-east-1", "default", "lab-rule", `{"source":["x"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	queue, err := st.CreateQueue(account, "us-east-1", "127.0.0.1:4566", "evt-target", nil)
	if err != nil {
		t.Fatal(err)
	}

	if err := st.PutTargets(account, "default", "lab-rule", []store.EventTargetInput{{
		ID:  "sqs-1",
		ARN: queue.QueueARN,
	}}); err != nil {
		t.Fatal(err)
	}

	targets, err := st.ListTargetsByRule(account, "default", "lab-rule")
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].ID != "sqs-1" || targets[0].ARN != queue.QueueARN {
		t.Fatalf("targets=%+v", targets)
	}

	if err := st.RemoveTargets(account, "default", "lab-rule", []string{"sqs-1"}); err != nil {
		t.Fatal(err)
	}
	targets, err = st.ListTargetsByRule(account, "default", "lab-rule")
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 0 {
		t.Fatalf("targets=%+v want empty", targets)
	}
}

func TestPutEventsMatchesRuleAndRecordsTargets(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	pattern := `{"source":["noctaxris.lab"],"detail-type":["demo"],"detail":{"ok":[true]}}`
	if _, err := st.PutRule(account, "us-east-1", "default", "lab-rule", pattern, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	queue, err := st.CreateQueue(account, "us-east-1", "127.0.0.1:4566", "evt-match", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetQueueAttributes(account, "evt-match", map[string]string{
		"Policy": eventsQueuePolicyForDelivery(queue.QueueARN),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "lab-rule", []store.EventTargetInput{{
		ID:  "1",
		ARN: queue.QueueARN,
	}}); err != nil {
		t.Fatal(err)
	}

	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "noctaxris.lab",
		DetailType: "demo",
		Detail:     `{"ok":true}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result.FailedEntryCount != 0 || len(result.Entries) != 1 || result.Entries[0].EventID == "" {
		t.Fatalf("result=%+v", result)
	}

	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Fatalf("matches=%+v", matches)
	}
	if matches[0].TargetID != "1" || matches[0].TargetARN != queue.QueueARN {
		t.Fatalf("match=%+v", matches[0])
	}
	wantRuleARN := "arn:aws:events:us-east-1:000000000001:rule/lab-rule"
	if matches[0].RuleARN != wantRuleARN {
		t.Fatalf("rule arn=%q want %q", matches[0].RuleARN, wantRuleARN)
	}

	miss, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "noctaxris.lab",
		DetailType: "other",
		Detail:     `{"ok":true}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if miss.FailedEntryCount != 0 || miss.Entries[0].EventID == "" || miss.Entries[0].ErrorCode != "" {
		t.Fatalf("near miss result=%+v", miss)
	}
	missed, err := st.GetPutEventsMatches(miss.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(missed) != 0 {
		t.Fatalf("near miss matches=%+v", missed)
	}
	msgs, err := st.ReceiveMessages(account, "evt-match", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("queue messages=%d want the matching event only", len(msgs))
	}
}

func TestPutEventsSkipsDisabledRule(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.PutRule(account, "us-east-1", "default", "off-rule", `{"source":["x"]}`, "", store.RuleStateDisabled); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "off-rule", []store.EventTargetInput{{
		ID:  "1",
		ARN: "arn:aws:sqs:us-east-1:000000000001:noop",
	}}); err != nil {
		t.Fatal(err)
	}

	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "x",
		DetailType: "y",
		Detail:     `{}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("matches=%+v want none", matches)
	}
}

func TestPutEventsNoMatchOnPatternMismatch(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.PutRule(account, "us-east-1", "default", "lab-rule", `{"source":["expected"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}

	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "other",
		DetailType: "demo",
		Detail:     `{}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("matches=%+v", matches)
	}
}

func TestCreateEventBusAndList(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"

	bus, err := st.CreateEventBus(account, "us-east-1", "custom")
	if err != nil {
		t.Fatal(err)
	}
	wantARN := "arn:aws:events:us-east-1:000000000001:event-bus/custom"
	if bus.ARN != wantARN {
		t.Fatalf("arn=%q want %q", bus.ARN, wantARN)
	}

	if _, err := st.CreateEventBus(account, "us-east-1", "custom"); !errors.Is(err, store.ErrEventBusAlreadyExists) {
		t.Fatalf("want ErrEventBusAlreadyExists, got %v", err)
	}

	buses, err := st.ListEventBuses(account)
	if err != nil {
		t.Fatal(err)
	}
	if len(buses) < 2 {
		t.Fatalf("buses=%+v want default+custom", buses)
	}
}

func TestDeleteEventBusRejectsDefault(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.ListEventBuses(account); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEventBus(account, store.DefaultEventBusName); !errors.Is(err, store.ErrCannotDeleteDefaultEventBus) {
		t.Fatalf("want ErrCannotDeleteDefaultEventBus, got %v", err)
	}
}

func TestEnableDisableRule(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.PutRule(account, "us-east-1", "default", "toggle", `{"source":["a"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	if err := st.DisableRule(account, "default", "toggle"); err != nil {
		t.Fatal(err)
	}
	rule, err := st.DescribeRule(account, "default", "toggle")
	if err != nil {
		t.Fatal(err)
	}
	if rule.State != store.RuleStateDisabled {
		t.Fatalf("state=%q", rule.State)
	}
	if err := st.EnableRule(account, "default", "toggle"); err != nil {
		t.Fatal(err)
	}
	rule, err = st.DescribeRule(account, "default", "toggle")
	if err != nil {
		t.Fatal(err)
	}
	if rule.State != store.RuleStateEnabled {
		t.Fatalf("state=%q", rule.State)
	}
}

func TestPutRuleCustomBusARN(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.CreateEventBus(account, "us-east-1", "custom"); err != nil {
		t.Fatal(err)
	}
	rule, err := st.PutRule(account, "us-east-1", "custom", "bus-rule", `{"source":["x"]}`, "", store.RuleStateEnabled)
	if err != nil {
		t.Fatal(err)
	}
	wantARN := "arn:aws:events:us-east-1:000000000001:rule/custom/bus-rule"
	if rule.ARN != wantARN {
		t.Fatalf("arn=%q want %q", rule.ARN, wantARN)
	}
}

func TestPutEventsSkipsDeliveryWithoutResourcePolicy(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.PutRule(account, "us-east-1", "default", "lab-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	queue, err := st.CreateQueue(account, "us-east-1", "127.0.0.1:4566", "evt-no-policy", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "lab-rule", []store.EventTargetInput{{
		ID:  "1",
		ARN: queue.QueueARN,
	}}); err != nil {
		t.Fatal(err)
	}

	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "noctaxris.lab",
		DetailType: "demo",
		Detail:     `{"ok":true}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result.FailedEntryCount != 0 {
		t.Fatalf("result=%+v", result)
	}

	msgs, err := st.ReceiveMessages(account, "evt-no-policy", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Fatalf("expected no delivery without resource policy, got %d messages", len(msgs))
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("matches=%+v want none when resource policy blocks delivery", matches)
	}
}

func eventsQueuePolicyForDelivery(queueARN string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sqs:SendMessage","Resource":"` + queueARN + `"}]}`
}

func TestPutEventsDeliversWithEventsServiceQueuePolicy(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.PutRule(account, "us-east-1", "default", "lab-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	queue, err := st.CreateQueue(account, "us-east-1", "127.0.0.1:4566", "evt-policy", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetQueueAttributes(account, "evt-policy", map[string]string{
		"Policy": eventsQueuePolicyForDelivery(queue.QueueARN),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "lab-rule", []store.EventTargetInput{{
		ID:  "1",
		ARN: queue.QueueARN,
	}}); err != nil {
		t.Fatal(err)
	}

	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "noctaxris.lab",
		DetailType: "demo",
		Detail:     `{"ok":true}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result.FailedEntryCount != 0 {
		t.Fatalf("result=%+v", result)
	}

	msgs, err := st.ReceiveMessages(account, "evt-policy", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected delivery with events policy, got %d messages", len(msgs))
	}
}

func TestPutEventsDetailKeyMismatch(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	patternObj := map[string]any{
		"source":      []string{"noctaxris.lab"},
		"detail-type": []string{"demo"},
		"detail":      map[string]any{"ok": []any{true}},
	}
	raw, _ := json.Marshal(patternObj)
	if _, err := st.PutRule(account, "us-east-1", "default", "detail-rule", string(raw), "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}

	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "noctaxris.lab",
		DetailType: "demo",
		Detail:     `{"ok":false}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("matches=%+v want none", matches)
	}
}

func TestPutEventsDeliversToSNS(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.PutRule(account, "us-east-1", "default", "sns-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	topic, err := st.CreateTopic(account, "us-east-1", "evt-sns", nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sns:Publish","Resource":"` + topic.TopicARN + `"}]}`
	if err := st.SetTopicAttributes(account, "evt-sns", map[string]string{"Policy": policy}); err != nil {
		t.Fatal(err)
	}
	queue, err := st.CreateQueue(account, "us-east-1", "127.0.0.1:4566", "evt-sns-sub", nil)
	if err != nil {
		t.Fatal(err)
	}
	sqsPolicy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"sns.amazonaws.com"},"Action":"sqs:SendMessage","Resource":"*"}]}`
	if err := st.SetQueueAttributes(account, "evt-sns-sub", map[string]string{"Policy": sqsPolicy}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Subscribe(account, "evt-sns", "sqs", queue.QueueARN); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "sns-rule", []store.EventTargetInput{{
		ID:  "1",
		ARN: topic.TopicARN,
	}}); err != nil {
		t.Fatal(err)
	}

	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "noctaxris.lab",
		DetailType: "sns-demo",
		Detail:     `{"via":"sns"}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result.FailedEntryCount != 0 {
		t.Fatalf("result=%+v", result)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Fatalf("matches=%+v", matches)
	}
	msgs, err := st.ReceiveMessages(account, "evt-sns-sub", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected SNS fan-out to queue, got %d messages", len(msgs))
	}
	if !strings.Contains(string(msgs[0].Body), "noctaxris.lab") && !strings.Contains(string(msgs[0].Body), `"via"`) {
		// SNS envelope wraps EventBridge body; look for detail payload
		if !strings.Contains(string(msgs[0].Body), "via") {
			t.Fatalf("Body=%q want eventbridge payload via SNS", msgs[0].Body)
		}
	}
}

func TestPutEventsSkipsLambdaWithoutResourcePolicy(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	zip := testZip(t, map[string]string{"app.py": "def handler(e,c): return e"})
	fn, err := st.CreateFunction(store.CreateFunctionMeta{
		AccountID: account, Region: "us-east-1", FunctionName: "eb-no-policy",
		Runtime: store.LambdaRuntimePython312, RoleARN: "arn:aws:iam::" + account + ":role/lambda",
		Handler: "app.handler", Zip: zip,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutRule(account, "us-east-1", "default", "lambda-deny-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "lambda-deny-rule", []store.EventTargetInput{{
		ID:  "1",
		ARN: fn.FunctionARN,
	}}); err != nil {
		t.Fatal(err)
	}
	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source: "noctaxris.lab", DetailType: "demo", Detail: `{"ok":true}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("matches=%+v want none without function policy", matches)
	}
	if _, err := st.LatestAsyncInvocation(account, fn.FunctionName); err == nil {
		t.Fatal("expected no async invoke without resource policy")
	}
}

func TestPutEventsDeliversToLambdaWithResourcePolicy(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	zip := testZip(t, map[string]string{"app.py": "def handler(e,c): return e"})
	fn, err := st.CreateFunction(store.CreateFunctionMeta{
		AccountID: account, Region: "us-east-1", FunctionName: "eb-policy-fn",
		Runtime: store.LambdaRuntimePython312, RoleARN: "arn:aws:iam::" + account + ":role/lambda",
		Handler: "app.handler", Zip: zip,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutRule(account, "us-east-1", "default", "lambda-ok-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	ruleARN := store.EventRuleARN("us-east-1", account, "default", "lambda-ok-rule")
	if _, err := st.AddFunctionPermission(account, fn.FunctionName, "eb-invoke", "lambda:InvokeFunction",
		"events.amazonaws.com", account, ruleARN); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "lambda-ok-rule", []store.EventTargetInput{{
		ID:  "1",
		ARN: fn.FunctionARN,
	}}); err != nil {
		t.Fatal(err)
	}
	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source: "noctaxris.lab", DetailType: "demo", Detail: `{"via":"lambda-policy"}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Fatalf("matches=%+v", matches)
	}
	job, err := st.LatestAsyncInvocation(account, fn.FunctionName)
	if err != nil {
		t.Fatalf("expected resource-policy async invoke: %v", err)
	}
	if !strings.Contains(job.EventJSON, "lambda-policy") && !strings.Contains(job.EventJSON, "noctaxris.lab") {
		t.Fatalf("EventJSON=%q want eventbridge body", job.EventJSON)
	}
}

func TestPutTargetsAllowsOmitRoleArnForKinesis(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.PutRule(account, "us-east-1", "default", "kinesis-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "kinesis-rule", []store.EventTargetInput{{
		ID:  "1",
		ARN: "arn:aws:kinesis:us-east-1:" + account + ":stream/lab",
	}}); err != nil {
		t.Fatalf("PutTargets without RoleArn should accept: %v", err)
	}
}

func TestPutEventsLogsTargetWithoutRoleArnUsesResourcePolicy(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.CreateLogGroup(account, "us-east-1", "/eb/policy"); err != nil {
		t.Fatal(err)
	}
	logARN := store.LogGroupARN("us-east-1", account, "/eb/policy")
	if _, err := st.PutRule(account, "us-east-1", "default", "logs-pol-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	ruleARN := store.EventRuleARN("us-east-1", account, "default", "logs-pol-rule")
	if err := st.PutTargets(account, "default", "logs-pol-rule", []store.EventTargetInput{{
		ID: "1", ARN: logARN,
	}}); err != nil {
		t.Fatal(err)
	}

	// Without policy: PutEvents succeeds but no delivery.
	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source: "noctaxris.lab", DetailType: "demo", Detail: `{"via":"no-policy"}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("matches=%+v want none without logs resource policy", matches)
	}
	events, err := st.GetLogEvents(account, "/eb/policy", store.LabEventBridgeLogStream, 0, 0, true, 10)
	if err == nil && len(events) != 0 {
		t.Fatalf("expected no log events without policy, got %d", len(events))
	}

	pol := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":["logs:PutLogEvents","logs:CreateLogStream"],"Resource":"` + logARN + `","Condition":{"ArnEquals":{"aws:SourceArn":"` + ruleARN + `"}}}]}`
	if _, err := st.PutLogsResourcePolicy(account, "EventBridgeToLogs", pol); err != nil {
		t.Fatal(err)
	}
	result, err = st.PutEvents(account, []store.PutEventsEntry{{
		Source: "noctaxris.lab", DetailType: "demo", Detail: `{"via":"logs-policy"}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err = st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Fatalf("matches=%+v want 1 with logs resource policy", matches)
	}
	events, err = st.GetLogEvents(account, "/eb/policy", store.LabEventBridgeLogStream, 0, 0, true, 10)
	if err != nil || len(events) == 0 {
		t.Fatalf("log events=%d err=%v", len(events), err)
	}
	if !strings.Contains(events[0].Message, "logs-policy") {
		t.Fatalf("message=%q want payload", events[0].Message)
	}
}

func TestPutEventsKinesisTargetWithoutRoleArnUsesResourcePolicy(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	stream, err := st.CreateKinesisStream(account, "us-east-1", "eb-pol-stream", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutRule(account, "us-east-1", "default", "kinesis-pol-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "kinesis-pol-rule", []store.EventTargetInput{{
		ID: "1", ARN: stream.StreamARN,
	}}); err != nil {
		t.Fatal(err)
	}
	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source: "noctaxris.lab", DetailType: "demo", Detail: `{"via":"no-kinesis-policy"}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("matches=%+v want none without kinesis resource policy", matches)
	}

	pol := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"kinesis:PutRecord","Resource":"` + stream.StreamARN + `"}]}`
	if err := st.PutKinesisResourcePolicy(account, stream.StreamName, pol); err != nil {
		t.Fatal(err)
	}
	result, err = st.PutEvents(account, []store.PutEventsEntry{{
		Source: "noctaxris.lab", DetailType: "demo", Detail: `{"via":"kinesis-policy"}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err = st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Fatalf("matches=%+v want 1 with kinesis resource policy", matches)
	}
	it, err := st.GetKinesisShardIterator(account, stream.StreamName, store.LabKinesisShardID(0), "TRIM_HORIZON", "")
	if err != nil {
		t.Fatal(err)
	}
	recs, _, err := st.GetKinesisRecords(account, it, 10)
	if err != nil || len(recs) == 0 {
		t.Fatalf("kinesis recs=%d err=%v", len(recs), err)
	}
	if !strings.Contains(string(recs[0].Data), "kinesis-policy") {
		t.Fatalf("data=%q want payload", recs[0].Data)
	}
}

func TestPutEventsSFNTargetWithoutRoleArnUsesResourcePolicy(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	def := `{"StartAt":"Hello","States":{"Hello":{"Type":"Pass","Result":{"ok":true},"End":true}}}`
	sm, err := st.CreateSFNStateMachine(account, "us-east-1", "eb-pol-sm", def, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutRule(account, "us-east-1", "default", "sfn-pol-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "sfn-pol-rule", []store.EventTargetInput{{
		ID: "1", ARN: sm.StateMachineARN,
	}}); err != nil {
		t.Fatal(err)
	}
	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source: "noctaxris.lab", DetailType: "demo", Detail: `{"via":"no-sfn-policy"}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("matches=%+v want none without sfn resource policy", matches)
	}

	pol := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"states:StartExecution","Resource":"` + sm.StateMachineARN + `"}]}`
	if err := st.PutSFNResourcePolicy(account, sm.StateMachineARN, pol); err != nil {
		t.Fatal(err)
	}
	result, err = st.PutEvents(account, []store.PutEventsEntry{{
		Source: "noctaxris.lab", DetailType: "demo", Detail: `{"via":"sfn-policy"}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err = st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Fatalf("matches=%+v want 1 with sfn resource policy", matches)
	}
}

func TestPutEventsRoleArnRequiresRoleIdentityAllow(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	roleARN, err := st.CreateRole(account, "evt-deliver", trust)
	if err != nil {
		t.Fatal(err)
	}
	queue, err := st.CreateQueue(account, "us-east-1", "127.0.0.1:4566", "evt-role-deny", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutRule(account, "us-east-1", "default", "role-deny-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "role-deny-rule", []store.EventTargetInput{{
		ID:      "1",
		ARN:     queue.QueueARN,
		RoleARN: roleARN,
	}}); err != nil {
		t.Fatal(err)
	}

	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "noctaxris.lab",
		DetailType: "demo",
		Detail:     `{"ok":true}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("matches=%+v want none when role lacks SendMessage", matches)
	}
	msgs, err := st.ReceiveMessages(account, "evt-role-deny", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Fatalf("expected no delivery, got %d", len(msgs))
	}
}

func TestPutEventsRoleArnDeliversWithRoleIdentityAllow(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	roleARN, err := st.CreateRole(account, "evt-deliver-ok", trust)
	if err != nil {
		t.Fatal(err)
	}
	allow := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"}]}`
	if err := st.PutInlinePolicy(roleARN, "deliver", allow); err != nil {
		t.Fatal(err)
	}
	queue, err := st.CreateQueue(account, "us-east-1", "127.0.0.1:4566", "evt-role-ok", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutRule(account, "us-east-1", "default", "role-ok-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "role-ok-rule", []store.EventTargetInput{{
		ID:      "1",
		ARN:     queue.QueueARN,
		RoleARN: roleARN,
	}}); err != nil {
		t.Fatal(err)
	}

	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "noctaxris.lab",
		DetailType: "demo",
		Detail:     `{"ok":true}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Fatalf("matches=%+v", matches)
	}
	msgs, err := st.ReceiveMessages(account, "evt-role-ok", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected RoleArn delivery, got %d", len(msgs))
	}
}

func TestPutEventsInputPathExtractsDetail(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.PutRule(account, "us-east-1", "default", "path-rule", `{"source":["noctaxris.lab"]}`, "", store.RuleStateEnabled); err != nil {
		t.Fatal(err)
	}
	queue, err := st.CreateQueue(account, "us-east-1", "127.0.0.1:4566", "evt-inputpath", nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sqs:SendMessage","Resource":"*"}]}`
	if err := st.SetQueueAttributes(account, "evt-inputpath", map[string]string{"Policy": policy}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTargets(account, "default", "path-rule", []store.EventTargetInput{{
		ID:        "1",
		ARN:       queue.QueueARN,
		InputPath: "$.detail",
	}}); err != nil {
		t.Fatal(err)
	}
	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "noctaxris.lab",
		DetailType: "demo",
		Detail:     `{"ok":true,"n":2}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil || len(matches) != 1 {
		t.Fatalf("matches=%v err=%v", matches, err)
	}
	msgs, err := st.ReceiveMessages(account, "evt-inputpath", 1)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("msgs=%v err=%v", msgs, err)
	}
	body := string(msgs[0].Body)
	if !strings.Contains(body, `"ok":true`) || strings.Contains(body, `"detail-type"`) {
		t.Fatalf("Body=%q want detail only", body)
	}
}
