package server_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func TestEventBridgeSuiteAccountBusPolicy(t *testing.T) {
	srv, st, _ := newTestServerStore(t)
	handler := srv.Handler()
	now := time.Now().UTC().Truncate(time.Second)

	suite, err := st.SeedStandaloneAccount("bus-suite", testSecret)
	if err != nil {
		t.Fatal(err)
	}
	const otherPartner = "572194830661"

	create := mustEventsJSON(t, handler, "CreateEventBus", map[string]any{"Name": "shared-bus"}, now)
	if create.Code != http.StatusOK {
		t.Fatalf("CreateEventBus status=%d body=%q", create.Code, create.Body.String())
	}
	putRule := mustEventsJSON(t, handler, "PutRule", map[string]any{
		"Name":         "shared-rule",
		"EventBusName": "shared-bus",
		"EventPattern": `{"source":["demo.partner"]}`,
		"State":        "ENABLED",
	}, now)
	if putRule.Code != http.StatusOK {
		t.Fatalf("PutRule status=%d body=%q", putRule.Code, putRule.Body.String())
	}
	busARN := store.EventBusARN(testRegion, testAccountID, "shared-bus")
	ruleARN := store.EventRuleARN(testRegion, testAccountID, "shared-bus", "shared-rule")
	root := "arn:aws:iam::" + suite.AccountID + ":root"
	policy := `{"Version":"2012-10-17","Statement":[` +
		`{"Sid":"Publish","Effect":"Allow","Principal":{"AWS":"` + root + `"},"Action":"events:PutEvents","Resource":"` + busARN + `"},` +
		`{"Sid":"RuleRead","Effect":"Allow","Principal":{"AWS":"` + root + `"},"Action":["events:DescribeRule","events:ListTargetsByRule"],"Resource":"` + ruleARN + `"}]}`
	if err := st.PutEventBusPolicy(testAccountID, "shared-bus", policy); err != nil {
		t.Fatal(err)
	}

	desc := mustEventsJSONWithCreds(t, handler, "DescribeRule", map[string]any{"Name": ruleARN}, suite.AccessKeyID, suite.SecretAccessKey, now)
	if desc.Code != http.StatusOK || !strings.Contains(desc.Body.String(), "shared-rule") {
		t.Fatalf("suite DescribeRule status=%d body=%q", desc.Code, desc.Body.String())
	}
	put := mustEventsJSONWithCreds(t, handler, "PutEvents", map[string]any{
		"Entries": []map[string]any{{
			"Source":       "demo.partner",
			"DetailType":   "probe",
			"Detail":       `{"ok":true}`,
			"EventBusName": busARN,
		}},
	}, suite.AccessKeyID, suite.SecretAccessKey, now)
	if put.Code != http.StatusOK {
		t.Fatalf("suite PutEvents status=%d body=%q", put.Code, put.Body.String())
	}

	lockedBus := mustEventsJSON(t, handler, "CreateEventBus", map[string]any{"Name": "locked-bus"}, now)
	if lockedBus.Code != http.StatusOK {
		t.Fatalf("locked bus status=%d body=%q", lockedBus.Code, lockedBus.Body.String())
	}
	lockedARN := store.EventBusARN(testRegion, testAccountID, "locked-bus")
	locked := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["events:PutEvents","events:DescribeRule","events:ListTargetsByRule"],"Resource":"` + lockedARN + `","Condition":{"StringEquals":{"aws:SourceAccount":"` + otherPartner + `"}}}]}`
	if err := st.PutEventBusPolicy(testAccountID, "locked-bus", locked); err != nil {
		t.Fatal(err)
	}
	deniedPut := mustEventsJSONWithCreds(t, handler, "PutEvents", map[string]any{
		"Entries": []map[string]any{{
			"Source":       "demo.partner",
			"DetailType":   "probe",
			"Detail":       `{"ok":true}`,
			"EventBusName": lockedARN,
		}},
	}, suite.AccessKeyID, suite.SecretAccessKey, now)
	if deniedPut.Code != http.StatusForbidden || !strings.Contains(deniedPut.Body.String(), "AccessDeniedException") {
		t.Fatalf("locked PutEvents status=%d body=%q", deniedPut.Code, deniedPut.Body.String())
	}
	missingRule := store.EventRuleARN(testRegion, testAccountID, "locked-bus", "missing-rule")
	deniedRead := mustEventsJSONWithCreds(t, handler, "DescribeRule", map[string]any{"Name": missingRule}, suite.AccessKeyID, suite.SecretAccessKey, now)
	if deniedRead.Code != http.StatusForbidden || !strings.Contains(deniedRead.Body.String(), "AccessDeniedException") || strings.Contains(deniedRead.Body.String(), "ResourceNotFoundException") {
		t.Fatalf("locked DescribeRule status=%d body=%q", deniedRead.Code, deniedRead.Body.String())
	}
}
