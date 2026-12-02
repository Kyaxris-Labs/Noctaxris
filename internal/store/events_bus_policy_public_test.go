package store_test

import (
	"errors"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func TestPutEventsNoRuleIsSuccessWithNoDelivery(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	result, err := st.PutEvents(account, []store.PutEventsEntry{{
		Source:     "demo.source",
		DetailType: "demo",
		Detail:     `{}`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result.FailedEntryCount != 0 || len(result.Entries) != 1 || result.Entries[0].EventID == "" || result.Entries[0].ErrorCode != "" {
		t.Fatalf("result=%+v", result)
	}
	matches, err := st.GetPutEventsMatches(result.Entries[0].EventID)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("matches=%+v want none", matches)
	}
}

func TestPutEventBusPolicyPublicPrincipal(t *testing.T) {
	st := openEventsStore(t)
	account := "000000000001"
	if _, err := st.CreateEventBus(account, "us-east-1", "policy-bus"); err != nil {
		t.Fatal(err)
	}
	kept := `{"Version":"2012-10-17","Statement":[{"Sid":"Keep","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"events:PutEvents","Resource":"*"}]}`
	if err := st.PutEventBusPolicy(account, "policy-bus", kept); err != nil {
		t.Fatal(err)
	}

	public := `{"Version":"2012-10-17","Statement":[{"Sid":"Public","Effect":"Allow","Principal":"*","Action":"events:PutEvents","Resource":"*"}]}`
	if !errors.Is(st.PutEventBusPolicy(account, "policy-bus", public), store.ErrEventBusPublicPolicy) {
		t.Fatal("Principal * without an account condition must be PublicPolicyException")
	}
	awsStar := `{"Version":"2012-10-17","Statement":[{"Sid":"Public","Effect":"Allow","Principal":{"AWS":"*"},"Action":"events:PutEvents","Resource":"*"}]}`
	if !errors.Is(st.PutEventBusPolicy(account, "policy-bus", awsStar), store.ErrEventBusPublicPolicy) {
		t.Fatal(`Principal {"AWS":"*"} without an account condition must be PublicPolicyException`)
	}
	unrelated := `{"Version":"2012-10-17","Statement":[{"Sid":"Public","Effect":"Allow","Principal":{"AWS":"*"},"Action":"events:PutEvents","Resource":"*","Condition":{"StringEquals":{"aws:RequestedRegion":"us-east-1"}}}]}`
	if !errors.Is(st.PutEventBusPolicy(account, "policy-bus", unrelated), store.ErrEventBusPublicPolicy) {
		t.Fatal("unrelated condition key must be PublicPolicyException")
	}
	wrongOp := `{"Version":"2012-10-17","Statement":[{"Sid":"Public","Effect":"Allow","Principal":"*","Action":"events:PutEvents","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalArn":"arn:aws:iam::123456789012:root"}}}]}`
	if !errors.Is(st.PutEventBusPolicy(account, "policy-bus", wrongOp), store.ErrEventBusPublicPolicy) {
		t.Fatal("StringEquals on aws:PrincipalArn must not count as an account limit")
	}
	notEquals := `{"Version":"2012-10-17","Statement":[{"Sid":"Public","Effect":"Allow","Principal":"*","Action":"events:PutEvents","Resource":"*","Condition":{"StringNotEquals":{"aws:PrincipalAccount":"000000000000"}}}]}`
	if !errors.Is(st.PutEventBusPolicy(account, "policy-bus", notEquals), store.ErrEventBusPublicPolicy) {
		t.Fatal("StringNotEquals on aws:PrincipalAccount must not count as an account limit")
	}
	ifExists := `{"Version":"2012-10-17","Statement":[{"Sid":"Public","Effect":"Allow","Principal":"*","Action":"events:PutEvents","Resource":"*","Condition":{"StringEqualsIfExists":{"aws:SourceAccount":"123456789012"}}}]}`
	if !errors.Is(st.PutEventBusPolicy(account, "policy-bus", ifExists), store.ErrEventBusPublicPolicy) {
		t.Fatal("StringEqualsIfExists must not count as an account limit")
	}
	federated := `{"Version":"2012-10-17","Statement":[{"Sid":"Public","Effect":"Allow","Principal":{"Federated":"*"},"Action":"events:PutEvents","Resource":"*"}]}`
	if !errors.Is(st.PutEventBusPolicy(account, "policy-bus", federated), store.ErrEventBusPublicPolicy) {
		t.Fatal(`Principal {"Federated":"*"} must be PublicPolicyException`)
	}
	forAll := `{"Version":"2012-10-17","Statement":[{"Sid":"Public","Effect":"Allow","Principal":"*","Action":"events:PutEvents","Resource":"*","Condition":{"ForAllValues:StringEquals":{"aws:SourceAccount":"123456789012"}}}]}`
	if !errors.Is(st.PutEventBusPolicy(account, "policy-bus", forAll), store.ErrEventBusPublicPolicy) {
		t.Fatal("ForAllValues on an unset source account must not count as an account limit")
	}
	nameDigits := `{"Version":"2012-10-17","Statement":[{"Sid":"Public","Effect":"Allow","Principal":"*","Action":"events:PutEvents","Resource":"*","Condition":{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/*123456789012*"}}}]}`
	if !errors.Is(st.PutEventBusPolicy(account, "policy-bus", nameDigits), store.ErrEventBusPublicPolicy) {
		t.Fatal("a 12-digit run inside a wildcard account ARN must not count as an account limit")
	}

	bus, err := st.DescribeEventBus(account, "policy-bus")
	if err != nil {
		t.Fatal(err)
	}
	if bus.Policy != kept {
		t.Fatalf("rejected write must leave the previous policy, got %s", bus.Policy)
	}

	limited := `{"Version":"2012-10-17","Statement":[{"Sid":"Limited","Effect":"Allow","Principal":"*","Action":"events:PutEvents","Resource":"*","Condition":{"StringEquals":{"aws:SourceAccount":"123456789012"}}}]}`
	if err := st.PutEventBusPolicy(account, "policy-bus", limited); err != nil {
		t.Fatal(err)
	}
	bus, err = st.DescribeEventBus(account, "policy-bus")
	if err != nil {
		t.Fatal(err)
	}
	if bus.Policy == "" || bus.Policy == kept {
		t.Fatalf("source account condition must be stored, policy=%s", bus.Policy)
	}

	arnLike := `{"Version":"2012-10-17","Statement":[{"Sid":"Arn","Effect":"Allow","Principal":{"AWS":"*"},"Action":"events:DescribeRule","Resource":"*","Condition":{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::123456789012:*"}}}]}`
	if err := st.PutEventBusPolicy(account, "policy-bus", arnLike); err != nil {
		t.Fatalf("ArnLike account ARN: %v", err)
	}
}
