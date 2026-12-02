package store

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/identity"
)

// ParseEventBusARN parses arn:aws:events:region:account:event-bus/NAME.
func ParseEventBusARN(arn string) (region, accountID, busName string, ok bool) {
	arn = strings.TrimSpace(arn)
	parts := strings.Split(arn, ":")
	if len(parts) < 6 || parts[0] != "arn" || parts[2] != "events" {
		return "", "", "", false
	}
	resource := strings.Join(parts[5:], ":")
	if !strings.HasPrefix(resource, "event-bus/") {
		return "", "", "", false
	}
	busName = strings.TrimPrefix(resource, "event-bus/")
	if busName == "" {
		return "", "", "", false
	}
	return parts[3], parts[4], busName, true
}

// ResolveEventBusRef resolves a bus name or ARN to owner account and bus name.
// Bare names use callerAccountID.
func ResolveEventBusRef(callerAccountID, busNameOrARN string) (ownerAccountID, busName string, ok bool) {
	busNameOrARN = strings.TrimSpace(busNameOrARN)
	if busNameOrARN == "" {
		return callerAccountID, DefaultEventBusName, true
	}
	if _, acct, name, parsed := ParseEventBusARN(busNameOrARN); parsed {
		return acct, name, true
	}
	return callerAccountID, normalizeEventBusName(busNameOrARN), true
}

// PutEventBusPolicy replaces the bus resource policy JSON (lab PutPermission depth).
func (s *Store) PutEventBusPolicy(accountID, busName, policyJSON string) error {
	busName = normalizeEventBusName(busName)
	if busName == DefaultEventBusName {
		if err := s.ensureDefaultEventBus(accountID, DefaultEventsRegion); err != nil {
			return err
		}
	}
	if _, err := s.GetEventBus(accountID, busName); err != nil {
		return err
	}
	policyJSON = strings.TrimSpace(policyJSON)
	if policyJSON != "" && !json.Valid([]byte(policyJSON)) {
		return fmt.Errorf("put event bus policy: invalid json")
	}
	if eventBusPolicyGrantsPublicAccess(policyJSON) {
		return ErrEventBusPublicPolicy
	}
	_, err := s.db.Exec(
		`UPDATE event_buses SET policy_json = ? WHERE account_id = ? AND bus_name = ?`,
		policyJSON, accountID, busName,
	)
	if err != nil {
		return fmt.Errorf("put event bus policy: %w", err)
	}
	return nil
}

// PutEventBusPermission appends an Allow statement for events:PutEvents (lab PutPermission).
// Optional condition is an IAM Condition object (e.g. StringEquals aws:SourceAccount).
func (s *Store) PutEventBusPermission(accountID, busName, statementID, principal string, actions []string, condition map[string]any) error {
	bus, err := s.DescribeEventBus(accountID, busName)
	if err != nil {
		return err
	}
	statementID = strings.TrimSpace(statementID)
	principal = strings.TrimSpace(principal)
	if statementID == "" || principal == "" {
		return fmt.Errorf("put permission: StatementId and Principal are required")
	}
	if len(actions) == 0 {
		actions = []string{"events:PutEvents"}
	}
	doc := map[string]any{
		"Version":   "2012-10-17",
		"Statement": []any{},
	}
	if strings.TrimSpace(bus.Policy) != "" {
		if err := json.Unmarshal([]byte(bus.Policy), &doc); err != nil {
			return fmt.Errorf("put permission: existing policy: %w", err)
		}
	}
	stmts, _ := doc["Statement"].([]any)
	for _, raw := range stmts {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if sid, _ := m["Sid"].(string); sid == statementID {
			return fmt.Errorf("put permission: statement id already exists")
		}
	}
	principalObj := map[string]any{}
	if strings.Contains(principal, "amazonaws.com") {
		principalObj["Service"] = principal
	} else {
		principalObj["AWS"] = principal
	}
	var actionVal any = actions
	if len(actions) == 1 {
		actionVal = actions[0]
	}
	stmt := map[string]any{
		"Sid":       statementID,
		"Effect":    "Allow",
		"Principal": principalObj,
		"Action":    actionVal,
		"Resource":  bus.ARN,
	}
	if len(condition) > 0 {
		stmt["Condition"] = condition
	}
	stmts = append(stmts, stmt)
	doc["Statement"] = stmts
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return s.PutEventBusPolicy(accountID, busName, string(raw))
}

// EvaluateEventBusPutEvents reports whether caller may PutEvents on the bus (dual-eval).
func EvaluateEventBusPutEvents(caller identity.Principal, identityDocs []string, bus EventBus, region string, conditionKeys map[string]string) authz.Decision {
	ctx := authz.RequestContext{
		Principal:     caller,
		Action:        "events:PutEvents",
		Resource:      bus.ARN,
		Region:        region,
		ConditionKeys: conditionKeys,
	}
	return authz.EvaluateResourceAccess(authz.ResourceAccessRequest{
		Caller:            ctx,
		IdentityDocs:      identityDocs,
		ResourcePolicyDoc: bus.Policy,
		ResourceAccountID: bus.AccountID,
	})
}

// RemoveEventBusPermission removes a statement by Sid from the bus policy.
func (s *Store) RemoveEventBusPermission(accountID, busName, statementID string) error {
	bus, err := s.DescribeEventBus(accountID, busName)
	if err != nil {
		return err
	}
	statementID = strings.TrimSpace(statementID)
	if statementID == "" {
		return fmt.Errorf("remove permission: StatementId is required")
	}
	if strings.TrimSpace(bus.Policy) == "" {
		return fmt.Errorf("remove permission: statement not found")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(bus.Policy), &doc); err != nil {
		return fmt.Errorf("remove permission: existing policy: %w", err)
	}
	stmts, _ := doc["Statement"].([]any)
	filtered := make([]any, 0, len(stmts))
	found := false
	for _, raw := range stmts {
		m, ok := raw.(map[string]any)
		if !ok {
			filtered = append(filtered, raw)
			continue
		}
		if sid, _ := m["Sid"].(string); sid == statementID {
			found = true
			continue
		}
		filtered = append(filtered, m)
	}
	if !found {
		return fmt.Errorf("remove permission: statement not found")
	}
	doc["Statement"] = filtered
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return s.PutEventBusPolicy(accountID, busName, string(raw))
}

// EventRuleRef is a rule located by name or rule ARN.
type EventRuleRef struct {
	AccountID string
	Region    string
	BusName   string
	RuleName  string
}

// ParseEventRuleARN parses arn:aws:events:region:account:rule/name
// and arn:aws:events:region:account:rule/bus/name.
func ParseEventRuleARN(arn string) (region, accountID, busName, ruleName string, ok bool) {
	arn = strings.TrimSpace(arn)
	parts := strings.Split(arn, ":")
	if len(parts) < 6 || parts[0] != "arn" || parts[2] != "events" || parts[4] == "" {
		return "", "", "", "", false
	}
	resource := strings.Join(parts[5:], ":")
	if !strings.HasPrefix(resource, "rule/") {
		return "", "", "", "", false
	}
	rest := strings.TrimPrefix(resource, "rule/")
	segs := strings.Split(rest, "/")
	switch len(segs) {
	case 1:
		if segs[0] == "" {
			return "", "", "", "", false
		}
		return parts[3], parts[4], DefaultEventBusName, segs[0], true
	case 2:
		if segs[0] == "" || segs[1] == "" {
			return "", "", "", "", false
		}
		return parts[3], parts[4], segs[0], segs[1], true
	default:
		return "", "", "", "", false
	}
}

// ResolveEventRuleRef resolves a rule name or rule ARN plus an optional bus name or bus ARN.
// Bare names use callerAccountID. A rule ARN and EventBusName that name different owners or buses is an error.
func ResolveEventRuleRef(callerAccountID, callerRegion, nameOrARN, busNameOrARN string) (EventRuleRef, error) {
	nameOrARN = strings.TrimSpace(nameOrARN)
	if nameOrARN == "" {
		return EventRuleRef{}, fmt.Errorf("rule name is required")
	}
	if callerRegion == "" {
		callerRegion = DefaultEventsRegion
	}
	if strings.HasPrefix(nameOrARN, "arn:") {
		region, accountID, busName, ruleName, ok := ParseEventRuleARN(nameOrARN)
		if !ok {
			return EventRuleRef{}, fmt.Errorf("rule ARN is invalid")
		}
		if region == "" {
			region = callerRegion
		}
		if strings.TrimSpace(busNameOrARN) != "" {
			owner, resolvedBus, busOK := ResolveEventBusRef(accountID, busNameOrARN)
			if !busOK || owner != accountID || normalizeEventBusName(resolvedBus) != normalizeEventBusName(busName) {
				return EventRuleRef{}, fmt.Errorf("EventBusName does not match the rule ARN")
			}
		}
		return EventRuleRef{
			AccountID: accountID,
			Region:    region,
			BusName:   busName,
			RuleName:  ruleName,
		}, nil
	}
	owner, busName, ok := ResolveEventBusRef(callerAccountID, busNameOrARN)
	if !ok {
		return EventRuleRef{}, fmt.Errorf("EventBusName is invalid")
	}
	region := callerRegion
	if busRegion, _, _, parsed := ParseEventBusARN(strings.TrimSpace(busNameOrARN)); parsed && busRegion != "" {
		region = busRegion
	}
	return EventRuleRef{
		AccountID: owner,
		Region:    region,
		BusName:   busName,
		RuleName:  nameOrARN,
	}, nil
}

// eventBusPolicyGrantsPublicAccess reports whether any Allow statement uses
// Principal "*" or {"AWS":"*"} without an account-limiting condition.
// Empty documents are not public. Invalid JSON is not public here; the caller rejects it first.
func eventBusPolicyGrantsPublicAccess(policyJSON string) bool {
	policyJSON = strings.TrimSpace(policyJSON)
	if policyJSON == "" {
		return false
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(policyJSON), &doc); err != nil {
		return false
	}
	for _, stmt := range eventBusPolicyStatements(doc["Statement"]) {
		if eventBusStatementIsPublicAllow(stmt) {
			return true
		}
	}
	return false
}

func eventBusPolicyStatements(raw any) []map[string]any {
	switch stmts := raw.(type) {
	case map[string]any:
		return []map[string]any{stmts}
	case []any:
		out := make([]map[string]any, 0, len(stmts))
		for _, item := range stmts {
			m, ok := item.(map[string]any)
			if ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func eventBusStatementIsPublicAllow(stmt map[string]any) bool {
	effect, _ := stmt["Effect"].(string)
	if !strings.EqualFold(strings.TrimSpace(effect), "Allow") {
		return false
	}
	if !eventBusPrincipalIsWildcard(stmt["Principal"]) {
		return false
	}
	return !eventBusConditionLimitsAccount(stmt["Condition"])
}

func eventBusPrincipalIsWildcard(principal any) bool {
	switch p := principal.(type) {
	case string:
		return strings.TrimSpace(p) == "*"
	case map[string]any:
		return eventBusAWSPrincipalIsWildcard(p["AWS"]) || eventBusAWSPrincipalIsWildcard(p["Federated"])
	default:
		return false
	}
}

func eventBusAWSPrincipalIsWildcard(raw any) bool {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == "*"
	case []any:
		for _, item := range v {
			s, ok := item.(string)
			if ok && strings.TrimSpace(s) == "*" {
				return true
			}
		}
	}
	return false
}

func eventBusConditionLimitsAccount(raw any) bool {
	block, ok := raw.(map[string]any)
	if !ok || len(block) == 0 {
		return false
	}
	for op, payload := range block {
		kv, ok := payload.(map[string]any)
		if !ok {
			continue
		}
		opName := strings.TrimSpace(op)
		if strings.HasPrefix(opName, "ForAllValues:") {
			continue
		}
		base := eventBusConditionOperatorBase(opName)
		for key, value := range kv {
			switch key {
			case "aws:PrincipalAccount", "aws:SourceAccount":
				if base != "StringEquals" {
					continue
				}
				if eventBusConditionValuesExactAccount(value) {
					return true
				}
			case "aws:SourceArn", "aws:PrincipalArn":
				if base != "ArnLike" && base != "ArnEquals" {
					continue
				}
				if eventBusConditionValuesLimitAccount(value) {
					return true
				}
			}
		}
	}
	return false
}

func eventBusConditionOperatorBase(op string) string {
	op = strings.TrimSpace(op)
	switch {
	case strings.HasPrefix(op, "ForAnyValue:"):
		op = strings.TrimPrefix(op, "ForAnyValue:")
	case strings.HasPrefix(op, "ForAllValues:"):
		op = strings.TrimPrefix(op, "ForAllValues:")
	}
	return op
}

func eventBusConditionValuesExactAccount(raw any) bool {
	vals := eventBusConditionStrings(raw)
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		if !eventBusExactAccountID(v) {
			return false
		}
	}
	return true
}

func eventBusExactAccountID(v string) bool {
	if len(v) != 12 {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func eventBusConditionValuesLimitAccount(raw any) bool {
	vals := eventBusConditionStrings(raw)
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		if !eventBusValueLimitsAccount(v) {
			return false
		}
	}
	return true
}

func eventBusConditionStrings(raw any) []string {
	switch v := raw.(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	default:
		return nil
	}
}

func eventBusValueLimitsAccount(v string) bool {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "arn:") {
		return eventBusAccountScopedARN(v)
	}
	if len(v) != 12 {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func eventBusAccountScopedARN(v string) bool {
	if !strings.HasPrefix(v, "arn:") {
		return false
	}
	parts := strings.SplitN(v, ":", 6)
	if len(parts) < 6 {
		return false
	}
	acct := parts[4]
	if len(acct) != 12 {
		return false
	}
	for _, c := range acct {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
