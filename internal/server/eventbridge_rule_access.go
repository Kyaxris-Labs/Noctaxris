package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

// prepareEventsRuleRead resolves a rule name or ARN and authorizes the read.
// On failure it writes the API error and returns false.
func (s *Server) prepareEventsRuleRead(
	w http.ResponseWriter,
	r *http.Request,
	body []byte,
	requestID, eventID string,
	verified *authn.Verified,
	readOnly bool,
	nameOrARN, busNameOrARN, action, deniedMessage string,
) (store.EventRuleRef, bool) {
	ref, err := store.ResolveEventRuleRef(verified.AccountID, s.eventsRegion(verified), nameOrARN, busNameOrARN)
	if err != nil {
		s.writeEventsError(w, r, body, requestID, http.StatusBadRequest, "ValidationException",
			err.Error(), readOnly, eventID, verified)
		return store.EventRuleRef{}, false
	}
	allowed, err := s.authorizeEventsRuleRead(verified, action, ref)
	if err != nil {
		s.writeEventsError(w, r, body, requestID, http.StatusInternalServerError, "InternalFailure",
			"Unable to authorize rule.", readOnly, eventID, verified)
		return store.EventRuleRef{}, false
	}
	if !allowed {
		s.writeEventsError(w, r, body, requestID, http.StatusForbidden, "AccessDeniedException",
			deniedMessage, readOnly, eventID, verified)
		return store.EventRuleRef{}, false
	}
	return ref, true
}

// authorizeEventsRuleRead authorizes DescribeRule or ListTargetsByRule.
// Same-account callers use identity evaluation only.
// A caller in another account is allowed only when identity and the bus
// resource policy both allow the action on the rule ARN.
func (s *Server) authorizeEventsRuleRead(verified *authn.Verified, action string, ref store.EventRuleRef) (bool, error) {
	ruleARN := store.EventRuleARN(ref.Region, ref.AccountID, ref.BusName, ref.RuleName)
	if ref.AccountID == "" || ref.AccountID == verified.AccountID {
		return s.authorizeEvents(verified, action, ruleARN), nil
	}
	// GetEventBus does not create a missing default bus. A denied read must not
	// materialize the other account's bus.
	bus, err := s.store.GetEventBus(ref.AccountID, ref.BusName)
	if errors.Is(err, store.ErrNoSuchEventBus) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// A grant whose Resource is the bus ARN covers rules on that bus.
	// EvaluateResourceAccess still sees the rule ARN.
	policy := eventsBusPolicyCoveringRule(bus.Policy, bus.ARN, ruleARN)
	allowed := s.authorizeDataplaneOR(verified, action, ruleARN, bus.AccountID,
		func(caller authz.RequestContext, identityDocs []string, resourceAccountID string) authz.Decision {
			if caller.ConditionKeys == nil {
				caller.ConditionKeys = map[string]string{}
			}
			caller.ConditionKeys["aws:SourceAccount"] = verified.AccountID
			return authz.EvaluateResourceAccess(authz.ResourceAccessRequest{
				Caller:            caller,
				IdentityDocs:      identityDocs,
				ResourcePolicyDoc: policy,
				ResourceAccountID: resourceAccountID,
			})
		})
	return allowed, nil
}

// eventsBusPolicyCoveringRule copies a bus policy so an exact bus ARN resource
// also names the rule ARN. The stored policy is not modified.
func eventsBusPolicyCoveringRule(policy, busARN, ruleARN string) string {
	policy = strings.TrimSpace(policy)
	if policy == "" || busARN == "" || ruleARN == "" || busARN == ruleARN {
		return policy
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(policy), &doc); err != nil {
		return policy
	}
	changed := false
	switch stmts := doc["Statement"].(type) {
	case []any:
		for i, raw := range stmts {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if eventsStatementCoversBusARN(m, busARN, ruleARN) {
				stmts[i] = m
				changed = true
			}
		}
		if changed {
			doc["Statement"] = stmts
		}
	case map[string]any:
		changed = eventsStatementCoversBusARN(stmts, busARN, ruleARN)
	default:
		return policy
	}
	if !changed {
		return policy
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return policy
	}
	return string(out)
}

func eventsStatementCoversBusARN(stmt map[string]any, busARN, ruleARN string) bool {
	switch res := stmt["Resource"].(type) {
	case string:
		if res != busARN {
			return false
		}
		stmt["Resource"] = []any{busARN, ruleARN}
		return true
	case []any:
		hasBus := false
		hasRule := false
		for _, item := range res {
			s, _ := item.(string)
			if s == busARN {
				hasBus = true
			}
			if s == ruleARN {
				hasRule = true
			}
		}
		if !hasBus || hasRule {
			return false
		}
		stmt["Resource"] = append(res, ruleARN)
		return true
	default:
		return false
	}
}
