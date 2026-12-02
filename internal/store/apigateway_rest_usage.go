package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const usageTokenScale int64 = 1_000_000

const usageThrottleMax = 1_000_000
const usageQuotaMax = 2_000_000_000

func (t RestUsagePlanThrottle) active() bool {
	return t.RateLimit > 0 || t.BurstLimit > 0
}

func (t RestUsagePlanThrottle) validate() error {
	if math.IsNaN(t.RateLimit) || math.IsInf(t.RateLimit, 0) || t.RateLimit < 0 || t.BurstLimit < 0 {
		return fmt.Errorf("%w: throttle", ErrAPIGatewayBadRequest)
	}
	if t.RateLimit > usageThrottleMax || t.BurstLimit > usageThrottleMax {
		return fmt.Errorf("%w: throttle exceeds supported limit", ErrAPIGatewayBadRequest)
	}
	return nil
}

func (q RestUsagePlanQuota) active() bool {
	return q.Limit > 0 && validUsageQuotaPeriod(q.Period)
}

func (q RestUsagePlanQuota) validate() error {
	if q.Limit == 0 && q.Period == "" {
		return nil
	}
	if q.Limit <= 0 || q.Limit > usageQuotaMax || !validUsageQuotaPeriod(q.Period) {
		return fmt.Errorf("%w: quota requires limit and period DAY, WEEK, or MONTH", ErrAPIGatewayBadRequest)
	}
	return nil
}

func validUsageQuotaPeriod(period string) bool {
	switch period {
	case "DAY", "WEEK", "MONTH":
		return true
	default:
		return false
	}
}

// usageQuotaWindowStart is the UTC calendar start for DAY, WEEK (Monday), or MONTH.
func usageQuotaWindowStart(period string, now time.Time) (int64, bool) {
	if !validUsageQuotaPeriod(period) {
		return 0, false
	}
	now = now.UTC()
	switch period {
	case "DAY":
		y, m, d := now.Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix(), true
	case "WEEK":
		y, m, d := now.Date()
		midnight := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
		delta := (int(midnight.Weekday()) + 6) % 7
		return midnight.AddDate(0, 0, -delta).Unix(), true
	case "MONTH":
		y, m, _ := now.Date()
		return time.Date(y, m, 1, 0, 0, 0, 0, time.UTC).Unix(), true
	default:
		return 0, false
	}
}

func usageThrottleCapacity(rate float64, burst int) int {
	if burst > 0 {
		return burst
	}
	if rate <= 0 {
		return 0
	}
	if rate < 1 {
		return 1
	}
	c := int(math.Ceil(rate))
	if c < 1 {
		return 1
	}
	return c
}

// ParseRestUsagePlanThrottle reads throttle.rateLimit and throttle.burstLimit.
// A nil value means no throttle.
func ParseRestUsagePlanThrottle(raw any) (RestUsagePlanThrottle, error) {
	if raw == nil {
		return RestUsagePlanThrottle{}, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return RestUsagePlanThrottle{}, fmt.Errorf("%w: throttle must be an object", ErrAPIGatewayBadRequest)
	}
	var out RestUsagePlanThrottle
	if v, ok := lookupAny(m, "rateLimit", "RateLimit"); ok && v != nil {
		f, ok := floatFromJSON(v)
		if !ok || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
			return RestUsagePlanThrottle{}, fmt.Errorf("%w: throttle.rateLimit", ErrAPIGatewayBadRequest)
		}
		out.RateLimit = f
	}
	if v, ok := lookupAny(m, "burstLimit", "BurstLimit"); ok && v != nil {
		n, ok := intFromJSON(v)
		if !ok || n < 0 {
			return RestUsagePlanThrottle{}, fmt.Errorf("%w: throttle.burstLimit", ErrAPIGatewayBadRequest)
		}
		out.BurstLimit = n
	}
	if err := out.validate(); err != nil {
		return RestUsagePlanThrottle{}, err
	}
	return out, nil
}

// ParseRestUsagePlanQuota reads quota.limit and quota.period.
// A nil value means no quota.
func ParseRestUsagePlanQuota(raw any) (RestUsagePlanQuota, error) {
	if raw == nil {
		return RestUsagePlanQuota{}, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return RestUsagePlanQuota{}, fmt.Errorf("%w: quota must be an object", ErrAPIGatewayBadRequest)
	}
	var out RestUsagePlanQuota
	if v, ok := lookupAny(m, "limit", "Limit"); ok && v != nil {
		n, ok := intFromJSON(v)
		if !ok || n < 0 {
			return RestUsagePlanQuota{}, fmt.Errorf("%w: quota.limit", ErrAPIGatewayBadRequest)
		}
		out.Limit = n
	}
	if v, ok := lookupAny(m, "period", "Period"); ok && v != nil {
		s, ok := v.(string)
		if !ok {
			return RestUsagePlanQuota{}, fmt.Errorf("%w: quota.period", ErrAPIGatewayBadRequest)
		}
		out.Period = strings.ToUpper(strings.TrimSpace(s))
	}
	if err := out.validate(); err != nil {
		return RestUsagePlanQuota{}, err
	}
	return out, nil
}

func lookupAny(m map[string]any, keys ...string) (any, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v, true
		}
	}
	return nil, false
}

func floatFromJSON(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func intFromJSON(v any) (int, bool) {
	f, ok := floatFromJSON(v)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) {
		return 0, false
	}
	if f > math.MaxInt || f < math.MinInt {
		return 0, false
	}
	return int(f), true
}

// UpdateRestUsagePlanLimits replaces throttle and quota when the corresponding
// pointer is non-nil. A nil pointer leaves that side unchanged. Zero values clear it.
func (s *Store) UpdateRestUsagePlanLimits(accountID, usagePlanID string, throttle *RestUsagePlanThrottle, quota *RestUsagePlanQuota) (RestUsagePlan, error) {
	cur, err := s.GetRestUsagePlan(accountID, usagePlanID)
	if err != nil {
		return RestUsagePlan{}, err
	}
	if throttle != nil {
		if err := throttle.validate(); err != nil {
			return RestUsagePlan{}, err
		}
		cur.Throttle = *throttle
	}
	if quota != nil {
		if err := quota.validate(); err != nil {
			return RestUsagePlan{}, err
		}
		cur.Quota = *quota
	}
	res, err := s.db.Exec(
		`UPDATE apigw_usage_plans
		 SET throttle_rate = ?, throttle_burst = ?, quota_limit = ?, quota_period = ?
		 WHERE account_id = ? AND usage_plan_id = ?`,
		cur.Throttle.RateLimit, cur.Throttle.BurstLimit, cur.Quota.Limit, cur.Quota.Period,
		accountID, usagePlanID,
	)
	if err != nil {
		return RestUsagePlan{}, fmt.Errorf("update usage plan limits: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return RestUsagePlan{}, ErrAPIGatewayNotFound
	}
	return s.GetRestUsagePlan(accountID, usagePlanID)
}

// ApplyRestUsagePlanPatches applies AWS patchOperations for throttle and quota.
// Returned pointers are nil when that side was not touched.
func ApplyRestUsagePlanPatches(cur RestUsagePlan, raw any) (*RestUsagePlanThrottle, *RestUsagePlanQuota, error) {
	ops, err := parseUsagePlanPatchOps(raw)
	if err != nil {
		return nil, nil, err
	}
	th := cur.Throttle
	qu := cur.Quota
	touchedT := false
	touchedQ := false
	for _, op := range ops {
		name := strings.ToLower(strings.TrimSpace(op.op))
		path := strings.ToLower(strings.TrimSpace(op.path))
		if path == "" || !strings.HasPrefix(path, "/") {
			return nil, nil, fmt.Errorf("%w: patch path", ErrAPIGatewayBadRequest)
		}
		switch path {
		case "/throttle":
			touchedT = true
			if name == "remove" {
				th = RestUsagePlanThrottle{}
				continue
			}
			if name != "replace" && name != "add" {
				return nil, nil, fmt.Errorf("%w: patch op", ErrAPIGatewayBadRequest)
			}
			parsed, err := ParseRestUsagePlanThrottle(patchObjectValue(op.value))
			if err != nil {
				return nil, nil, err
			}
			th = parsed
		case "/throttle/ratelimit":
			touchedT = true
			if name == "remove" {
				th.RateLimit = 0
				continue
			}
			if name != "replace" && name != "add" {
				return nil, nil, fmt.Errorf("%w: patch op", ErrAPIGatewayBadRequest)
			}
			f, ok := floatFromJSON(op.value)
			if !ok || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, nil, fmt.Errorf("%w: throttle.rateLimit", ErrAPIGatewayBadRequest)
			}
			th.RateLimit = f
		case "/throttle/burstlimit":
			touchedT = true
			if name == "remove" {
				th.BurstLimit = 0
				continue
			}
			if name != "replace" && name != "add" {
				return nil, nil, fmt.Errorf("%w: patch op", ErrAPIGatewayBadRequest)
			}
			n, ok := intFromJSON(op.value)
			if !ok || n < 0 {
				return nil, nil, fmt.Errorf("%w: throttle.burstLimit", ErrAPIGatewayBadRequest)
			}
			th.BurstLimit = n
		case "/quota":
			touchedQ = true
			if name == "remove" {
				qu = RestUsagePlanQuota{}
				continue
			}
			if name != "replace" && name != "add" {
				return nil, nil, fmt.Errorf("%w: patch op", ErrAPIGatewayBadRequest)
			}
			parsed, err := ParseRestUsagePlanQuota(patchObjectValue(op.value))
			if err != nil {
				return nil, nil, err
			}
			qu = parsed
		case "/quota/limit":
			touchedQ = true
			if name == "remove" {
				qu.Limit = 0
				continue
			}
			if name != "replace" && name != "add" {
				return nil, nil, fmt.Errorf("%w: patch op", ErrAPIGatewayBadRequest)
			}
			n, ok := intFromJSON(op.value)
			if !ok || n < 0 {
				return nil, nil, fmt.Errorf("%w: quota.limit", ErrAPIGatewayBadRequest)
			}
			qu.Limit = n
		case "/quota/period":
			touchedQ = true
			if name == "remove" {
				qu.Period = ""
				continue
			}
			if name != "replace" && name != "add" {
				return nil, nil, fmt.Errorf("%w: patch op", ErrAPIGatewayBadRequest)
			}
			s, ok := op.value.(string)
			if !ok {
				return nil, nil, fmt.Errorf("%w: quota.period", ErrAPIGatewayBadRequest)
			}
			qu.Period = strings.ToUpper(strings.TrimSpace(s))
		default:
			return nil, nil, fmt.Errorf("%w: unsupported patch path %s", ErrAPIGatewayBadRequest, op.path)
		}
	}
	if err := th.validate(); err != nil {
		return nil, nil, err
	}
	if err := qu.validate(); err != nil {
		return nil, nil, err
	}
	var outT *RestUsagePlanThrottle
	var outQ *RestUsagePlanQuota
	if touchedT {
		outT = &th
	}
	if touchedQ {
		outQ = &qu
	}
	if outT == nil && outQ == nil {
		return nil, nil, fmt.Errorf("%w: patchOperations", ErrAPIGatewayBadRequest)
	}
	return outT, outQ, nil
}

type usagePlanPatchOp struct {
	op    string
	path  string
	value any
}

func parseUsagePlanPatchOps(raw any) ([]usagePlanPatchOp, error) {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil, fmt.Errorf("%w: patchOperations must be a non-empty array", ErrAPIGatewayBadRequest)
	}
	out := make([]usagePlanPatchOp, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: patchOperations", ErrAPIGatewayBadRequest)
		}
		op, _ := m["op"].(string)
		if op == "" {
			op, _ = m["Op"].(string)
		}
		path, _ := m["path"].(string)
		if path == "" {
			path, _ = m["Path"].(string)
		}
		val, has := m["value"]
		if !has {
			val = m["Value"]
		}
		if strings.TrimSpace(op) == "" || strings.TrimSpace(path) == "" {
			return nil, fmt.Errorf("%w: patchOperations require op and path", ErrAPIGatewayBadRequest)
		}
		out = append(out, usagePlanPatchOp{op: op, path: path, value: val})
	}
	return out, nil
}

func patchObjectValue(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	s = strings.TrimSpace(s)
	if s == "" || (s[0] != '{' && s[0] != '[') {
		return v
	}
	var decoded any
	if err := json.Unmarshal([]byte(s), &decoded); err != nil {
		return v
	}
	return decoded
}

// ConsumeRestAPIKeyUsage checks the key and consumes the tightest throttle and
// quota bound to that key for the stage. A plan with neither limit does not meter.
// Store errors are returned so the caller can fail closed. ErrAPIGatewayNotFound
// means the key is missing, disabled, or not bound to the stage.
// ErrAPIGatewayLimitExceeded means throttle or quota denied the call.
func (s *Store) ConsumeRestAPIKeyUsage(accountID, apiID, stage, apiKeyValue string, now time.Time) error {
	apiKeyValue = strings.TrimSpace(apiKeyValue)
	if apiKeyValue == "" {
		return ErrAPIGatewayNotFound
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	keyHash := s.hashRestAPIKey(apiKeyValue)
	var plans []restUsageLimitRow
	err := withSQLiteBusyRetry(func() error {
		rows, err := s.db.Query(
			`SELECT p.usage_plan_id, p.throttle_rate, p.throttle_burst, p.quota_limit, p.quota_period
			 FROM apigw_api_keys ak
			 INNER JOIN apigw_usage_plan_keys k
			   ON k.account_id = ak.account_id AND k.api_key_id = ak.api_key_id
			 INNER JOIN apigw_usage_plan_stages st
			   ON st.account_id = k.account_id AND st.usage_plan_id = k.usage_plan_id
			 INNER JOIN apigw_usage_plans p
			   ON p.account_id = k.account_id AND p.usage_plan_id = k.usage_plan_id
			 WHERE ak.account_id = ? AND ak.key_hash = ? AND ak.enabled != 0
			   AND st.api_id = ? AND st.stage = ?`,
			accountID, keyHash, apiID, stage,
		)
		if err != nil {
			return fmt.Errorf("usage plan lookup: %w", err)
		}
		defer rows.Close()
		plans = nil
		for rows.Next() {
			var row restUsageLimitRow
			if err := rows.Scan(&row.ID, &row.Throttle.RateLimit, &row.Throttle.BurstLimit, &row.Quota.Limit, &row.Quota.Period); err != nil {
				return fmt.Errorf("usage plan lookup scan: %w", err)
			}
			plans = append(plans, row)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("usage plan lookup: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(plans) == 0 {
		return ErrAPIGatewayNotFound
	}
	var keyID string
	err = withSQLiteBusyRetry(func() error {
		scanErr := s.db.QueryRow(
			`SELECT api_key_id FROM apigw_api_keys WHERE account_id = ? AND key_hash = ? AND enabled != 0`,
			accountID, keyHash,
		).Scan(&keyID)
		if scanErr == sql.ErrNoRows {
			return ErrAPIGatewayNotFound
		}
		if scanErr != nil {
			return fmt.Errorf("usage plan key: %w", scanErr)
		}
		return nil
	})
	if err != nil {
		return err
	}
	throttle, quota := tightestUsageLimits(plans)
	if throttle != nil {
		ok, err := s.consumeUsageThrottle(accountID, keyID, throttle.planID, throttle.throttle, now)
		if err != nil {
			return err
		}
		if !ok {
			return ErrAPIGatewayLimitExceeded
		}
	}
	if quota != nil {
		ok, err := s.consumeUsageQuota(accountID, keyID, quota.planID, quota.quota, now)
		if err != nil {
			return err
		}
		if !ok {
			return ErrAPIGatewayLimitExceeded
		}
	}
	return nil
}

type restUsageLimitRow struct {
	ID       string
	Throttle RestUsagePlanThrottle
	Quota    RestUsagePlanQuota
}

type pickedUsageThrottle struct {
	planID   string
	throttle RestUsagePlanThrottle
}

type pickedUsageQuota struct {
	planID string
	quota  RestUsagePlanQuota
}

// tightestUsageLimits keeps the lowest rate (then burst) and the lowest quota
// among plans that set that limit. Plans with neither limit are ignored.
func tightestUsageLimits(plans []restUsageLimitRow) (*pickedUsageThrottle, *pickedUsageQuota) {
	var bestT *pickedUsageThrottle
	var bestQ *pickedUsageQuota
	for _, p := range plans {
		if p.Throttle.active() {
			cand := &pickedUsageThrottle{planID: p.ID, throttle: p.Throttle}
			if bestT == nil || throttleLess(cand.throttle, bestT.throttle, cand.planID, bestT.planID) {
				bestT = cand
			}
		}
		if p.Quota.active() {
			if bestQ == nil || p.Quota.Limit < bestQ.quota.Limit || (p.Quota.Limit == bestQ.quota.Limit && p.ID < bestQ.planID) {
				bestQ = &pickedUsageQuota{planID: p.ID, quota: p.Quota}
			}
		}
	}
	return bestT, bestQ
}

func throttleLess(a, b RestUsagePlanThrottle, idA, idB string) bool {
	ar, ab := throttleRank(a)
	br, bb := throttleRank(b)
	if ar != br {
		return ar < br
	}
	if ab != bb {
		return ab < bb
	}
	return idA < idB
}

func throttleRank(th RestUsagePlanThrottle) (float64, int) {
	rate := th.RateLimit
	if rate <= 0 {
		rate = math.Inf(1)
	}
	burst := th.BurstLimit
	if burst <= 0 {
		burst = math.MaxInt
	}
	return rate, burst
}

func (s *Store) consumeUsageQuota(accountID, keyID, planID string, quota RestUsagePlanQuota, now time.Time) (bool, error) {
	window, ok := usageQuotaWindowStart(quota.Period, now)
	if !ok {
		return false, fmt.Errorf("%w: quota period", ErrAPIGatewayBadRequest)
	}
	kind := "quota:" + quota.Period
	var allowed bool
	err := withSQLiteBusyRetry(func() error {
		ok, err := s.tryConsumeUsageQuota(accountID, keyID, planID, kind, window, quota.Limit)
		if err != nil {
			return err
		}
		allowed = ok
		return nil
	})
	return allowed, err
}

func (s *Store) tryConsumeUsageQuota(accountID, keyID, planID, kind string, window int64, limit int) (bool, error) {
	if _, err := s.db.Exec(
		`INSERT INTO apigw_usage_counters (
		   account_id, api_key_id, usage_plan_id, counter_kind, window_start, count, tokens_micro, updated_ns
		 ) VALUES (?, ?, ?, ?, ?, 0, 0, 0)
		 ON CONFLICT(account_id, api_key_id, usage_plan_id, counter_kind, window_start) DO NOTHING`,
		accountID, keyID, planID, kind, window,
	); err != nil {
		return false, fmt.Errorf("usage quota insert: %w", err)
	}
	res, err := s.db.Exec(
		`UPDATE apigw_usage_counters
		 SET count = count + 1
		 WHERE account_id = ? AND api_key_id = ? AND usage_plan_id = ?
		   AND counter_kind = ? AND window_start = ? AND count < ?`,
		accountID, keyID, planID, kind, window, limit,
	)
	if err != nil {
		return false, fmt.Errorf("usage quota increment: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("usage quota increment: %w", err)
	}
	return n == 1, nil
}

// consumeThrottleSQL refills a token bucket and takes one token in one UPDATE.
// Placeholder order matches the statement text.
const consumeThrottleSQL = `
WITH calc AS (
  SELECT
    CASE
      WHEN ? <= 0.0 THEN MIN(?, c.tokens_micro)
      WHEN ((MAX(0, ? - c.updated_ns) / 1000000000.0) * ?) >= ? THEN ?
      ELSE MIN(?, c.tokens_micro + CAST(((MAX(0, ? - c.updated_ns) / 1000000000.0) * ?) * 1000000.0 AS INTEGER))
    END AS refilled
  FROM apigw_usage_counters AS c
  WHERE c.account_id = ? AND c.api_key_id = ? AND c.usage_plan_id = ?
    AND c.counter_kind = 'throttle' AND c.window_start = 0
)
UPDATE apigw_usage_counters
SET
  tokens_micro = (SELECT CASE WHEN refilled >= 1000000 THEN refilled - 1000000 ELSE refilled END FROM calc),
  count = (SELECT CASE WHEN refilled >= 1000000 THEN 1 ELSE 0 END FROM calc),
  updated_ns = ?
WHERE account_id = ? AND api_key_id = ? AND usage_plan_id = ?
  AND counter_kind = 'throttle' AND window_start = 0
RETURNING count
`

func (s *Store) consumeUsageThrottle(accountID, keyID, planID string, throttle RestUsagePlanThrottle, now time.Time) (bool, error) {
	capacity := usageThrottleCapacity(throttle.RateLimit, throttle.BurstLimit)
	if capacity <= 0 {
		return true, nil
	}
	capMicro := int64(capacity) * usageTokenScale
	nowNs := now.UTC().UnixNano()
	var granted int
	err := withSQLiteBusyRetry(func() error {
		if _, err := s.db.Exec(
			`INSERT INTO apigw_usage_counters (
			   account_id, api_key_id, usage_plan_id, counter_kind, window_start, count, tokens_micro, updated_ns
			 ) VALUES (?, ?, ?, 'throttle', 0, 0, ?, ?)
			 ON CONFLICT(account_id, api_key_id, usage_plan_id, counter_kind, window_start) DO NOTHING`,
			accountID, keyID, planID, capMicro, nowNs,
		); err != nil {
			return fmt.Errorf("usage throttle insert: %w", err)
		}
		err := s.db.QueryRow(
			consumeThrottleSQL,
			throttle.RateLimit, capMicro,
			nowNs, throttle.RateLimit, float64(capacity), capMicro,
			capMicro, nowNs, throttle.RateLimit,
			accountID, keyID, planID,
			nowNs,
			accountID, keyID, planID,
		).Scan(&granted)
		if err == sql.ErrNoRows {
			return fmt.Errorf("usage throttle counter missing")
		}
		if err != nil {
			return fmt.Errorf("usage throttle update: %w", err)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return granted == 1, nil
}
