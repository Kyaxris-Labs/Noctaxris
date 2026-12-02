package store_test

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris/internal/store"
)

func TestRestUsagePlanThrottleAndQuota(t *testing.T) {
	st := openTestStore(t)
	const acct = "000000000001"
	api, err := st.CreateRestAPI(acct, "usage-meter", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRestDeployment(acct, api.APIID, "v1", "dev"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRestDeployment(acct, api.APIID, "v1", "prod"); err != nil {
		t.Fatal(err)
	}

	quotaKey, err := st.CreateRestAPIKey(acct, "quota-key", true)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := st.CreateRestAPIKey(acct, "other-key", true)
	if err != nil {
		t.Fatal(err)
	}
	openKey, err := st.CreateRestAPIKey(acct, "open-key", true)
	if err != nil {
		t.Fatal(err)
	}
	burstKey, err := st.CreateRestAPIKey(acct, "burst-key", true)
	if err != nil {
		t.Fatal(err)
	}

	quotaPlan, err := st.CreateRestUsagePlan(acct, "quota", "", []store.RestUsagePlanStage{
		{APIID: api.APIID, Stage: "dev"},
	}, store.RestUsagePlanThrottle{}, store.RestUsagePlanQuota{Limit: 2, Period: "DAY"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRestUsagePlanKey(acct, quotaPlan.ID, quotaKey.ID); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetRestUsagePlan(acct, quotaPlan.ID)
	if err != nil || got.Quota.Limit != 2 || got.Quota.Period != "DAY" {
		t.Fatalf("stored quota=%+v err=%v", got.Quota, err)
	}

	now := time.Date(2026, 3, 2, 15, 0, 0, 0, time.UTC)
	if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", quotaKey.Value, now); err != nil {
		t.Fatalf("under quota: %v", err)
	}
	if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", quotaKey.Value, now); err != nil {
		t.Fatalf("second under quota: %v", err)
	}
	if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", quotaKey.Value, now); !errors.Is(err, store.ErrAPIGatewayLimitExceeded) {
		t.Fatalf("quota exhausted: %v", err)
	}
	if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", quotaKey.Value, now.Add(time.Minute)); !errors.Is(err, store.ErrAPIGatewayLimitExceeded) {
		t.Fatalf("later same window: %v", err)
	}
	nextDay := time.Date(2026, 3, 3, 0, 1, 0, 0, time.UTC)
	if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", quotaKey.Value, nextDay); err != nil {
		t.Fatalf("next UTC day: %v", err)
	}

	prodPlan, err := st.CreateRestUsagePlan(acct, "prod-open", "", []store.RestUsagePlanStage{
		{APIID: api.APIID, Stage: "prod"},
	}, store.RestUsagePlanThrottle{}, store.RestUsagePlanQuota{Limit: 1, Period: "DAY"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRestUsagePlanKey(acct, prodPlan.ID, otherKey.ID); err != nil {
		t.Fatal(err)
	}
	fresh, err := st.CreateRestAPIKey(acct, "fresh-dev", true)
	if err != nil {
		t.Fatal(err)
	}
	freshPlan, err := st.CreateRestUsagePlan(acct, "fresh-quota", "", []store.RestUsagePlanStage{
		{APIID: api.APIID, Stage: "dev"},
	}, store.RestUsagePlanThrottle{}, store.RestUsagePlanQuota{Limit: 1, Period: "DAY"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRestUsagePlanKey(acct, freshPlan.ID, fresh.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "prod", otherKey.Value, now); i == 0 && err != nil {
			t.Fatalf("prod call %d: %v", i, err)
		} else if i > 0 && !errors.Is(err, store.ErrAPIGatewayLimitExceeded) {
			t.Fatalf("prod quota call %d: %v", i, err)
		}
	}
	if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", fresh.Value, now); err != nil {
		t.Fatalf("dev quota consumed by other stage: %v", err)
	}

	openPlan, err := st.CreateRestUsagePlan(acct, "open", "", []store.RestUsagePlanStage{
		{APIID: api.APIID, Stage: "dev"},
	}, store.RestUsagePlanThrottle{}, store.RestUsagePlanQuota{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRestUsagePlanKey(acct, openPlan.ID, openKey.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", openKey.Value, now); err != nil {
			t.Fatalf("unlimited plan call %d: %v", i, err)
		}
	}

	burstPlan, err := st.CreateRestUsagePlan(acct, "burst", "", []store.RestUsagePlanStage{
		{APIID: api.APIID, Stage: "dev"},
	}, store.RestUsagePlanThrottle{RateLimit: 0.0001, BurstLimit: 1}, store.RestUsagePlanQuota{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRestUsagePlanKey(acct, burstPlan.ID, burstKey.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", burstKey.Value, now); err != nil {
		t.Fatalf("burst allow: %v", err)
	}
	if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", burstKey.Value, now); !errors.Is(err, store.ErrAPIGatewayLimitExceeded) {
		t.Fatalf("burst exceeded: %v", err)
	}

	tight, err := st.UpdateRestUsagePlanLimits(acct, openPlan.ID, nil, &store.RestUsagePlanQuota{Limit: 1, Period: "MONTH"})
	if err != nil || tight.Quota.Limit != 1 || tight.Quota.Period != "MONTH" {
		t.Fatalf("update quota=%+v err=%v", tight.Quota, err)
	}
	if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", openKey.Value, now); err != nil {
		t.Fatalf("updated quota allow: %v", err)
	}
	if err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", openKey.Value, now); !errors.Is(err, store.ErrAPIGatewayLimitExceeded) {
		t.Fatalf("updated quota exceeded: %v", err)
	}

	if _, err := st.CreateRestUsagePlan(acct, "bad-period", "", nil, store.RestUsagePlanThrottle{}, store.RestUsagePlanQuota{Limit: 1, Period: "YEAR"}); err == nil {
		t.Fatal("expected invalid quota period")
	}
}

func TestRestUsagePlanQuotaConcurrentIncrement(t *testing.T) {
	st := openTestStore(t)
	const acct = "000000000001"
	api, err := st.CreateRestAPI(acct, "usage-race", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRestDeployment(acct, api.APIID, "v1", "dev"); err != nil {
		t.Fatal(err)
	}
	key, err := st.CreateRestAPIKey(acct, "race-key", true)
	if err != nil {
		t.Fatal(err)
	}
	const limit = 20
	plan, err := st.CreateRestUsagePlan(acct, "race", "", []store.RestUsagePlanStage{
		{APIID: api.APIID, Stage: "dev"},
	}, store.RestUsagePlanThrottle{}, store.RestUsagePlanQuota{Limit: limit, Period: "DAY"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateRestUsagePlanKey(acct, plan.ID, key.ID); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 8, 0, 0, 0, time.UTC)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := st.ConsumeRestAPIKeyUsage(acct, api.APIID, "dev", key.Value, now)
			if err == nil {
				allowed.Add(1)
				return
			}
			if !errors.Is(err, store.ErrAPIGatewayLimitExceeded) {
				t.Errorf("concurrent consume: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := int(allowed.Load()); got != limit {
		t.Fatalf("allowed %d, want %d", got, limit)
	}
}
