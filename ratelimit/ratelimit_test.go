package ratelimit_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/ratelimit"
)

var (
	ctx   = context.Background()
	start = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	rule  = ratelimit.Rule{Free: 3, BaseDelay: 10 * time.Second, MaxDelay: 5 * time.Minute, Forget: time.Hour}
)

func newLimiter(t testing.TB, cfg ratelimit.Config) (*ratelimit.Limiter, *authtest.Clock) {
	t.Helper()
	clock := authtest.NewClock(start)
	l, err := ratelimit.New(cfg, clock)
	if err != nil {
		t.Fatal(err)
	}
	return l, clock
}

func allowed(t testing.TB, l *ratelimit.Limiter, key string) (bool, time.Duration) {
	t.Helper()
	d, err := l.Allow(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	return d.Allowed, d.RetryAfter
}

func fail(t testing.TB, l *ratelimit.Limiter, key string) {
	t.Helper()
	if err := l.Fail(ctx, key); err != nil {
		t.Fatal(err)
	}
}

func TestFreeFailuresAreNotDelayed(t *testing.T) {
	l, _ := newLimiter(t, ratelimit.Config{Default: rule})
	for i := 0; i < 3; i++ {
		if ok, _ := allowed(t, l, "login:acct:a"); !ok {
			t.Fatalf("blocked before failure %d", i+1)
		}
		fail(t, l, "login:acct:a")
	}
	if ok, _ := allowed(t, l, "login:acct:a"); !ok {
		t.Fatal("blocked after exactly the free failures")
	}
}

func TestDelayDoublesWithEachFailureUpToTheCap(t *testing.T) {
	l, clock := newLimiter(t, ratelimit.Config{Default: rule})
	for i := 0; i < 3; i++ {
		fail(t, l, "k")
	}
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 300 * time.Second, 300 * time.Second, 300 * time.Second}
	for i, w := range want {
		fail(t, l, "k")
		ok, wait := allowed(t, l, "k")
		if ok || wait != w {
			t.Fatalf("failure %d past free: allowed=%v wait=%s, want %s", i+1, ok, wait, w)
		}
		clock.Advance(w) // wait it out, then fail again at once
	}
}

func TestBlockEndsWhenTheDelayHasPassed(t *testing.T) {
	l, clock := newLimiter(t, ratelimit.Config{Default: rule})
	for i := 0; i < 4; i++ {
		fail(t, l, "k")
	}
	clock.Advance(9 * time.Second)
	if ok, wait := allowed(t, l, "k"); ok || wait != time.Second {
		t.Fatalf("early: %v %s", ok, wait)
	}
	clock.Advance(time.Second)
	if ok, _ := allowed(t, l, "k"); !ok {
		t.Fatal("still blocked when the delay is over")
	}
}

func TestNobodyIsLockedOutForGood(t *testing.T) {
	l, clock := newLimiter(t, ratelimit.Config{Default: rule})
	for i := 0; i < 10_000; i++ { // a relentless attacker
		fail(t, l, "k")
	}
	if _, wait := allowed(t, l, "k"); wait > 5*time.Minute {
		t.Fatalf("wait %s exceeds the cap", wait)
	}
	clock.Advance(5*time.Minute + time.Second)
	if ok, _ := allowed(t, l, "k"); !ok {
		t.Fatal("still blocked after the maximum delay")
	}
	clock.Advance(time.Hour) // quiet for the Forget period: the slate is clean
	fail(t, l, "k")
	if ok, _ := allowed(t, l, "k"); !ok {
		t.Fatal("old failures were not forgotten")
	}
}

func TestResetClearsTheCounterAtOnce(t *testing.T) {
	l, _ := newLimiter(t, ratelimit.Config{Default: rule})
	for i := 0; i < 6; i++ {
		fail(t, l, "k")
	}
	if ok, _ := allowed(t, l, "k"); ok {
		t.Fatal("setup: expected a block")
	}
	if err := l.Reset(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := allowed(t, l, "k"); !ok {
		t.Fatal("still blocked after Reset")
	}
	fail(t, l, "k")
	if ok, _ := allowed(t, l, "k"); !ok {
		t.Fatal("the count was not restarted")
	}
}

func TestKeysAreIndependent(t *testing.T) {
	l, _ := newLimiter(t, ratelimit.Config{Default: rule})
	for i := 0; i < 8; i++ {
		fail(t, l, "login:acct:alice")
	}
	if ok, _ := allowed(t, l, "login:acct:bob"); !ok {
		t.Error("one account's failures blocked another")
	}
	if ok, _ := allowed(t, l, "login:ip:1.2.3.4"); !ok {
		t.Error("an account's failures blocked an IP")
	}
}

func TestRulesAreChosenByScopeAndKind(t *testing.T) {
	cfg := ratelimit.Config{
		Default: rule,
		Rules: map[string]ratelimit.Rule{
			"login:ip": {Free: 20, BaseDelay: time.Second, MaxDelay: time.Minute, Forget: time.Hour},
			"reset":    {Free: 0, BaseDelay: time.Minute, MaxDelay: time.Hour, Forget: 2 * time.Hour},
		},
	}
	l, _ := newLimiter(t, cfg)
	for i := 0; i < 10; i++ {
		fail(t, l, "login:ip:9.9.9.9") // generous rule: 20 free
		fail(t, l, "login:acct:x")     // falls back to the default rule: 3 free
	}
	if ok, _ := allowed(t, l, "login:ip:9.9.9.9"); !ok {
		t.Error("IP key used the account rule")
	}
	if ok, _ := allowed(t, l, "login:acct:x"); ok {
		t.Error("account key used the IP rule")
	}
	fail(t, l, "reset:acct:x") // scope-wide rule, no free failures
	if ok, wait := allowed(t, l, "reset:acct:x"); ok || wait != time.Minute {
		t.Errorf("scope rule not applied: %v %s", ok, wait)
	}
}

func TestMemoryStaysBoundedUnderAKeyFlood(t *testing.T) {
	cfg := ratelimit.Config{Default: rule, MaxKeys: 1000}
	l, _ := newLimiter(t, cfg)
	for i := 0; i < 50_000; i++ {
		fail(t, l, fmt.Sprintf("login:acct:random%d@example.com", i))
	}
	if n := l.Len(); n > 1000 {
		t.Fatalf("%d keys held, limit 1000", n)
	}
}

func TestStaleKeysAreSweptAway(t *testing.T) {
	l, clock := newLimiter(t, ratelimit.Config{Default: rule})
	for i := 0; i < 100; i++ {
		fail(t, l, fmt.Sprintf("k%d", i))
	}
	clock.Advance(time.Hour + time.Second)
	l.Sweep()
	if n := l.Len(); n != 0 {
		t.Fatalf("%d stale keys kept", n)
	}
}

func TestConcurrentUseIsSafe(t *testing.T) {
	l, _ := newLimiter(t, ratelimit.Config{Default: rule, MaxKeys: 50})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				key := fmt.Sprintf("login:acct:%d", (g*500+i)%80)
				_, _ = l.Allow(ctx, key)
				_ = l.Fail(ctx, key)
				if i%7 == 0 {
					_ = l.Reset(ctx, key)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestConfigValidation(t *testing.T) {
	good := ratelimit.DefaultConfig()
	if err := good.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	bad := map[string]ratelimit.Rule{
		"no base delay":    {Free: 1, MaxDelay: time.Minute, Forget: time.Hour},
		"max under base":   {Free: 1, BaseDelay: time.Minute, MaxDelay: time.Second, Forget: time.Hour},
		"lockout for days": {Free: 1, BaseDelay: time.Minute, MaxDelay: 72 * time.Hour, Forget: 100 * time.Hour},
		"forget under max": {Free: 1, BaseDelay: time.Second, MaxDelay: time.Hour, Forget: time.Minute},
		"negative free":    {Free: -1, BaseDelay: time.Second, MaxDelay: time.Minute, Forget: time.Hour},
		"zero value":       {},
	}
	for name, r := range bad {
		if err := (ratelimit.Config{Default: rule, Rules: map[string]ratelimit.Rule{"x": r}}).Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
		if err := (ratelimit.Config{Default: r}).Validate(); err == nil {
			t.Errorf("%s accepted as default", name)
		}
	}
	if _, err := ratelimit.New(good, nil); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Errorf("missing clock: %v", err)
	}
}
