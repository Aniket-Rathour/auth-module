package redistest_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/ratelimit"
	"github.com/Aniket-Rathour/auth-module/ratelimit/redislimit"
)

// goRedis is the whole of the glue an application needs.
type goRedis struct{ c *redis.Client }

func (g goRedis) Eval(ctx context.Context, script string, keys []string, args ...any) (any, error) {
	return g.c.Eval(ctx, script, keys, args...).Result()
}

var (
	ctx   = context.Background()
	start = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	rule  = ratelimit.Rule{Free: 3, BaseDelay: 10 * time.Second, MaxDelay: 5 * time.Minute, Forget: time.Hour}
	cfg   = ratelimit.Config{Default: rule}
)

type rig struct {
	mr    *miniredis.Miniredis
	rc    *redis.Client
	clock *authtest.Clock
}

func newRig(t *testing.T) *rig {
	t.Helper()
	mr := miniredis.RunT(t)
	rc := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rc.Close() })
	mr.SetTime(start)
	return &rig{mr: mr, rc: rc, clock: authtest.NewClock(start)}
}

func (r *rig) limiter(t *testing.T) *redislimit.Limiter {
	t.Helper()
	l, err := redislimit.New(goRedis{r.rc}, cfg, r.clock, "test:rl:")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (r *rig) advance(d time.Duration) { r.clock.Advance(d); r.mr.FastForward(d) }

func allowed(t *testing.T, l *redislimit.Limiter, key string) (bool, time.Duration) {
	t.Helper()
	d, err := l.Allow(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	return d.Allowed, d.RetryAfter
}

func fail(t *testing.T, l *redislimit.Limiter, key string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := l.Fail(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSameBackoffAsTheInMemoryLimiter(t *testing.T) {
	r := newRig(t)
	l := r.limiter(t)
	fail(t, l, "k", 3)
	if ok, _ := allowed(t, l, "k"); !ok {
		t.Fatal("blocked within the free failures")
	}
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 300 * time.Second, 300 * time.Second}
	for i, w := range want {
		fail(t, l, "k", 1)
		ok, wait := allowed(t, l, "k")
		if ok || wait != w {
			t.Fatalf("step %d: %v %s, want %s", i+1, ok, wait, w)
		}
		r.advance(w)
	}
}

func TestBlockEndsAndResetClears(t *testing.T) {
	r := newRig(t)
	l := r.limiter(t)
	fail(t, l, "k", 4)
	r.advance(9 * time.Second)
	if ok, wait := allowed(t, l, "k"); ok || wait != time.Second {
		t.Fatalf("early: %v %s", ok, wait)
	}
	r.advance(time.Second)
	if ok, _ := allowed(t, l, "k"); !ok {
		t.Fatal("still blocked after the delay")
	}
	fail(t, l, "k", 5)
	if err := l.Reset(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := allowed(t, l, "k"); !ok {
		t.Fatal("Reset did not clear")
	}
}

func TestEveryInstanceSeesEveryFailure(t *testing.T) {
	r := newRig(t)
	a, b := r.limiter(t), r.limiter(t) // two servers behind a load balancer
	fail(t, a, "login:acct:x", 2)
	fail(t, b, "login:acct:x", 2)
	if ok, _ := allowed(t, a, "login:acct:x"); ok {
		t.Fatal("instance A did not see the failures counted by B")
	}
}

func TestKeysExpireOnTheirOwn(t *testing.T) {
	r := newRig(t)
	l := r.limiter(t)
	fail(t, l, "k", 6)
	if len(r.mr.Keys()) != 1 {
		t.Fatalf("keys: %v", r.mr.Keys())
	}
	r.advance(time.Hour + time.Second)
	if n := len(r.mr.Keys()); n != 0 {
		t.Fatalf("%d keys survived the Forget time", n)
	}
	if ok, _ := allowed(t, l, "k"); !ok {
		t.Fatal("blocked after being forgotten")
	}
}

func TestNoAddressIsStoredInRedis(t *testing.T) {
	r := newRig(t)
	l := r.limiter(t)
	fail(t, l, "login:acct:alice@example.com", 1)
	fail(t, l, "login:ip:203.0.113.9", 1)
	for _, k := range r.mr.Keys() {
		if strings.Contains(k, "alice") || strings.Contains(k, "203.0.113") || !strings.HasPrefix(k, "test:rl:login:") {
			t.Errorf("key %q", k)
		}
	}
	if len(r.mr.Keys()) != 2 {
		t.Errorf("keys: %v", r.mr.Keys())
	}
}

func TestRulesPerScopeAreHonoured(t *testing.T) {
	r := newRig(t)
	c := ratelimit.Config{Default: rule, Rules: map[string]ratelimit.Rule{"login:ip": {Free: 20, BaseDelay: time.Second, MaxDelay: time.Minute, Forget: time.Hour}}}
	l, _ := redislimit.New(goRedis{r.rc}, c, r.clock, "")
	fail(t, l, "login:ip:1.1.1.1", 10)
	fail(t, l, "login:acct:x", 10)
	if ok, _ := allowed(t, l, "login:ip:1.1.1.1"); !ok {
		t.Error("IP key used the strict rule")
	}
	if ok, _ := allowed(t, l, "login:acct:x"); ok {
		t.Error("account key used the loose rule")
	}
}

func TestConcurrentFailuresAreAllCounted(t *testing.T) {
	r := newRig(t)
	l := r.limiter(t)
	var wg sync.WaitGroup
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				_ = l.Fail(ctx, "k")
			}
		}()
	}
	wg.Wait()
	for _, k := range r.mr.Keys() {
		if got := r.mr.HGet(k, "fails"); got != "200" {
			t.Fatalf("fails = %s, want 200: updates were lost", got)
		}
	}
}

func TestFailsClosedWhenRedisIsDown(t *testing.T) {
	r := newRig(t)
	l := r.limiter(t)
	r.mr.Close()
	if _, err := l.Allow(ctx, "k"); err == nil {
		t.Error("Allow succeeded without Redis")
	}
	if err := l.Fail(ctx, "k"); err == nil {
		t.Error("Fail succeeded without Redis")
	}
}

func TestServiceRefusesLoginsWhenTheLimiterBackendIsDown(t *testing.T) {
	r := newRig(t)
	_, svc := wire(t, r)
	r.mr.Close()
	_, err := svc.Login(ctx, "alice@example.com", "whatever password here", auth.ClientInfo{IP: "203.0.113.1"})
	if err == nil || errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("login proceeded or looked like bad credentials: %v", err)
	}
}

func TestNewRefusesBadSetup(t *testing.T) {
	r := newRig(t)
	if _, err := redislimit.New(nil, cfg, r.clock, ""); err == nil {
		t.Error("nil client")
	}
	if _, err := redislimit.New(goRedis{r.rc}, cfg, nil, ""); err == nil {
		t.Error("nil clock")
	}
	if _, err := redislimit.New(goRedis{r.rc}, ratelimit.Config{}, r.clock, ""); err == nil {
		t.Error("empty config")
	}
}
