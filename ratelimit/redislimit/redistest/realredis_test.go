package redistest_test

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/ratelimit/redislimit"
)

// These run against a real Redis. Set AUTH_TEST_REDIS_ADDR (for example 127.0.0.1:56379, see make db-up).
func realRig(t *testing.T) (*redis.Client, *authtest.Clock, string) {
	t.Helper()
	addr := os.Getenv("AUTH_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("AUTH_TEST_REDIS_ADDR is not set; run `make db-up`")
	}
	rc := redis.NewClient(&redis.Options{Addr: addr})
	if err := rc.Ping(ctx).Err(); err != nil {
		t.Fatalf("cannot reach Redis: %v", err)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	prefix := "authtest:" + hex.EncodeToString(b) + ":"
	t.Cleanup(func() {
		keys, _ := rc.Keys(ctx, prefix+"*").Result()
		if len(keys) > 0 {
			rc.Del(ctx, keys...)
		}
		_ = rc.Close()
	})
	return rc, authtest.NewClock(time.Now().UTC()), prefix
}

func TestRealRedisBackoffResetAndSharedState(t *testing.T) {
	rc, clock, prefix := realRig(t)
	a, err := redislimit.New(goRedis{rc}, cfg, clock, prefix)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := redislimit.New(goRedis{rc}, cfg, clock, prefix) // a second server

	fail(t, a, "login:acct:x", 2)
	fail(t, b, "login:acct:x", 2)
	if ok, wait := allowed(t, a, "login:acct:x"); ok || wait != 10*time.Second {
		t.Fatalf("shared count not seen across instances: %v %s", ok, wait)
	}
	if err := a.Reset(ctx, "login:acct:x"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := allowed(t, b, "login:acct:x"); !ok {
		t.Fatal("a reset on one instance was not seen by the other")
	}
}

func TestRealRedisDoublesDelaysUpToTheCapAndExpiresKeys(t *testing.T) {
	rc, clock, prefix := realRig(t)
	l, _ := redislimit.New(goRedis{rc}, cfg, clock, prefix)
	fail(t, l, "k:ip:1", 3)
	for i, w := range []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 300 * time.Second, 300 * time.Second} {
		fail(t, l, "k:ip:1", 1)
		if ok, wait := allowed(t, l, "k:ip:1"); ok || wait != w {
			t.Fatalf("step %d: %v %s, want %s", i+1, ok, wait, w)
		}
		clock.Advance(w)
	}
	keys, _ := rc.Keys(ctx, prefix+"*").Result()
	if len(keys) != 1 {
		t.Fatalf("keys %v", keys)
	}
	for _, k := range keys {
		if strings.Contains(k, "k:ip:1") {
			t.Errorf("the value part of the key is stored in clear: %s", k)
		}
		ttl, _ := rc.PTTL(ctx, k).Result()
		if ttl <= 0 || ttl > time.Hour {
			t.Errorf("the key has no expiry or a wrong one: %s", ttl)
		}
	}
}

func TestRealRedisCountsEveryConcurrentFailureAcrossInstances(t *testing.T) {
	rc, clock, prefix := realRig(t)
	instances := []*redislimit.Limiter{}
	for i := 0; i < 3; i++ {
		l, _ := redislimit.New(goRedis{rc}, cfg, clock, prefix)
		instances = append(instances, l)
	}
	var wg sync.WaitGroup
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func(l *redislimit.Limiter) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				_ = l.Fail(ctx, "race")
			}
		}(instances[g%3])
	}
	wg.Wait()
	keys, _ := rc.Keys(ctx, prefix+"*").Result()
	if len(keys) != 1 {
		t.Fatalf("keys %v", keys)
	}
	if got, _ := rc.HGet(ctx, keys[0], "fails").Result(); got != "300" {
		t.Fatalf("fails = %s, want 300: updates were lost", got)
	}
}
