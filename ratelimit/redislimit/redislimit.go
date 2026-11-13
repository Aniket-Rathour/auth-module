// Package redislimit is the shared-state version of package ratelimit: the same rules and
// the same backoff, with the counters kept in Redis so that every instance of your service
// sees every failure. Use it as soon as you run more than one copy of the server.
//
// Each operation is one Lua script, so concurrent requests cannot lose a count or race.
// Keys expire by themselves after the rule's Forget time, so Redis does not fill up. The
// value part of a key (an email address, an IP) is hashed before it is stored: Redis never
// holds the addresses it is counting.
//
// Time comes from the Clock you pass in, so instances need synchronised clocks (NTP). If
// Redis cannot be reached every method returns the error and the core refuses the request:
// the limiter fails closed.
//
// The package has no Redis dependency of its own. Give it anything that can run a script;
// with go-redis that is a few lines:
//
//	type goRedis struct{ c *redis.Client }
//	func (g goRedis) Eval(ctx context.Context, script string, keys []string, args ...any) (any, error) {
//	    return g.c.Eval(ctx, script, keys, args...).Result()
//	}
package redislimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/ratelimit"
)

// Client runs a Lua script on Redis and returns its result (an integer comes back as int64).
type Client interface {
	Eval(ctx context.Context, script string, keys []string, args ...any) (any, error)
}

const (
	// allow returns the milliseconds still to wait (0 when free to go).
	allowScript = `
local untl = tonumber(redis.call('HGET', KEYS[1], 'until'))
local now = tonumber(ARGV[1])
if untl and untl > now then return untl - now end
return 0`

	// fail counts a failure and sets the wait that follows; returns that wait in milliseconds.
	// ARGV: now, free, base, max, forget (all numbers, times in milliseconds).
	failScript = `
local fails = redis.call('HINCRBY', KEYS[1], 'fails', 1)
local now, free, base, max = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4])
local over = fails - free
local delay = 0
if over > 0 then
  delay = base
  local i = 1
  while i < over and delay < max do delay = delay * 2; i = i + 1 end
  if delay > max then delay = max end
end
redis.call('HSET', KEYS[1], 'until', now + delay)
redis.call('PEXPIRE', KEYS[1], tonumber(ARGV[5]))
return delay`
)

// Limiter implements auth.RateLimiter on Redis.
type Limiter struct {
	c      Client
	cfg    ratelimit.Config
	clock  auth.Clock
	prefix string
}

// New returns a Limiter. prefix namespaces the keys (for example "myapp:rl:").
func New(c Client, cfg ratelimit.Config, clock auth.Clock, prefix string) (*Limiter, error) {
	switch {
	case c == nil:
		return nil, errors.New("redislimit: a client is required")
	case clock == nil:
		return nil, errors.New("redislimit: a clock is required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Limiter{c: c, cfg: cfg, clock: clock, prefix: prefix}, nil
}

// redisKey keeps "scope:kind:" readable and hashes the value, so no address is stored in Redis.
func (l *Limiter) redisKey(key string) string {
	scope, rest, _ := strings.Cut(key, ":")
	kind, value, ok := strings.Cut(rest, ":")
	if !ok {
		kind, value = "", rest
	}
	sum := sha256.Sum256([]byte(value))
	return l.prefix + scope + ":" + kind + ":" + hex.EncodeToString(sum[:16])
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func toInt(v any) (int64, error) {
	if n, ok := v.(int64); ok {
		return n, nil
	}
	return 0, fmt.Errorf("redislimit: unexpected script result %T", v)
}

// Allow reports whether the key may try now.
func (l *Limiter) Allow(ctx context.Context, key string) (auth.Decision, error) {
	v, err := l.c.Eval(ctx, allowScript, []string{l.redisKey(key)}, ms(l.clock.Now()))
	if err != nil {
		return auth.Decision{}, fmt.Errorf("redislimit: %w", err)
	}
	wait, err := toInt(v)
	if err != nil {
		return auth.Decision{}, err
	}
	if wait <= 0 {
		return auth.Decision{Allowed: true}, nil
	}
	return auth.Decision{RetryAfter: time.Duration(wait) * time.Millisecond}, nil
}

// Fail records a failure.
func (l *Limiter) Fail(ctx context.Context, key string) error {
	r := l.cfg.RuleFor(key)
	_, err := l.c.Eval(ctx, failScript, []string{l.redisKey(key)},
		ms(l.clock.Now()), r.Free, r.BaseDelay.Milliseconds(), r.MaxDelay.Milliseconds(), r.Forget.Milliseconds())
	if err != nil {
		return fmt.Errorf("redislimit: %w", err)
	}
	return nil
}

// Reset forgets the key.
func (l *Limiter) Reset(ctx context.Context, key string) error {
	if _, err := l.c.Eval(ctx, `return redis.call('DEL', KEYS[1])`, []string{l.redisKey(key)}); err != nil {
		return fmt.Errorf("redislimit: %w", err)
	}
	return nil
}

var _ auth.RateLimiter = (*Limiter)(nil)
