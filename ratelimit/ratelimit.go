// Package ratelimit is a failure counter with progressive backoff, implementing auth.RateLimiter.
//
// Each key (a client IP, an account) starts with a few free failures. After that every
// further failure doubles the wait, up to a cap, and a key that stays quiet is forgotten.
// Nobody is ever locked out for good: an attacker is slowed to a crawl, and the real owner
// of an attacked account is back in at most MaxDelay later (and a successful login clears
// the counter at once).
//
// Keys are "scope:kind:value", for example "login:acct:alice@example.com" or
// "reset:ip:203.0.113.9". The rule for a key is found by "scope:kind", then "scope", then
// the default, so IPs (many users behind one address) can be more generous than accounts.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
)

// Rule is the policy for one kind of key.
type Rule struct {
	Free      int           // failures allowed with no delay at all
	BaseDelay time.Duration // wait after the first failure past Free; doubles with each further one
	MaxDelay  time.Duration // cap on the wait: the longest anyone is ever blocked
	Forget    time.Duration // a key with no failure for this long starts from zero; at least MaxDelay
}

// Validate refuses rules that would lock people out for good or never slow anyone down.
func (r Rule) Validate() error {
	var errs []error
	if r.Free < 0 || r.Free > 1000 {
		errs = append(errs, fmt.Errorf("free is %d; it must be 0 to 1000", r.Free))
	}
	if r.BaseDelay <= 0 {
		errs = append(errs, fmt.Errorf("base delay is %s; it must be positive", r.BaseDelay))
	}
	if r.MaxDelay < r.BaseDelay || r.MaxDelay > 24*time.Hour {
		errs = append(errs, fmt.Errorf("max delay is %s; it must be at least the base delay and at most 24h (no permanent lockout)", r.MaxDelay))
	}
	if r.Forget < r.MaxDelay {
		errs = append(errs, fmt.Errorf("forget time is %s; it must be at least the max delay (%s)", r.Forget, r.MaxDelay))
	}
	return errors.Join(errs...)
}

// delay is the wait after the n-th failure in a row (n counts from 1).
func (r Rule) delay(n int) time.Duration {
	over := n - r.Free
	if over <= 0 {
		return 0
	}
	d := r.BaseDelay
	for i := 1; i < over && d < r.MaxDelay; i++ {
		d *= 2
	}
	return min(d, r.MaxDelay)
}

// Config sets the rules.
type Config struct {
	Rules   map[string]Rule // by "scope:kind" or "scope"
	Default Rule            // for any other key
	MaxKeys int             // memory bound; default 100000
}

// DefaultConfig has sensible rules for the scopes the core uses. Account keys are strict,
// IP keys more generous (an office or a mobile carrier is one address with many people).
func DefaultConfig() Config {
	strict := Rule{Free: 5, BaseDelay: 30 * time.Second, MaxDelay: 15 * time.Minute, Forget: time.Hour}
	loose := Rule{Free: 20, BaseDelay: 30 * time.Second, MaxDelay: 15 * time.Minute, Forget: time.Hour}
	mail := Rule{Free: 2, BaseDelay: time.Minute, MaxDelay: time.Hour, Forget: 2 * time.Hour} // 3 emails, then slow
	mailIP := Rule{Free: 10, BaseDelay: time.Minute, MaxDelay: time.Hour, Forget: 2 * time.Hour}
	return Config{
		Rules: map[string]Rule{
			"login:acct": strict, "login:ip": loose,
			"stepup:acct": strict, "stepup:ip": loose,
			"resend:acct": mail, "resend:ip": mailIP,
			"reset:acct": mail, "reset:ip": mailIP,
			"emailchange:acct": mail, "emailchange:ip": mailIP,
		},
		Default: strict,
		MaxKeys: 100_000,
	}
}

// Validate checks every rule.
func (c Config) Validate() error {
	var errs []error
	if err := c.Default.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("ratelimit: default rule: %w", err))
	}
	for k, r := range c.Rules {
		if err := r.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("ratelimit: rule %q: %w", k, err))
		}
	}
	if c.MaxKeys < 0 {
		errs = append(errs, errors.New("ratelimit: MaxKeys is negative"))
	}
	return errors.Join(errs...)
}

type entry struct {
	fails int
	last  time.Time // time of the latest failure
	until time.Time // blocked until
}

// Limiter keeps its counters in memory. It is safe for concurrent use. State is per process and
// lost on restart: with several instances behind a load balancer, use a shared store (see the Redis adapter).
type Limiter struct {
	cfg   Config
	clock auth.Clock

	mu    sync.Mutex
	m     map[string]*entry
	fails int // failures since the last sweep
}

// New checks cfg and returns a Limiter.
func New(cfg Config, clock auth.Clock) (*Limiter, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if clock == nil {
		return nil, errors.New("ratelimit: a clock is required")
	}
	if cfg.MaxKeys == 0 {
		cfg.MaxKeys = 100_000
	}
	return &Limiter{cfg: cfg, clock: clock, m: map[string]*entry{}}, nil
}

func (l *Limiter) rule(key string) Rule { return l.cfg.RuleFor(key) }

// RuleFor returns the rule for a key: the one for "scope:kind", else for "scope", else the default.
func (c Config) RuleFor(key string) Rule {
	scope, rest, _ := strings.Cut(key, ":")
	if kind, _, ok := strings.Cut(rest, ":"); ok {
		if r, found := c.Rules[scope+":"+kind]; found {
			return r
		}
	}
	if r, ok := c.Rules[scope]; ok {
		return r
	}
	return c.Default
}

// Delay is the wait after the n-th failure in a row (n counts from 1). Exported so adapters share the formula.
func (r Rule) Delay(n int) time.Duration { return r.delay(n) }

// Allow reports whether the key may try now, and how long to wait if not.
func (l *Limiter) Allow(_ context.Context, key string) (auth.Decision, error) {
	now := l.clock.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[key]
	if e == nil || now.Sub(e.last) >= l.rule(key).Forget || !now.Before(e.until) {
		return auth.Decision{Allowed: true}, nil
	}
	return auth.Decision{RetryAfter: e.until.Sub(now)}, nil
}

// Fail records a failure and sets the wait that follows.
func (l *Limiter) Fail(_ context.Context, key string) error {
	now := l.clock.Now()
	r := l.rule(key)
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[key]
	if e == nil {
		l.makeRoom(now)
		e = &entry{}
		l.m[key] = e
	} else if now.Sub(e.last) >= r.Forget {
		*e = entry{}
	}
	e.fails++
	e.last = now
	e.until = now.Add(r.delay(e.fails))
	if l.fails++; l.fails >= 1024 {
		l.sweep(now)
	}
	return nil
}

// Reset forgets the key (after a successful login).
func (l *Limiter) Reset(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, key)
	return nil
}

// Sweep drops keys that have been quiet longer than their Forget time. It runs by itself
// every so often; call it from a timer too if traffic is bursty.
func (l *Limiter) Sweep() {
	now := l.clock.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(now)
}

// Len is the number of keys held.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.m)
}

func (l *Limiter) sweep(now time.Time) {
	l.fails = 0
	for k, e := range l.m {
		if now.Sub(e.last) >= l.rule(k).Forget {
			delete(l.m, k)
		}
	}
}

// makeRoom keeps memory bounded when someone floods the limiter with made-up keys (random
// emails, spoofed addresses). Stale keys are swept every 1024 failures; when the table is
// still full, one arbitrary key is evicted, preferring one that is not blocking anybody
// right now. Map iteration starts at a random place, so this is cheap and unpredictable
// for an attacker.
func (l *Limiter) makeRoom(now time.Time) {
	if len(l.m) < l.cfg.MaxKeys {
		return
	}
	var fallback string
	for k, e := range l.m {
		if !now.Before(e.until) {
			delete(l.m, k)
			return
		}
		if fallback == "" {
			fallback = k
		}
	}
	delete(l.m, fallback) // everything held is under a live block: drop one anyway
}

var _ auth.RateLimiter = (*Limiter)(nil)
