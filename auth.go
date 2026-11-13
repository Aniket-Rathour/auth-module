// Package auth is a login core: registration, email verification, password login,
// access tokens and rotating refresh tokens with reuse detection.
//
// It talks to the outside world only through the small interfaces in ports.go, and
// imports no database, cache or HTTP package. Plug in real adapters, or the fakes in
// package authtest.
//
//	svc, err := auth.New(auth.Deps{Users: ..., Sessions: ..., Refresh: ..., Tokens: ...,
//	    Mailer: ..., Limiter: ..., Hasher: hasher, Access: issuer}, auth.DefaultConfig())
//	err = svc.Register(ctx, "alice@example.com", "a long passphrase", client)
//	tokens, err := svc.Login(ctx, "alice@example.com", "a long passphrase", client)
//
// Design rules, each backed by tests:
//   - Every failed login returns ErrInvalidCredentials, and costs the same time whether
//     the account exists or not.
//   - Registering an address that already has an account looks exactly like registering a new one.
//   - Refresh tokens are 256 random bits, stored only as hashes, and single use. Presenting
//     a used token revokes the whole session.
//   - Nothing secret is ever logged: no passwords, tokens or email addresses.
package auth

import (
	"errors"
	"fmt"
	"log/slog"
)

// Deps are the ports a Service needs. All are required.
type Deps struct {
	Users    UserStore
	Sessions SessionStore
	Refresh  RefreshStore
	Tokens   TokenStore
	Mailer   Mailer
	Limiter  RateLimiter
	Hasher   PasswordHasher
	Access   AccessTokens
}

// Service runs the use cases. It is safe for concurrent use if the ports are.
type Service struct {
	d       Deps
	cfg     Config
	log     *slog.Logger
	clock   Clock
	purger  AccountPurger
	auditor Auditor
	tx      Transactor
}

// Option changes an optional part of a Service.
type Option func(*Service)

// WithLogger sets the logger. The default discards everything.
func WithLogger(l *slog.Logger) Option {
	return func(s *Service) {
		if l != nil {
			s.log = l
		}
	}
}

// WithClock replaces the system clock. Meant for tests.
func WithClock(c Clock) Option {
	return func(s *Service) {
		if c != nil {
			s.clock = c
		}
	}
}

// WithPurger enables PurgeDeleted, the cleanup job for deleted accounts.
func WithPurger(p AccountPurger) Option {
	return func(s *Service) { s.purger = p }
}

// New checks the configuration and the dependencies and returns a Service. A missing
// dependency or a weak setting is an error here, at startup, not a surprise later.
func New(d Deps, cfg Config, opts ...Option) (*Service, error) {
	var errs []error
	for name, missing := range map[string]bool{
		"Users": d.Users == nil, "Sessions": d.Sessions == nil, "Refresh": d.Refresh == nil, "Tokens": d.Tokens == nil,
		"Mailer": d.Mailer == nil, "Limiter": d.Limiter == nil, "Hasher": d.Hasher == nil, "Access": d.Access == nil,
	} {
		if missing {
			errs = append(errs, fmt.Errorf("auth: Deps.%s is required", name))
		}
	}
	if err := cfg.Validate(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	s := &Service{d: d, cfg: cfg, log: slog.New(slog.DiscardHandler), clock: systemClock{}}
	for _, o := range opts {
		o(s)
	}
	return s, nil
}
