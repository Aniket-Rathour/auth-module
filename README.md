# auth-module

A Go login core: register, verify email, log in, access tokens, rotating refresh tokens with reuse detection.
Small ports, no database or HTTP in the core, and every security rule has a test.

> Pre-release. Login, tokens, account lifecycle, abuse protection, Postgres/Redis/SMTP adapters and the HTTP API are done and tested; MFA and OAuth are on the roadmap below.

**Try it** (needs Docker or Podman): `make db-up && make demo`, then follow [docs/api.md](docs/api.md).

## Quick start

```go
hasher, _ := password.New(password.Recommended)               // Argon2id, 64 MiB, 3 passes
key, _ := token.GenerateKey("2030-01")                          // or load one: token.LoadPrivateKeyFile
issuer, _ := token.NewIssuer(token.Config{
    Issuer: "https://auth.example.com", Audience: "my-api",
    Lifetime: 10 * time.Minute, Leeway: 30 * time.Second, Signing: key,
})

svc, err := auth.New(auth.Deps{
    Users: users, Sessions: sessions, Refresh: refresh, Tokens: emailTokens,   // your adapters
    Mailer: mailer, Limiter: limiter, Hasher: hasher, Access: issuer,
}, auth.DefaultConfig())

err = svc.Register(ctx, "alice@example.com", "a long passphrase", client)   // then VerifyEmail(token)
err = svc.RequestPasswordReset(ctx, "alice@example.com", client)            // always nil for any address; then ConfirmPasswordReset(token, newPassword, client)
tokens, err := svc.Login(ctx, "alice@example.com", "a long passphrase", client)
principal, err := svc.Authenticate(ctx, tokens.AccessToken)
tokens, err = svc.Refresh(ctx, tokens.RefreshToken)                          // rotates
err = svc.Logout(ctx, principal.SessionID)
```

For tests, `authtest` has in-memory versions of every port. `go test ./...` runs the whole suite.

## Layout

| Path | What |
| --- | --- |
| `auth` (root) | Use cases, ports, config. Sign-in: `Register`, `VerifyEmail`, `Login`, `Refresh`, `Logout`, `Authenticate`. Account: `ResendVerification`, `RequestPasswordReset`, `ConfirmPasswordReset`, `ChangePassword`, `RequestEmailChange`, `ConfirmEmailChange`, `DeleteAccount`, `LogoutEverywhere`, `PurgeDeleted` |
| `password` | Argon2id hashing, verification, rehash check, length policy |
| `token` | EdDSA access tokens, key handling, rotation by key id |
| `httpauth` | `net/http` middleware: `Authenticate`, RBAC `Require`, CSRF, hardened cookies, security headers, CORS allowlist, `AccessLog` |
| `ratelimit` | Failure limiter with progressive backoff per scope; `ratelimit/redislimit` is the Redis version for several instances |
| `redact` | `slog` handler that masks secrets in every log record |
| `metrics` | Prometheus counters and an `auth.Auditor` that feeds them |
| `httpapi` | The JSON HTTP interface: register, verify, login, refresh, logout, reset, change, delete, me. Bearer or cookie mode ([API reference](docs/api.md)) |
| `mailer` | SMTP (queued, TLS only) and console mailers |
| `postgres` | PostgreSQL stores, transactions, migrations (own module) |
| `examples/demo` | A complete server: Postgres, Redis, SMTP, metrics, graceful shutdown (own module) |
| `authtest` | In-memory fakes of the ports, and the store contract suite (`authtest/storetest`) |
| `cmd/authkeygen` | Generates a signing key pair |
| `docs/` | [Threat model](docs/threat-model.md), [token design (ADR)](docs/adr/0001-token-design.md), [runbook](docs/runbook.md) |

## HTTP layer

```go
rbac := httpauth.NewRBAC(map[string][]httpauth.Permission{"editor": {"post:write"}})
csrf, _ := httpauth.NewCSRF(httpauth.CSRFConfig{Secret: secret32, Secure: true})
cookies := httpauth.DefaultCookies() // __Host-access, __Secure-refresh: HttpOnly, Secure, SameSite=Strict

authn := httpauth.Authenticate(svc, httpauth.Options{AccessCookie: cookies.AccessCookieName()})
mux.Handle("POST /posts", authn(csrf.Protect(rbac.Require("post:write")(createPost))))
// wrap the mux: httpauth.Headers(httpauth.HeaderOptions{HSTS: true})(cors.Middleware(mux))
```

Every rejection is `{"error":"unauthorized"|"forbidden"|"internal_error"}` and nothing else. Before a sensitive
action (change email or password, delete account) call `svc.ConfirmPassword`.

## Running a server

[`examples/demo`](examples/demo) wires everything: PostgreSQL (with migrations and real transactions), Redis rate limits, SMTP, redacted logs,
Prometheus metrics on a separate port, background cleanup, graceful shutdown. Settings are environment variables ([.env.example](.env.example)).
Production notes are in [docs/deploy.md](docs/deploy.md); the endpoints in [docs/api.md](docs/api.md).

## Security

- Passwords: Argon2id, random salt, parameters inside the hash, floor at the OWASP minimum, upgraded on login.
- One answer to every failed login, and the same time: no account enumeration by message or by timing.
- Registration looks the same for new and existing addresses.
- Access tokens: Ed25519, algorithm pinned, issuer, audience and expiry checked, key id for rotation.
- Refresh tokens: 256 random bits, stored only as a hash, single use; reuse revokes the session.
- Nothing secret is logged (a test checks it).
- Password reset, resend and email change give the same answer for any address, are rate limited, and use single-use hashed tokens that only work for their own purpose.
- Sensitive changes (password, email, deletion) ask for the current password; a reset or change ends sessions and emails the owner.
- Abuse protection: per-address and per-IP limits with doubling delays (no permanent lockout), on Redis if you run several servers.
- Audit events for every security-relevant action, Prometheus counters, written alert rules; logs pass through a redacting handler.
- Multi-step operations are database transactions; races are settled by single statements and constraints, not check-then-write.
- HTTP: strict JSON with size limits, one error shape with no internals, client IP only from trusted proxies.
- Email over TLS only, with certificate verification, queued so timing reveals nothing.
- Weak or missing configuration fails at startup.
- Cookie sessions: HttpOnly, Secure, SameSite cookies; signed CSRF tokens bound to the session; exact-origin CORS (never `*`); security headers.
- 401 and 403 responses are identical whatever the reason.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Development

```bash
make test      # go test ./...
make check     # gofmt, vet, tests with the race detector
make db-up         # local Postgres, Redis and a mail catcher
make test-integration  # Postgres and Redis tests against them
make check-all     # everything, in every module
make fuzz      # 30 s on each fuzz target
make cover     # coverage summary
```

## Roadmap

| Phase | Status |
| --- | --- |
| 2 Passwords and email handling | done |
| 3 Ports and config | done |
| 4 Register and login | done |
| 5 Tokens, rotation, reuse detection | done |
| 6 Middleware, RBAC, step-up, CSRF, cookies, headers, CORS | done |
| 7 Resend, password reset, change password and email, delete account, logout everywhere, purge job | done |
| 8 Rate limiter (memory and Redis), audit events, redaction, metrics, alert rules | done |
| 9 Postgres, Redis and SMTP adapters, HTTP handlers, demo server | done |
| 10 MFA (TOTP, recovery codes) | next |
| 11 OAuth2 / OIDC | |
