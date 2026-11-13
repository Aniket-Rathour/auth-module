# Threat model (draft)

Status: draft for the login and token core. The "Where it is handled" column points at the code or test
that backs each line; lines marked **open** are not built yet.

## What we protect

1. Account access: only the person who knows the password (and, later, holds the second factor) gets in.
2. Sessions: a session ends when the user or an operator ends it, and a stolen token has a short useful life.
3. Secrets at rest: passwords, refresh tokens and email tokens must be useless if the database is copied.
4. Privacy of the user list: nobody can find out who has an account.
5. Signing keys: whoever holds one can mint tokens for anyone.

## Who attacks and what they want

| Attacker | Wants | Can do |
| --- | --- | --- |
| Anonymous on the internet | Log in as someone, or find who has accounts | Guess passwords, replay leaked passwords from other sites, probe the register and login endpoints, measure response times |
| Someone who stole one token (XSS, malware, shared computer, log leak) | Keep using the account | Replay an access or refresh token |
| Someone who copied the database (SQL injection, backup leak) | Passwords and live tokens | Read every row |
| Insider or leaked config | Forge tokens | Read key files and environment |
| Malicious client input | Crash, exhaust or confuse the server | Huge inputs, crafted JWTs, crafted hash strings |

Out of scope for this module: a fully compromised server, a compromised user device with a live logged-in browser,
DDoS volume, and phishing (MFA and passkeys reduce it later).

## Threats and mitigations

| # | Threat | Where it is handled |
| --- | --- | --- |
| T1 | Password guessing and credential stuffing | Per-IP and per-account limits with progressive backoff (30 s doubling to 15 min, never a permanent lockout, a successful login clears the account counter), per-scope rules, bounded memory under key floods (`ratelimit/ratelimit_test.go`); the same limiter on Redis for several instances, with addresses hashed before storage (`ratelimit/redislimit/redistest`); fail-closed when the limiter breaks (`TestLoginFailsClosedWhenTheLimiterBreaks`, `TestServiceRefusesLoginsWhenTheLimiterBackendIsDown`) |
| T2 | Stored passwords cracked after a leak | Argon2id with per-password random salt, parameters floor at the OWASP minimum, rehash on login (`password/password_test.go`, `TestLoginUpgradesOutdatedPasswordHash`) |
| T3 | Account enumeration by login response | One error value for every failure (`TestEveryLoginFailureIsTheSameError`) |
| T4 | Account enumeration by timing | Dummy hash for unknown users (`TestLoginTimingDoesNotRevealWhetherTheAccountExists`; mutation-checked) |
| T5 | Account enumeration by registering | Same answer and same hashing work for existing and new addresses (`TestRegisterExistingEmailLooksIdenticalToNewEmail`). `mailer.SMTP` only queues, so timing does not depend on the address (`TestSendingNeverWaitsForTheMailServer`) |
| T6 | Forged or edited access token | Ed25519 signature; algorithm pinned; `alg:none`, HMAC key-confusion, wrong issuer/audience, unknown key id all rejected (`token/token_test.go`) |
| T7 | Stolen access token | Lifetime 1 to 60 min (config refuses more), 10 min recommended; session lookup on every `Authenticate` so logout takes effect at once |
| T8 | Stolen refresh token | Rotation on every use, hashed at rest, reuse revokes the whole session and logs `refresh_reuse` (`TestReusedRefreshTokenRevokesTheWholeSession`, `TestConcurrentRefresh...`) |
| T9 | Leaked database yields live tokens | Refresh and email tokens stored only as SHA-256 of 256 random bits |
| T10 | Replayed email verification link | Single use, 24 h expiry, never reactivates locked or deleted accounts (`register_test.go`) |
| T11 | Secrets in logs | Nothing secret is logged (`TestLogsNeverContainSecrets`, `TestLifecycleLogsNeverContainSecrets`). `redact.NewHandler` masks secret-named attributes and secret-shaped values (JWTs, bearer credentials, hashes, 256-bit tokens, emails, URL secrets) in every record as a second line of defence. `httpauth.AccessLog` cannot see bodies, headers or query strings, and masks tokens in paths (`TestAccessLogRecordsTheBasicsAndNothingSecret`) |
| T22 | SQL injection, rows that break the rules, lost updates | Every query is parameterised; constraints repeat the rules (unique lower-case email, valid status, append-only audit); token consumption, account creation and revocation are single statements that decide races in the database. The same contract suite runs on the fakes and on real PostgreSQL (`authtest/storetest`, `postgres/postgres_test.go`) |
| T23 | A crash or failure half way through an operation | `auth.Transactor`: rotation, reset, password change, email change, deletion, registration and login are atomic; expected failures (reuse) commit, infrastructure errors roll back (`tx_test.go`, `TestAFailedPasswordResetChangesNothingAndTheLinkStillWorks`, `TestAFailedRotationLeavesTheOldRefreshTokenUsable`) |
| T24 | Hostile HTTP input | Strict JSON (type, size, unknown fields, trailing data), token length caps, sanitised user agent, JSON-only errors without internals, server timeouts and header size limit in the demo (`httpapi_test.go`) |
| T25 | Mail interception or abuse | TLS required with certificate verification, credentials never sent in clear, header injection refused, plain text only for loopback, links must be https (`mailer_test.go`) |
| T26 | A spoofed client address defeats the rate limits and poisons the audit trail | `httpauth.ClientIP` believes `X-Forwarded-For` only from configured proxies and reads it from the right (`TestClientIPTrustsProxyHeadersOnlyFromTrustedProxies`) |
| T21 | Attacks go unnoticed, or the trail cannot be trusted | Every login, failure, refresh reuse, reset, password and email change, deletion and rate-limit refusal is an `auth.Event` (UTC time, user, session, IP, user agent, fixed reason code, no secrets) sent to your `Auditor`, to the logs and to Prometheus counters. Alert rules for failure spikes, any refresh reuse, reset email bursts and heavy rate limiting are in [alerts.md](alerts.md) and checked against the exposed metric names. `TestFakeAttackProducesTheRightAuditEventsAndMetrics` runs a scripted attack and asserts the trail |
| T12 | CPU or memory exhaustion through input | Password length cap, hash parameter limits when parsing, token size cap (`password` and `token` tests, fuzz targets) |
| T13 | Signing key leak | Key file refused if group/world readable; rotation by key id without logging everyone out (`TestKeyRotation...`); procedure in [runbook](runbook.md). Storing keys in a secrets manager: deployment concern |
| T14 | Weak configuration | `auth.New` and `token.NewIssuer` refuse weak or missing settings at startup (`config_test.go`) |
| T15 | CSRF, cookie theft, clickjacking, hostile cross-origin pages | `httpauth`: HttpOnly Secure SameSite cookies with the refresh cookie confined to its route (`TestTokenCookiesAreHardened`); signed double-submit CSRF token bound to the session plus Origin and Sec-Fetch-Site checks (`csrf_test.go`); frame-denying CSP and other security headers; CORS exact-origin allowlist that refuses `*`, `null` and wildcard-with-credentials (`misc_test.go`). XSS itself is the application's job: HttpOnly keeps tokens out of reach of injected script, nothing more |
| T19 | Privilege escalation through missing or wrong checks | One RBAC policy that handlers query by permission, never by role; `Require` fails closed with 401 when `Authenticate` was forgotten; 401 and 403 bodies are generic (`TestRBACRequire`, `TestAuthenticateRejectsEveryBadTokenWithTheSameAnswer`) |
| T20 | A stolen session used for a sensitive action | `Service.ConfirmPassword` step-up check, rate limited per user and IP (`TestConfirmPasswordIsRateLimited`). Wiring it into change-email, change-password and delete-account is **open** (phase 7) |
| T16 | Account takeover through reset, email change, deletion | Reset and resend answer identically for any address and are rate limited per address and per IP (`TestPasswordResetRequestAnswersTheSameForEveryAddress`, `...IsRateLimited...`). Link tokens are single use, hashed, short-lived (reset 30 min) and only valid for their own purpose (`TestResetTokenWorksOnlyOnce`, `TestTokensOnlyWorkForTheirOwnPurpose`). A reset ends every session, a password change ends the other sessions, both notify the owner. Password change, email change and deletion need the current password (`ChangePassword`, `RequestEmailChange`, `DeleteAccount`). The new address must confirm an email change, and the old address is told. A deleted account stops working at once and is purged after the retention period |
| T17 | Second factor bypass | **open** (phase 10). Login already refuses to start a session when `MFAEnabled` is set |
| T18 | Social login account takeover by unverified email | **open** (phase 11) |

## Known limits

- The demo server is an example of wiring, not a hardened product: add your own TLS termination, secrets management, deployment and monitoring.
- Queued email is lost if the process is killed hard (graceful shutdown drains it). Use a durable queue if that matters.
- Emailed links carry the raw token in the URL. Referrer and history leaks are limited by the advice in `docs/api.md`, not enforced here.
- Background cleanup runs inside every instance. It is idempotent, but it is not leader-elected.

- Email change and deletion notices go to the address on record. If the mailbox itself is compromised, the attacker sees them too; MFA (phase 10) is the answer to that.
- Deleting an account replaces its email with a placeholder, so the address can register again immediately. There is no undo.
- Abuse limits count requests per scope key (`resend`, `reset`, `emailchange`, `stepup`, `login`). The real limiter adapter (phase 8) should give each scope its own thresholds: the in-memory fake uses one for all.
- The server must reach the session store on every authenticated request. That is the price of instant revocation.
- Two clients refreshing at the same moment with one token will trip reuse detection and both be logged out.
  This is the strict, safe choice; a short grace window could be added if it hurts real clients.
- Passwords are not Unicode-normalised and not checked against breached-password lists yet.
- CSRF protection applies to cookie-authenticated requests only. A route that accepts a session cookie must sit behind `CSRF.Protect`; the library cannot force that.
- The access token's roles are as old as the token; `Require` trusts them. Decisions that must reflect a role change at once need a store lookup.
- A failing `Auditor` is logged and does not stop the operation: audit is best effort. If you need "no audit, no action", make your `Auditor` the system of record and fail the request in your own middleware.
- The in-memory limiter is per process; use `redislimit` behind a load balancer. Redis limiter instances need synchronised clocks.
- Metrics are for operators: serve `Registry.Handler()` on an internal port or behind authentication.
- The rate limiter keys on the IP the transport reports. Behind a proxy, the transport must pass the real client address.
