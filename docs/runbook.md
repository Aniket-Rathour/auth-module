# Runbook (partial)

Covers what exists today: signing keys, refresh reuse, account takeover, the cleanup job, alerts and rate limiter tuning. The
alerts and the audit trail are covered below.

## Rotate the signing key (planned, nothing wrong)

1. Make a new key: `make keys ID=2031-01`.
2. Deploy with the new key as `Signing` and the old public key in `Retired`:

   ```go
   token.Config{Signing: newKey, Retired: []token.PublicKey{{ID: "2030-01", Key: oldPublic}}, ...}
   ```

   New tokens use the new key; tokens signed by the old one still verify.
3. Wait longer than the access token lifetime (default 10 minutes, so 15 is plenty).
4. Deploy again without the retired key. Delete the old private key.

Refresh tokens do not depend on the signing key, so nobody is logged out by a rotation.

## The signing key leaked (or may have)

Anyone with the key can mint access tokens until it is retired. Retire it **without** the overlap:

1. Make a new key and deploy it as `Signing` with **no** `Retired` entry for the leaked key.
   Every access token signed by the leaked key now fails verification.
2. Clients fall back to their refresh tokens and get new access tokens signed by the new key: users stay logged in.
3. Find out how it leaked and fix that. Check logs for sessions created in the exposure window.

## `refresh_reuse` events

Log event `refresh_reuse` (level error) means a used refresh token was presented again; the session was already revoked.

- One event for one user, now and then: a stolen token was caught, or a client raced itself (two tabs refreshing together). The user logs in again.
- Several users at once, or a burst: treat as an incident. Look for a common client address (`ip` in the `login ok` events of the
  affected sessions), a recent client release that refreshes twice, or a leak of stored tokens.
- A client that triggers it constantly is a client bug: it must send the new refresh token it received, and must not retry a refresh in parallel.

## Alerts and the audit trail

Alert rules and the first action for each are in [alerts.md](alerts.md); they read the counters from `metrics.NewAuditor`.
Audit events (`auth.Event`) go to your `Auditor` and to the logs with the same names: filter logs or the audit table by `event`.
Useful questions: which IPs caused the `login_failed` events in the last hour (`reason`, `ip`), who owns the sessions in a
`refresh_reuse` event (`user_id`, `session_id`), and where `rate_limited` events with `reason=reset` come from.

## Tuning the rate limiter

Rules live in `ratelimit.Config.Rules`, by `scope:kind` (`login:acct`, `login:ip`, `reset:acct`, ...). Raise `Free` or lower `BaseDelay`
for a scope that blocks real users (a shared office address hitting `login:ip`); do the opposite to tighten. Nobody is blocked for longer
than `MaxDelay`, and a state is forgotten after `Forget` of quiet. If the Redis limiter's backend is down, logins fail closed
(a 5xx, not "invalid credentials"): restore Redis, or switch to the in-memory limiter for the outage.

## Database and deployments

- **Migrations** live in `postgres/migrations`. Apply with `AUTH_MIGRATE=true` or `postgres.Migrate`. A migration that fails half way leaves the
  schema "dirty": `postgres.Version(url)` reports it; fix the cause, correct the state by hand, and continue. Test every migration down and up on a copy first.
- **Restore**: restoring a backup brings back sessions that were revoked after it was taken. After a restore, end every session (`UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL`)
  and tell users to log in again.
- **Postgres outage**: logins and every protected request fail with 500 (`/readyz` is 503). Nothing is accepted without the session store; that is intended.
- **Redis outage**: logins fail closed (500), not as "invalid credentials". Restore Redis, or restart the service without `REDIS_URL` to fall back to per-process limits for the duration.
- **SMTP outage**: registration and reset requests still answer normally; emails queue and retry (3 attempts, doubling waits), then are dropped with an `email not delivered` log line.
  Users can ask again. Watch for that log line.

## Cleanup job

Run `Service.PurgeDeleted(ctx)` on a schedule (daily is plenty; it needs `auth.WithPurger`). It removes accounts that were deleted
more than `Config.DeletedRetention` ago (default 30 days) and logs `accounts_purged` with a count. The adapter's `PurgeDeleted`
should delete the user's sessions and tokens in the same transaction.

## An account is taken over

1. `Service.LogoutEverywhere(ctx, userID)` ends every session at once (access tokens stop at the next check).
2. Lock the account (`Status` = `locked`) if you need it to stay out until the owner is verified.
3. The owner then uses the password reset flow, which also ends all sessions and emails a notice.

## Quick reference

| Situation | Action |
| --- | --- |
| Suspect one session | `Service.Logout(ctx, sessionID)` |
| Suspect one account | `LogoutEverywhere`, then set `Status` to `locked`: next `Refresh` ends its sessions; access tokens die with their session at the next `Authenticate` |
| Leaked signing key | See above |
