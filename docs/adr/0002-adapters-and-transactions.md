# ADR 0002: Adapters, transactions and mail

Status: accepted.

## Decisions

- **Separate modules for anything with a dependency.** The root module needs only `golang-jwt` and `x/crypto`. Postgres (`pgx`, `golang-migrate`),
  the Redis integration tests and the demo each have their own `go.mod`, joined to the root by `replace`. Importing `auth-module` does not pull in a database driver.
- **One contract for every store.** `authtest/storetest` states what a store must do (unique emails, single-winner token consumption, idempotent revocation,
  atomic updates). The in-memory fakes and the Postgres adapter run the same suite, so a green test with the fakes means what it says.
- **Transactions through the context.** The core asks a `Transactor` to run multi-step operations as one unit; the Postgres stores read the open
  transaction out of the context. The core and the stores stay free of each other. A nested unit joins the outer one.
- **Expected failures commit, infrastructure failures roll back.** In `Refresh`, a reused token must leave the revocation behind, so the unit commits and the
  function still returns `ErrTokenReuse`. A database error rolls everything back, so a failed rotation leaves the old refresh token usable.
- **Emails and audit events go out after the commit.** A rolled-back operation never emails or audits something that did not happen.
- **Single statements decide races.** Consuming a token is `UPDATE ... WHERE used_at IS NULL RETURNING`, creating an account is a unique constraint, revoking
  keeps the first time (`COALESCE`). No check-then-write.
- **Constraints repeat the rules.** Lower-case emails, valid statuses, "deleted means a deletion time", append-only audit rows. A bug in the application
  cannot write a row the rules forbid.
- **Deleting an account replaces its email.** The address becomes a placeholder, so it is free to register again and no personal data stays for the retention
  period. The cost: no undo. The audit trail has no foreign key to users, so it outlives the purge.
- **Mail is queued, over TLS only.** `SMTP.Send*` puts the message in a bounded queue and returns, so response time cannot reveal whether an address has an account.
  A worker delivers with retries (not for 5xx replies), requires STARTTLS or implicit TLS, verifies the certificate, and never sends credentials in clear.
  `Close` drains the queue on shutdown.
- **Rate limits on Redis are one Lua script per call**, keyed by a hash of the subject, so concurrent servers cannot lose a count and Redis never stores an address.

## Consequences

- Running Postgres tests needs a database (`make db-up`); they skip themselves otherwise. The root module's tests need nothing.
- `Service` without a `Transactor` still works (the fakes), but with a real database you must pass `WithTransactor`, or a crash between two steps can leave
  a half-done reset or rotation. The demo does.
- A queue full of undelivered email is lost if the process is killed hard. The user can ask again; for stronger guarantees, replace the mailer with one backed by a durable job queue.
