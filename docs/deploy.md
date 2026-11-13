# Running it

## Locally

```bash
make db-up      # Postgres 17, Redis 7 and Mailpit (a mail catcher) on loopback ports
make demo       # builds and runs examples/demo against them, applying the migrations
make test-integration   # the Postgres and Redis integration tests
make db-down    # stop and delete the data
```

Podman works too: `COMPOSE="podman compose" make db-up`, or start the three containers by hand with the ports and
credentials from `compose.yaml`.

## Production checklist

**Process**
- Terminate TLS at a load balancer or reverse proxy and run the server behind it. Set `AUTH_TRUSTED_PROXIES` to exactly the addresses
  of those proxies: it decides whose `X-Forwarded-For` is believed, and the rate limits, audit events and sessions all use the resulting IP.
  Leave it empty if clients connect directly.
- `AUTH_INSECURE_DEV` and `AUTH_DEV_EPHEMERAL_KEY` must be unset. The server refuses to start with the console mailer or an `http://` public URL otherwise.
- Keep `AUTH_METRICS_LISTEN` on a private interface, and scrape it with Prometheus; load the rules from [alerts.md](alerts.md).
- Probes: `GET /healthz` (alive), `GET /readyz` (database reachable).
- SIGTERM stops accepting connections, lets running requests finish (20 s), delivers queued email, then closes the database. Give the
  orchestrator a termination grace period of at least 30 s.

**Signing keys**
- `make keys ID=2030-01`, put the `.key` file where only the service user can read it (mode 0600: the server refuses anything looser),
  point `AUTH_SIGNING_KEY_PATH` at it. Rotation and leak procedures are in the [runbook](runbook.md).

**Database**
- Use a dedicated role that owns the schema, `sslmode=verify-full` across networks, and backups with a tested restore.
- Migrations are in `postgres/migrations` (golang-migrate format, up and down). `AUTH_MIGRATE=true` applies them at start and is safe with
  several instances starting together. For stricter control run them from your deploy pipeline with `postgres.Migrate` instead.
- Redis holds only rate-limit counters, hashed and expiring. Losing it resets the counters; it does not log anyone out.

**Email**
- `AUTH_MAILER=smtp` with `SMTP_TLS=starttls` (port 587) or `implicit` (465). The mailer refuses plain text to anything but loopback, verifies the
  server certificate, and never sends the password without TLS. Mail is queued and delivered in the background with retries.
- Set up SPF, DKIM and DMARC for the `MAIL_FROM` domain, or the messages will land in spam.

**Browsers**
- Cookie mode (`AUTH_COOKIES=true`) needs `AUTH_CSRF_SECRET` and the exact origins in `AUTH_ALLOWED_ORIGINS`. Serve the API and the web app from
  the same site (for example `app.example.com` and `api.example.com`), because the cookies are SameSite=Strict.

## Operating it

- Cleanup runs every 6 hours inside the server: deleted accounts past `AUTH_DELETED_RETENTION`, ended sessions and expired tokens older than 7 days,
  audit events past `AUTH_AUDIT_RETENTION`. It is idempotent, so several instances can run it.
- Give roles with `demo grant <email> <role>` (or `Users.GrantRole` in your own tooling) and report the change with `Service.RecordEvent`.
