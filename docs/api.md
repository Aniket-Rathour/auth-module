# HTTP API

Served by package `httpapi`. Every response is JSON, every failure is `{"error": "<code>"}` and nothing more.
Bodies must be `Content-Type: application/json`, at most 64 KiB, with no unknown fields and one value only.

Two modes. **Bearer mode** (default): tokens are in the JSON bodies and callers send `Authorization: Bearer <access_token>`.
**Cookie mode** (`httpapi.Config.Cookies`): tokens are in HttpOnly cookies, nothing secret is in the body, and state-changing routes need
the `X-CSRF-Token` header (the value comes back from login as `csrf_token`).

## Try it

```bash
make db-up                      # Postgres, Redis and a mail catcher (web UI: http://127.0.0.1:58025)
make demo                       # the server on http://127.0.0.1:8080

curl -s -X POST localhost:8080/auth/register -H 'Content-Type: application/json' \
     -d '{"email":"alice@example.com","password":"correct horse battery staple"}'
# open the email in Mailpit, copy the token from the link, then:
curl -s -X POST localhost:8080/auth/verify -H 'Content-Type: application/json' -d '{"token":"<token from the email>"}'
curl -s -X POST localhost:8080/auth/login  -H 'Content-Type: application/json' \
     -d '{"email":"alice@example.com","password":"correct horse battery staple"}'
curl -s localhost:8080/auth/me -H 'Authorization: Bearer <access_token>'
```

## Routes

| Route | Body | Success | Notes |
| --- | --- | --- | --- |
| `POST /auth/register` | `email`, `password` | 202 | Same answer for a new and an existing address |
| `POST /auth/verify` | `token` | 204 | The emailed token; works once |
| `POST /auth/verify/resend` | `email` | 202 | Same answer for any address; rate limited |
| `POST /auth/login` | `email`, `password` | 200 | Bearer mode: `access_token`, `refresh_token`, expiry times, `session_id`. Cookie mode: cookies and `csrf_token` |
| `POST /auth/refresh` | `refresh_token` (or the cookie) | 200 | Rotates: the old refresh token stops working. Using it again ends the session |
| `POST /auth/logout` | none | 204 | auth |
| `POST /auth/logout-all` | none | 204 | auth. Every session of the account |
| `POST /auth/password/reset-request` | `email` | 202 | Same answer for any address; rate limited |
| `POST /auth/password/reset` | `token`, `password` | 204 | Ends every session; emails a notice |
| `POST /auth/password/change` | `current_password`, `new_password` | 204 | auth. Ends the other sessions; emails a notice |
| `POST /auth/email/change` | `password`, `new_email` | 202 | auth. A link goes to the NEW address; nothing changes until it is used |
| `POST /auth/email/confirm` | `token` | 204 | Notifies the old address |
| `POST /auth/account/delete` | `password` | 204 | auth. Soft delete, purged after the retention period |
| `GET /auth/me` | | 200 | auth. `id`, `email`, `status`, `roles`, `mfa_enabled`, `created_at`, `session_id` |
| `GET /healthz`, `GET /readyz` | | 200 / 503 | Liveness; readiness checks the database |

## Errors

| Status | `error` | Meaning |
| --- | --- | --- |
| 400 | `invalid_request` | Not valid JSON, unknown field, wrong type, trailing data |
| 400 | `invalid_email`, `weak_password`, `invalid_token` | The input is not acceptable (nothing about accounts is revealed) |
| 401 | `invalid_credentials` | Every failed login: wrong password, unknown address, unverified, locked or deleted account |
| 401 | `invalid_token`, `unauthorized` | Bad refresh token (unknown, expired, reused, revoked) / missing or bad access token |
| 403 | `forbidden`, `mfa_required` | Missing permission or failed CSRF check / second factor needed |
| 404, 405 | `not_found`, `method_not_allowed` | `Allow` header on 405 |
| 413, 415 | `payload_too_large`, `unsupported_media_type` | |
| 429 | `rate_limited` | `Retry-After` header and `retry_after` seconds |
| 500, 503 | `internal_error`, `unavailable` | Details go to the server log, never to the client |

## Notes for clients

- Access tokens last 10 minutes. On a 401 from a protected route, try `POST /auth/refresh` once, then log in again.
- Send the **newest** refresh token you received. Sending an old one (for example two tabs refreshing at once) ends the session:
  keep one refresh in flight at a time.
- Links in emails carry the raw token in the URL. The page they open should read it, POST it to the API straight away, remove it
  from the address bar (`history.replaceState`) and send `Referrer-Policy: no-referrer`.
