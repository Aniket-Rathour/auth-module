# ADR 0001: Token design

Status: accepted.

## Decision

- **Access token**: a JWT signed with **EdDSA (Ed25519)**, 10 minutes by default (config accepts 1 to 60 minutes).
  Claims: `iss`, `aud`, `sub` (user id), `sid` (session id), `roles`, `iat`, `nbf`, `exp`, `jti`. The header has a `kid`.
- **Refresh token**: **opaque**, not a JWT: 256 random bits from `crypto/rand`, base64url. Only its SHA-256 is stored.
- **Rotation**: every refresh consumes the token and issues a new one in the same session.
- **Reuse detection**: presenting a consumed token revokes the session and logs `refresh_reuse`.
- **Lifetimes**: refresh tokens are **sliding** (7 days from last use) under an **absolute** session cap (30 days).
  A refresh token never outlives its session.
- **Verification**: the algorithm is pinned to EdDSA in the verifier, never taken from the token. Issuer, audience, expiry
  and key id must all check out. Clock skew tolerance is explicit (`Leeway`, at most 2 minutes, 30 seconds recommended).
- **JWT library**: `github.com/golang-jwt/jwt/v5`, used only for encoding and parsing, with the pinned-algorithm options.
  Hand-rolled JWT parsing was rejected: it is the classic place for subtle bugs and the library is widely reviewed.

## Why

- **EdDSA over RS256 or HS256**: small keys and signatures, fast, no parameter choices to get wrong, and deterministic
  signing (no bad-nonce failure like ECDSA). Asymmetric means other services can verify tokens with a public key and
  cannot mint them. HS256 would make every verifier a potential forger and invites key-confusion attacks.
- **Opaque refresh tokens**: nothing to decode or forge, revocable by deleting a row, and a database leak gives hashes only.
- **Short access tokens plus a session check**: a JWT cannot be recalled, so its life is short, and `Authenticate` also
  looks up the session so that logout and reuse detection act immediately. This trades one lookup per request for instant revocation.
- **Sliding plus absolute**: sliding keeps active users signed in; the absolute cap bounds how long a stolen but regularly
  refreshed session could live.
- **Strict reuse handling**: when two requests race with one token, one wins at the store, the other is treated as reuse and
  the session is revoked. Safer than guessing which request was the thief. Revisit with a grace window only if real clients suffer.

## Key handling

Keys come from files (mode 0600, enforced when loading) or whatever secret store the application uses, never from the repository.
Rotation: add a new key as the signing key and move the old public key to `Retired` for at least one access token lifetime.
See [runbook](../runbook.md).

## Consequences

- Every authenticated request costs one session lookup. A short cache in front of the `SessionStore` is possible; it delays revocation by its TTL.
- Roles inside the access token are as stale as the token (up to the lifetime). Permission checks that must be instant should read the store.
- Reuse detection logs at error level with event name `refresh_reuse`; alerting on it is the operator's job.
