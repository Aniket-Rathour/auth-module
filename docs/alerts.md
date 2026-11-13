# Alert rules

Written against the counters in package `metrics` (see the list at the top of
[metrics/metrics.go](../metrics/metrics.go)). Thresholds are starting points: look at a normal week of your
own traffic and adjust. A test (`TestEveryMetricNamedInTheAlertRulesExists`) fails if this file names a metric the module does not expose.

Each alert says what to do first. The matching procedures are in the [runbook](runbook.md).

```yaml
groups:
  - name: auth
    rules:
      # 1. A spike in failed logins: credential stuffing or a brute force run.
      - alert: AuthLoginFailureSpike
        expr: |
          sum(rate(auth_login_total{result="failed"}[5m])) > 2
          and
          sum(rate(auth_login_total{result="failed"}[5m]))
            / sum(rate(auth_login_total[5m])) > 0.5
        for: 5m
        labels: {severity: warning}
        annotations:
          summary: "More than half of logins are failing"
          action: "Check auth_login_failures_total by reason: unknown_user dominating means credential stuffing; wrong_password on few accounts means targeted guessing. The rate limiter is already slowing them; consider blocking the source addresses."

      # 2. Any refresh token reuse: a stolen token was caught, or a client has a bug.
      - alert: AuthRefreshTokenReuse
        expr: increase(auth_refresh_reuse_total[10m]) > 0
        labels: {severity: warning}
        annotations:
          summary: "A refresh token was used twice and its session was revoked"
          action: "One now and then is normal. Several users, or the same addresses, is an incident: see 'refresh_reuse events' in the runbook."

      # 3. A burst of password reset emails: someone is using us to spam, or probing accounts.
      - alert: AuthResetEmailBurst
        expr: sum(increase(auth_reset_emails_total[10m])) > 50
        labels: {severity: warning}
        annotations:
          summary: "Unusually many password reset emails"
          action: "Check the audit log for reset_requested by IP. The per-address and per-IP limits should hold it; if mail volume still climbs, tighten the 'reset' rules."

      # 4. The rate limiter is refusing a lot of login traffic.
      - alert: AuthLoginRateLimitingHeavy
        expr: sum(rate(auth_rate_limited_total{scope="login"}[5m])) > 1
        for: 10m
        labels: {severity: info}
        annotations:
          summary: "The login rate limiter has been busy for 10 minutes"
          action: "Attack in progress, or a shared IP (office, campus) hitting the per-IP rule. Look at the ip field of rate_limited events."
```
