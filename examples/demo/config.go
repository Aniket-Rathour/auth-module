package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Aniket-Rathour/auth-module/httpauth"
)

// config is read from the environment (names are listed in .env.example). load collects every
// problem and reports them together, so one run shows all that is wrong.
type config struct {
	Listen        string
	MetricsListen string
	DatabaseURL   string
	RedisURL      string
	Migrate       bool

	PublicURL string // where the web app lives, for the links in emails
	AppName   string
	Issuer    string
	Audience  string

	AccessTTL, RefreshTTL, SessionTTL, VerifyTTL, ResetTTL, DeletedRetention, AuditRetention time.Duration

	KeyID          string
	KeyPath        string
	RetiredKeys    []string // id=path
	EphemeralKey   bool
	Cookies        bool
	CSRFSecret     []byte
	AllowedOrigins []string
	TrustedProxies []netip.Prefix

	Mailer       string // console or smtp
	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPassword string
	SMTPTLS      string // starttls, implicit or none
	MailFrom     string

	InsecureDev bool // local development over plain http: no HSTS, no Secure cookies, http links
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func load() (config, error) {
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	dur := func(k, def string) time.Duration {
		d, err := time.ParseDuration(env(k, def))
		if err != nil {
			bad("%s: %v", k, err)
		}
		return d
	}
	boolean := func(k string) bool {
		v := strings.ToLower(env(k, "false"))
		switch v {
		case "1", "true", "yes":
			return true
		case "0", "false", "no":
			return false
		}
		bad("%s: %q is not true or false", k, v)
		return false
	}
	list := func(k string) []string {
		var out []string
		for _, s := range strings.Split(env(k, ""), ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}

	c := config{
		Listen: env("AUTH_LISTEN", ":8080"), MetricsListen: env("AUTH_METRICS_LISTEN", "127.0.0.1:9090"),
		DatabaseURL: env("DATABASE_URL", ""), RedisURL: env("REDIS_URL", ""), Migrate: boolean("AUTH_MIGRATE"),
		PublicURL: strings.TrimRight(env("AUTH_PUBLIC_URL", "http://localhost:3000"), "/"), AppName: env("APP_NAME", "Auth Demo"),
		Issuer: env("AUTH_ISSUER", ""), Audience: env("AUTH_AUDIENCE", ""),
		AccessTTL: dur("AUTH_ACCESS_TTL", "10m"), RefreshTTL: dur("AUTH_REFRESH_TTL", "168h"), SessionTTL: dur("AUTH_SESSION_TTL", "720h"),
		VerifyTTL: dur("AUTH_VERIFY_TTL", "24h"), ResetTTL: dur("AUTH_RESET_TTL", "30m"),
		DeletedRetention: dur("AUTH_DELETED_RETENTION", "720h"), AuditRetention: dur("AUTH_AUDIT_RETENTION", "8760h"),
		KeyID: env("AUTH_SIGNING_KEY_ID", ""), KeyPath: env("AUTH_SIGNING_KEY_PATH", ""), RetiredKeys: list("AUTH_RETIRED_PUBLIC_KEYS"),
		EphemeralKey: boolean("AUTH_DEV_EPHEMERAL_KEY"), Cookies: boolean("AUTH_COOKIES"), AllowedOrigins: list("AUTH_ALLOWED_ORIGINS"),
		Mailer: strings.ToLower(env("AUTH_MAILER", "console")), SMTPHost: env("SMTP_HOST", ""), SMTPUser: env("SMTP_USER", ""),
		SMTPPassword: os.Getenv("SMTP_PASSWORD"), SMTPTLS: strings.ToLower(env("SMTP_TLS", "starttls")), MailFrom: env("MAIL_FROM", ""),
		InsecureDev: boolean("AUTH_INSECURE_DEV"),
	}
	if p := env("SMTP_PORT", "587"); true {
		n, err := strconv.Atoi(p)
		if err != nil {
			bad("SMTP_PORT: %q is not a number", p)
		}
		c.SMTPPort = n
	}
	if c.DatabaseURL == "" {
		bad("DATABASE_URL is required")
	}
	if c.Issuer == "" || c.Audience == "" {
		bad("AUTH_ISSUER and AUTH_AUDIENCE are required (they are checked on every token)")
	}
	if !c.EphemeralKey && (c.KeyID == "" || c.KeyPath == "") {
		bad("AUTH_SIGNING_KEY_ID and AUTH_SIGNING_KEY_PATH are required (generate a key with `go run ./cmd/authkeygen`), or set AUTH_DEV_EPHEMERAL_KEY=true for local development")
	}
	if c.EphemeralKey && !c.InsecureDev {
		bad("AUTH_DEV_EPHEMERAL_KEY needs AUTH_INSECURE_DEV=true: an ephemeral key logs everyone out at every restart and must not run in production")
	}
	if c.Cookies {
		raw := env("AUTH_CSRF_SECRET", "")
		secret, err := decodeSecret(raw)
		if err != nil || len(secret) < 32 {
			bad("AUTH_COOKIES needs AUTH_CSRF_SECRET: at least 32 random bytes, hex or base64 encoded (for example `openssl rand -hex 32`)")
		}
		c.CSRFSecret = secret
	}
	proxies, err := httpauth.ParseTrustedProxies(list("AUTH_TRUSTED_PROXIES"))
	if err != nil {
		bad("AUTH_TRUSTED_PROXIES: %v", err)
	}
	c.TrustedProxies = proxies
	switch c.Mailer {
	case "console":
		if !c.InsecureDev {
			bad("AUTH_MAILER=console prints login links to the log: it needs AUTH_INSECURE_DEV=true. Use AUTH_MAILER=smtp in production")
		}
	case "smtp":
		if c.SMTPHost == "" || c.MailFrom == "" {
			bad("AUTH_MAILER=smtp needs SMTP_HOST and MAIL_FROM")
		}
		if c.SMTPTLS != "starttls" && c.SMTPTLS != "implicit" && c.SMTPTLS != "none" {
			bad("SMTP_TLS must be starttls, implicit or none")
		}
	default:
		bad("AUTH_MAILER must be console or smtp")
	}
	if !c.InsecureDev && !strings.HasPrefix(c.PublicURL, "https://") {
		bad("AUTH_PUBLIC_URL must be https:// (set AUTH_INSECURE_DEV=true for local development)")
	}
	return c, errors.Join(errs...)
}

// decodeSecret accepts hex or base64.
func decodeSecret(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}
