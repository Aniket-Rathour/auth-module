// Package httpapi is the JSON HTTP interface to package auth: register, verify, login,
// refresh, logout, password reset and change, email change, account deletion and "me".
//
//	h, err := httpapi.New(httpapi.Config{Service: svc, ClientIP: httpauth.ClientIP(proxies)})
//	http.ListenAndServe(addr, h)
//
// Two modes. Without Cookies, tokens travel in the JSON bodies and callers send
// "Authorization: Bearer <access token>" (mobile apps, other servers). With Cookies, tokens
// live in HttpOnly cookies that scripts cannot read, state-changing routes need a CSRF token
// header, and the browser-facing routes check where the request came from.
//
// Rules for every route:
//   - Bodies are JSON, at most MaxBodyBytes, with no unknown fields and nothing after the value.
//   - Failures are {"error": "<code>"} and nothing else: no stack traces, SQL, driver messages or
//     reasons that would help an attacker. Bad credentials look the same whatever was wrong.
//   - Registration, resend, reset request and email-change request answer the same whether or not
//     the address has an account.
//   - Rate limits answer 429 with Retry-After.
//
// Routes (all POST with a JSON body unless noted; (auth) needs a logged-in caller):
//
//	/auth/register              {email, password}                      -> 202
//	/auth/verify                {token}                                -> 204
//	/auth/verify/resend         {email}                                -> 202
//	/auth/login                 {email, password}                      -> 200 tokens
//	/auth/refresh               {refresh_token}  (or the cookie)       -> 200 tokens
//	/auth/logout                (auth)                                 -> 204
//	/auth/logout-all            (auth)                                 -> 204
//	/auth/password/reset-request {email}                               -> 202
//	/auth/password/reset        {token, password}                      -> 204
//	/auth/password/change       (auth) {current_password, new_password}-> 204
//	/auth/email/change          (auth) {password, new_email}           -> 202
//	/auth/email/confirm         {token}                                -> 204
//	/auth/account/delete        (auth) {password}                      -> 204
//	GET /auth/me                (auth)                                 -> 200 profile
//	GET /healthz, GET /readyz                                          -> 200 / 503
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/httpauth"
	"github.com/Aniket-Rathour/auth-module/password"
)

// Config configures the handler.
type Config struct {
	Service *auth.Service // required

	// Cookies selects cookie mode. Then CSRF is required too.
	Cookies *httpauth.CookieConfig
	CSRF    *httpauth.CSRF

	// ClientIP finds the caller's address (httpauth.ClientIP). Default: the connection's address.
	ClientIP func(*http.Request) string
	// CORS, if set, is applied to every route.
	CORS *httpauth.CORS
	// HSTS adds Strict-Transport-Security. Turn it off only for local http development.
	DisableHSTS bool
	// Ready is called by /readyz; return an error when the service cannot work (database down).
	Ready func(ctx context.Context) error
	// MaxBodyBytes caps request bodies; default 64 KiB.
	MaxBodyBytes int64
	Logger       *slog.Logger // for internal errors; default discards
}

type api struct {
	cfg    Config
	svc    *auth.Service
	log    *slog.Logger
	cookie bool
	authn  func(http.Handler) http.Handler
}

// New builds the handler. It checks the configuration.
func New(cfg Config) (http.Handler, error) {
	switch {
	case cfg.Service == nil:
		return nil, errors.New("httpapi: Config.Service is required")
	case cfg.Cookies != nil && cfg.CSRF == nil:
		return nil, errors.New("httpapi: cookie mode needs Config.CSRF")
	case cfg.Cookies == nil && cfg.CSRF != nil:
		return nil, errors.New("httpapi: Config.CSRF is only used in cookie mode")
	}
	if cfg.Cookies != nil {
		if err := cfg.Cookies.Validate(); err != nil {
			return nil, err
		}
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 64 << 10
	}
	if cfg.ClientIP == nil {
		cfg.ClientIP = httpauth.ClientIP(nil)
	}
	a := &api{cfg: cfg, svc: cfg.Service, log: cfg.Logger, cookie: cfg.Cookies != nil}
	if a.log == nil {
		a.log = slog.New(slog.DiscardHandler)
	}
	opts := httpauth.Options{Logger: a.log}
	if a.cookie {
		opts.AccessCookie = cfg.Cookies.AccessCookieName()
	}
	a.authn = httpauth.Authenticate(cfg.Service, opts)

	mux := http.NewServeMux()
	// Public routes: in cookie mode they check where the request came from.
	a.route(mux, "POST /auth/register", a.public(a.register))
	a.route(mux, "POST /auth/verify", a.public(a.verify))
	a.route(mux, "POST /auth/verify/resend", a.public(a.resend))
	a.route(mux, "POST /auth/login", a.public(a.login))
	a.route(mux, "POST /auth/refresh", a.public(a.refresh))
	a.route(mux, "POST /auth/password/reset-request", a.public(a.resetRequest))
	a.route(mux, "POST /auth/password/reset", a.public(a.reset))
	a.route(mux, "POST /auth/email/confirm", a.public(a.emailConfirm))
	// Protected routes.
	a.route(mux, "GET /auth/me", a.protected(a.me, false))
	a.route(mux, "POST /auth/logout", a.protected(a.logout, true))
	a.route(mux, "POST /auth/logout-all", a.protected(a.logoutAll, true))
	a.route(mux, "POST /auth/password/change", a.protected(a.changePassword, true))
	a.route(mux, "POST /auth/email/change", a.protected(a.emailChange, true))
	a.route(mux, "POST /auth/account/delete", a.protected(a.deleteAccount, true))
	// Probes.
	a.route(mux, "GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	a.route(mux, "GET /readyz", a.readyz)

	var h http.Handler = a.notFound(mux)
	if cfg.CORS != nil {
		h = cfg.CORS.Middleware(h)
	}
	return httpauth.Headers(httpauth.HeaderOptions{HSTS: !cfg.DisableHSTS})(h), nil
}

// route registers "METHOD /path" and answers other methods on that path with a JSON 405.
func (a *api) route(mux *http.ServeMux, pattern string, h http.HandlerFunc) {
	method, path, _ := strings.Cut(pattern, " ")
	mux.HandleFunc(pattern, h)
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { // a pattern without a method catches every other method
		w.Header().Set("Allow", method)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
	})
}

// notFound gives unknown paths the JSON error shape. ServeMux would answer in plain text.
func (a *api) notFound(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern == "" {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// public wraps a route that needs no login. In cookie mode, browser hints must say the request is not cross-site.
func (a *api) public(h http.HandlerFunc) http.HandlerFunc {
	if !a.cookie {
		return h
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.cfg.CSRF.CheckRequestOrigin(r) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		h(w, r)
	}
}

// protected wraps a route that needs a logged-in caller (and, for state changes in cookie mode, a CSRF token).
func (a *api) protected(h http.HandlerFunc, changesState bool) http.HandlerFunc {
	var chain http.Handler = h
	if a.cookie && changesState {
		chain = a.cfg.CSRF.Protect(chain)
	}
	chain = a.authn(chain)
	return chain.ServeHTTP
}

func (a *api) readyz(w http.ResponseWriter, r *http.Request) {
	if a.cfg.Ready != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := a.cfg.Ready(ctx); err != nil {
			a.log.WarnContext(r.Context(), "not ready", "error", err)
			writeError(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

// ---- request and response helpers

func (a *api) client(r *http.Request) auth.ClientInfo {
	return auth.ClientInfo{IP: a.cfg.ClientIP(r), UserAgent: cleanHeader(r.Header.Get("User-Agent"), 256)}
}

// cleanHeader trims a client-supplied string and drops control characters before it is stored.
func cleanHeader(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "")
	}
	return s
}

// decode reads the one JSON object a route expects.
func (a *api) decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, a.cfg.MaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if err == nil {
		// Exactly one value: anything after it, even whitespace-separated, is refused.
		if _, extra := dec.Token(); !errors.Is(extra, io.EOF) {
			err = errors.New("trailing data")
		}
	}
	var tooBig *http.MaxBytesError
	switch {
	case err == nil:
		return true
	case errors.As(err, &tooBig):
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
	default:
		writeError(w, http.StatusBadRequest, "invalid_request")
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func noContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// accepted is the fixed answer of the routes that must not reveal whether an address has an account.
func accepted(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted", "message": msg})
}

// fail turns an error from the core into the response. Expected errors get their own code;
// everything else is an opaque 500 and goes to the log, never to the caller.
func (a *api) fail(w http.ResponseWriter, r *http.Request, err error, invalidTokenStatus int) {
	var rl *auth.RateLimitedError
	switch {
	case errors.As(err, &rl):
		secs := int((rl.RetryAfter + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(max(secs, 1)))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate_limited", "retry_after": max(secs, 1)})
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials")
	case errors.Is(err, auth.ErrMFARequired):
		writeError(w, http.StatusForbidden, "mfa_required")
	case errors.Is(err, auth.ErrInvalidToken):
		writeError(w, invalidTokenStatus, "invalid_token")
	case errors.Is(err, auth.ErrInvalidEmail):
		writeError(w, http.StatusBadRequest, "invalid_email")
	case errors.Is(err, password.ErrTooShort), errors.Is(err, password.ErrPolicyTooLong), errors.Is(err, password.ErrInvalidText):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "weak_password", "message": "The password does not meet the length requirements."})
	default:
		a.log.ErrorContext(r.Context(), "request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}
