// Package httpauth is the net/http layer: middleware that authenticates requests,
// checks permissions, defends cookie sessions against CSRF, sets safe cookies and
// security headers, and applies a CORS allowlist.
//
// It sits on top of package auth, which stays free of HTTP. Typical order for a
// route that changes state:
//
//	Headers → CORS → Authenticate → CSRF.Protect → Require(permission) → handler
//
// Every rejection is a small JSON body with a generic code ("unauthorized",
// "forbidden", "internal_error"): the same body for every reason, so a client learns
// nothing about why.
package httpauth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	auth "github.com/Aniket-Rathour/auth-module"
)

// ErrNoPrincipal is returned by PrincipalFrom when the request has not been authenticated.
var ErrNoPrincipal = errors.New("httpauth: no authenticated principal in context")

type ctxKey int

const (
	principalKey ctxKey = iota
	viaCookieKey
)

// WithPrincipal returns a context carrying p. Authenticate does this for you; tests may call it directly.
func WithPrincipal(ctx context.Context, p auth.Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

// PrincipalFrom returns the authenticated caller, or ErrNoPrincipal. Handlers must check the error:
// the zero Principal is not a user.
func PrincipalFrom(ctx context.Context) (auth.Principal, error) {
	p, ok := ctx.Value(principalKey).(auth.Principal)
	if !ok || p.UserID == "" {
		return auth.Principal{}, ErrNoPrincipal
	}
	return p, nil
}

// UserID is shorthand for the caller's user id.
func UserID(ctx context.Context) (string, error) {
	p, err := PrincipalFrom(ctx)
	return p.UserID, err
}

func authenticatedViaCookie(ctx context.Context) bool {
	v, _ := ctx.Value(viaCookieKey).(bool)
	return v
}

// Authenticator is satisfied by *auth.Service.
type Authenticator interface {
	Authenticate(ctx context.Context, rawAccess string) (auth.Principal, error)
}

// Options configure Authenticate.
type Options struct {
	// AccessCookie, if set, is the name of a cookie to read the access token from when
	// there is no Authorization header. Leave empty for bearer-token-only APIs.
	AccessCookie string
	Logger       *slog.Logger // used for infrastructure errors; default discards
}

// Authenticate rejects requests without a valid access token and attaches the caller to the
// request context. The token is read from "Authorization: Bearer <token>", else from the
// configured cookie. Missing, malformed, expired, revoked: all answer 401 with the same
// body. If the session store itself fails the answer is 500, never a pass.
func Authenticate(a Authenticator, o Options) func(http.Handler) http.Handler {
	log := o.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, viaCookie := tokenFromRequest(r, o.AccessCookie)
			if raw == "" {
				writeError(w, http.StatusUnauthorized)
				return
			}
			p, err := a.Authenticate(r.Context(), raw)
			switch {
			case errors.Is(err, auth.ErrInvalidToken):
				writeError(w, http.StatusUnauthorized)
				return
			case err != nil:
				log.ErrorContext(r.Context(), "authenticate failed", "error", err)
				writeError(w, http.StatusInternalServerError)
				return
			}
			ctx := context.WithValue(WithPrincipal(r.Context(), p), viaCookieKey, viaCookie)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func tokenFromRequest(r *http.Request, cookieName string) (raw string, viaCookie bool) {
	if h := r.Header.Get("Authorization"); h != "" {
		if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
			return strings.TrimSpace(h[7:]), false
		}
		return "", false // some other scheme: not ours, and not a reason to look at cookies
	}
	if cookieName != "" {
		if c, err := r.Cookie(cookieName); err == nil {
			return c.Value, true
		}
	}
	return "", false
}

// writeError sends the one error shape. 401 also tells clients which scheme to use.
func writeError(w http.ResponseWriter, status int) {
	code := map[int]string{
		http.StatusUnauthorized:        "unauthorized",
		http.StatusForbidden:           "forbidden",
		http.StatusInternalServerError: "internal_error",
	}[status]
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if status == http.StatusUnauthorized {
		h.Set("WWW-Authenticate", `Bearer`)
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + code + `"}` + "\n"))
}

// Permission names something a caller may do, such as "post:delete".
type Permission string

// RBAC maps roles to permissions. Permissions are decided here and nowhere else:
// handlers ask for a permission, never for a role name.
type RBAC struct {
	perms map[string]map[Permission]struct{}
}

// NewRBAC copies roles, so later changes to the argument do not change the policy.
func NewRBAC(roles map[string][]Permission) *RBAC {
	r := &RBAC{perms: make(map[string]map[Permission]struct{}, len(roles))}
	for role, ps := range roles {
		set := make(map[Permission]struct{}, len(ps))
		for _, p := range ps {
			set[p] = struct{}{}
		}
		r.perms[role] = set
	}
	return r
}

// Can reports whether any of roles grants p. Unknown roles grant nothing.
func (r *RBAC) Can(roles []string, p Permission) bool {
	for _, role := range roles {
		if _, ok := r.perms[role][p]; ok {
			return true
		}
	}
	return false
}

// Require lets a request through only if its caller has permission p: 401 if nobody is
// authenticated (Authenticate must run first, and forgetting it fails closed), 403 if
// the caller lacks the permission.
func (r *RBAC) Require(p Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			pr, err := PrincipalFrom(req.Context())
			switch {
			case err != nil:
				writeError(w, http.StatusUnauthorized)
			case !r.Can(pr.Roles, p):
				writeError(w, http.StatusForbidden)
			default:
				next.ServeHTTP(w, req)
			}
		})
	}
}
