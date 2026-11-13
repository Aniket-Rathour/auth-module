package httpauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/httpauth"
	"github.com/Aniket-Rathour/auth-module/token"
)

// stub is an Authenticator with a fixed table of tokens.
type stub struct {
	ok  map[string]auth.Principal
	err error
}

func (s stub) Authenticate(_ context.Context, raw string) (auth.Principal, error) {
	if s.err != nil {
		return auth.Principal{}, s.err
	}
	if p, found := s.ok[raw]; found {
		return p, nil
	}
	return auth.Principal{}, auth.ErrInvalidToken
}

var alice = auth.Principal{UserID: "u1", SessionID: "s1", Roles: []string{"member"}}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := httpauth.PrincipalFrom(r.Context())
		if err != nil {
			http.Error(w, "no principal", 500)
			return
		}
		_, _ = w.Write([]byte("hello " + p.UserID))
	})
}

func do(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func get(h http.Handler, header, value string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/x", nil)
	if header != "" {
		req.Header.Set(header, value)
	}
	return do(h, req)
}

func TestAuthenticateAcceptsBearerToken(t *testing.T) {
	h := httpauth.Authenticate(stub{ok: map[string]auth.Principal{"good": alice}}, httpauth.Options{})(okHandler())
	for _, scheme := range []string{"Bearer good", "bearer good", "BEARER good"} {
		if rec := get(h, "Authorization", scheme); rec.Code != 200 || rec.Body.String() != "hello u1" {
			t.Errorf("%q: %d %q", scheme, rec.Code, rec.Body)
		}
	}
}

func TestAuthenticateRejectsEveryBadTokenWithTheSameAnswer(t *testing.T) {
	h := httpauth.Authenticate(stub{ok: map[string]auth.Principal{"good": alice}}, httpauth.Options{AccessCookie: "access"})(okHandler())
	cases := map[string][2]string{
		"no credentials":  {"", ""},
		"unknown token":   {"Authorization", "Bearer nope"},
		"empty bearer":    {"Authorization", "Bearer "},
		"bearer only":     {"Authorization", "Bearer"},
		"basic auth":      {"Authorization", "Basic Z29vZDpnb29k"},
		"token no scheme": {"Authorization", "good"},
	}
	var first string
	for name, c := range cases {
		rec := get(h, c[0], c[1])
		if rec.Code != 401 {
			t.Errorf("%s: status %d", name, rec.Code)
		}
		if first == "" {
			first = rec.Body.String()
		}
		if rec.Body.String() != first || !strings.Contains(first, `"unauthorized"`) {
			t.Errorf("%s: body %q differs: the response must not say why", name, rec.Body)
		}
		if rec.Header().Get("WWW-Authenticate") != "Bearer" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", name, rec.Header())
		}
	}
}

func TestAuthenticateReadsTheCookieOnlyWhenConfiguredAndHeaderWins(t *testing.T) {
	a := stub{ok: map[string]auth.Principal{"good": alice, "other": {UserID: "u2", SessionID: "s2"}}}
	cookieReq := func() *http.Request {
		r := httptest.NewRequest("GET", "/x", nil)
		r.AddCookie(&http.Cookie{Name: "access", Value: "good"})
		return r
	}
	if rec := do(httpauth.Authenticate(a, httpauth.Options{})(okHandler()), cookieReq()); rec.Code != 401 {
		t.Errorf("cookie accepted although cookie auth is off: %d", rec.Code)
	}
	h := httpauth.Authenticate(a, httpauth.Options{AccessCookie: "access"})(okHandler())
	if rec := do(h, cookieReq()); rec.Code != 200 {
		t.Errorf("cookie refused: %d", rec.Code)
	}
	r := cookieReq()
	r.Header.Set("Authorization", "Bearer other")
	if rec := do(h, r); rec.Body.String() != "hello u2" {
		t.Errorf("header should win over cookie: %q", rec.Body)
	}
	r = cookieReq()
	r.Header.Set("Authorization", "Basic xyz")
	if rec := do(h, r); rec.Code != 401 {
		t.Error("a foreign Authorization scheme fell through to the cookie")
	}
}

func TestAuthenticateFailsClosedOnInfrastructureErrors(t *testing.T) {
	h := httpauth.Authenticate(stub{err: errors.New("postgres: password=hunter2 refused")}, httpauth.Options{})(okHandler())
	rec := get(h, "Authorization", "Bearer x")
	if rec.Code != 500 {
		t.Fatalf("status %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "postgres") || strings.Contains(rec.Body.String(), "hunter2") {
		t.Errorf("internal error text leaked: %q", rec.Body)
	}
}

func TestPrincipalFromWithoutAuthenticationIsAnError(t *testing.T) {
	if _, err := httpauth.PrincipalFrom(context.Background()); !errors.Is(err, httpauth.ErrNoPrincipal) {
		t.Fatalf("got %v", err)
	}
	if _, err := httpauth.PrincipalFrom(httpauth.WithPrincipal(context.Background(), auth.Principal{})); !errors.Is(err, httpauth.ErrNoPrincipal) {
		t.Error("the zero Principal counted as a user")
	}
	if id, err := httpauth.UserID(httpauth.WithPrincipal(context.Background(), alice)); err != nil || id != "u1" {
		t.Errorf("%q %v", id, err)
	}
}

func TestRBACRequire(t *testing.T) {
	rbac := httpauth.NewRBAC(map[string][]httpauth.Permission{
		"member": {"post:read"},
		"editor": {"post:read", "post:write"},
	})
	people := map[string]auth.Principal{
		"m": {UserID: "m", SessionID: "s", Roles: []string{"member"}},
		"e": {UserID: "e", SessionID: "s", Roles: []string{"member", "editor"}},
		"g": {UserID: "g", SessionID: "s", Roles: []string{"ghost-role"}},
		"n": {UserID: "n", SessionID: "s"},
	}
	protected := httpauth.Authenticate(stub{ok: people}, httpauth.Options{})(rbac.Require("post:write")(okHandler()))
	want := map[string]int{"m": 403, "e": 200, "g": 403, "n": 403, "nobody": 401}
	for who, code := range want {
		if rec := get(protected, "Authorization", "Bearer "+who); rec.Code != code {
			t.Errorf("%s: %d, want %d", who, rec.Code, code)
		}
	}
	if rec := get(protected, "Authorization", "Bearer m"); !strings.Contains(rec.Body.String(), `"forbidden"`) || strings.Contains(rec.Body.String(), "post:write") {
		t.Errorf("403 body names the permission or is wrong: %q", rec.Body)
	}
	if rec := get(rbac.Require("post:write")(okHandler()), "", ""); rec.Code != 401 {
		t.Errorf("Require without Authenticate must fail closed, got %d", rec.Code)
	}
	if rbac.Can(nil, "post:read") || rbac.Can([]string{"member"}, "no:such") {
		t.Error("Can granted too much")
	}
}

func TestRBACIsACopy(t *testing.T) {
	src := map[string][]httpauth.Permission{"member": {"read"}}
	rbac := httpauth.NewRBAC(src)
	src["member"][0] = "admin:everything"
	src["root"] = []httpauth.Permission{"admin:everything"}
	if rbac.Can([]string{"member"}, "admin:everything") || rbac.Can([]string{"root"}, "admin:everything") {
		t.Fatal("policy changed after construction")
	}
}

// The whole chain against the real Service: login, call, logout, call again.
func TestProtectedRouteWithTheRealService(t *testing.T) {
	clock := authtest.NewClock(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC))
	users, sessions := authtest.NewUsers(), authtest.NewSessions()
	mailer := authtest.NewMailer()
	key, _ := token.GenerateKey("k1")
	iss, err := token.NewIssuer(token.Config{Issuer: "i", Audience: "a", Lifetime: 10 * time.Minute, Leeway: 30 * time.Second, Signing: key})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := auth.New(auth.Deps{Users: users, Sessions: sessions, Refresh: authtest.NewRefresh(), Tokens: authtest.NewTokens(),
		Mailer: mailer, Limiter: authtest.NewLimiter(clock, 5, time.Minute), Hasher: authtest.NewHasher(), Access: iss},
		auth.DefaultConfig(), auth.WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_ = svc.Register(ctx, "alice@example.com", "correct horse battery staple", auth.ClientInfo{})
	_ = svc.VerifyEmail(ctx, mailer.Sent()[0].Token, auth.ClientInfo{})
	tk, err := svc.Login(ctx, "alice@example.com", "correct horse battery staple", auth.ClientInfo{})
	if err != nil {
		t.Fatal(err)
	}

	rbac := httpauth.NewRBAC(map[string][]httpauth.Permission{"member": {"me:read"}})
	h := httpauth.Authenticate(svc, httpauth.Options{})(rbac.Require("me:read")(okHandler()))

	if rec := get(h, "Authorization", "Bearer "+tk.AccessToken); rec.Code != 403 { // the new account has no roles
		t.Errorf("account without roles: %d", rec.Code)
	}
	u, _ := users.ByEmail(ctx, "alice@example.com")
	_ = users.Modify(u.ID, func(u *auth.User) { u.Roles = []string{"member"} })
	tk, _ = svc.Login(ctx, "alice@example.com", "correct horse battery staple", auth.ClientInfo{})

	if rec := get(h, "Authorization", "Bearer "+tk.AccessToken); rec.Code != 200 {
		t.Fatalf("valid session refused: %d", rec.Code)
	}
	_ = svc.Logout(ctx, tk.SessionID, auth.ClientInfo{})
	if rec := get(h, "Authorization", "Bearer "+tk.AccessToken); rec.Code != 401 {
		t.Errorf("revoked session still works: %d", rec.Code)
	}
	clock.Advance(time.Hour)
	if rec := get(h, "Authorization", "Bearer "+tk.AccessToken); rec.Code != 401 {
		t.Errorf("expired token works: %d", rec.Code)
	}
}
