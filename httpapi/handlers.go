package httpapi

import (
	"net/http"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/httpauth"
)

const maxTokenLen = 512 // longer than any token we issue; anything bigger is junk

type emailBody struct {
	Email string `json:"email"`
}

type credentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type tokenBody struct {
	Token string `json:"token"`
}

type tokenPassword struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

func (a *api) register(w http.ResponseWriter, r *http.Request) {
	var b credentials
	if !a.decode(w, r, &b) {
		return
	}
	if err := a.svc.Register(r.Context(), b.Email, b.Password, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusBadRequest)
		return
	}
	accepted(w, "If this address can be registered, a verification email is on its way.")
}

func (a *api) verify(w http.ResponseWriter, r *http.Request) {
	var b tokenBody
	if !a.decode(w, r, &b) || !tokenOK(w, b.Token) {
		return
	}
	if err := a.svc.VerifyEmail(r.Context(), b.Token, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusBadRequest)
		return
	}
	noContent(w)
}

func (a *api) resend(w http.ResponseWriter, r *http.Request) {
	var b emailBody
	if !a.decode(w, r, &b) {
		return
	}
	if err := a.svc.ResendVerification(r.Context(), b.Email, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusBadRequest)
		return
	}
	accepted(w, "If this address has an account waiting for verification, a new email is on its way.")
}

// sessionJSON is the login and refresh response. In cookie mode it carries no tokens: they are in cookies.
type sessionJSON struct {
	TokenType        string `json:"token_type,omitempty"`
	AccessToken      string `json:"access_token,omitempty"`
	AccessExpiresAt  string `json:"access_expires_at"`
	RefreshToken     string `json:"refresh_token,omitempty"`
	RefreshExpiresAt string `json:"refresh_expires_at"`
	SessionID        string `json:"session_id"`
	CSRFToken        string `json:"csrf_token,omitempty"`
}

func (a *api) sendSession(w http.ResponseWriter, t auth.Tokens) {
	out := sessionJSON{
		AccessExpiresAt: t.AccessExpiresAt.UTC().Format(time.RFC3339), RefreshExpiresAt: t.RefreshExpiresAt.UTC().Format(time.RFC3339), SessionID: t.SessionID,
	}
	if a.cookie {
		a.cfg.Cookies.SetTokens(w, t)
		out.CSRFToken = a.cfg.CSRF.Issue(w, t.SessionID)
	} else {
		out.TokenType, out.AccessToken, out.RefreshToken = "Bearer", t.AccessToken, t.RefreshToken
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *api) login(w http.ResponseWriter, r *http.Request) {
	var b credentials
	if !a.decode(w, r, &b) {
		return
	}
	t, err := a.svc.Login(r.Context(), b.Email, b.Password, a.client(r))
	if err != nil {
		a.fail(w, r, err, http.StatusUnauthorized)
		return
	}
	a.sendSession(w, t)
}

func (a *api) refresh(w http.ResponseWriter, r *http.Request) {
	var raw string
	if a.cookie {
		c, err := r.Cookie(a.cfg.Cookies.RefreshCookieName())
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid_token")
			return
		}
		raw = c.Value
	} else {
		var b struct {
			RefreshToken string `json:"refresh_token"`
		}
		if !a.decode(w, r, &b) {
			return
		}
		raw = b.RefreshToken
	}
	if len(raw) == 0 || len(raw) > maxTokenLen {
		writeError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	t, err := a.svc.Refresh(r.Context(), raw, a.client(r))
	if err != nil {
		if a.cookie { // stop the browser sending a dead cookie
			a.cfg.Cookies.Clear(w)
		}
		a.fail(w, r, err, http.StatusUnauthorized)
		return
	}
	a.sendSession(w, t)
}

func (a *api) me(w http.ResponseWriter, r *http.Request) {
	p, err := httpauth.PrincipalFrom(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	prof, err := a.svc.Profile(r.Context(), p.UserID)
	if err != nil {
		a.fail(w, r, err, http.StatusUnauthorized)
		return
	}
	roles := prof.Roles
	if roles == nil {
		roles = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": prof.ID, "email": prof.Email, "status": prof.Status, "roles": roles, "mfa_enabled": prof.MFAEnabled,
		"created_at": prof.CreatedAt.UTC().Format(time.RFC3339), "session_id": p.SessionID,
	})
}

func (a *api) logout(w http.ResponseWriter, r *http.Request) {
	p, _ := httpauth.PrincipalFrom(r.Context())
	if err := a.svc.Logout(r.Context(), p.SessionID, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusUnauthorized)
		return
	}
	a.clearCookies(w)
	noContent(w)
}

func (a *api) logoutAll(w http.ResponseWriter, r *http.Request) {
	p, _ := httpauth.PrincipalFrom(r.Context())
	if err := a.svc.LogoutEverywhere(r.Context(), p.UserID, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusUnauthorized)
		return
	}
	a.clearCookies(w)
	noContent(w)
}

func (a *api) clearCookies(w http.ResponseWriter) {
	if a.cookie {
		a.cfg.Cookies.Clear(w)
	}
}

func (a *api) resetRequest(w http.ResponseWriter, r *http.Request) {
	var b emailBody
	if !a.decode(w, r, &b) {
		return
	}
	if err := a.svc.RequestPasswordReset(r.Context(), b.Email, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusBadRequest)
		return
	}
	accepted(w, "If this address has an account, a password reset email is on its way.")
}

func (a *api) reset(w http.ResponseWriter, r *http.Request) {
	var b tokenPassword
	if !a.decode(w, r, &b) || !tokenOK(w, b.Token) {
		return
	}
	if err := a.svc.ConfirmPasswordReset(r.Context(), b.Token, b.Password, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusBadRequest)
		return
	}
	noContent(w)
}

func (a *api) changePassword(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !a.decode(w, r, &b) {
		return
	}
	p, _ := httpauth.PrincipalFrom(r.Context())
	if err := a.svc.ChangePassword(r.Context(), p.UserID, p.SessionID, b.Current, b.New, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusUnauthorized)
		return
	}
	noContent(w)
}

func (a *api) emailChange(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Password string `json:"password"`
		NewEmail string `json:"new_email"`
	}
	if !a.decode(w, r, &b) {
		return
	}
	p, _ := httpauth.PrincipalFrom(r.Context())
	if err := a.svc.RequestEmailChange(r.Context(), p.UserID, b.Password, b.NewEmail, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusUnauthorized)
		return
	}
	accepted(w, "If the new address can be used, a confirmation email is on its way to it.")
}

func (a *api) emailConfirm(w http.ResponseWriter, r *http.Request) {
	var b tokenBody
	if !a.decode(w, r, &b) || !tokenOK(w, b.Token) {
		return
	}
	if err := a.svc.ConfirmEmailChange(r.Context(), b.Token, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusBadRequest)
		return
	}
	noContent(w)
}

func (a *api) deleteAccount(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Password string `json:"password"`
	}
	if !a.decode(w, r, &b) {
		return
	}
	p, _ := httpauth.PrincipalFrom(r.Context())
	if err := a.svc.DeleteAccount(r.Context(), p.UserID, b.Password, a.client(r)); err != nil {
		a.fail(w, r, err, http.StatusUnauthorized)
		return
	}
	a.clearCookies(w)
	noContent(w)
}

// tokenOK refuses absurd token lengths before they reach the core.
func tokenOK(w http.ResponseWriter, tok string) bool {
	if tok == "" || len(tok) > maxTokenLen {
		writeError(w, http.StatusBadRequest, "invalid_token")
		return false
	}
	return true
}
