// Package mailer sends the account emails (verification, password reset, email change and
// notices) for auth.Mailer.
//
// Two implementations:
//
//   - SMTP, for production. It only queues the message and returns, so the time it takes
//     never depends on whether the address exists; a background worker delivers with retries.
//     It insists on TLS (STARTTLS or implicit), verifies the server certificate, and
//     refuses to send credentials over a plain connection.
//   - Console, for local development. It prints each email, link included, to a writer.
//     Never use it in production: the links are the keys to accounts.
//
// Emails are plain text. There is no HTML, no images and no tracking. Links carry the raw
// token in the URL, so the page they open should read the token and send it to the API
// at once with a POST, then drop it from the address bar (history.replaceState), and
// should set "Referrer-Policy: no-referrer".
package mailer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"text/template"

	auth "github.com/Aniket-Rathour/auth-module"
)

// Links are the URL templates for the three emails that carry a link. Each must contain
// {token}, which is replaced by the (URL-escaped) raw token:
//
//	Links{Verify: "https://app.example.com/verify?token={token}", ...}
type Links struct {
	Verify      string
	Reset       string
	EmailChange string
}

// Validate checks the templates. Links must be https (http is allowed only when
// allowInsecure is set, for local development), must contain {token}, and must carry no
// user info.
func (l Links) Validate(allowInsecure bool) error {
	var errs []error
	for name, tpl := range map[string]string{"Verify": l.Verify, "Reset": l.Reset, "EmailChange": l.EmailChange} {
		if !strings.Contains(tpl, "{token}") {
			errs = append(errs, fmt.Errorf("mailer: Links.%s must contain {token}", name))
			continue
		}
		u, err := url.Parse(strings.ReplaceAll(tpl, "{token}", "x"))
		switch {
		case err != nil || u.Host == "":
			errs = append(errs, fmt.Errorf("mailer: Links.%s is not an absolute URL", name))
		case u.User != nil:
			errs = append(errs, fmt.Errorf("mailer: Links.%s must not contain user info", name))
		case u.Scheme != "https" && !(allowInsecure && u.Scheme == "http"):
			errs = append(errs, fmt.Errorf("mailer: Links.%s must be https", name))
		}
	}
	return errors.Join(errs...)
}

func (l Links) fill(tpl, token string) string {
	return strings.ReplaceAll(tpl, "{token}", url.QueryEscape(token))
}

// Message is one email before it is sent.
type Message struct {
	Kind    string // verify, reset, email_change or notice
	To      string
	Subject string
	Body    string
}

var bodies = template.Must(template.New("").Parse(`
{{- define "verify" -}}
Confirm your email address for {{.App}} by opening this link:

{{.Link}}

The link works once and expires soon. If you did not create this account, ignore this email.
{{- end -}}
{{- define "reset" -}}
Someone asked to reset the password for your {{.App}} account. To choose a new password, open this link:

{{.Link}}

The link works once and expires soon. If you did not ask for this, ignore this email: your password stays as it is.
{{- end -}}
{{- define "email_change" -}}
Confirm that this is your new email address for {{.App}} by opening this link:

{{.Link}}

The link works once and expires soon. If you did not ask for this, ignore this email: nothing will change.
{{- end -}}
{{- define "password_changed" -}}
The password of your {{.App}} account was changed, and you were signed out on your other devices.

If this was you, there is nothing to do. If it was not, reset your password now and contact support.
{{- end -}}
{{- define "email_changed" -}}
The email address of your {{.App}} account was changed. This address is no longer used for it.

If this was you, there is nothing to do. If it was not, contact support at once.
{{- end -}}
{{- define "account_deleted" -}}
Your {{.App}} account was deleted, and you were signed out everywhere.

If this was you, there is nothing to do. If it was not, contact support at once.
{{- end -}}
`))

var subjects = map[string]string{
	"verify":           "Confirm your email address",
	"reset":            "Reset your password",
	"email_change":     "Confirm your new email address",
	"password_changed": "Your password was changed",
	"email_changed":    "Your email address was changed",
	"account_deleted":  "Your account was deleted",
}

// build renders one email. tmpl is a template name; link is empty for notices.
func build(kind, tmpl, app, to, link string) (Message, error) {
	var b bytes.Buffer
	if err := bodies.ExecuteTemplate(&b, tmpl, map[string]string{"App": app, "Link": link}); err != nil {
		return Message{}, err
	}
	return Message{Kind: kind, To: to, Subject: subjects[tmpl] + " - " + app, Body: b.String()}, nil
}

// Composer turns the auth.Mailer calls into Messages and hands them to a send function.
// Both mailers are built on it.
type composer struct {
	app   string
	links Links
	send  func(ctx context.Context, m Message) error
}

func (c composer) SendVerification(ctx context.Context, to, raw string) error {
	m, err := build("verify", "verify", c.app, to, c.links.fill(c.links.Verify, raw))
	if err != nil {
		return err
	}
	return c.send(ctx, m)
}

func (c composer) SendPasswordReset(ctx context.Context, to, raw string) error {
	m, err := build("reset", "reset", c.app, to, c.links.fill(c.links.Reset, raw))
	if err != nil {
		return err
	}
	return c.send(ctx, m)
}

func (c composer) SendEmailChange(ctx context.Context, to, raw string) error {
	m, err := build("email_change", "email_change", c.app, to, c.links.fill(c.links.EmailChange, raw))
	if err != nil {
		return err
	}
	return c.send(ctx, m)
}

func (c composer) SendNotice(ctx context.Context, to string, n auth.Notice) error {
	if _, ok := subjects[string(n)]; !ok {
		return fmt.Errorf("mailer: unknown notice %q", n)
	}
	m, err := build("notice", string(n), c.app, to, "")
	if err != nil {
		return err
	}
	return c.send(ctx, m)
}
