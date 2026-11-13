package mailer_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/mailer"
)

var ctx = context.Background()

var links = mailer.Links{
	Verify:      "https://app.example.com/verify?token={token}",
	Reset:       "https://app.example.com/reset?token={token}",
	EmailChange: "https://app.example.com/email?token={token}",
}

// ---- a small SMTP server to talk to

type received struct{ from, to, data string }

type fakeSMTP struct {
	t           *testing.T
	ln          net.Listener
	cert        tls.Certificate
	pool        *x509.CertPool
	startTLS    bool
	implicitTLS bool
	hang        bool

	mu        sync.Mutex
	msgs      []received
	auths     []bool // one entry per AUTH, true if it happened over TLS
	mailCmds  int
	mailReply []string // replies for successive MAIL commands; default 250
}

func newCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func startSMTP(t *testing.T, mod func(*fakeSMTP)) *fakeSMTP {
	t.Helper()
	s := &fakeSMTP{t: t, startTLS: true}
	s.cert, s.pool = newCert(t)
	if mod != nil {
		mod(s)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if s.implicitTLS {
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{s.cert}})
	}
	s.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *fakeSMTP) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	if s.hang {
		time.Sleep(5 * time.Second)
		return
	}
	_, isTLS := c.(*tls.Conn)
	tp := textproto.NewConn(c)
	_ = tp.PrintfLine("220 fake ESMTP")
	var from string
	var rcpt []string
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		cmd := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			lines := []string{"250-fake"}
			if s.startTLS && !isTLS {
				lines = append(lines, "250-STARTTLS")
			}
			lines = append(lines, "250-AUTH PLAIN", "250 8BITMIME")
			for _, l := range lines {
				_ = tp.PrintfLine("%s", l)
			}
		case cmd == "STARTTLS":
			_ = tp.PrintfLine("220 ready")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			if tc.Handshake() != nil {
				return
			}
			c, isTLS = tc, true
			tp = textproto.NewConn(c)
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			s.mu.Lock()
			s.auths = append(s.auths, isTLS)
			s.mu.Unlock()
			_ = tp.PrintfLine("235 ok")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			s.mu.Lock()
			s.mailCmds++
			reply := "250 ok"
			if len(s.mailReply) > 0 {
				reply, s.mailReply = s.mailReply[0], s.mailReply[1:]
			}
			s.mu.Unlock()
			from = line[len("MAIL FROM:"):]
			if i := strings.Index(from, ">"); i >= 0 { // drop ESMTP parameters such as BODY=8BITMIME
				from = from[:i]
			}
			from = strings.Trim(from, " <>")
			_ = tp.PrintfLine("%s", reply)
		case strings.HasPrefix(cmd, "RCPT TO:"):
			rcpt = append(rcpt, strings.Trim(line[len("RCPT TO:"):], " <>"))
			_ = tp.PrintfLine("250 ok")
		case cmd == "DATA":
			_ = tp.PrintfLine("354 go")
			data, _ := io.ReadAll(tp.DotReader())
			s.mu.Lock()
			s.msgs = append(s.msgs, received{from: from, to: strings.Join(rcpt, ","), data: string(data)})
			s.mu.Unlock()
			_ = tp.PrintfLine("250 queued")
			rcpt = nil
		case cmd == "QUIT":
			_ = tp.PrintfLine("221 bye")
			return
		default:
			_ = tp.PrintfLine("502 not implemented")
		}
	}
}

func (s *fakeSMTP) messages() []received {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]received(nil), s.msgs...)
}

func (s *fakeSMTP) waitMessages(n int) []received {
	s.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m := s.messages(); len(m) >= n {
			return m
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.t.Fatalf("waited for %d messages, got %d", n, len(s.messages()))
	return nil
}

func (s *fakeSMTP) authAttempts() []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]bool(nil), s.auths...)
}

func (s *fakeSMTP) macCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mailCmds
}

func cfgFor(s *fakeSMTP, mod func(*mailer.SMTPConfig)) mailer.SMTPConfig {
	c := mailer.SMTPConfig{
		Host: "127.0.0.1", Port: s.port(), From: "no-reply@example.com", AppName: "Example", Links: links,
		Username: "user", Password: "s3cret-pass", TLS: mailer.TLSStartTLS, TLSConfig: &tls.Config{RootCAs: s.pool},
		Timeout: 2 * time.Second, BackoffBase: 10 * time.Millisecond, Workers: 1,
	}
	if mod != nil {
		mod(&c)
	}
	return c
}

func newMailer(t *testing.T, c mailer.SMTPConfig) *mailer.SMTP {
	t.Helper()
	m, err := mailer.NewSMTP(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cx, cancel := context.WithTimeout(ctx, 3*time.Second); defer cancel(); _ = m.Close(cx) })
	return m
}

// parse returns the headers and the decoded body of a received message.
func parse(t *testing.T, raw string) (mail.Header, string) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
	return msg.Header, string(body)
}

// ---- tests

func TestDeliversOverSTARTTLSAndSendsCredentialsOnlyAfterTLS(t *testing.T) {
	s := startSMTP(t, nil)
	m := newMailer(t, cfgFor(s, nil))
	tok := "abc-DEF_123"
	if err := m.SendVerification(ctx, "alice@example.org", tok); err != nil {
		t.Fatal(err)
	}
	got := s.waitMessages(1)[0]
	if got.from != "no-reply@example.com" || got.to != "alice@example.org" {
		t.Errorf("envelope: %+v", got)
	}
	h, body := parse(t, got.data)
	if !strings.Contains(body, "https://app.example.com/verify?token=abc-DEF_123") {
		t.Errorf("link missing or damaged in body:\n%s", body)
	}
	if subj, _ := new(mime.WordDecoder).DecodeHeader(h.Get("Subject")); !strings.Contains(subj, "Confirm your email address") || !strings.Contains(subj, "Example") {
		t.Errorf("subject %q", subj)
	}
	for _, k := range []string{"Date", "Message-Id", "Mime-Version", "Auto-Submitted"} {
		if h.Get(k) == "" {
			t.Errorf("header %s missing", k)
		}
	}
	if ct := h.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("content type %q", ct)
	}
	if a := s.authAttempts(); len(a) != 1 || !a[0] {
		t.Errorf("AUTH attempts (true = over TLS): %v", a)
	}
}

func TestRefusesToSendAnythingInPlainText(t *testing.T) {
	logs := &lockedBuf{}
	s := startSMTP(t, func(s *fakeSMTP) { s.startTLS = false }) // a server that offers no STARTTLS
	m := newMailer(t, cfgFor(s, func(c *mailer.SMTPConfig) { c.Logger = slog.New(slog.NewTextHandler(logs, nil)) }))
	if err := m.SendPasswordReset(ctx, "alice@example.org", "tok"); err != nil {
		t.Fatal(err) // queueing succeeds; delivery is what must fail
	}
	waitLog(t, logs, "email not delivered")
	if len(s.messages()) != 0 {
		t.Error("an email was sent in plain text")
	}
	if a := s.authAttempts(); len(a) != 0 {
		t.Error("the password was sent over a plain connection")
	}
	if !strings.Contains(logs.String(), "permanent=true") {
		t.Errorf("a missing STARTTLS should not be retried: %s", logs.String())
	}
}

func TestVerifiesTheServerCertificate(t *testing.T) {
	logs := &lockedBuf{}
	s := startSMTP(t, nil)
	m := newMailer(t, cfgFor(s, func(c *mailer.SMTPConfig) {
		c.TLSConfig = nil // trust only the system roots: the test server's self-signed certificate must be refused
		c.Logger = slog.New(slog.NewTextHandler(logs, nil))
		c.MaxAttempts = 1
	}))
	_ = m.SendVerification(ctx, "alice@example.org", "tok")
	waitLog(t, logs, "email not delivered")
	if len(s.messages()) != 0 || len(s.authAttempts()) != 0 {
		t.Error("data or credentials went to a server with an untrusted certificate")
	}
}

func TestImplicitTLS(t *testing.T) {
	s := startSMTP(t, func(s *fakeSMTP) { s.implicitTLS = true })
	m := newMailer(t, cfgFor(s, func(c *mailer.SMTPConfig) { c.TLS = mailer.TLSImplicit }))
	if err := m.SendEmailChange(ctx, "alice@example.org", "tok"); err != nil {
		t.Fatal(err)
	}
	_, body := parse(t, s.waitMessages(1)[0].data)
	if !strings.Contains(body, "https://app.example.com/email?token=tok") {
		t.Errorf("body %s", body)
	}
	if a := s.authAttempts(); len(a) != 1 || !a[0] {
		t.Errorf("auth %v", a)
	}
}

func TestPlainTextIsOnlyForLoopbackAndNeverWithRemoteHosts(t *testing.T) {
	good := mailer.SMTPConfig{Host: "127.0.0.1", Port: 1025, From: "a@example.com", Links: links, TLS: mailer.TLSNone}
	if m, err := mailer.NewSMTP(good); err != nil {
		t.Errorf("loopback with TLSNone refused: %v", err)
	} else {
		_ = m.Close(ctx)
	}
	remote := good
	remote.Host = "smtp.example.com"
	if _, err := mailer.NewSMTP(remote); err == nil {
		t.Error("TLSNone accepted for a remote host")
	}
}

func TestPlainLoopbackCatcherWorksWithoutAuth(t *testing.T) {
	s := startSMTP(t, func(s *fakeSMTP) { s.startTLS = false })
	m := newMailer(t, mailer.SMTPConfig{Host: "127.0.0.1", Port: s.port(), From: "a@example.com", Links: links, TLS: mailer.TLSNone, Workers: 1})
	_ = m.SendNotice(ctx, "alice@example.org", auth.NoticePasswordChanged)
	_, body := parse(t, s.waitMessages(1)[0].data)
	if !strings.Contains(body, "password") || strings.Contains(body, "https://") {
		t.Errorf("notice body: %s", body)
	}
}

func TestRetriesTemporaryFailuresButNotPermanentOnes(t *testing.T) {
	s := startSMTP(t, func(s *fakeSMTP) { s.mailReply = []string{"451 try again later", "250 ok"} })
	m := newMailer(t, cfgFor(s, nil))
	_ = m.SendVerification(ctx, "alice@example.org", "tok")
	s.waitMessages(1)
	if n := s.macCount(); n != 2 {
		t.Errorf("%d attempts, want 2 (one failure, one success)", n)
	}

	logs := &lockedBuf{}
	s2 := startSMTP(t, func(s *fakeSMTP) { s.mailReply = []string{"550 no such sender", "250 ok", "250 ok"} })
	m2 := newMailer(t, cfgFor(s2, func(c *mailer.SMTPConfig) { c.Logger = slog.New(slog.NewTextHandler(logs, nil)) }))
	_ = m2.SendVerification(ctx, "alice@example.org", "tok")
	waitLog(t, logs, "email not delivered")
	time.Sleep(100 * time.Millisecond)
	if n := s2.macCount(); n != 1 || len(s2.messages()) != 0 {
		t.Errorf("permanent failure retried: %d attempts, %d messages", n, len(s2.messages()))
	}
}

func TestSendingNeverWaitsForTheMailServer(t *testing.T) {
	s := startSMTP(t, func(s *fakeSMTP) { s.hang = true })
	m := newMailer(t, cfgFor(s, func(c *mailer.SMTPConfig) { c.QueueSize = 2; c.Timeout = time.Second }))
	start := time.Now()
	var full int
	for i := 0; i < 8; i++ {
		if err := m.SendVerification(ctx, "alice@example.org", "tok"); errors.Is(err, mailer.ErrQueueFull) {
			full++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("8 sends took %s against a hanging server: sending must only queue", d)
	}
	if full == 0 {
		t.Error("a full queue was not reported")
	}
}

func TestCloseDeliversWhatIsQueuedThenRefusesMore(t *testing.T) {
	s := startSMTP(t, nil)
	m, err := mailer.NewSMTP(cfgFor(s, nil))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_ = m.SendVerification(ctx, "alice@example.org", "tok"+strconv.Itoa(i))
	}
	cx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := m.Close(cx); err != nil {
		t.Fatal(err)
	}
	if n := len(s.messages()); n != 5 {
		t.Errorf("%d of 5 delivered before Close returned", n)
	}
	if err := m.SendVerification(ctx, "alice@example.org", "late"); !errors.Is(err, mailer.ErrClosed) {
		t.Errorf("send after Close: %v", err)
	}
	if err := m.Close(ctx); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestCloseGivesUpAtItsDeadline(t *testing.T) {
	s := startSMTP(t, func(s *fakeSMTP) { s.hang = true })
	m, _ := mailer.NewSMTP(cfgFor(s, func(c *mailer.SMTPConfig) { c.Timeout = 3 * time.Second }))
	_ = m.SendVerification(ctx, "alice@example.org", "tok")
	cx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if err := m.Close(cx); err == nil {
		t.Fatal("Close did not report the undelivered email")
	}
}

func TestHeaderInjectionIsRefused(t *testing.T) {
	s := startSMTP(t, nil)
	m := newMailer(t, cfgFor(s, nil))
	for _, to := range []string{"a@example.org\r\nBcc: evil@example.net", "a@example.org\nBcc: evil@example.net", "not an address", "a@example.org, b@example.org"} {
		if err := m.SendVerification(ctx, to, "tok"); err == nil {
			t.Errorf("%q accepted", to)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if len(s.messages()) != 0 {
		t.Error("something was sent")
	}
}

func TestMessageFormatSurvivesLongLinesAndOddCharacters(t *testing.T) {
	s := startSMTP(t, nil)
	m := newMailer(t, cfgFor(s, func(c *mailer.SMTPConfig) {
		c.AppName = "Café Ünïcode"
		c.Links.Reset = "https://app.example.com/a/very/long/path/that/goes/on/and/on/for/a/while/reset?x=1&y=2&token={token}"
	}))
	token := strings.Repeat("q3Zr9mYk-_", 8)
	_ = m.SendPasswordReset(ctx, "alice@example.org", token)
	raw := s.waitMessages(1)[0].data
	h, body := parse(t, raw)
	if subj, _ := new(mime.WordDecoder).DecodeHeader(h.Get("Subject")); !strings.Contains(subj, "Café Ünïcode") {
		t.Errorf("subject %q", subj)
	}
	if !strings.Contains(body, "reset?x=1&y=2&token="+token) || !strings.Contains(body, "Café Ünïcode") {
		t.Errorf("body damaged:\n%s", body)
	}
	wire := string(mailer.Format(m, mailer.Message{Kind: "reset", To: "alice@example.org", Subject: "s", Body: strings.Repeat("a very long line without any break ", 80) + "\nsecond line\r\nthird line\n"}))
	if strings.Count(wire, "\n") != strings.Count(wire, "\r\n") || strings.Contains(wire, "\r\r") {
		t.Error("line endings are not clean CRLF")
	}
	for i, line := range strings.Split(wire, "\r\n") {
		if len(line) > 78 && !strings.HasPrefix(line, "Subject") && !strings.HasPrefix(line, "Message-ID") && !strings.HasPrefix(line, "Date") {
			t.Errorf("line %d is %d bytes: quoted-printable should break lines at 76", i, len(line))
		}
	}
	if strings.Contains(h.Get("Subject"), token) {
		t.Error("the token is in the subject")
	}
}

func TestLogsHoldNeitherLinksNorAddresses(t *testing.T) {
	logs := &lockedBuf{}
	s := startSMTP(t, nil)
	m := newMailer(t, cfgFor(s, func(c *mailer.SMTPConfig) { c.Logger = slog.New(slog.NewTextHandler(logs, nil)) }))
	_ = m.SendVerification(ctx, "alice@example.org", "SECRETTOKEN123")
	s.waitMessages(1)
	waitLog(t, logs, "email sent")
	for _, secret := range []string{"SECRETTOKEN123", "alice", "https://"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("log contains %q: %s", secret, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "to_domain=example.org") {
		t.Errorf("log: %s", logs.String())
	}
}

func TestConfigIsValidatedAtStartup(t *testing.T) {
	base := mailer.SMTPConfig{Host: "smtp.example.com", Port: 587, From: "no-reply@example.com", Links: links}
	if m, err := mailer.NewSMTP(base); err != nil {
		t.Fatalf("good config refused: %v", err)
	} else {
		_ = m.Close(ctx)
	}
	for name, mod := range map[string]func(*mailer.SMTPConfig){
		"no host":               func(c *mailer.SMTPConfig) { c.Host = "" },
		"bad port":              func(c *mailer.SMTPConfig) { c.Port = 0 },
		"sender with a name":    func(c *mailer.SMTPConfig) { c.From = "Evil <a@example.com>" },
		"sender with newline":   func(c *mailer.SMTPConfig) { c.From = "a@example.com\r\nBcc: x@y.z" },
		"no sender":             func(c *mailer.SMTPConfig) { c.From = "" },
		"link without token":    func(c *mailer.SMTPConfig) { c.Links.Verify = "https://app.example.com/verify" },
		"plain http link":       func(c *mailer.SMTPConfig) { c.Links.Reset = "http://app.example.com/reset?token={token}" },
		"relative link":         func(c *mailer.SMTPConfig) { c.Links.EmailChange = "/email?token={token}" },
		"link with user info":   func(c *mailer.SMTPConfig) { c.Links.Verify = "https://user:pw@app.example.com/v?token={token}" },
		"password with newline": func(c *mailer.SMTPConfig) { c.Username, c.Password = "u", "p\r\nQUIT" },
	} {
		c := base
		mod(&c)
		if m, err := mailer.NewSMTP(c); err == nil {
			_ = m.Close(ctx)
			t.Errorf("%s accepted", name)
		}
	}
	insecure := base
	insecure.Links.Reset, insecure.AllowInsecureLinks = "http://localhost:3000/reset?token={token}", true
	if m, err := mailer.NewSMTP(insecure); err != nil {
		t.Errorf("AllowInsecureLinks ignored: %v", err)
	} else {
		_ = m.Close(ctx)
	}
}

func TestConsoleMailerPrintsEveryKindOfEmail(t *testing.T) {
	var out bytes.Buffer
	c, err := mailer.NewConsole(&out, "Example", mailer.Links{
		Verify: "http://localhost:3000/verify?token={token}", Reset: "http://localhost:3000/reset?token={token}", EmailChange: "http://localhost:3000/email?token={token}"})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SendVerification(ctx, "a@example.org", "V1")
	_ = c.SendPasswordReset(ctx, "a@example.org", "R1")
	_ = c.SendEmailChange(ctx, "b@example.org", "E1")
	for _, n := range []auth.Notice{auth.NoticePasswordChanged, auth.NoticeEmailChanged, auth.NoticeAccountDeleted} {
		if err := c.SendNotice(ctx, "a@example.org", n); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"verify?token=V1", "reset?token=R1", "email?token=E1", "To: b@example.org", "password of your Example account was changed", "email address of your Example account was changed", "account was deleted"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("console output lacks %q", want)
		}
	}
	if err := c.SendNotice(ctx, "a@example.org", auth.Notice("made_up")); err == nil {
		t.Error("unknown notice accepted")
	}
}

func TestTokensAreURLEscapedInLinks(t *testing.T) {
	var out bytes.Buffer
	c, _ := mailer.NewConsole(&out, "Example", links)
	_ = c.SendVerification(ctx, "a@example.org", "a b&c=d#e")
	if !strings.Contains(out.String(), "token=a+b%26c%3Dd%23e") {
		t.Errorf("token not escaped: %s", out.String())
	}
}

// waitLog waits for text to appear in a log buffer written by another goroutine.
func waitLog(t *testing.T, b *lockedBuf, text string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(b.String(), text) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("log never contained %q: %s", text, b.String())
}

// lockedBuf is a log destination that is safe to read while a worker goroutine writes to it.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }
