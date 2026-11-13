package mailer

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TLSMode says how the connection to the mail server is secured.
type TLSMode int

const (
	// TLSStartTLS connects in plain and upgrades with STARTTLS (usually port 587). It is the
	// default. If the server does not offer STARTTLS nothing is sent, and no credentials either.
	TLSStartTLS TLSMode = iota
	// TLSImplicit uses TLS from the first byte (usually port 465).
	TLSImplicit
	// TLSNone is plain text. Only accepted for a loopback host (a local test mail catcher such as Mailpit).
	TLSNone
)

var (
	// ErrQueueFull is returned when the outgoing queue is full. The email is dropped.
	ErrQueueFull = errors.New("mailer: outgoing queue is full")
	// ErrClosed is returned after Close.
	ErrClosed = errors.New("mailer: closed")
	errNoTLS  = errors.New("mailer: the server does not offer STARTTLS; refusing to send in plain text")
)

// SMTPConfig configures the SMTP mailer.
type SMTPConfig struct {
	Host     string
	Port     int
	Username string // optional; needs TLS (or a loopback host)
	Password string
	From     string // the sender address, for example "no-reply@example.com"
	AppName  string // product name used in the email text; default "Account"
	Links    Links
	TLS      TLSMode

	QueueSize   int           // default 256
	Workers     int           // default 2
	MaxAttempts int           // per email, default 3; a permanent (5xx) refusal is not retried
	Timeout     time.Duration // per delivery attempt, default 20s
	BackoffBase time.Duration // wait before the second attempt, doubling after; default 2s
	HelloName   string        // name for EHLO, default "localhost"
	Logger      *slog.Logger

	// TLSConfig overrides the TLS settings (for tests with a private CA). ServerName defaults to Host.
	// Certificate verification is always on unless you turn it off here, which you should never do.
	TLSConfig *tls.Config
	// AllowInsecureLinks permits http:// links, for local development.
	AllowInsecureLinks bool
}

// SMTP is an auth.Mailer that delivers through an SMTP server. It is safe for concurrent use.
type SMTP struct {
	composer
	cfg  SMTPConfig
	log  *slog.Logger
	from mail.Address

	mu     sync.RWMutex
	closed bool
	queue  chan Message
	wg     sync.WaitGroup
}

// NewSMTP checks the configuration and starts the delivery workers.
func NewSMTP(cfg SMTPConfig) (*SMTP, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	from, _ := mail.ParseAddress(cfg.From)
	m := &SMTP{cfg: cfg, log: cfg.Logger, from: *from, queue: make(chan Message, cfg.QueueSize)}
	if m.log == nil {
		m.log = slog.New(slog.DiscardHandler)
	}
	m.composer = composer{app: cfg.AppName, links: cfg.Links, send: m.enqueue}
	for i := 0; i < cfg.Workers; i++ {
		m.wg.Add(1)
		go m.worker()
	}
	return m, nil
}

func (c *SMTPConfig) validate() error {
	var errs []error
	bad := func(f string, a ...any) { errs = append(errs, fmt.Errorf("mailer: "+f, a...)) }
	if c.Host == "" || strings.ContainsAny(c.Host, " \r\n") {
		bad("Host is required")
	}
	if c.Port < 1 || c.Port > 65535 {
		bad("Port %d is not valid", c.Port)
	}
	if a, err := mail.ParseAddress(c.From); err != nil || a.Name != "" || strings.ContainsAny(c.From, "\r\n") {
		bad("From %q is not a plain email address", c.From)
	}
	if err := c.Links.Validate(c.AllowInsecureLinks); err != nil {
		errs = append(errs, err)
	}
	if c.TLS == TLSNone && !isLoopback(c.Host) {
		bad("TLSNone is only allowed for a loopback host, not %q: use STARTTLS or implicit TLS", c.Host)
	}
	if strings.ContainsAny(c.Username+c.Password, "\r\n") {
		bad("credentials contain a line break")
	}
	if c.AppName == "" {
		c.AppName = "Account"
	}
	if c.QueueSize <= 0 {
		c.QueueSize = 256
	}
	if c.Workers <= 0 {
		c.Workers = 2
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = 3
	}
	if c.Timeout <= 0 {
		c.Timeout = 20 * time.Second
	}
	if c.BackoffBase <= 0 {
		c.BackoffBase = 2 * time.Second
	}
	if c.HelloName == "" {
		c.HelloName = "localhost"
	}
	return errors.Join(errs...)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// enqueue is the send function of the composer: it queues and returns at once.
func (m *SMTP) enqueue(_ context.Context, msg Message) error {
	if strings.ContainsAny(msg.To, "\r\n") || strings.ContainsAny(msg.Subject, "\r\n") {
		return errors.New("mailer: line break in a header field")
	}
	if _, err := mail.ParseAddress(msg.To); err != nil {
		return fmt.Errorf("mailer: bad recipient: %w", err)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return ErrClosed
	}
	select {
	case m.queue <- msg:
		return nil
	default:
		return ErrQueueFull
	}
}

// Close stops accepting email and waits for the queue to drain, until ctx ends.
func (m *SMTP) Close(ctx context.Context) error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.queue)
	}
	m.mu.Unlock()
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("mailer: %d emails were not delivered before shutdown: %w", len(m.queue), ctx.Err())
	}
}

func (m *SMTP) worker() {
	defer m.wg.Done()
	for msg := range m.queue {
		m.deliver(msg)
	}
}

// deliver tries up to MaxAttempts times with doubling waits. Nothing secret is logged: not
// the link, not the address (only its domain).
func (m *SMTP) deliver(msg Message) {
	_, domain, _ := strings.Cut(msg.To, "@")
	wait := m.cfg.BackoffBase
	for attempt := 1; ; attempt++ {
		err := m.send(msg)
		if err == nil {
			m.log.Info("email sent", "kind", msg.Kind, "to_domain", domain, "attempt", attempt)
			return
		}
		var te *textproto.Error
		permanent := errors.Is(err, errNoTLS) || (errors.As(err, &te) && te.Code >= 500)
		if permanent || attempt >= m.cfg.MaxAttempts {
			m.log.Error("email not delivered", "kind", msg.Kind, "to_domain", domain, "attempts", attempt, "permanent", permanent, "error", err)
			return
		}
		m.log.Warn("email delivery failed, will retry", "kind", msg.Kind, "to_domain", domain, "attempt", attempt, "error", err)
		time.Sleep(wait)
		wait *= 2
	}
}

func (m *SMTP) tlsConfig() *tls.Config {
	c := &tls.Config{}
	if m.cfg.TLSConfig != nil {
		c = m.cfg.TLSConfig.Clone()
	}
	if c.ServerName == "" {
		c.ServerName = m.cfg.Host
	}
	if c.MinVersion == 0 {
		c.MinVersion = tls.VersionTLS12
	}
	return c
}

func (m *SMTP) send(msg Message) error {
	addr := net.JoinHostPort(m.cfg.Host, strconv.Itoa(m.cfg.Port))
	d := net.Dialer{Timeout: m.cfg.Timeout}
	var (
		conn net.Conn
		err  error
	)
	if m.cfg.TLS == TLSImplicit {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, m.tlsConfig())
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(m.cfg.Timeout))
	c, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("greeting: %w", err)
	}
	defer c.Close()
	if err := c.Hello(m.cfg.HelloName); err != nil {
		return err
	}
	if m.cfg.TLS == TLSStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errNoTLS
		}
		if err := c.StartTLS(m.tlsConfig()); err != nil {
			return fmt.Errorf("starttls: %w", err)
		}
	}
	if m.cfg.Username != "" {
		// PlainAuth itself refuses to send the password over an unencrypted, non-loopback connection.
		if err := c.Auth(smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
	}
	if err := c.Mail(m.from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(msg.To); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(m.format(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// format builds the RFC 5322 message: plain text, UTF-8, quoted-printable.
func (m *SMTP) format(msg Message) []byte {
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	_, domain, _ := strings.Cut(m.from.Address, "@")
	var b strings.Builder
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", m.from.Address)
	h("To", msg.To)
	h("Subject", mime.QEncoding.Encode("utf-8", msg.Subject))
	h("Date", time.Now().UTC().Format(time.RFC1123Z))
	h("Message-ID", "<"+hex.EncodeToString(id)+"@"+domain+">")
	h("MIME-Version", "1.0")
	h("Content-Type", `text/plain; charset="utf-8"`)
	h("Content-Transfer-Encoding", "quoted-printable")
	h("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&crlfWriter{&b})
	_, _ = qp.Write([]byte(strings.ReplaceAll(msg.Body, "\r\n", "\n")))
	_ = qp.Close()
	return []byte(b.String())
}

// crlfWriter turns lone LF into CRLF.
type crlfWriter struct{ b *strings.Builder }

func (w *crlfWriter) Write(p []byte) (int, error) {
	w.b.WriteString(strings.ReplaceAll(strings.ReplaceAll(string(p), "\r\n", "\n"), "\n", "\r\n"))
	return len(p), nil
}

var _ interface {
	Close(context.Context) error
} = (*SMTP)(nil)
