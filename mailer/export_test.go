package mailer

// Format exposes the message formatter to the tests, which cannot see it through an SMTP server
// that rewrites line endings.
func Format(m *SMTP, msg Message) []byte { return m.format(msg) }
