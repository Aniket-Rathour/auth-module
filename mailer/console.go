package mailer

import (
	"context"
	"fmt"
	"io"
	"sync"
)

// Console is a development mailer: it writes each email, with its link, to Out. It is not
// for production, where anyone who can read the output can take over accounts.
type Console struct {
	composer
	mu  sync.Mutex
	out io.Writer
}

// NewConsole returns a Console mailer writing to out. app is the product name used in the text.
func NewConsole(out io.Writer, app string, links Links) (*Console, error) {
	if err := links.Validate(true); err != nil {
		return nil, err
	}
	if app == "" {
		app = "Account"
	}
	c := &Console{out: out}
	c.composer = composer{app: app, links: links, send: c.print}
	return c, nil
}

func (c *Console) print(_ context.Context, m Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := fmt.Fprintf(c.out, "\n----- email (development console mailer) -----\nTo: %s\nSubject: %s\n\n%s\n----------------------------------------------\n", m.To, m.Subject, m.Body)
	return err
}

var _ interface {
	SendVerification(context.Context, string, string) error
} = (*Console)(nil)
