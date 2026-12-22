package rio

import (
	"net"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func (c *conn) SetDeadline(t time.Time) error {
	c.signalAccess.Lock()
	defer c.signalAccess.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	err := c.rx.setDeadline(t)
	if err != nil {
		return err
	}
	return c.tx.setDeadline(t)
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.signalAccess.Lock()
	defer c.signalAccess.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.rx.setDeadline(t)
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.signalAccess.Lock()
	defer c.signalAccess.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.tx.setDeadline(t)
}

func (q *queue) setDeadline(t time.Time) error {
	if t.IsZero() {
		q.deadline.Store(nil)
	} else {
		q.deadline.Store(&t)
	}
	return windows.SetEvent(q.interrupt)
}

func (q *queue) timeout() (uint32, error) {
	deadline := q.deadline.Load()
	if deadline == nil {
		return windows.INFINITE, nil
	}
	remaining := time.Until(*deadline)
	if remaining <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	return uint32(min((remaining-1)/time.Millisecond+1, windows.INFINITE-1)), nil
}
