package tls

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// expiringRecordConn models a read deadline expiring in the same Read
// that delivers the final bytes of prefix. Until the deadline is cleared,
// further reads time out. No wall-clock timing is involved.
type expiringRecordConn struct {
	net.Conn
	prefix  []byte
	rest    *bytes.Reader
	expired bool
}

func (c *expiringRecordConn) Read(p []byte) (int, error) {
	if c.expired {
		return 0, os.ErrDeadlineExceeded
	}
	if len(c.prefix) == 0 {
		return c.rest.Read(p)
	}
	n := copy(p, c.prefix)
	c.prefix = c.prefix[n:]
	if len(c.prefix) == 0 {
		c.expired = true
		return n, os.ErrDeadlineExceeded
	}
	return n, nil
}

func (c *expiringRecordConn) SetReadDeadline(d time.Time) error {
	if err := c.Conn.SetReadDeadline(d); err != nil {
		return err
	}
	c.expired = false
	return nil
}

func (c *expiringRecordConn) SetDeadline(d time.Time) error {
	if err := c.Conn.SetDeadline(d); err != nil {
		return err
	}
	c.expired = false
	return nil
}

func TestUClientReadDeadlineResetAfterData(t *testing.T) {
	for _, tc := range []struct {
		name       string
		trailing   int
		readBefore bool
		resetBoth  bool
	}{
		{"record boundary", 0, false, false},
		{"record boundary SetDeadline", 0, false, true},
		{"partial header", 2, true, false},
		{"partial payload", recordHeaderLen + 1, true, true},
		{"partial payload reset before read", recordHeaderLen + 1, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := newBulkPair(t, VersionTLS13, false)
			checkBulkWrite(t, c, s, 1)
			var wire bytes.Buffer
			s.conn = &changeImplConn{Conn: s.conn, writeFunc: wire.Write}
			writeRecord := func(content string) {
				t.Helper()
				if n, err := s.Write([]byte(content)); err != nil || n != len(content) {
					t.Fatalf("writing %q: %d, %v", content, n, err)
				}
			}
			writeRecord("first")
			cut := wire.Len() + tc.trailing
			writeRecord("second")
			r := &expiringRecordConn{
				Conn: c.conn, prefix: wire.Bytes()[:cut], rest: bytes.NewReader(wire.Bytes()[cut:]),
			}
			c.conn = r
			readRecord := func(want string) {
				t.Helper()
				var b [32]byte
				n, err := c.Read(b[:])
				if err != nil || string(b[:n]) != want {
					t.Fatalf("read %q, %v, want %q, nil", b[:n], err, want)
				}
			}
			readRecord("first")
			if !r.expired {
				t.Fatal("first read did not exercise the data and timeout boundary")
			}
			if tc.readBefore {
				var b [32]byte
				if n, err := c.Read(b[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("read before clearing deadline: %d, %v, want 0, timeout", n, err)
				}
			}
			clearDeadline := c.SetReadDeadline
			if tc.resetBoth {
				clearDeadline = c.SetDeadline
			}
			if err := clearDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
			readRecord("second")
		})
	}
}
