package tls

import (
	"bytes"
	"errors"
	"fmt"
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
	timeout error
}

func (c *expiringRecordConn) Read(p []byte) (int, error) {
	if c.expired {
		return 0, c.timeout
	}
	if len(c.prefix) == 0 {
		return c.rest.Read(p)
	}
	n := copy(p, c.prefix)
	c.prefix = c.prefix[n:]
	if len(c.prefix) == 0 {
		c.expired = true
		return n, c.timeout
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

// A transport can implement the net.Conn deadline contract without providing
// the deprecated Temporary method.
type wrappedReadDeadline struct{}

func (wrappedReadDeadline) Error() string     { return "read deadline exceeded" }
func (wrappedReadDeadline) Timeout() bool     { return true }
func (wrappedReadDeadline) Is(err error) bool { return err == os.ErrDeadlineExceeded }

func TestUClientReadDeadlineResetAfterData(t *testing.T) {
	for _, tc := range []struct {
		name       string
		trailing   int
		readBefore bool
		resetBoth  bool
		timeout    error
	}{
		{"record boundary", 0, false, false, os.ErrDeadlineExceeded},
		{"record boundary SetDeadline", 0, false, true, os.ErrDeadlineExceeded},
		{"partial header", 2, true, false, os.ErrDeadlineExceeded},
		{"partial payload", recordHeaderLen + 1, true, true, os.ErrDeadlineExceeded},
		{"partial payload reset before read", recordHeaderLen + 1, false, false, os.ErrDeadlineExceeded},
		{"wrapped reset before read", 0, false, false, wrappedReadDeadline{}},
		{"wrapped header", 2, true, false, fmt.Errorf("transport: %w", os.ErrDeadlineExceeded)},
		{"wrapped payload", recordHeaderLen + 1, true, true, wrappedReadDeadline{}},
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
				timeout: tc.timeout,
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

func TestReadDeadlineResetKeepsPermanentError(t *testing.T) {
	// A nested transport may already have marked a timeout permanent.
	// Its caller's deadline change cannot make that transport usable again.
	timeout := &permanentError{err: os.ErrDeadlineExceeded.(net.Error)}
	err := fmt.Errorf("inner connection: %w", timeout)
	c := &Conn{rawInputErr: err}
	c.readDeadlineSeq.Add(1)
	if got := c.readFromUntil(bytes.NewReader([]byte{1}), 1); got != err {
		t.Fatalf("lost permanent error: %v", got)
	}
}
