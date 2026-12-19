package tls

import (
	"errors"
	"io"
	"testing"
)

func TestRepeatRenegotiationWarnings(t *testing.T) {
	c, s := newBulkPair(t, VersionTLS12, false)
	checkBulkWrite(t, c, s, 1)
	underlying := c.conn
	attempts := 0
	c.conn = &changeImplConn{Conn: underlying, writeFunc: func(p []byte) (int, error) {
		attempts++
		if attempts == 1 {
			return underlying.Write(p)
		}
		return 1, io.ErrClosedPipe
	}}
	for range 3 {
		if err := c.sendAlert(alertNoRenegotiation); !errors.Is(err, alertNoRenegotiation) {
			t.Fatalf("warning: %v", err)
		}
	}
	if attempts != 2 || !errors.Is(c.out.err, io.ErrClosedPipe) {
		t.Fatalf("writes = %d, stored error = %v", attempts, c.out.err)
	}
	if n, err := c.Write([]byte("x")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after failed warning = %d, %v", n, err)
	}
}
