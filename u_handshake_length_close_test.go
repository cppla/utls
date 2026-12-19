package tls

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// A length error in readHandshake sends an alert from the read side.
// Like other read-side replies, it must hold the write lock and allow
// Close to interrupt it when the peer is not reading.
func TestCloseInterruptsHandshakeLengthAlert(t *testing.T) {
	c, s := newBulkPair(t, VersionTLS13, false)
	checkBulkWrite(t, c, s, 1)
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	started := make(chan struct{})
	signal := sync.OnceFunc(func() { close(started) })
	c.conn = &changeImplConn{Conn: raw, writeFunc: func(p []byte) (int, error) {
		signal()
		return raw.Write(p)
	}}

	// Supply only the buffered handshake header, as in TestEarlyLargeCertMsg.
	// After negotiation, Certificate has a separate size limit.
	size := maxHandshake + 1
	readDone := make(chan error, 1)
	go func() {
		c.in.Lock()
		c.hand.Write([]byte{typeNewSessionTicket, byte(size >> 16), byte(size >> 8), byte(size)})
		err := c.handlePostHandshakeMessage()
		c.in.Unlock()
		readDone <- err
	}()
	select {
	case <-started:
	case err := <-readDone:
		t.Fatalf("read returned before sending the alert: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("alert write did not start")
	}
	if c.out.TryLock() {
		c.out.Unlock()
		t.Fatal("alert write did not hold the write lock")
	}
	if got := c.activeCall.Load(); got != 2 {
		t.Fatalf("activeCall during alert = %d, want 2", got)
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- c.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close waited for the blocked alert")
	}
	select {
	case err := <-readDone:
		want := fmt.Sprintf("tls: handshake message of length %d bytes exceeds maximum of %d bytes", size, maxHandshake)
		if err == nil || err.Error() != want {
			t.Fatalf("read error = %v, want %q", err, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not interrupt the alert")
	}
	if got := c.activeCall.Load(); got != 1 {
		t.Fatalf("activeCall after Close = %d, want 1", got)
	}
	if !errors.Is(c.out.err, alertInternalError) {
		t.Fatalf("write error = %v, want internal error alert", c.out.err)
	}
}
