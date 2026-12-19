package tls

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Read can write a post-handshake reply without an application Write.
// Close must interrupt the reply even when the peer isn't reading.
func TestCloseInterruptsBlockedReadReply(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint16
		message handshakeMessage
	}{
		{"key_update", VersionTLS13, &keyUpdateMsg{updateRequested: true}},
		{"no_renegotiation", VersionTLS12, &helloRequestMsg{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := newBulkPair(t, tc.version, false)
			checkBulkWrite(t, c, s, 1)
			// Apply after the preset has installed its own settings.
			c.config.Renegotiation = RenegotiateNever
			msg, err := tc.message.marshal()
			if err != nil {
				t.Fatal(err)
			}

			// Keep the negotiated TLS state. An unbuffered pipe provides
			// backpressure from the first byte of the client's reply.
			raw, peer := net.Pipe()
			defer raw.Close()
			defer peer.Close()
			inReply := make(chan struct{})
			signalReply := sync.OnceFunc(func() { close(inReply) })
			c.conn = &changeImplConn{Conn: raw, writeFunc: func(p []byte) (int, error) {
				signalReply()
				return raw.Write(p)
			}}
			s.conn = peer
			// Bound only the test's stimulus. Do not arm a deadline for
			// the blocked client or let the peer consume the reply.
			if err := peer.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			readDone := make(chan error, 1)
			go func() {
				_, err := c.Read(make([]byte, 1))
				readDone <- err
			}()
			if _, err := s.writeRecordLocked(recordTypeHandshake, msg); err != nil {
				t.Fatal(err)
			}
			select {
			case <-inReply:
			case err := <-readDone:
				t.Fatalf("Read returned before writing the reply: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("Read did not attempt the expected reply")
			}
			closeDone := make(chan error, 1)
			go func() { closeDone <- c.Close() }()
			select {
			case err := <-closeDone:
				if err != nil {
					t.Fatalf("Close: %v", err)
				}
			case <-time.After(2 * time.Second):
				// Release the blocked reply if Close waited for its lock.
				peer.Close()
				t.Fatal("Close waited for a blocked read-side TLS reply")
			}
			select {
			case err := <-readDone:
				if err == nil {
					t.Fatal("Read succeeded after close")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not release Read")
			}
			if !errors.Is(c.out.err, io.ErrClosedPipe) {
				t.Fatalf("reply write error = %v", c.out.err)
			}
			if err := c.Close(); err != net.ErrClosed {
				t.Fatalf("second Close = %v", err)
			}
		})
	}
}
