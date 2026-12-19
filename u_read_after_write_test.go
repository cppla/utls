package tls

import (
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

func TestReadAfterWriteSideClosed(t *testing.T) {
	for _, state := range []string{"normal", "write timeout", "half closed", "reply failed"} {
		t.Run(state, func(t *testing.T) {
			c, s := newBulkPair(t, VersionTLS13, false)
			checkBulkWrite(t, c, s, 1)
			if state == "write timeout" {
				if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
				if n, err := c.Write([]byte("timeout")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("write timeout = %d, %v", n, err)
				}
			} else if state == "half closed" {
				if err := c.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}

			if err := c.SetWriteDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
			initial := c.out.err
			real := c.conn
			var attempts int
			c.conn = &changeImplConn{Conn: real, writeFunc: func(p []byte) (int, error) {
				attempts++
				if state == "normal" {
					return real.Write(p)
				}
				return 1, io.ErrClosedPipe
			}}
			// The peer can still finish its side of the exchange, including
			// records sent before receiving our close notification.
			msg, err := (&keyUpdateMsg{updateRequested: true}).marshal()
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.writeRecordLocked(recordTypeHandshake, msg); err != nil {
				t.Fatal(err)
			}
			suite := cipherSuiteTLS13ByID(s.cipherSuite)
			s.setWriteTrafficSecret(suite, QUICEncryptionLevelInitial, suite.nextTrafficSecret(s.out.trafficSecret))
			if _, err := s.Write([]byte("ok")); err != nil {
				t.Fatal(err)
			}
			var b [2]byte
			if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "ok" {
				t.Fatalf("read %q, %v", b, err)
			}
			switch state {
			case "normal":
				if attempts != 1 || c.out.err != nil {
					t.Fatalf("reply %d, %v", attempts, c.out.err)
				}
			case "reply failed":
				if attempts != 1 || !errors.Is(c.out.err, io.ErrClosedPipe) {
					t.Fatalf("reply %d, %v", attempts, c.out.err)
				}
			default:
				if attempts != 0 || c.out.err != initial {
					t.Fatalf("unexpected reply after %s: %d, %v", state, attempts, c.out.err)
				}
			}
			if state != "normal" {
				before := c.out.err
				count := attempts
				if err := c.sendAlert(alertDecodeError); !errors.Is(err, alertDecodeError) {
					t.Fatalf("local alert: %v", err)
				}
				if c.out.err != before || attempts != count {
					t.Fatalf("alert replaced write error: %d, %v", attempts, c.out.err)
				}
			}
		})
	}
}
