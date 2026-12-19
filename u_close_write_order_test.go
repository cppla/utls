package tls

import (
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A close_notify already being written by CloseWrite has its own bounded
// deadline. Full Close must wait for that result and preserve any write error.
func TestCloseWaitsForCloseWriteNotification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"sent", nil},
		{"write_error", errors.New("close_notify write failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newBulkPair(t, VersionTLS13, false)
			checkBulkWrite(t, client, server, 1)
			raw := client.conn
			started := make(chan struct{})
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			closing := make(chan struct{})
			var writes, closes atomic.Int32
			client.conn = &changeImplConn{
				Conn: raw,
				writeFunc: func(p []byte) (int, error) {
					if writes.Add(1) == 1 {
						close(started)
					}
					<-release
					if tc.err != nil {
						return 0, tc.err
					}
					return raw.Write(p)
				},
				closeFunc: func() error {
					if closes.Add(1) == 1 {
						close(closing)
					}
					return raw.Close()
				},
			}
			half, full := make(chan error, 1), make(chan error, 1)
			go func() { half <- client.CloseWrite() }()
			select {
			case <-started:
			case err := <-half:
				t.Fatalf("CloseWrite returned before writing the notification: %v", err)
			case <-time.After(3 * time.Second):
				t.Fatal("CloseWrite did not begin the notification")
			}

			go func() { full <- client.Close() }()
			// Start the observation only once Close has claimed its low bit.
			deadline := time.Now().Add(3 * time.Second)
			for client.activeCall.Load()&1 == 0 {
				if time.Now().After(deadline) {
					t.Fatal("Close did not start")
				}
				runtime.Gosched()
			}
			select {
			case <-closing:
				t.Fatal("Close interrupted an in-flight close_notify")
			case err := <-full:
				t.Fatalf("Close returned before close_notify completed: %v", err)
			case <-time.After(10 * time.Millisecond):
			}
			unblock()
			for name, ch := range map[string]<-chan error{"CloseWrite": half, "Close": full} {
				select {
				case err := <-ch:
					if !errors.Is(err, tc.err) {
						t.Fatalf("%s returned %v, want %v", name, err, tc.err)
					}
				case <-time.After(3 * time.Second):
					t.Fatalf("%s did not return after releasing close_notify", name)
				}
			}
			if err := client.CloseWrite(); !errors.Is(err, tc.err) {
				t.Fatalf("repeated CloseWrite returned %v, want %v", err, tc.err)
			}
			if err := client.Close(); err != net.ErrClosed {
				t.Fatalf("second Close returned %v", err)
			}
			if writes.Load() != 1 || closes.Load() != 1 {
				t.Fatalf("underlying writes %d, closes %d", writes.Load(), closes.Load())
			}
			if tc.err == nil {
				if n, err := server.Read(make([]byte, 1)); n != 0 || err != io.EOF {
					t.Fatalf("peer read after close_notify = %d, %v", n, err)
				}
			}
		})
	}
}
