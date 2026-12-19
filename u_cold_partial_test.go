package tls

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestUClientColdWritePartialDeadline(t *testing.T) {
	client, server := newBulkPair(t, VersionTLS13, false)
	coldWriteHandshake(t, client, server)
	raw := client.NetConn().(*net.TCPConn)
	// Bound both queues so the first large Write remains in progress
	// when the server pauses after receiving the first few batches.
	if err := raw.SetWriteBuffer(64 << 10); err != nil {
		t.Skipf("cannot limit TCP send buffer: %v", err)
	}
	if err := server.NetConn().(*net.TCPConn).SetReadBuffer(64 << 10); err != nil {
		t.Skipf("cannot limit TCP receive buffer: %v", err)
	}
	if err := server.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 4<<20)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	got := make([]byte, len(payload))
	done := make(chan struct{})
	var n int
	var writeErr error
	go func() {
		n, writeErr = client.Write(payload)
		close(done)
	}()
	prefix, err := io.ReadFull(server, got[:2*recordSizeBoostThreshold])
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	<-done
	if n < prefix || n >= len(payload) || !errors.Is(writeErr, os.ErrDeadlineExceeded) {
		t.Fatalf("interrupted write = %d, %v", n, writeErr)
	}
	if err := client.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if m, again := client.Write([]byte{1}); m != 0 || again != writeErr {
		t.Fatalf("lost partial write error: %d, %v", m, again)
	}
	// End the raw stream without appending a TLS alert after a partial
	// record. The receiver can deliver only the complete records.
	if err := raw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	tail, err := io.ReadFull(server, got[prefix:])
	if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read after interruption = %d, %v", tail, err)
	}
	if prefix+tail != n || !bytes.Equal(got[:n], payload[:n]) {
		t.Fatalf("writer reported %d, receiver recovered %d bytes", n, prefix+tail)
	}
}
