package tls

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// Keep this benchmark independent of u_bulk.go and u_bulk_test.go so that the
// same file can be used on a checkout without record batching.
func coldWriteHandshake(t testing.TB, client *UConn, server *Conn) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if cs := client.ConnectionState(); cs.Version != VersionTLS13 || len(cs.VerifiedChains) == 0 {
		t.Fatal("expected verified TLS 1.3")
	}
	if client.bytesSent >= recordSizeBoostThreshold {
		t.Fatal("connection is already warm")
	}
}

// Measure the first application Write through receipt of its final byte.
// Each iteration uses a fresh TCP connection. Exclude dialing, the handshake,
// data validation and teardown from the timed interval.
func BenchmarkUClientColdWrite1MiB(b *testing.B) {
	b.StopTimer()
	ln := newLocalListener(b)
	defer ln.Close()
	config := testConfigServer.Clone()
	config.MinVersion, config.MaxVersion = VersionTLS13, VersionTLS13
	config.SessionTicketsDisabled = true
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	got := make([]byte, len(payload))
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			b.Fatal(err)
		}
		peer, err := ln.Accept()
		if err != nil {
			raw.Close()
			b.Fatal(err)
		}
		func() {
			defer raw.Close()
			defer peer.Close()
			deadline := time.Now().Add(10 * time.Second)
			if err := raw.SetDeadline(deadline); err != nil {
				b.Fatal(err)
			}
			if err := peer.SetDeadline(deadline); err != nil {
				b.Fatal(err)
			}
			client := UClient(raw, testConfigClient.Clone(), HelloChrome_133)
			server := Server(peer, config)
			coldWriteHandshake(b, client, server)
			done := make(chan error, 1)
			go func() { _, err := io.ReadFull(server, got); done <- err }()
			b.StartTimer()
			n, writeErr := client.Write(payload)
			if writeErr != nil || n != len(payload) {
				raw.Close()
			}
			readErr := <-done
			b.StopTimer()
			if writeErr != nil || n != len(payload) || readErr != nil || !bytes.Equal(got, payload) {
				b.Fatalf("write = %d, %v, read = %v, equal = %v", n, writeErr, readErr, bytes.Equal(got, payload))
			}
		}()
	}
}
