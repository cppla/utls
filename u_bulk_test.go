package tls

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func newBulkPair(t testing.TB, version uint16, wrap bool) (*UConn, *Conn) {
	t.Helper()
	ln := newLocalListener(t)
	defer ln.Close()
	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	for _, conn := range []net.Conn{raw, peer} {
		if err := conn.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if wrap {
		raw = struct{ net.Conn }{raw}
	}
	config := testConfigServer.Clone()
	config.SessionTicketsDisabled = true
	config.MinVersion, config.MaxVersion = version, version
	return UClient(raw, testConfigClient.Clone(), HelloChrome_133), Server(peer, config)
}

func checkBulkWrite(t *testing.T, client *UConn, server *Conn, size int) {
	t.Helper()
	want := make([]byte, size)
	for i := range want {
		want[i] = byte(i % 251)
	}
	got := make([]byte, size)
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(server, got); done <- err }()
	if n, err := client.Write(want); err != nil || n != size {
		t.Fatalf("write = %d, %v", n, err)
	}
	if err := <-done; err != nil || !bytes.Equal(got, want) {
		t.Fatalf("incorrect %d-byte transfer: %v", size, err)
	}
}

func TestUClientRecordBatch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		version  uint16
		wrap, h2 bool
		minBatch int
	}{
		{"TCP", VersionTLS13, false, false, 2 * maxPlaintext},
		{"HTTP2", VersionTLS13, false, true, maxPlaintext + 1},
		{"wrapped", VersionTLS13, true, true, 0},
		{"TLS12", VersionTLS12, false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := newBulkPair(t, tc.version, tc.wrap)
			if tc.h2 {
				server.config.NextProtos = []string{"h2"}
			}
			checkBulkWrite(t, client, server, 1)
			if cs := client.ConnectionState(); cs.Version != tc.version || len(cs.VerifiedChains) == 0 {
				t.Fatal("expected a verified handshake")
			} else if (cs.NegotiatedProtocol == "h2") != tc.h2 {
				t.Fatalf("unexpected protocol %q", cs.NegotiatedProtocol)
			}
			if client.canBatchRecords(2 * maxPlaintext) {
				t.Fatal("batched during warm-up")
			}
			checkBulkWrite(t, client, server, recordSizeBoostThreshold)
			for _, size := range []int{
				maxPlaintext, maxPlaintext + 1, maxPlaintext + 9, tailLimit, tailLimit + 1,
				2*maxPlaintext - 1, 2 * maxPlaintext, 2*maxPlaintext + 9, maxBatchRecords * maxPlaintext, 9*maxPlaintext + 1,
			} {
				if client.canBatchRecords(size) != (tc.minBatch != 0 && size >= tc.minBatch) {
					t.Fatalf("unexpected batching at size %d", size)
				}
				checkBulkWrite(t, client, server, size)
			}
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if n, err := server.Read(make([]byte, 1)); n != 0 || err != io.EOF {
				t.Fatalf("after close: %d, %v", n, err)
			}
			if n, err := client.Write(make([]byte, 2*maxPlaintext)); n != 0 || err == nil {
				t.Fatalf("write after CloseWrite: %d, %v", n, err)
			}
		})
	}
}

func TestUClientBatchDeadline(t *testing.T) {
	c, s := newBulkPair(t, VersionTLS13, false)
	checkBulkWrite(t, c, s, recordSizeBoostThreshold)
	if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := c.Write(make([]byte, 4*maxPlaintext))
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired write: %d, %v", n, err)
	}
	if err := c.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if m, again := c.Write([]byte{1}); m != 0 || again != err {
		t.Fatalf("lost write error: %d, %v", m, again)
	}
	before := c.bytesSent
	if closeErr := c.CloseWrite(); closeErr != err || c.bytesSent != before {
		t.Fatalf("CloseWrite after timeout: %v, sent %d extra bytes", closeErr, c.bytesSent-before)
	}
}

// Stop at a selected record boundary in a real encoded batch.
type batchCutoffConn struct {
	net.Conn
	skip, records, offset int
	err                   error
}

func (w *batchCutoffConn) Write(b []byte) (int, error) {
	if w.skip > 0 {
		w.skip--
		return len(b), nil
	}
	end := 0
	for range w.records {
		if len(b)-end < recordHeaderLen {
			return 0, io.ErrUnexpectedEOF
		}
		end += recordHeaderLen + int(binary.BigEndian.Uint16(b[end+3:end+5]))
	}
	if end+w.offset < 0 || end+w.offset > len(b) {
		return 0, io.ErrUnexpectedEOF
	}
	return end + w.offset, w.err
}

func TestUClientBatchShortWrite(t *testing.T) {
	const block = maxBatchRecords * maxPlaintext
	for _, tc := range []struct {
		skip, records, offset int
		wireErr               error
		want                  int
	}{
		{0, 0, 0, io.ErrClosedPipe, 0},
		{0, 1, -1, io.ErrClosedPipe, 0},
		{0, 1, 0, io.ErrClosedPipe, maxPlaintext},
		{0, 2, 1, nil, 2 * maxPlaintext},
		{0, 4, 0, io.ErrClosedPipe, block},
		{1, 2, -1, io.ErrClosedPipe, block + maxPlaintext},
		{1, 2, 0, io.ErrClosedPipe, block + 2*maxPlaintext},
		{1, 3, 0, io.ErrClosedPipe, block + 2*maxPlaintext + 9},
	} {
		c, s := newBulkPair(t, VersionTLS13, false)
		checkBulkWrite(t, c, s, recordSizeBoostThreshold)
		c.out.Lock()
		c.conn = &batchCutoffConn{c.conn, tc.skip, tc.records, tc.offset, tc.wireErr}
		n, err := c.writeBatchedRecordsLocked(make([]byte, block+2*maxPlaintext+9))
		c.out.Unlock()
		wantErr := tc.wireErr
		if wantErr == nil {
			wantErr = io.ErrShortWrite
		}
		if n != tc.want || err != wantErr {
			t.Errorf("%+v: returned %d, %v", tc, n, err)
		}
		c.conn.Close()
		s.NetConn().Close()
	}
}

func BenchmarkUClientUpload(b *testing.B) {
	benchmarkUClientUpload(b, false)
}

// BenchmarkUClientUploadH2 exercises the same TLS writes with h2 negotiated.
// Neither benchmark includes HTTP/2 framing or flow control.
func BenchmarkUClientUploadH2(b *testing.B) {
	benchmarkUClientUpload(b, true)
}

func benchmarkUClientUpload(b *testing.B, h2 bool) {
	for _, size := range []int{4096, 16384 + 9, 32768 + 9, 1 << 20} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			client, server := newBulkPair(b, VersionTLS13, false)
			if h2 {
				server.config.NextProtos = []string{"h2"}
			}
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i % 251)
			}
			expected := bytes.Clone(payload)
			done := make(chan error, 1)
			go func() {
				var seq byte
				buf := make([]byte, size)
				for {
					if _, err := io.ReadFull(server, buf); err != nil {
						done <- err
						return
					}
					seq++
					expected[0] = seq
					if !bytes.Equal(buf, expected) {
						server.NetConn().Close()
						done <- fmt.Errorf("bad upload at sequence %d", seq)
						return
					}
					if _, err := server.Write(buf[:1]); err != nil {
						done <- err
						return
					}
				}
			}()
			var reply [1]byte
			run := func() {
				payload[0]++
				if n, err := client.Write(payload); err != nil || n != size {
					b.Fatalf("upload %d: %v", n, err)
				}
				if _, err := io.ReadFull(client, reply[:]); err != nil || reply[0] != payload[0] {
					b.Fatalf("ack: %v", err)
				}
			}
			for transferred := 0; transferred <= recordSizeBoostThreshold; transferred += size {
				run()
			}
			if cs := client.ConnectionState(); cs.Version != VersionTLS13 || len(cs.VerifiedChains) == 0 {
				b.Fatal("expected verified TLS 1.3")
			} else if (cs.NegotiatedProtocol == "h2") != h2 {
				b.Fatalf("unexpected protocol %q", cs.NegotiatedProtocol)
			}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				run()
			}
			client.NetConn().Close()
			if err := <-done; err != io.EOF {
				b.Fatalf("server: %v", err)
			}
		})
	}
}
