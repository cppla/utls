package tls

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

func TestUClientColdWriteRecords(t *testing.T) {
	payload := make([]byte, 1<<20)
	for i := range payload {
		payload[i] = byte(i % 251)
	}

	// A wrapped TCP connection always uses the original single-record path.
	// A large server Read on this implementation returns one TLS record.
	transfer := func(wrap, fixed bool) ([]int, int64) {
		t.Helper()
		client, server := newBulkPair(t, VersionTLS13, wrap)
		client.config.DynamicRecordSizingDisabled = fixed
		coldWriteHandshake(t, client, server)
		if client.canBatchRecords(2*maxPlaintext) || client.canBatchRecords(maxPlaintext+9) {
			t.Fatal("short cold write selected batching")
		}
		if client.canBatchRecords(len(payload)) != !wrap {
			t.Fatalf("unexpected cold write selection for wrapped=%v", wrap)
		}

		done := make(chan error, 1)
		go func() {
			n, err := client.Write(payload)
			if err == nil && n != len(payload) {
				err = errors.New("short cold write")
			}
			if err != nil {
				client.NetConn().Close()
			}
			done <- err
		}()
		var sizes []int
		got := make([]byte, len(payload))
		for off := 0; off < len(got); {
			n, err := server.Read(got[off:])
			if err != nil || n == 0 {
				t.Fatalf("read at %d = %d, %v", off, n, err)
			}
			sizes = append(sizes, n)
			off += n
		}
		if err := <-done; err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("cold upload failed or reordered: %v", err)
		}
		if client.bytesSent < recordSizeBoostThreshold {
			t.Fatal("did not cross the warm-up threshold")
		}
		checkBulkWrite(t, client, server, 9)
		return sizes, client.packetsSent
	}

	for _, fixed := range []bool{false, true} {
		want, warm := transfer(true, fixed)
		got, packets := transfer(false, fixed)
		if packets != warm || !slices.Equal(got, want) {
			t.Fatalf("fixed=%v: got %d warm-up records and %v, want %d and %v", fixed, packets, got, warm, want)
		}
	}
}

func TestUClientColdWriteDeadline(t *testing.T) {
	client, server := newBulkPair(t, VersionTLS13, false)
	coldWriteHandshake(t, client, server)
	if err := client.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := client.Write(make([]byte, 1<<20))
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired cold write = %d, %v", n, err)
	}
	if err := client.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n, again := client.Write([]byte{1}); n != 0 || again != err {
		t.Fatalf("lost write error: %d, %v", n, again)
	}
}
