package tls

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
)

// finalReadConn returns the last bytes and the error in the same Read.
type finalReadConn struct {
	net.Conn
	data []byte
	err  error
}

func (c *finalReadConn) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, errors.New("unexpected read past the supplied data")
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	if len(c.data) == 0 {
		return n, c.err
	}
	return n, nil
}

func TestUClientReadDataAndError(t *testing.T) {
	for _, tc := range []struct {
		name              string
		records, trailing int
		wireErr, wantErr  error
	}{
		{"two complete", 2, 0, io.ErrClosedPipe, io.ErrClosedPipe},
		{"partial header", 0, 2, io.ErrClosedPipe, io.ErrClosedPipe},
		{"partial payload", 1, recordHeaderLen + 1, io.ErrClosedPipe, io.ErrClosedPipe},
		{"EOF at boundary", 2, 0, io.EOF, io.EOF},
		{"truncated header", 1, 2, io.EOF, io.ErrUnexpectedEOF},
		{"truncated payload", 1, recordHeaderLen + 1, io.EOF, io.ErrUnexpectedEOF},
		{"timeout in header", 1, 2, os.ErrDeadlineExceeded, os.ErrDeadlineExceeded},
		{"timeout in payload", 1, recordHeaderLen + 1, os.ErrDeadlineExceeded, os.ErrDeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := newBulkPair(t, VersionTLS13, false)
			checkBulkWrite(t, c, s, 1)
			// Capture real records so the test controls the exact read boundary.
			var wire bytes.Buffer
			s.conn = &changeImplConn{Conn: s.conn, writeFunc: wire.Write}
			parts := []string{"first", "second"}
			var ends [3]int
			for i, part := range parts {
				if n, err := s.Write([]byte(part)); err != nil || n != len(part) {
					t.Fatalf("writing test record: %d, %v", n, err)
				}
				ends[i+1] = wire.Len()
			}
			cut := ends[tc.records] + tc.trailing
			r := &finalReadConn{Conn: c.conn, data: wire.Bytes()[:cut], err: tc.wireErr}
			c.conn = r
			readPart := func(want string) {
				t.Helper()
				got := make([]byte, len(want))
				if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
					t.Fatalf("read %q, %v, want %q", got, err, want)
				}
			}
			for _, part := range parts[:tc.records] {
				readPart(part)
			}
			var buf [1]byte
			if n, err := c.Read(buf[:]); n != 0 || err != tc.wantErr {
				t.Fatalf("after complete records: %d, %v, want 0, %v", n, err, tc.wantErr)
			}
			if tc.wireErr == os.ErrDeadlineExceeded {
				r.data, r.err = wire.Bytes()[cut:], io.EOF
				readPart(parts[1])
			} else if n, err := c.Read(buf[:]); n != 0 || err != tc.wantErr {
				t.Fatalf("lost terminal error: %d, %v", n, err)
			}
		})
	}
}

func TestUClientSingleRecordWriteResult(t *testing.T) {
	const body = "data"
	for _, tc := range []struct {
		name             string
		short, want      int
		wireErr, wantErr error
	}{
		{"complete with error", 0, len(body), io.ErrClosedPipe, io.ErrClosedPipe},
		{"partial with error", 1, 0, io.ErrClosedPipe, io.ErrClosedPipe},
		{"partial without error", 1, 0, nil, io.ErrShortWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := newBulkPair(t, VersionTLS13, false)
			checkBulkWrite(t, c, s, 1)
			calls := 0
			c.conn = &changeImplConn{Conn: c.conn, writeFunc: func(p []byte) (int, error) {
				calls++
				return len(p) - tc.short, tc.wireErr
			}}
			if n, err := c.Write([]byte(body)); n != tc.want || err != tc.wantErr {
				t.Fatalf("write: %d, %v, want %d, %v", n, err, tc.want, tc.wantErr)
			}
			if n, err := c.Write([]byte(body)); n != 0 || err != tc.wantErr {
				t.Fatalf("second write: %d, %v", n, err)
			}
			for range 2 {
				if err := c.CloseWrite(); err != tc.wantErr {
					t.Fatalf("CloseWrite: %v, want %v", err, tc.wantErr)
				}
			}
			if calls != 1 {
				t.Fatalf("underlying writes: %d, want 1", calls)
			}
		})
	}
}

func TestBufferedRecordShortWrite(t *testing.T) {
	c := &Conn{buffering: true, sendBuf: []byte("data")}
	c.conn = &changeImplConn{writeFunc: func(p []byte) (int, error) {
		return len(p) - 1, nil
	}}
	if n, err := c.flush(); n != 3 || err != io.ErrShortWrite {
		t.Fatalf("flush: %d, %v, want 3, %v", n, err, io.ErrShortWrite)
	}
}
