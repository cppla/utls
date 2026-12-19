package tls

import (
	"io"
	"net"
	"sync"
)

const (
	maxBatchRecords = 4
	// Fit a full record with a short tail, e.g. an HTTP/2 DATA frame.
	tailLimit = maxPlaintext + 1024
)

type recordBatch [maxBatchRecords * (maxCiphertextTLS13 + recordHeaderLen)]byte
type shortBatch [tailLimit + 2*(maxCiphertextTLS13-maxPlaintext+recordHeaderLen)]byte

var shortBatchPool = sync.Pool{New: func() any { return new(shortBatch) }}
var recordBatchPool = sync.Pool{New: func() any { return new(recordBatch) }}

// A single large Write can span both the warm-up and the first batch.
func (c *UConn) canBatchRecords(size int) bool {
	if size <= maxPlaintext || c.vers != VersionTLS13 ||
		c.quic != nil || c.buffering || len(c.sendBuf) != 0 {
		return false
	}
	// The record crossing the wire-byte threshold can use up to one more
	// record of plaintext. Leave at least two full records for batching.
	if remaining := recordSizeBoostThreshold - c.bytesSent; remaining > 0 && int64(size) < remaining+3*maxPlaintext {
		return false
	}
	// HTTP/2 commonly sends a 16 KiB frame plus a 9-byte header.
	// For other protocols wait for at least two full records.
	if size < 2*maxPlaintext && c.clientProtocol != "h2" {
		return false
	}
	_, ok := c.conn.(*net.TCPConn)
	return ok
}

// writeBatchedRecordsLocked combines records within a single UConn.Write.
// It never waits for another write. The caller holds c.out and makes errors
// permanent, including a partial TCP write in the middle of a record.
func (c *UConn) writeBatchedRecordsLocked(data []byte) (int, error) {
	var buf []byte
	if len(data) <= tailLimit {
		b := shortBatchPool.Get().(*shortBatch)
		defer shortBatchPool.Put(b)
		buf = b[:]
	} else {
		b := recordBatchPool.Get().(*recordBatch)
		defer recordBatchPool.Put(b)
		buf = b[:]
	}
	written := 0
	for len(data) > 0 {
		size := min(len(data), maxBatchRecords*maxPlaintext)
		// Send each warm-up record on its own, including the one crossing
		// the threshold. c.write accounts for the actual bytes sent.
		warming := c.bytesSent < recordSizeBoostThreshold
		if warming {
			size = min(size, c.maxPayloadSizeForWrite(recordTypeApplicationData))
		}
		wire := buf[:0]
		var ends [maxBatchRecords]int
		for start := 0; start < size; start += maxPlaintext {
			end := min(start+maxPlaintext, size)
			rec, err := c.encodeRecordLocked(wire[len(wire):], recordTypeApplicationData, data[start:end])
			if err != nil {
				return written, err
			}
			// rec is normally already in the unused tail of wire.
			wire = append(wire, rec...)
			ends[start/maxPlaintext] = len(wire)
		}
		n, err := c.write(wire)
		if err == nil && n != len(wire) {
			err = io.ErrShortWrite
		}
		if err != nil {
			// Count plaintext only for records sent in full.
			for i, end := range ends {
				if end == 0 || end > n {
					return written + min(i*maxPlaintext, size), err
				}
			}
			return written + size, err
		}
		written += size
		data = data[size:]
	}
	return written, nil
}
