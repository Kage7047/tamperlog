// Package tamperlog is an append-only audit log. Each entry is hash-chained to the one before it,
// and a separate witness keeps ed25519-signed checkpoints of the chain.
package tamperlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"
	// maxLine bounds one log line, and with it the size of a message.
	maxLine = 16 << 20
)

// Entry is one line of the log.
type Entry struct {
	Seq  int64  `json:"seq"`
	Time string `json:"time"`
	Msg  string `json:"msg"`
	Prev string `json:"prev"`
	Hash string `json:"hash"`
}

// hashEntry returns the SHA-256 of e's contents, leaving out e.Hash.
func hashEntry(e Entry) string {
	data, _ := json.Marshal(struct {
		Seq  int64  `json:"seq"`
		Time string `json:"time"`
		Msg  string `json:"msg"`
		Prev string `json:"prev"`
	}{e.Seq, e.Time, e.Msg, e.Prev})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Append adds msg to the log at path and returns the new entry. The read of the tail and the
// write happen under an exclusive flock, so concurrent appends get consecutive seqs.
func Append(path, msg string, now time.Time) (Entry, error) {
	if !utf8.ValidString(msg) {
		return Entry{}, errors.New("message is not valid UTF-8")
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return Entry{}, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return Entry{}, err
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	tail, err := lastEntry(f)
	if err != nil {
		return Entry{}, err
	}
	e := Entry{Seq: tail.Seq + 1, Time: now.UTC().Format(time.RFC3339Nano), Msg: msg, Prev: tail.Hash}
	e.Hash = hashEntry(e)
	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	line = append(line, '\n')
	if len(line) > maxLine {
		return Entry{}, errors.New("message too long")
	}
	if _, err := f.Write(line); err != nil {
		return Entry{}, err
	}
	if err := f.Sync(); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// lastEntry returns the last entry of the log, or a zero Entry with Hash set to zeroHash if it is empty.
// It reads backwards from the end, so an append costs the same on a 10-line log and a 10 GB one.
func lastEntry(f *os.File) (Entry, error) {
	info, err := f.Stat()
	if err != nil {
		return Entry{}, err
	}
	size := info.Size()
	if size == 0 {
		return Entry{Hash: zeroHash}, nil
	}
	for n := int64(64 << 10); ; n *= 2 {
		n = min(n, size, maxLine+1) // +1: the newline before a maximum-length last line
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, size-n); err != nil {
			return Entry{}, err
		}
		if buf[n-1] != '\n' {
			// a crash mid-write, or tampering: either way the chain cannot be extended
			return Entry{}, errors.New("corrupt log: the last line has no newline")
		}
		line := buf[:n-1]
		i := bytes.LastIndexByte(line, '\n')
		if i < 0 && n < size {
			if n == maxLine+1 {
				return Entry{}, errors.New("corrupt log: the last line is longer than the maximum")
			}
			continue // the start of the last line is further back
		}
		var e Entry
		if err := json.Unmarshal(line[i+1:], &e); err != nil {
			return Entry{}, fmt.Errorf("corrupt log: %w", err)
		}
		return e, nil
	}
}
