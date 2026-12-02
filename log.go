// Package tamperlog is an append-only audit log. Each entry is hash-chained to the one before it,
// and a separate witness keeps ed25519-signed checkpoints of the chain.
package tamperlog

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// lastEntry returns the last entry in r, or a zero Entry with Hash set to zeroHash if r is empty.
// shortcut: scans the whole log to find the tail; seek from the end once logs pass ~100 MB
func lastEntry(r io.Reader) (Entry, error) {
	last := Entry{Hash: zeroHash}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return Entry{}, fmt.Errorf("corrupt log: %w", err)
		}
		last = e
	}
	return last, sc.Err()
}
