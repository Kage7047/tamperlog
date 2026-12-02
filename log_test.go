package tamperlog

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func mustAppend(t *testing.T, path, msg string, now time.Time) Entry {
	t.Helper()
	e, err := Append(path, msg, now)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAppendVerifyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	keyPath := filepath.Join(dir, "key")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPublicKey(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		mustAppend(t, logPath, fmt.Sprintf("msg %d", i), t0.Add(time.Duration(i)*time.Second))
	}
	rep, err := Verify(logPath, pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Entries != 3 || rep.Unprotected != 3 {
		t.Fatalf("report = %+v, want 3 entries and 3 unprotected", rep)
	}
	if _, err := Append(logPath, "bad \xff utf-8", t0); err == nil {
		t.Fatal("Append accepted invalid UTF-8")
	}
}

func TestConcurrentAppend(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.log")
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				if _, err := Append(logPath, "concurrent", t0); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Verify(logPath, pub, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Entries != 400 {
		t.Fatalf("got %d entries, want 400", rep.Entries)
	}
	for i, e := range readEntries(t, logPath) {
		if e.Seq != int64(i+1) {
			t.Fatalf("line %d has seq %d", i+1, e.Seq)
		}
	}
}

func TestCheckpointRoundTrip(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	witnessPath := filepath.Join(dir, "witness.jsonl")
	keyPath := filepath.Join(dir, "key")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPublicKey(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	priv, err := LoadPrivateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MakeCheckpoint(logPath, priv, t0); err == nil {
		t.Fatal("checkpoint of a missing or empty log succeeded")
	}
	e := mustAppend(t, logPath, "first", t0)
	mustAppend(t, logPath, "second", t0)

	cp, err := MakeCheckpoint(logPath, priv, t0)
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(cp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(witnessPath, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	cps, err := ReadCheckpoints(witnessPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 1 || cps[0].Seq != 2 || cps[0].Hash == e.Hash {
		t.Fatalf("checkpoints = %+v, want one at seq 2", cps)
	}
	rep, err := Verify(logPath, pub, cps)
	if err != nil {
		t.Fatal(err)
	}
	if rep.LastCheckpoint != 2 || rep.Unprotected != 0 {
		t.Fatalf("report = %+v", rep)
	}
}

func TestKeygenRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := GenerateKey(path); err != nil {
		t.Fatal(err)
	}
	if err := GenerateKey(path); err == nil {
		t.Fatal("GenerateKey overwrote an existing key")
	}
}

// A message longer than the first 64 KiB read-back window: the tail search has to widen.
func TestAppendAfterALongLine(t *testing.T) {
	path := t.TempDir() + "/audit.log"
	if _, err := Append(path, strings.Repeat("x", 200<<10), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Append(path, "after", time.Now()); err != nil {
		t.Fatal(err)
	}
	rep, err := Verify(path, make([]byte, 32), nil)
	if err != nil || rep.Entries != 2 {
		t.Fatalf("Verify = %+v, %v; want 2 entries", rep, err)
	}
}

// A torn last line (a crash mid-write) stops appends instead of extending a chain from a guess.
func TestAppendRefusesATornTail(t *testing.T) {
	path := t.TempDir() + "/audit.log"
	if _, err := Append(path, "one", time.Now()); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"seq":2,"time":"`)
	f.Close()
	if _, err := Append(path, "two", time.Now()); err == nil || !strings.Contains(err.Error(), "no newline") {
		t.Fatalf("Append on a torn tail: err = %v, want 'no newline'", err)
	}
}

// A last line of exactly the maximum length must not brick the log: the newline before it has to be
// inside the read-back window too.
func TestAppendAfterAMaximumLengthLine(t *testing.T) {
	path := t.TempDir() + "/audit.log"
	now := time.Date(2026, 12, 2, 10, 0, 0, 123456789, time.UTC)
	first, err := Append(path, "first", now)
	if err != nil {
		t.Fatal(err)
	}
	probe := Entry{Seq: 2, Time: now.Format(time.RFC3339Nano), Prev: first.Hash}
	probe.Hash = hashEntry(probe)
	empty, _ := json.Marshal(probe)
	msg := strings.Repeat("x", maxLine-len(empty)-1) // line plus newline is exactly maxLine bytes
	if _, err := Append(path, msg, now); err != nil {
		t.Fatalf("append of a maximum-length line: %v", err)
	}
	if _, err := Append(path, msg+"x", now); err == nil {
		t.Fatal("a line one byte over the maximum was accepted")
	}
	if _, err := Append(path, "after", now); err != nil {
		t.Fatalf("append after a maximum-length line: %v", err)
	}
	if rep, err := Verify(path, make([]byte, 32), nil); err != nil || rep.Entries != 3 {
		t.Fatalf("Verify = %+v, %v; want 3 entries", rep, err)
	}
}
