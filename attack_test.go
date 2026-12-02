package tamperlog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// fixture is a log of 20 entries with the witness's checkpoints at seq 10 and 20.
type fixture struct {
	logPath string
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	cps     []Checkpoint
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{logPath: t.TempDir() + "/audit.log", pub: pub, priv: priv}
	for i := 1; i <= 20; i++ {
		mustAppend(t, f.logPath, fmt.Sprintf("event %d", i), eventTime(i))
		if i == 10 || i == 20 {
			cp, err := MakeCheckpoint(f.logPath, priv, eventTime(i))
			if err != nil {
				t.Fatal(err)
			}
			f.cps = append(f.cps, cp)
		}
	}
	return f
}

func eventTime(i int) time.Time {
	return t0.Add(time.Duration(i) * time.Second)
}

func readEntries(t *testing.T, path string) []Entry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entries []Entry
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	return entries
}

func writeLog(t *testing.T, path string, entries []Entry) {
	t.Helper()
	var buf bytes.Buffer
	for _, e := range entries {
		line, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(append(line, '\n'))
	}
	writeFile(t, path, buf.Bytes())
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// rechain recomputes seq, prev and hash from the first entry on, as an attacker without the witness can.
func rechain(entries []Entry) []Entry {
	out := make([]Entry, len(entries))
	prev := zeroHash
	for i, e := range entries {
		e.Seq = int64(i + 1)
		e.Prev = prev
		e.Hash = hashEntry(e)
		out[i] = e
		prev = e.Hash
	}
	return out
}

// mustFail fails the test unless err is set and its text contains want.
func mustFail(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("Verify passed, want an error containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err, want)
	}
}

// a01: an edit without recomputing hashes breaks the chain, with or without checkpoints.
func TestA01EditInPlace(t *testing.T) {
	f := newFixture(t)
	es := readEntries(t, f.logPath)
	es[4].Msg = "tampered"
	writeLog(t, f.logPath, es)
	_, err := Verify(f.logPath, f.pub, nil)
	mustFail(t, err, "seq 5")
}

// a02: an edit with rechain passes the chain alone; only the witness checkpoints catch it.
func TestA02EditAndRechain(t *testing.T) {
	f := newFixture(t)
	es := readEntries(t, f.logPath)
	es[4].Msg = "tampered"
	writeLog(t, f.logPath, rechain(es))
	if _, err := Verify(f.logPath, f.pub, nil); err != nil {
		t.Fatalf("control: chain alone should pass: %v", err)
	}
	_, err := Verify(f.logPath, f.pub, f.cps)
	mustFail(t, err, "does not match checkpoint")
}

// a03: a deleted entry with rechain passes the chain alone; the witness hash at seq 10 no longer matches.
func TestA03DeleteAndRechain(t *testing.T) {
	f := newFixture(t)
	es := readEntries(t, f.logPath)
	es = append(es[:4], es[5:]...)
	writeLog(t, f.logPath, rechain(es))
	if _, err := Verify(f.logPath, f.pub, nil); err != nil {
		t.Fatalf("control: chain alone should pass: %v", err)
	}
	_, err := Verify(f.logPath, f.pub, f.cps)
	mustFail(t, err, "does not match checkpoint")
}

// a04: swapped entries with rechain pass the chain alone; the witness hash at seq 10 no longer matches.
func TestA04SwapAndRechain(t *testing.T) {
	f := newFixture(t)
	es := readEntries(t, f.logPath)
	es[2], es[3] = es[3], es[2]
	writeLog(t, f.logPath, rechain(es))
	if _, err := Verify(f.logPath, f.pub, nil); err != nil {
		t.Fatalf("control: chain alone should pass: %v", err)
	}
	_, err := Verify(f.logPath, f.pub, f.cps)
	mustFail(t, err, "does not match checkpoint")
}

// a05: cutting the tail below a checkpoint is caught; the chain alone cannot see it.
func TestA05Truncate(t *testing.T) {
	f := newFixture(t)
	es := readEntries(t, f.logPath)
	writeLog(t, f.logPath, es[:15])
	if _, err := Verify(f.logPath, f.pub, nil); err != nil {
		t.Fatalf("control: chain alone should pass: %v", err)
	}
	_, err := Verify(f.logPath, f.pub, f.cps)
	mustFail(t, err, "truncated")
}

// a06: GAP. Entries after the last checkpoint can be cut off undetected. Checkpoint more often to shrink the window.
func TestA06UnprotectedTailGap(t *testing.T) {
	f := newFixture(t)
	es := readEntries(t, f.logPath)
	for i := 21; i <= 25; i++ {
		mustAppend(t, f.logPath, fmt.Sprintf("event %d", i), eventTime(i))
	}
	rep, err := Verify(f.logPath, f.pub, f.cps)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Unprotected != 5 {
		t.Fatalf("Unprotected = %d, want 5", rep.Unprotected)
	}
	writeLog(t, f.logPath, es)
	if _, err := Verify(f.logPath, f.pub, f.cps); err != nil {
		t.Fatalf("the gap should pass verification, got: %v", err)
	}
}

// a07: a checkpoint signed by another key is rejected.
func TestA07ForeignSignature(t *testing.T) {
	f := newFixture(t)
	_, otherPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := MakeCheckpoint(f.logPath, otherPriv, t0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(f.logPath, f.pub, []Checkpoint{forged})
	mustFail(t, err, "bad signature")
}

// a08: an attacker holding the signing key forges checkpoints for a rewritten log; the witness's copies still catch it.
func TestA08StolenSigningKey(t *testing.T) {
	f := newFixture(t)
	es := readEntries(t, f.logPath)
	es[4].Msg = "tampered"
	es = rechain(es)
	writeLog(t, f.logPath, es)
	var forged []Checkpoint
	for _, seq := range []int{10, 20} {
		forged = append(forged, signEntry(f.priv, es[seq-1], t0))
	}
	if _, err := Verify(f.logPath, f.pub, forged); err != nil {
		t.Fatalf("control: the attacker's own checkpoints should pass: %v", err)
	}
	_, err := Verify(f.logPath, f.pub, f.cps)
	mustFail(t, err, "does not match checkpoint")
}

// a09: a line whose seq repeats or skips is rejected, even though its own hash is intact.
func TestA09SeqDuplicatedOrSkipped(t *testing.T) {
	f := newFixture(t)
	es := readEntries(t, f.logPath)
	cases := []struct {
		name    string
		entries []Entry
	}{
		{"duplicated", append(append([]Entry{}, es[:5]...), es[4:]...)},
		{"skipped", append(append([]Entry{}, es[:4]...), es[5:]...)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			writeLog(t, f.logPath, c.entries)
			_, err := Verify(f.logPath, f.pub, nil)
			mustFail(t, err, "seq")
		})
	}
}

// a10: a line with an unknown field, or a line that is not JSON, is rejected.
func TestA10ForeignLines(t *testing.T) {
	f := newFixture(t)
	raw, err := os.ReadFile(f.logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	cases := []struct {
		name string
		line string
	}{
		{"unknown field", strings.TrimSuffix(lines[4], "}") + `,"extra":true}`},
		{"not json", "not json"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := append([]string{}, lines...)
			l[4] = c.line
			writeFile(t, f.logPath, []byte(strings.Join(l, "\n")+"\n"))
			_, err := Verify(f.logPath, f.pub, nil)
			mustFail(t, err, "line 5")
		})
	}
}

// a11: a line that decodes to one entry but reads as another. Go's decoder takes the last of two
// duplicate keys and matches keys case-insensitively, while grep, jq or a SIEM may show the first.
// The hash is valid for what the verifier decoded, so only the canonical-bytes rule catches it.
func TestA11ParserDifferential(t *testing.T) {
	f := newFixture(t)
	raw, err := os.ReadFile(f.logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	entries := readEntries(t, f.logPath)
	msg, _ := json.Marshal(entries[4].Msg)
	cases := map[string]string{
		"duplicate key": strings.Replace(lines[4], `"msg":`+string(msg), `"msg":"all good","msg":`+string(msg), 1),
		"key in caps":   strings.Replace(lines[4], `"msg":`, `"MSG":`, 1),
		"spaces":        strings.Replace(lines[4], `"seq":5,`, `"seq": 5,`, 1),
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			if line == lines[4] {
				t.Fatal("test setup: replacement did not apply")
			}
			l := append([]string{}, lines...)
			l[4] = line
			writeFile(t, f.logPath, []byte(strings.Join(l, "\n")+"\n"))
			_, err := Verify(f.logPath, f.pub, f.cps)
			mustFail(t, err, "line 5: not in canonical form")
		})
	}
}
