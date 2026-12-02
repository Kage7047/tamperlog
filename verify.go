package tamperlog

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// Report summarizes a successful verification.
type Report struct {
	Entries        int
	LastCheckpoint int64
	Unprotected    int
}

// Verify checks the hash chain of the log at logPath, then checks every checkpoint in cps against
// the log and against pub. The error names the first line or checkpoint that fails.
func Verify(logPath string, pub ed25519.PublicKey, cps []Checkpoint) (Report, error) {
	var rep Report
	if len(pub) != ed25519.PublicKeySize {
		return rep, errors.New("bad public key")
	}
	f, err := os.Open(logPath)
	if err != nil {
		return rep, err
	}
	defer f.Close()

	var hashes []string // hashes[i] is the hash of seq i+1
	prev := zeroHash
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	for line := 1; sc.Scan(); line++ {
		var e Entry
		if err := strictDecode(sc.Bytes(), &e); err != nil {
			return rep, fmt.Errorf("line %d: %w", line, err)
		}
		// The hash covers the decoded entry, so the bytes must be exactly its encoding: no duplicate keys,
		// no case variants, no extra spaces. Otherwise grep or a SIEM could show a message the hash never covered.
		if canon, _ := json.Marshal(e); !bytes.Equal(canon, sc.Bytes()) {
			return rep, fmt.Errorf("line %d: not in canonical form", line)
		}
		switch {
		case e.Seq != int64(line):
			return rep, fmt.Errorf("line %d: seq is %d, want %d", line, e.Seq, line)
		case e.Prev != prev:
			return rep, fmt.Errorf("seq %d: prev does not match the entry before it", e.Seq)
		case e.Hash != hashEntry(e):
			return rep, fmt.Errorf("seq %d: hash does not match contents", e.Seq)
		}
		prev = e.Hash
		hashes = append(hashes, e.Hash)
	}
	if err := sc.Err(); err != nil {
		return rep, err
	}

	rep.Entries = len(hashes)
	for i, cp := range cps {
		n := i + 1
		sig, err := base64.StdEncoding.DecodeString(cp.Sig)
		if err != nil || !ed25519.Verify(pub, checkpointMessage(cp), sig) {
			return rep, fmt.Errorf("checkpoint %d: bad signature", n)
		}
		if cp.Seq < 1 {
			return rep, fmt.Errorf("checkpoint %d: bad seq %d", n, cp.Seq)
		}
		if cp.Seq > int64(len(hashes)) {
			return rep, fmt.Errorf("log truncated: checkpoint at seq %d but log ends at seq %d", cp.Seq, len(hashes))
		}
		if hashes[cp.Seq-1] != cp.Hash {
			return rep, fmt.Errorf("entry %d does not match checkpoint", cp.Seq)
		}
		rep.LastCheckpoint = max(rep.LastCheckpoint, cp.Seq)
	}
	rep.Unprotected = len(hashes) - int(rep.LastCheckpoint)
	return rep, nil
}
