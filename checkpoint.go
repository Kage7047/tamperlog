package tamperlog

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

// Checkpoint is a signed statement that the entry at Seq has hash Hash. The witness stores these.
type Checkpoint struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
	Time string `json:"time"`
	Sig  string `json:"sig"`
}

// MakeCheckpoint signs the last entry of the log at logPath.
func MakeCheckpoint(logPath string, priv ed25519.PrivateKey, now time.Time) (Checkpoint, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Checkpoint{}, errors.New("bad private key")
	}
	f, err := os.Open(logPath)
	if err != nil {
		return Checkpoint{}, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		return Checkpoint{}, err
	}
	last, err := lastEntry(f)
	if err != nil {
		return Checkpoint{}, err
	}
	if last.Seq == 0 {
		return Checkpoint{}, errors.New("log is empty")
	}
	return signEntry(priv, last, now), nil
}

func signEntry(priv ed25519.PrivateKey, e Entry, now time.Time) Checkpoint {
	cp := Checkpoint{Seq: e.Seq, Hash: e.Hash, Time: now.UTC().Format(time.RFC3339Nano)}
	cp.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, checkpointMessage(cp)))
	return cp
}

// checkpointMessage is the signed payload: every field of a checkpoint except Sig.
func checkpointMessage(cp Checkpoint) []byte {
	data, _ := json.Marshal(struct {
		Seq  int64  `json:"seq"`
		Hash string `json:"hash"`
		Time string `json:"time"`
	}{cp.Seq, cp.Hash, cp.Time})
	return data
}

// ReadCheckpoints reads a witness file: one checkpoint JSON object per line.
func ReadCheckpoints(path string) ([]Checkpoint, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var cps []Checkpoint
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		var cp Checkpoint
		if err := strictDecode(sc.Bytes(), &cp); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, n, err)
		}
		cps = append(cps, cp)
	}
	return cps, sc.Err()
}

// strictDecode decodes one JSON object, rejecting unknown fields and trailing data.
func strictDecode(line []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

// GenerateKey writes a new ed25519 key pair: the base64 seed to path (mode 0600) and the
// base64 public key to path+".pub" (mode 0644). It refuses to overwrite existing files.
func GenerateKey(path string) error {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	if err := writeNew(path, priv.Seed(), 0o600); err != nil {
		return err
	}
	if err := writeNew(path+".pub", pub, 0o644); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

func writeNew(path string, key []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, base64.StdEncoding.EncodeToString(key)+"\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LoadPrivateKey reads a seed written by GenerateKey.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	seed, err := readKey(path, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadPublicKey reads a public key written by GenerateKey.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	key, err := readKey(path, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(key), nil
}

func readKey(path string, size int) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(key) != size {
		return nil, fmt.Errorf("%s: want %d bytes, got %d", path, size, len(key))
	}
	return key, nil
}
