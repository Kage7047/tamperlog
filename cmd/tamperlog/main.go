// Command tamperlog appends to, checkpoints and verifies a hash-chained audit log.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Kage7047/tamperlog"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "append":
		err = appendCmd(os.Args[2:])
	case "checkpoint":
		err = checkpoint(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  tamperlog keygen -out KEY
  tamperlog append -log LOG [message words...]   (no words: each stdin line becomes an entry)
  tamperlog checkpoint -log LOG -key KEY         (prints a checkpoint line for the witness)
  tamperlog verify -log LOG -pub KEY.pub -checkpoints WITNESS
`)
	os.Exit(2)
}

// missing reports a required flag that was not given and exits with status 2.
func missing(fs *flag.FlagSet, name string) {
	fmt.Fprintf(os.Stderr, "missing -%s\n", name)
	fs.Usage()
	os.Exit(2)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "private key file to create (public key goes to OUT.pub)")
	fs.Parse(args)
	if *out == "" {
		missing(fs, "out")
	}
	if err := tamperlog.GenerateKey(*out); err != nil {
		return err
	}
	fmt.Printf("wrote %s and %s.pub\n", *out, *out)
	return nil
}

func appendCmd(args []string) error {
	fs := flag.NewFlagSet("append", flag.ExitOnError)
	logPath := fs.String("log", "", "log file")
	fs.Parse(args)
	if *logPath == "" {
		missing(fs, "log")
	}
	if fs.NArg() > 0 {
		_, err := tamperlog.Append(*logPath, strings.Join(fs.Args(), " "), time.Now())
		return err
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if _, err := tamperlog.Append(*logPath, sc.Text(), time.Now()); err != nil {
			return err
		}
	}
	return sc.Err()
}

func checkpoint(args []string) error {
	fs := flag.NewFlagSet("checkpoint", flag.ExitOnError)
	logPath := fs.String("log", "", "log file")
	keyPath := fs.String("key", "", "private key file from keygen")
	fs.Parse(args)
	if *logPath == "" {
		missing(fs, "log")
	}
	if *keyPath == "" {
		missing(fs, "key")
	}
	priv, err := tamperlog.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	cp, err := tamperlog.MakeCheckpoint(*logPath, priv, time.Now())
	if err != nil {
		return err
	}
	line, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(append(line, '\n'))
	return err
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	logPath := fs.String("log", "", "log file")
	pubPath := fs.String("pub", "", "public key file (KEY.pub)")
	cpPath := fs.String("checkpoints", "", "witness file with checkpoints")
	fs.Parse(args)
	for name, val := range map[string]string{"log": *logPath, "pub": *pubPath, "checkpoints": *cpPath} {
		if val == "" {
			missing(fs, name)
		}
	}
	pub, err := tamperlog.LoadPublicKey(*pubPath)
	if err != nil {
		return err
	}
	cps, err := tamperlog.ReadCheckpoints(*cpPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(*logPath); err != nil {
		return err
	}
	rep, err := tamperlog.Verify(*logPath, pub, cps)
	if err != nil {
		return fmt.Errorf("TAMPERED: %w", err)
	}
	fmt.Printf("ok: %d entries, last checkpoint at seq %d, %d entries after it not yet protected by a checkpoint\n",
		rep.Entries, rep.LastCheckpoint, rep.Unprotected)
	return nil
}
