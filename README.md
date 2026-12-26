# tamperlog

[![ci](https://github.com/Kage7047/tamperlog/actions/workflows/ci.yml/badge.svg)](https://github.com/Kage7047/tamperlog/actions/workflows/ci.yml)

An append-only audit log in Go that detects tampering: each entry is hash-chained to the previous one, and the writer ships ed25519-signed checkpoints to a separate witness host. The tests are attacks that show what a hash chain alone catches, what only the witness's checkpoints catch, and the gap that remains.

## Quickstart

```sh
go build ./cmd/tamperlog

tamperlog keygen -out audit.key                 # writes audit.key (0600) and audit.key.pub
tamperlog append -log audit.log "user 42 logged in"
tamperlog checkpoint -log audit.log -key audit.key >> witness.jsonl   # ship this line to the witness
tamperlog verify -log audit.log -pub audit.key.pub -checkpoints witness.jsonl
```

`append` with no message words reads stdin and writes one entry per line. `verify` exits 0 when the log is consistent with the witness, 1 with `TAMPERED: <reason>` when it is not, and 2 on usage errors.

## Formats

Log file, one JSON object per line:

```json
{"seq":1,"time":"2026-12-02T10:00:00.123456789Z","msg":"text","prev":"<64 hex zeros>","hash":"<64 hex>"}
```

- `seq` starts at 1 and grows by exactly 1.
- `prev` of seq 1 is 64 zeros; `prev` of any other entry is the `hash` of the entry before it.
- `hash` is the hex SHA-256 of the JSON of the entry without its `hash` field.

Witness file, one checkpoint JSON object per line:

```json
{"seq":42,"hash":"<hash of entry 42>","time":"...","sig":"<base64 std>"}
```

`sig` is the ed25519 signature over the JSON of `{"seq","hash","time"}`. Key files hold base64 (std) text: the 32-byte seed for the private key, the 32-byte public key for `.pub`.

## Cost of an append

`append` takes an exclusive `flock`, reads the last line backwards from the end of the file, writes one
line and calls `fsync`. Its cost does not grow with the log. The first version scanned the whole file to
find the tail: on a laptop, 1,000 appends onto a 15,000-entry log took 140 s with that version and 10.8 s
now. What remains is one `fsync` per entry, the right price for an audit log. A torn last line, from a
crash mid-write, stops appends with an error instead of extending the chain from a guess.

## Attacks

Each attack is a test in `attack_test.go`. "Chain alone" is `Verify` with no checkpoints; "chain + witness" is `Verify` with the witness's checkpoints at seq 10 and 20 of a 20-entry log.

| attack | chain alone | chain + witness checkpoints |
|---|---|---|
| a01 edit one message in place | caught | caught |
| a02 edit one message, then rechain | missed | caught |
| a03 delete entry 5, then rechain | missed | caught |
| a04 swap entries 3 and 4, then rechain | missed | caught |
| a05 truncate to 15 entries | missed | caught |
| a06 append 5 entries after the last checkpoint, truncate back to 20 | missed | missed (the gap) |
| a07 checkpoint signed with another key | n/a (no checkpoints) | caught |
| a08 attacker has the signing key, rechains, signs new checkpoints | missed | caught against the witness's copies; the attacker's own checkpoints pass |
| a09 duplicated or skipped seq | caught | caught |
| a10 unknown JSON field, or a non-JSON line | caught | caught |
| a11 a line that reads as one message but hashes as another (duplicate key, key in caps, extra spaces) | caught: lines must be byte-for-byte canonical JSON | caught |

Rechaining makes the log internally consistent, so a chain alone cannot see it. The witness's checkpoints pin the hashes at fixed seqs, and a rewrite changes those hashes or makes the log too short.

**The gap (a06).** Entries after the newest checkpoint have no outside record, so cutting them off looks like a log that was never longer. Checkpointing more often shrinks this window; `Report.Unprotected` tells you how many entries are in it.

## Not covered

- Key rotation: there is one signing key, with no revocation or key history.
- A real witness service: the witness is a file here, and shipping checkpoints is up to the caller.
- Log rotation: the log is a single file, and `Append` scans it from the start to find the tail.
