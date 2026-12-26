# SealBox

[![CI](https://github.com/fairooz-rubayet/sealbox-file-encryption/actions/workflows/ci.yml/badge.svg)](https://github.com/fairooz-rubayet/sealbox-file-encryption/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Authenticated file encryption with a password**, PBKDF2-HMAC-SHA256 key
derivation and AES-256-GCM, in a small versioned binary format whose header
is bound as associated data so *any* tampering (header, salt, nonce,
iterations or ciphertext) fails authentication. Wrong passwords and
corruption are indistinguishable by design.

## Quick start

```bash
git clone https://github.com/fairooz-rubayet/sealbox-file-encryption.git
cd sealbox-file-encryption
pip install -e ".[test]"

export SEALBOX_PASSWORD='correct horse battery staple'
sealbox encrypt notes.txt --out notes.sbox        # prompt/env password, 480k iterations
sealbox decrypt notes.sbox --out notes.txt
sealbox demo
```

```python
from sealbox import encrypt_bytes, decrypt_bytes

blob = encrypt_bytes(b"secret", "correct horse battery staple")
assert decrypt_bytes(blob, "correct horse battery staple") == b"secret"
```

## Format

```text
"SBOX" | version u8 (1) | iterations u32be | salt 16B | nonce 12B | AES-256-GCM ciphertext+tag
└────────────────── 37-byte header, bound as GCM associated data ──────────────────┘
```

Key derivation: PBKDF2-HMAC-SHA256, 32-byte key, random 128-bit salt and
96-bit nonce per file, 480,000 iterations by default (override with
`--iterations`). Header iteration counts outside `1..10^7` are rejected
before derivation, so a crafted header cannot force unbounded KDF work.

## How it works

```mermaid
flowchart LR
    PW[password] --> KDF[PBKDF2-HMAC-SHA256<br/>salt + iterations]
    KDF --> KEY[AES-256 key]
    HDR[37-byte header] --> AAD[GCM associated data]
    DATA[plaintext] --> GCM[AES-256-GCM encrypt]
    KEY --> GCM
    AAD --> GCM
    GCM --> OUT[.sbox file]
    OUT --> DEC[AES-256-GCM decrypt + verify]
    DEC -->|tag ok| DATA2[plaintext]
    DEC -->|tag bad| ERR[ValueError:<br/>decryption failed]
```

## Demo output

```text
$ sealbox demo
roundtrip: 1048 -> 1101 bytes OK
wrong password: rejected
tampered ciphertext: rejected
file roundtrip via CLI: OK
demo OK
```

## Package layout

```text
src/sealbox/
├── core.py   # SBOX format, KDF, encrypt/decrypt (bytes + files)
└── cli.py    # sealbox encrypt|decrypt|demo (env/password/prompt resolution)
```

## Testing

```bash
pip install -e ".[test]"
pytest
```

**18 tests** cover: round-trips (empty, small, 100 KiB binary, randomized
salt/nonce), header layout parsing, wrong-password rejection, and tamper
rejection for ciphertext, nonce, and iteration count, plus CLI
encrypt/decrypt via environment password, exit codes, empty-password
refusal, and in-place input/output refusal.

## Limitations and future work

- Whole-file in-memory MVP: files are read fully into RAM. Chunked
  streaming (per-chunk nonces/tags) is the production-shaped upgrade.
- The `cryptography` package is required (declared dependency); the
  cryptography is delegated to a maintained library, never hand-rolled.
- Password-only protection: no keyfiles, hardware tokens, or multi-recipient
  envelopes (e.g. age-style recipients) yet.
- `--password` exists for scripts/tests and warns loudly; prefer
  `--password-env` or the interactive prompt for real secrets.
- No metadata encryption (filename/timestamps live outside the blob).

## License

[MIT](LICENSE)
