# Security policy

## Threat model (summary)

SealBox protects a file's contents at rest against tampering and against
anyone who does not know the password. The full 37-byte header (magic,
version, KDF iterations, salt, nonce) is bound as AES-GCM associated data,
so changing any of it fails authentication exactly like changing the
ciphertext. Wrong password and corruption are indistinguishable by design.
Iteration counts outside `1..10^7` in a header are rejected before key
derivation, so a crafted file cannot force unbounded KDF work.

Out of scope: metadata outside the blob (file names, timestamps, sizes),
multi-recipient encryption, key files/hardware tokens, and chunked
streaming for very large files (files are processed whole in memory).
See the README "Limitations" section.

Cryptography itself is delegated to the maintained `cryptography`
library (PBKDF2-HMAC-SHA256 + AES-256-GCM); no primitives are hand-rolled.

## Reporting a vulnerability

Do not open a public issue with exploit details. Use GitHub's private
vulnerability reporting on this repository if available, or contact the
maintainer through the GitHub profile. Include affected version, input
files or PoC, and impact. Reports are handled on a best-effort basis.
