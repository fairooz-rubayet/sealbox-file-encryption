"""Authenticated file encryption: PBKDF2-HMAC-SHA256 + AES-256-GCM.

Stream format (all integers big-endian)::

    "SBOX" | version u8 | iterations u32 | salt 16B | nonce 12B | ciphertext+tag

The full 37-byte header is bound as GCM associated data, so editing
*any* header field (iterations, salt, nonce) breaks authentication
exactly like editing the ciphertext.  Wrong passwords and tampering
are indistinguishable by design: both surface as one generic
"decryption failed" error.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"SBOX"
VERSION = 1
DEFAULT_ITERATIONS = 480_000
_HEADER = struct.Struct(">4sB I 16s 12s")  # magic, version, iterations, salt, nonce
HEADER_LEN = _HEADER.size
_MAX_ITERATIONS = 10_000_000


def _derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, password: str,
                  iterations: int = DEFAULT_ITERATIONS) -> bytes:
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    header = _HEADER.pack(MAGIC, VERSION, iterations, salt, nonce)
    key = _derive_key(password, salt, iterations)
    ciphertext = AESGCM(key).encrypt(nonce, data, header)
    return header + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    if len(blob) < HEADER_LEN:
        raise ValueError("decryption failed: data too short for a SealBox header")
    magic, version, iterations, salt, nonce = _HEADER.unpack(blob[:HEADER_LEN])
    if magic != MAGIC or version != VERSION:
        raise ValueError("decryption failed: not a SealBox v1 stream")
    if not (1 <= iterations <= _MAX_ITERATIONS):
        raise ValueError("decryption failed: implausible KDF iteration count in header")
    key = _derive_key(password, salt, iterations)
    try:
        return AESGCM(key).decrypt(nonce, blob[HEADER_LEN:], blob[:HEADER_LEN])
    except InvalidTag:
        raise ValueError("decryption failed: wrong password or corrupted data") from None


def encrypt_file(src: Union[str, Path], dst: Union[str, Path], password: str,
                 iterations: int = DEFAULT_ITERATIONS) -> None:
    plaintext = Path(src).read_bytes()
    Path(dst).write_bytes(encrypt_bytes(plaintext, password, iterations))


def decrypt_file(src: Union[str, Path], dst: Union[str, Path], password: str) -> None:
    blob = Path(src).read_bytes()
    Path(dst).write_bytes(decrypt_bytes(blob, password))
