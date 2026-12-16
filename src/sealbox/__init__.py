"""sealbox: authenticated file encryption (PBKDF2 + AES-256-GCM).

Quick start::

    from sealbox import encrypt_bytes, decrypt_bytes

    blob = encrypt_bytes(b"secret", "correct horse battery staple")
    assert decrypt_bytes(blob, "correct horse battery staple") == b"secret"
"""
from .core import (
    DEFAULT_ITERATIONS,
    HEADER_LEN,
    decrypt_bytes,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
)

__version__ = "0.1.0"

__all__ = [
    "encrypt_bytes",
    "decrypt_bytes",
    "encrypt_file",
    "decrypt_file",
    "DEFAULT_ITERATIONS",
    "HEADER_LEN",
    "__version__",
]
