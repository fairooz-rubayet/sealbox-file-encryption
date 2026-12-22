"""Command-line interface: ``sealbox``.

Usage:
    sealbox encrypt IN --out OUT [--iterations N]
    sealbox decrypt IN --out OUT
    sealbox demo

Password resolution order: --password-env VAR, --password VALUE
(warning: visible in shell history/process lists), then getpass.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
import tempfile
from pathlib import Path
from typing import Optional, Sequence

from .core import DEFAULT_ITERATIONS, decrypt_bytes, decrypt_file, encrypt_bytes, encrypt_file


def _password(args) -> Optional[str]:
    value = None
    if getattr(args, "password_env", None):
        value = os.environ.get(args.password_env)
        if value is None:
            print("error: environment variable %s is not set" % args.password_env,
                  file=sys.stderr)
            return None
    elif getattr(args, "password", None) is not None:
        print("warning: --password exposes the secret via shell history; "
              "prefer --password-env or the prompt", file=sys.stderr)
        value = args.password
    else:
        value = getpass.getpass("password: ")
    if value == "":
        # Refuse to encrypt under an empty password (the library API stays
        # permissive for tests; the CLI must not silently accept one).
        print("error: empty password refused", file=sys.stderr)
        return None
    return value


def _same_path(a, b) -> bool:
    return Path(a).resolve() == Path(b).resolve()


def _cmd_encrypt(args) -> int:
    if _same_path(args.input, args.out):
        print("error: refusing in-place encrypt (input and output are the "
              "same file); choose a separate --out path", file=sys.stderr)
        return 2
    password = _password(args)
    if password is None:
        return 2
    try:
        encrypt_file(args.input, args.out, password, iterations=args.iterations)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    print("%s -> %s (%d bytes, PBKDF2 iterations=%d)"
          % (args.input, args.out, Path(args.out).stat().st_size, args.iterations))
    return 0


def _cmd_decrypt(args) -> int:
    if _same_path(args.input, args.out):
        print("error: refusing in-place decrypt (input and output are the "
              "same file); choose a separate --out path", file=sys.stderr)
        return 2
    password = _password(args)
    if password is None:
        return 2
    try:
        decrypt_file(args.input, args.out, password)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    print("%s -> %s (%d bytes)" % (args.input, args.out, Path(args.out).stat().st_size))
    return 0


def _cmd_demo() -> int:
    print("sealbox demo")
    print("-" * 64)
    password = "correct horse battery staple"
    plaintext = b"launch codes are a lie: " + bytes(range(256)) * 4
    blob = encrypt_bytes(plaintext, password, iterations=100_000)
    assert decrypt_bytes(blob, password) == plaintext
    print("roundtrip: %d -> %d bytes OK" % (len(plaintext), len(blob)))
    try:
        decrypt_bytes(blob, "wrong password")
        raise AssertionError("wrong password unexpectedly succeeded")
    except ValueError:
        print("wrong password: rejected")
    tampered = bytearray(blob)
    tampered[-1] ^= 0x01
    try:
        decrypt_bytes(bytes(tampered), password)
        raise AssertionError("tampered ciphertext unexpectedly succeeded")
    except ValueError:
        print("tampered ciphertext: rejected")
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "note.txt"
        enc = Path(tmp) / "note.sbox"
        dec = Path(tmp) / "note.out"
        src.write_bytes(plaintext)
        password_env = os.environ.get("SEALBOX_PASSWORD")
        os.environ["SEALBOX_PASSWORD"] = password
        try:
            assert main(["encrypt", str(src), "--out", str(enc),
                         "--password-env", "SEALBOX_PASSWORD",
                         "--iterations", "100000"]) == 0
            assert main(["decrypt", str(enc), "--out", str(dec),
                         "--password-env", "SEALBOX_PASSWORD"]) == 0
        finally:
            if password_env is None:
                del os.environ["SEALBOX_PASSWORD"]
            else:
                os.environ["SEALBOX_PASSWORD"] = password_env
        assert dec.read_bytes() == plaintext
    print("file roundtrip via CLI: OK")
    print("demo OK")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sealbox", description="Authenticated file encryption (AES-256-GCM)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="roundtrip + wrong-password + tamper walkthrough")
    for verb in ("encrypt", "decrypt"):
        p = sub.add_parser(verb, help="%s a file (whole-file MVP format)" % verb)
        p.add_argument("input")
        p.add_argument("--out", required=True)
        p.add_argument("--password", default=None)
        p.add_argument("--password-env", default=None,
                       help="name of env var holding the password")
        if verb == "encrypt":
            p.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        return _cmd_demo()
    if args.command == "encrypt":
        return _cmd_encrypt(args)
    return _cmd_decrypt(args)


if __name__ == "__main__":
    sys.exit(main())
