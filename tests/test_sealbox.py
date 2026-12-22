"""Tests for authenticated encryption round-trips and tamper rejection."""
import struct

import pytest

from sealbox import HEADER_LEN, decrypt_bytes, decrypt_file, encrypt_bytes, encrypt_file
from sealbox.cli import main

PW = "correct horse battery staple"
ITER = 50_000


class TestRoundtrip:
    def test_small(self):
        blob = encrypt_bytes(b"hello", PW, iterations=ITER)
        assert decrypt_bytes(blob, PW) == b"hello"

    def test_empty(self):
        blob = encrypt_bytes(b"", PW, iterations=ITER)
        assert decrypt_bytes(blob, PW) == b""

    def test_binary_100k(self):
        data = bytes(range(256)) * 400
        blob = encrypt_bytes(data, PW, iterations=ITER)
        assert decrypt_bytes(blob, PW) == data
        assert len(blob) == HEADER_LEN + len(data) + 16  # GCM tag

    def test_randomized_salt_nonce(self):
        a = encrypt_bytes(b"same", PW, iterations=ITER)
        b = encrypt_bytes(b"same", PW, iterations=ITER)
        assert a != b
        assert decrypt_bytes(a, PW) == decrypt_bytes(b, PW) == b"same"

    def test_header_layout(self):
        blob = encrypt_bytes(b"x", PW, iterations=1234)
        magic, version, iterations = struct.unpack_from(">4sBI", blob, 0)
        assert blob[:4] == b"SBOX"
        assert version == 1
        assert iterations == 1234


class TestFailures:
    def test_wrong_password(self):
        blob = encrypt_bytes(b"secret", PW, iterations=ITER)
        with pytest.raises(ValueError, match="decryption failed"):
            decrypt_bytes(blob, "wrong password")

    def test_tampered_ciphertext(self):
        blob = bytearray(encrypt_bytes(b"secret data here", PW, iterations=ITER))
        blob[-1] ^= 0x01
        with pytest.raises(ValueError, match="decryption failed"):
            decrypt_bytes(bytes(blob), PW)

    def test_tampered_header_nonce(self):
        blob = bytearray(encrypt_bytes(b"secret", PW, iterations=ITER))
        blob[30] ^= 0x01  # inside the nonce field
        with pytest.raises(ValueError, match="decryption failed"):
            decrypt_bytes(bytes(blob), PW)

    def test_tampered_iterations(self):
        blob = bytearray(encrypt_bytes(b"secret", PW, iterations=ITER))
        struct.pack_into(">I", blob, 5, ITER + 1)
        with pytest.raises(ValueError, match="decryption failed"):
            decrypt_bytes(bytes(blob), PW)

    def test_bad_magic_and_short(self):
        with pytest.raises(ValueError):
            decrypt_bytes(b"XXXX" + b"\x00" * 40, PW)
        with pytest.raises(ValueError):
            decrypt_bytes(b"SBOX", PW)

    def test_implausible_iterations(self):
        blob = bytearray(encrypt_bytes(b"x", PW, iterations=ITER))
        struct.pack_into(">I", blob, 5, 999_999_999)
        with pytest.raises(ValueError):
            decrypt_bytes(bytes(blob), PW)


class TestFilesAndCli:
    def test_file_roundtrip(self, tmp_path):
        src = tmp_path / "a.bin"
        enc = tmp_path / "a.sbox"
        dec = tmp_path / "a.out"
        data = b"\x00\xff" * 5000
        src.write_bytes(data)
        encrypt_file(src, enc, PW, iterations=ITER)
        decrypt_file(enc, dec, PW)
        assert dec.read_bytes() == data

    def test_cli_demo(self, capsys):
        assert main(["demo"]) == 0
        out = capsys.readouterr().out
        assert "demo OK" in out and "rejected" in out

    def test_cli_encrypt_decrypt_env_password(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SEALBOX_PASSWORD", PW)
        src = tmp_path / "note.txt"
        enc = tmp_path / "note.sbox"
        dec = tmp_path / "note.out"
        src.write_text("attack at dawn\n", encoding="utf-8")
        assert main(["encrypt", str(src), "--out", str(enc),
                     "--password-env", "SEALBOX_PASSWORD",
                     "--iterations", "50000"]) == 0
        assert main(["decrypt", str(enc), "--out", str(dec),
                     "--password-env", "SEALBOX_PASSWORD"]) == 0
        assert dec.read_text(encoding="utf-8") == "attack at dawn\n"

    def test_cli_refuses_empty_env_password(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SEALBOX_PASSWORD", "")
        src = tmp_path / "note.txt"
        src.write_text("x", encoding="utf-8")
        assert main(["encrypt", str(src), "--out", str(tmp_path / "n.sbox"),
                     "--password-env", "SEALBOX_PASSWORD",
                     "--iterations", "50000"]) == 2
        assert not (tmp_path / "n.sbox").exists()

    def test_cli_refuses_empty_password_arg(self, tmp_path):
        src = tmp_path / "note.txt"
        src.write_text("x", encoding="utf-8")
        assert main(["encrypt", str(src), "--out", str(tmp_path / "n.sbox"),
                     "--password", "", "--iterations", "50000"]) == 2

    def test_cli_refuses_inplace_encrypt_and_decrypt(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SEALBOX_PASSWORD", PW)
        src = tmp_path / "note.txt"
        src.write_text("keep me", encoding="utf-8")
        assert main(["encrypt", str(src), "--out", str(src),
                     "--password-env", "SEALBOX_PASSWORD",
                     "--iterations", "50000"]) == 2
        assert src.read_text(encoding="utf-8") == "keep me"
        enc = tmp_path / "note.sbox"
        assert main(["encrypt", str(src), "--out", str(enc),
                     "--password-env", "SEALBOX_PASSWORD",
                     "--iterations", "50000"]) == 0
        before = enc.read_bytes()
        assert main(["decrypt", str(enc), "--out", str(enc),
                     "--password-env", "SEALBOX_PASSWORD"]) == 2
        assert enc.read_bytes() == before

    def test_cli_wrong_password_exit_code(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SEALBOX_PASSWORD", PW)
        src = tmp_path / "s.bin"
        enc = tmp_path / "s.sbox"
        src.write_bytes(b"data")
        assert main(["encrypt", str(src), "--out", str(enc),
                     "--password-env", "SEALBOX_PASSWORD",
                     "--iterations", "50000"]) == 0
        monkeypatch.setenv("SEALBOX_PASSWORD", "nope-nope-nope")
        assert main(["decrypt", str(enc), "--out", str(tmp_path / "o.bin"),
                     "--password-env", "SEALBOX_PASSWORD"]) == 2
