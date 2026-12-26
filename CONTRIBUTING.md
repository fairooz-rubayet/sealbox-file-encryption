# Contributing

## Development setup

```bash
python -m pip install -e ".[test]"
python -m pytest -q
python -m sealbox demo   # or: sealbox demo
```

Requires Python 3.9+ and the `cryptography` package (declared dependency).

## Guidelines

- Keep changes small and focused; format changes belong in their own commit.
- Add tests for behaviour changes, especially around tamper rejection,
  header parsing, KDF bounds, and CLI exit codes.
- Do not weaken the header-authentication design, the iteration-count
  bound, or the generic-error behaviour simply to make a test pass.
- Never commit real passwords, keys, or sealed production data (test
  vectors use the documented demo passphrase only).
- Describe security-relevant changes in the commit/PR description,
  including any format-version implications.
