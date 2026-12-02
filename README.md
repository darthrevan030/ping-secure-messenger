# Ping

A command-line secure messenger for the UC3M cryptography project. Users share one data
directory on one machine; every asymmetric primitive is NIST post-quantum.

- **Mini-PKI:** Root CA (ML-DSA-87) → Sub-CA (ML-DSA-65) → two certificates per user, one
  for signing (ML-DSA-65) and one for key encapsulation (ML-KEM-768). The chain is verified on
  every use of a public key, against a Root fingerprint each user pins at sign-up.
- **Messages:** ML-KEM-768 + AES-256-GCM, one encrypted copy per reader, signed with ML-DSA
  (encrypt-then-sign), with a signed plaintext commitment and per-sender sequence numbers.
- **Stored keys:** PKCS#8 inside AES-256-GCM containers, under a key derived from the password
  with Scrypt + HKDF.

The design, threat model and rationale are in
[docs/plans/bare-bones/plan-bare-bones.md](docs/plans/bare-bones/plan-bare-bones.md).

## Setup

Needs [uv](https://docs.astral.sh/uv/). Python 3.14 is pinned in `.python-version`, and uv
fetches it if needed.

```sh
uv sync
```

## Usage

All state lives in `--home` (default `./ping_data`, git-ignored). Passwords and passphrases are
read with a hidden prompt, never from the command line.

```sh
# CA administrator (offline): create the Root and Sub-CA, then approve sign-ups
uv run python -m ping init-pki
uv run python -m ping ca list
uv run python -m ping ca approve alice
uv run python -m ping ca renew alice        # fresh certificates for the same keys

# Users
uv run python -m ping signup                # then wait for `ca approve`
uv run python -m ping login                 # menu: chats, open <peer>, fingerprints, logout
```

Inside `open <peer>`, each line you type is sent; `/refresh` reloads and `/back` leaves.
Add `--trace` before the command to print every cryptographic step with algorithm and sizes
(never key material).

## Demos

```sh
uv run python scripts/tamper_demo.py        # 10 attacks, each must print REJECTED
uv run python scripts/pqc_lab.py            # PQC sizes, timings and behaviour
uv run python scripts/pki_walkthrough.py    # the PKI step by step
```

## Tests

```sh
uv run pytest
```

The tests use fast Scrypt parameters; the app uses n=2^17.

## Layout

| Module | Role |
| --- | --- |
| `ping/util.py` | canonical JSON, base64url, fingerprints, atomic and size-limited file I/O, trace |
| `ping/auth.py` | Scrypt + HKDF key split, login verifier |
| `ping/keystore.py` | sealed key files, trust pin, sequence counters, `Session` |
| `ping/pki.py` | certificate building and chain verification |
| `ping/ca.py` | `init-pki`, `approve`, `renew` |
| `ping/accounts.py` | sign-up and login |
| `ping/messaging.py` | send and read envelopes |
| `ping/cli.py` | command line and chat menu |
