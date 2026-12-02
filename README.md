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

Works the same on Windows, macOS and Linux; CI runs the tests and demos on all three. On
Windows, use PowerShell, Command Prompt or Windows Terminal. Git Bash's default terminal
(mintty) cannot hide typed passwords, so run `winpty uv run python -m ping …` there.

## Usage

All state lives in `--home` (default `./ping_data`, git-ignored). The default is relative to the
folder you run the command from, so run every command from the same place, or pass the same
`--home` each time. Passwords and passphrases are read with a hidden prompt, never from the
command line.

```text
ping_data/
  pki/        root.crt.pem  sub.crt.pem  root.key.json  sub.key.json   # CA keys sealed by passphrase
  requests/   <user>.json                                              # sign-ups waiting for approval
  certs/      <user>/sign.crt.pem  <user>/kem.crt.pem                  # issued certificates
  users/      <user>/account.json  sign.key.json  kem.key.json  trust.json  seq/<peer>.json
  mail/       <a>__<b>/<msg_id>.json                                   # encrypted, signed envelopes
```

Run it without a command for an interactive session: type the commands below at the `ping>`
prompt, `help` lists them, `trace on|off` toggles `--trace`, and `quit` leaves. `login` opens
the chat menu, and `logout` returns to `ping>`.

```text
$ uv run python -m ping
Ping, data folder /path/to/ping_data
Type help for the commands, quit to leave.
ping> ca list
alice
ping> ca approve alice
Sub-CA passphrase:
Approved alice: sign and KEM certificates issued (valid 1 year).
ping> quit
```

Or run one command at a time:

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

Inside `open <peer>`, each line you type is sent; `/refresh` reloads, `/back` leaves, and
`/logout` logs out in one step (back to `ping>` in a session). Any other `/` word is refused
rather than sent, so a mistyped command never reaches the other person.
Add `--trace` before the command to print every cryptographic step with algorithm and sizes
(never key material).

## How data flows

There is no server: every process reads and writes the shared data folder, numbered here in
the order the commands are run. Anyone with access to the folder is treated as an attacker,
so every file is sealed, signed or verified before it is trusted.

```mermaid
flowchart LR
  admin(["CA admin"])
  alice(["Alice"])
  bob(["Bob"])

  subgraph home["Shared data folder (--home)"]
    pki[("pki/<br/>Root + Sub-CA certificates<br/>CA keys sealed by passphrase")]
    req[("requests/alice.json<br/>CSR + KEM key + binding")]
    certs[("certs/alice/ and certs/bobby/<br/>sign + KEM certificates")]
    users[("users/alice/ and users/bobby/<br/>sealed keys, Root pin, counters")]
    mail[("mail/alice__bobby/<br/>encrypted, signed envelopes")]
  end

  admin -- "1 init-pki" --> pki
  alice -- "2 signup" --> users
  alice -- "2 signup" --> req
  req -- "3 ca approve" --> admin
  pki -- "3 Sub-CA key, opened with its passphrase" --> admin
  admin -- "3 issue certificates" --> certs
  users -- "4 login: unseal with the password" --> alice
  certs -- "chain checked on every use" --> alice
  pki -- "Root checked against the pin" --> alice
  alice -- "5 send" --> mail
  mail -- "6 open" --> bob
  users --> bob
  certs --> bob
  pki --> bob
```

One message from Alice to Bob (the steps match `ping/messaging.py`):

```mermaid
sequenceDiagram
  autonumber
  participant A as Alice
  participant D as Shared data folder
  participant B as Bob
  A->>D: read certs/bobby/kem.crt.pem and the pki/ certificates
  Note over A: verify the chain to the pinned Root (KEM certificate, CN bobby)
  A->>D: reserve the next seq in the sealed counter users/alice/seq/bobby.json
  Note over A: header = msg_id, seq, sender, recipient, time, key fingerprints, plaintext commitment
  Note over A: for each reader (Bob, then Alice): ML-KEM-768 encapsulate, HKDF, AES-256-GCM with the header as AAD
  Note over A: ML-DSA-65 signs the header and both encrypted copies
  A->>D: create mail/alice__bobby/msg_id.json (never overwrites)
  B->>D: read the envelope, certs/alice/sign.crt.pem and the pki/ certificates
  Note over B: 1. schema, 2. sender chain and key fingerprint
  Note over B: 3. signature, checked before anything is decrypted
  Note over B: 4. addressing, 5. ML-KEM decapsulate and AES-GCM decrypt, 6. commitment
  Note over B: any failed step shows REJECTED with the reason, never the text
  Note over B: gaps or repeats in seq show as MISSING or CONFLICT
```

## Demos

```sh
uv run python scripts/tamper_demo.py        # 10 attacks, each must print REJECTED
uv run python scripts/pqc_lab.py            # PQC sizes, timings and behaviour
uv run python scripts/pki_walkthrough.py    # the PKI step by step
uv run python scripts/flow_check.py         # every flow through the real CLI, PASS/FAIL per check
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
