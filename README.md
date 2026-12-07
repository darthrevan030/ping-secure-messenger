# Ping

A command-line secure messenger for the UC3M cryptography project. Several users share one data
folder on one machine, with a small certificate authority that certifies every user's keys. Every
asymmetric primitive is NIST post-quantum.

- **Mini-PKI:** Root CA (ML-DSA-87) → Sub-CA (ML-DSA-65) → two certificates per user, one
  for signing (ML-DSA-65) and one for key encapsulation (ML-KEM-768). The chain is verified on
  every use of a public key, against a Root fingerprint each user pins at sign-up.
- **Messages:** ML-KEM-768 + AES-256-GCM, one encrypted copy per reader, signed with ML-DSA
  (encrypt-then-sign), with a signed plaintext commitment and per-sender sequence numbers.
- **Stored keys:** PKCS#8 inside AES-256-GCM containers, under a key derived from the password
  with Scrypt + HKDF.

The security comes from how the pieces are put together: the chain is verified on every use,
the signature is checked before anything is decrypted, every ciphertext is bound to its header,
and every private key is sealed. The post-quantum algorithms are the instantiation, not the point.

**Contents:** [Setup](#setup) · [Usage](#usage) · [How data flows](#how-data-flows) ·
[Design](#design) · [Threat model](#threat-model) · [Testing and demos](#testing-and-demos) ·
[Code layout](#code-layout)

## Setup

Needs [uv](https://docs.astral.sh/uv/). Python 3.14 is pinned in `.python-version`, and uv
fetches it if needed. The only dependency is the `cryptography` library.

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
Request fingerprint for alice:
  3f1c…
Does it match the one alice gave you in person? [y/N] y
Sub-CA passphrase (typing is hidden):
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
uv run python -m ping signup                # give the admin the request fingerprint it prints
uv run python -m ping login                 # menu: chats, open <peer>, fingerprints, logout
```

Inside `open <peer>`, each line you type is sent; `/refresh` reloads, `/back` leaves, and
`/logout` logs out in one step (back to `ping>` in a session). Any other `/` word is refused
rather than sent, so a mistyped command never reaches the other person.
Add `--trace` before the command to print every cryptographic step with algorithm and sizes
(never key material).

Usernames are 3–32 characters of `a-z`, `0-9` and `_` (this also blocks path tricks like
`../x`), excluding Windows device names such as `con` and `nul`. Passwords and CA passphrases
need at least 12 characters.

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

## Design

### Algorithms

| Role | Choice | Why |
| --- | --- | --- |
| Root CA signature | ML-DSA-87 (FIPS 204) | Highest security level for the longest-lived key |
| Sub-CA and user signatures | ML-DSA-65 (FIPS 204) | NIST category 3 |
| Key encapsulation | ML-KEM-768 (FIPS 203) | NIST category 3 |
| Authenticated encryption | AES-256-GCM | Grover's algorithm only halves the key strength, leaving about 128 bits |
| Password hashing | Scrypt, n=2^17, r=8, p=1 | Memory-hard (128 MiB per guess), so offline guessing is slow |
| Key derivation, MAC, hash | HKDF-SHA256, HMAC-SHA256, SHA-256 | Every derived key gets its own label (domain separation) |

**Why post-quantum.** Shor's algorithm would break RSA and elliptic curves. For a messenger the
key exchange is the urgent part: encrypted messages recorded today could be decrypted once a
quantum computer exists ("harvest now, decrypt later"). Signatures follow for consistency, and
because CA keys live for years. The cost is size: an ML-DSA-65 public key is 1,952 bytes and a
signature 3,309 bytes (Ed25519: 32 and 64); an ML-KEM-768 public key is 1,184 bytes and a
ciphertext 1,088 bytes (X25519: 32 and 32). `scripts/pqc_lab.py` measures sizes and speed on
your machine.

**Caveat.** ML-KEM and ML-DSA have had far less public analysis than X25519 and Ed25519, and real
deployments combine both kinds (hybrids). Ping is post-quantum only by design; a hybrid is a
possible extension.

**Domain separation.** Every signature uses ML-DSA's context parameter (`ping/v1/envelope` for
messages, `ping/v1/kem-bind` for the key binding), so a signature made for one purpose is
rejected for any other. Every hash and key derivation input starts with its own label
(`ping/auth`, `ping/keyfile`, `ping/login-v1`, `ping/v1/dem`, `ping/v1/pt`, `ping/v1/request`).

### PKI

```mermaid
graph TD
  root["Root CA: ML-DSA-87, self-signed, 10 years, pinned by every user"]
  sub["Sub-CA: ML-DSA-65, CA with path length 0, 5 years"]
  usign["User signing certificate: ML-DSA-65, digitalSignature only, 1 year"]
  ukem["User KEM certificate: ML-KEM-768, keyEncipherment only, 1 year"]
  root -->|signs, once| sub
  sub -->|signs| usign
  sub -->|signs| ukem
```

- **The CA is an offline admin command** (`init-pki`, `ca …`), never part of a user's process.
  Its two private keys are sealed in `pki/` under two different passphrases. The Root key signs
  the Sub-CA certificate once and is never needed again.
- **Two keys per user, one per purpose:** an ML-DSA-65 key that signs, and an ML-KEM-768 key
  that only decrypts. Each has its own certificate.
- **Sign-up** writes a request with a CSR signed by the user's signing key, the KEM public key,
  and a *binding*: a signature over the username and the KEM key's fingerprint. It ties the KEM
  key to the signing key's owner.
- **Request fingerprint.** A valid request proves that whoever wrote it holds the signing key, not
  who they are, and `requests/` is in the shared folder: anyone could replace Alice's request with
  one for their own keys. So sign-up prints SHA-256(`ping/v1/request` ‖ username, signing key
  fingerprint, KEM key fingerprint), computed from the keys in memory. Alice gives it to the admin
  in person, `ca approve` shows the fingerprint of the request on disk, and the admin confirms they
  match. Approval reads the file again and refuses if it no longer has the confirmed fingerprint.
- **`ca approve`** checks the CSR signature, that the CSR names the user, that the KEM key is
  ML-KEM-768, the binding, that the name has no certificates yet, and the confirmed request
  fingerprint, all before the Sub-CA key is opened. **The CA builds each
  certificate itself**: it ignores anything requested in the CSR and sets the subject, the SAN
  `ping:user:<name>`, KeyUsage and BasicConstraints. Both certificates are written to a temporary
  folder that is renamed into place, so an approval is all or nothing.
- **`verify_chain` runs every time a public key is used**, never cached as trusted. It checks, in
  order: the Root's fingerprint equals the user's pin; each signature (Root self-signed, Sub-CA by
  the Root, user by the Sub-CA); all three validity periods; the CA flags and the Sub-CA's path
  length of 0; that the user certificate is not a CA; the key types; that KeyUsage matches the
  purpose exactly; and that the CN and SAN name the expected user.
- **Trust pin.** At sign-up the user confirms the Root fingerprint the admin announced (out of
  band), and it is stored sealed in `users/<name>/trust.json`. A Root certificate swapped in the
  shared folder no longer matches the pin and is rejected.
- **Renewal.** `ca renew` issues fresh certificates for the user's *existing* keys, so old
  messages verify again (the sender's key fingerprint in their headers is unchanged). It first
  checks that the current certificates were issued by this CA for that user, so a key planted in
  the shared folder is never re-certified. Old messages are not checked "as of their timestamp"
  instead, because the timestamp is chosen by the sender: a stolen expired key could backdate.

### Accounts and stored keys

```text
pw_key  = Scrypt(password, salt)                        salt: 16 random bytes in account.json
K_auth  = HKDF(pw_key, "ping/auth")                     only checks the password
K_file  = HKDF(pw_key, "ping/keyfile")                  only opens the user's sealed files
account.json stores HMAC(K_auth, "ping/login-v1"), compared in constant time
```

The split means the stored verifier reveals nothing that opens key files. It also tells a wrong
password (the verifier fails) apart from a tampered file (the verifier passes, decryption fails).
A wrong password and an unknown username give the same message and cost the same Scrypt work.

Every private key and every per-user file is a sealed container:

```text
{"v": 1, "alg": "AES-256-GCM", "kdf": "user-login" or {Scrypt parameters + salt},
 "owner": "alice", "role": "user-sign", "pub_fp": "…", "nonce": "…", "ct": "…"}
```

`ct` is AES-256-GCM over the PKCS#8 private key (or the file's content), with every other field
as associated data. Changing the owner, the role or the KDF parameters, or swapping two files,
breaks the tag. After opening, the loader also checks the role, the owner, and that the key's
public half matches `pub_fp`. Standard PEM encryption was not used because it relies on AES-CBC,
which is not authenticated.

| Key | Algorithm | Purpose | Stored in | Protected by |
| --- | --- | --- | --- | --- |
| Root | ML-DSA-87 | Sign the Sub-CA certificate | `pki/root.key.json` | Scrypt(Root passphrase) |
| Sub-CA | ML-DSA-65 | Sign user certificates | `pki/sub.key.json` | Scrypt(Sub-CA passphrase) |
| User signing | ML-DSA-65 | CSR, KEM binding, messages | `users/<u>/sign.key.json` | `K_file` |
| User KEM | ML-KEM-768 | Decrypt own message copies | `users/<u>/kem.key.json` | `K_file` |
| Root pin, `seq` counters | n/a | Trust anchor, message numbering | `users/<u>/trust.json`, `seq/` | `K_file` |
| `K_auth`, `K_file` | 32 bytes | Check password, open files | memory only, per login | n/a |
| Per-message key | 32 bytes | One encrypted copy | memory only | n/a |

Public keys travel only inside X.509 PEM certificates. Writes go to a temporary file that is
renamed into place, so a crash never leaves a half-written file; key files are mode 0600 on
macOS and Linux; requests and messages are created exclusively, never overwriting. Message,
request, account and key files are size-checked before they are parsed.

### Messages

A message file `mail/<a>__<b>/<msg_id>.json` (names sorted) holds a signed header, one
encrypted copy per reader in `to`, and the signature:

```text
header  = {v, msg_id, seq, sender, recipient, ts,
           sender_sign_fp, sender_kem_fp, recipient_kem_fp, pt_commit}
pt_commit = SHA256("ping/v1/pt" ‖ salt ‖ text)          salt: 32 random bytes
for each reader R in (recipient, sender):
  ss, kem_ct = ML-KEM-768.Encaps(ek_R)
  key_R   = HKDF(ss, "ping/v1/dem" ‖ kem_ct ‖ SHA256(ek_R) ‖ SHA256(header))
  to[R]   = {kem_ct, nonce, AES-256-GCM(key_R, salt ‖ text, AAD = {header, r: R})}
sig = ML-DSA-65.Sign({header, to}, context "ping/v1/envelope")         encrypt-then-sign
```

The KEM secret keys AES-GCM directly; there is no extra content-key layer, which would only pay
off with many recipients. Because each reader gets a separate ciphertext, the signed commitment
is what forces both copies to hold the same text: each reader recomputes it after decrypting.

**Reading** checks every file independently and fails closed, in this order: schema and size;
the sender's certificate chain and that its key matches the header; the signature, **before any
decryption**; that the message is between you and this peer and encrypted to your KEM key;
decapsulation and decryption; the commitment. A failure shows as
`⚠ REJECTED (<file>): <reason>`, never as text, and never hides the other messages.

| Failure | Reason shown |
| --- | --- |
| Wrong types, missing fields, not JSON, over 1 MB | `malformed` |
| Chain fails: rogue CA, expired, wrong purpose, wrong name, swapped Root | `sender certificate invalid` |
| Certificate key differs from the header's fingerprint | `sender key mismatch` |
| Any change to the header, the copies or the signature | `bad signature` |
| Copied into another conversation | `wrong conversation` |
| Encrypted to a key that is not yours | `not encrypted for you` |
| Ciphertext changed and re-signed | `decryption failed` |
| The two copies hold different texts | `copies differ` |

**Sequence numbers.** Each sender numbers its messages per conversation (0, 1, 2, …) inside the
signed header. The next number comes from a sealed counter in `users/<u>/seq/<peer>.json`,
reserved *before* the message is written, so a number is never reused, even after a failed send
or a deletion. Messages are shown by time, then number; a duplicate `msg_id` is shown once.
After reading, gaps show as `⚠ MISSING: n message(s) from <sender> before seq k` and two
different messages with one number as `⚠ CONFLICT`.

## Threat model

**Adversary:** anyone who can read and write the shared data folder: another user, or malware
running as them. They can read, change, delete, copy or add any file in it.

**Defended:** they cannot read anyone else's messages or private keys; they cannot forge a
message, substitute someone's public key, or change a message without the reader rejecting it
and saying why; and both participants always see the same text.

| | Mechanisms | Limit |
| --- | --- | --- |
| **Confidentiality** | ML-KEM-768 + AES-256-GCM per reader; private keys sealed under a Scrypt-derived key; sealed trust pin | Metadata (who talks to whom, when) is visible; no forward secrecy |
| **Integrity** | ML-DSA signature on every message, verified before decryption; AES-GCM with the header as associated data; chain verified on every use against the pin; signed plaintext commitment; sealed files with metadata as associated data | A stolen Sub-CA key and its passphrase can certify fake keys |
| **Availability** | *Detection:* signed sequence numbers expose missing, duplicated or conflicting messages. *Resilience:* each file is checked on its own and fails closed, size limits apply before parsing, writes are atomic or exclusive, and the CA is offline, so there is no service to take down | Deletion cannot be prevented without replication. Deleting the newest message shows only once the sender's next message arrives; deleting it together with the counter file, or restoring an older counter file, hides it |

**Not defended** (by scope):

- Metadata: folder names and file times show who talks to whom, and when.
- A stolen Sub-CA key plus its passphrase can certify fake keys; there is no revocation list.
- An admin who confirms a request fingerprint without checking it with the user, or a user who
  confirms the Root fingerprint without checking it with the admin.
- Offline password guessing against a stolen key file: Scrypt only slows it down.
- No forward secrecy: a stolen KEM key plus the password decrypts that user's past messages.
- No proof that a user holds their KEM private key. The binding ties the KEM key to the signing
  key's owner, so registering someone else's KEM key gains nothing readable.
- Python cannot reliably wipe secrets from memory.
- All users run under one OS account, as in the demo. File permissions are not the security
  boundary; the cryptography is.

**Possible extensions:** a hybrid X25519 + ML-KEM key exchange, a challenge-response proof of
possession for KEM keys, safety numbers between users, password change, and a revocation list.

## Testing and demos

```sh
uv run pytest                               # the whole suite, a few seconds
uv run python scripts/tamper_demo.py        # 10 attacks, each must print REJECTED
uv run python scripts/flow_check.py         # every flow through the real CLI, PASS/FAIL per check
uv run python scripts/pqc_lab.py            # PQC sizes, timings and behaviour
uv run python scripts/pki_walkthrough.py    # the PKI step by step, in demo/
```

- **Tests** (`tests/`, fast Scrypt parameters; the app uses n=2^17). Many rejection tests have a
  passing twin, so a broken fixture cannot make them pass by accident.
  - `test_keystore_auth`, `test_util`: key derivation, sealed containers (every field
    authenticated, files cannot be swapped), safe file writing.
  - `test_pki`, `test_ca`: chain verification and each way it fails (rogue Root, swapped Root,
    expired, wrong purpose, CA as user, wrong name), CA-set extensions, every approval refusal,
    renewal, and refusing to renew planted certificates.
  - `test_accounts`: sign-up and login, identical errors for wrong password and unknown user,
    tampered or swapped key files, expiry and renewal, no secrets in output.
  - `test_messaging*`, `test_seq_counter`: every rejection reason above, sequence gaps and
    conflicts, junk files, renewal keeping the history readable.
  - `test_cli`, `test_e2e`: the command line and interactive session, sign-up to chat end to end.
  - `test_pqc`: the post-quantum behaviour the design relies on (below).
- **`tamper_demo.py`** builds a fresh installation with real users and runs ten attacks:
  a changed message header, a forged sender, a message copied into another conversation, a
  rogue-CA KEM certificate, a swapped Root certificate, reading after expiry, a KEM certificate
  used for signing, a wrong password, a changed key file, and another user's key file. It prints
  `ATTACK <name> → REJECTED: <reason>` and exits 1 if any attack gets through.
- **`flow_check.py`** drives every command through `python -m ping` with real Scrypt in a
  temporary folder: input errors, approvals, chat, what reaches the disk, tampering seen through
  the CLI, renewal, and an interactive session.
- **`pqc_lab.py`** prints sizes and timings against Ed25519 and X25519, and shows three
  properties: a changed ML-KEM ciphertext decapsulates to a different secret without an error
  (implicit rejection, so AES-GCM then fails); two ML-DSA signatures of one message differ
  (randomized signing); and a signature made under one context fails under another.
- **`pki_walkthrough.py`** builds a PKI in `demo/` (`setup`), prints each certificate (`show`), and
  runs the chain checks on correct and swapped certificates (`check`). Edit the files by hand
  and run `check` again.

## Code layout

| Module | Role |
| --- | --- |
| `ping/util.py` | clock, canonical JSON, base64url, fingerprints, atomic and size-limited file I/O, trace |
| `ping/auth.py` | Scrypt + HKDF key split, login verifier |
| `ping/keystore.py` | sealed containers, user key files, trust pin, sequence counters, `Session` |
| `ping/pki.py` | certificate building and chain verification |
| `ping/ca.py` | `init-pki`, request checks, `approve`, `renew` |
| `ping/accounts.py` | sign-up and login |
| `ping/messaging.py` | send and read messages |
| `ping/cli.py` | command line, interactive session and chat menu |
| `scripts/` | the demos above |
| `tests/` | the test suite; `real_env.py` builds a real installation for tests |
