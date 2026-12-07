"""Offline CA admin tool: `ping init-pki`, `ping ca list`, `ping ca approve <u>`, `ping ca renew <u>`.

Sign-up writes requests/<u>.json. Approval checks it and issues the two
certificates into certs/<u>/. Only this module ever opens the CA keys.
"""
import json
import os
import shutil
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from ping import auth, keystore, pki, util

BIND_CONTEXT = b"ping/v1/kem-bind"
MAX_REQUEST = 64 * 1024
MIN_PASSPHRASE = auth.MIN_PASSWORD_LEN  # 12
_REQUEST_FIELDS = {"v", "user", "csr", "ek", "bind"}


class CAError(Exception): # CA's error when an operation is rejected
    """The CA refused an operation (bad request, wrong passphrase, ...). The message says why."""


# ---------- CA private keys: sealed with a key derived from a passphrase ----------

def _seal_ca_key(path: Path, private_key, passphrase: str, role: str) -> None: # Encrypts a CA's private key with AES-256-GCM using a key from its password with Scrypt
    kdf = keystore.kdf_params(auth.new_salt())                 # Scrypt parameters + random salt
    kek = keystore.kek_from_passphrase(passphrase, kdf)        # passphrase -> AES-256 key
    container = keystore.seal(keystore.pkcs8(private_key), kek, owner="ca", role=role,
                              pub_fp=util.fingerprint(util.spki(private_key.public_key())), kdf=kdf)
    util.create_exclusive(path, json.dumps(container, indent=2).encode())   # never overwrite, mode 0600


def open_ca_key(home, role: str, passphrase: str): # Opens a CA's key with its password. A wrong password or a tampered file gives CAError; it also checks that the key matches its certificate.
    """Open root.key.json or sub.key.json. CAError on a wrong passphrase or a tampered file."""
    label = "Root" if role == "root" else "sub-CA"
    try:
        container = json.loads(util.read_limited(pki.pki_dir(home) / f"{role}.key.json", MAX_REQUEST))
        der = keystore.open(container, keystore.kek_from_passphrase(passphrase, container["kdf"]))
    except InvalidTag:
        raise CAError(f"wrong {label} passphrase (or the key file was tampered with)") from None
    except (OSError, ValueError, KeyError, TypeError, util.TooLarge) as e:
        raise CAError(f"cannot read the {label} key file: {e}") from None
    # The tag only proves the file is intact; check it is the right key for the right certificate.
    if container["owner"] != "ca" or container["role"] != role:
        raise CAError(f"{role}.key.json is not the {label} key")
    key = serialization.load_der_private_key(der, password=None)
    cert = pki.load_ca_cert(home, role)
    if util.fingerprint(util.spki(key.public_key())) != container["pub_fp"] or \
            util.fingerprint(util.spki(cert.public_key())) != container["pub_fp"]:
        raise CAError(f"{label} key does not match its certificate")
    return key, cert


# ---------- init-pki ----------

def init_pki(home, root_pass: str, sub_pass: str, now=None) -> str: # Creates Root and Sub-CA, requires passphrases (12+ characters and must be different ones) Rejects overwriting an existing PKI
    # returns the Root fingerprint, which users pin at sign-up.
    """Create the Root CA and the Sub-CA. Returns the Root fingerprint, which
    every user confirms and pins at sign-up. The Root key signs the Sub-CA certificate
    and is then only kept sealed on disk."""
    for pw in (root_pass, sub_pass):
        if len(pw) < MIN_PASSPHRASE:
            raise ValueError(f"CA passphrases need at least {MIN_PASSPHRASE} characters")
    if root_pass == sub_pass:
        raise ValueError("Root and Sub-CA passphrases must differ")
    d = pki.pki_dir(home)
    if d.exists():
        raise FileExistsError(f"{d} already exists; refusing to overwrite the PKI")
    d.mkdir(parents=True, mode=0o700)

    root_key, root_cert = pki.create_root(now)
    sub_key, sub_cert = pki.create_sub(root_key, root_cert, now)
    _seal_ca_key(d / "root.key.json", root_key, root_pass, "root")
    _seal_ca_key(d / "sub.key.json", sub_key, sub_pass, "sub")
    pki.write_pem(d / "root.crt.pem", root_cert)
    pki.write_pem(d / "sub.crt.pem", sub_cert)
    return pki.root_fingerprint(root_cert)


# ---------- requests ----------

def build_request(user: str, sign_key, kem_public_key) -> dict: # Builds the request that sign-up writes their ML-KEM public key the signature that ties both keys
    """The request file sign-up writes: CSR (signed with the ML-DSA key) + KEM key + binding."""
    util.valid_username(user)
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(pki.x509_name(user))
           .sign(sign_key, None))
    ek_der = util.spki(kem_public_key)
    bind = sign_key.sign(pki.bind_message(user, ek_der), context=BIND_CONTEXT)
    return {"v": 1, "user": user,
            "csr": csr.public_bytes(serialization.Encoding.PEM).decode(),
            "ek": util.b64e(ek_der), "bind": util.b64e(bind)}


def request_fingerprint(user: str, sign_pub_der: bytes, kem_pub_der: bytes) -> str: # One SHA-256 over the username and both public keys: what the user and the admin compare
    """What the user reads to the admin before approval (out of band, like the Root fingerprint).
    requests/ is in the shared folder, and a request only proves that whoever wrote it holds the
    signing key, not who they are: anyone could replace alice's request with one for their own keys."""
    return util.fingerprint(b"ping/v1/request" + util.canon({
        "user": user, "sign_fp": util.fingerprint(sign_pub_der), "kem_fp": util.fingerprint(kem_pub_der)}))


def list_pending(home) -> list[str]: # Gives a list of the remaining requests names, ignoring useless files (non-valid ones).
    """Names of requests waiting for approval (name check only; approve validates the rest)."""
    d = _requests_dir(home)
    names = []
    for p in sorted(d.glob("*.json")) if d.exists() else []:
        try:
            names.append(util.valid_username(p.stem))
        except ValueError:
            continue
    return names


def _requests_dir(home) -> Path: # Gives the folder where  pending requests are saved
    return Path(home) / "requests"


def request_path(home, user: str) -> Path: # Gives the address of the new request file 
    return _requests_dir(home) / f"{util.valid_username(user)}.json"


def _read_request(home, user: str) -> dict: # Reads a request of maximum 64KB and asks for the specific format (else CAError)
    path = request_path(home, user)
    if not path.exists():
        raise CAError(f"no pending request for {user!r}")
    try:
        req = json.loads(util.read_limited(path, MAX_REQUEST))
    except util.TooLarge:
        raise CAError("request file is too large") from None
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise CAError("request file is not valid JSON") from None
    if not isinstance(req, dict) or set(req) != _REQUEST_FIELDS or req["v"] != 1 \
            or not all(isinstance(req[k], str) for k in ("user", "csr", "ek", "bind")):
        raise CAError("request file has the wrong format")
    if req["user"] != user:
        raise CAError("request file names another user")
    return req


def _check_request(req: dict, user: str): # Checks the request: Valid CSR signature, key in ML-DSA-65, user's CN, KEM key to be ML-KEM-768 and bind to be built with same key as CSR 
    """Return (sign_pub, kem_pub) if the request is acceptable, CAError otherwise."""
    # 1. The CSR is self-signed with the user's ML-DSA-65 key and names the user.
    try:
        csr = x509.load_pem_x509_csr(req["csr"].encode())
        valid = csr.is_signature_valid
    except ValueError:
        raise CAError("CSR is malformed") from None
    if not valid:
        raise CAError("CSR signature is invalid")
    sign_pub = csr.public_key()
    if not isinstance(sign_pub, mldsa.MLDSA65PublicKey):
        raise CAError("CSR key is not ML-DSA-65")
    if pki.common_name(csr.subject) != user:
        raise CAError("CSR common name does not match the requested user")
    # 2. The KEM key is an ML-KEM-768 key...
    try:
        ek_der = util.b64d(req["ek"])
        kem_pub = serialization.load_der_public_key(ek_der)
        bind = util.b64d(req["bind"])
    except ValueError:
        raise CAError("KEM key or binding is malformed") from None
    if not isinstance(kem_pub, mlkem.MLKEM768PublicKey):
        raise CAError("KEM key is not ML-KEM-768")
    # 3. ...bound to the same person: signed with the CSR key.
    try:
        sign_pub.verify(bind, pki.bind_message(user, ek_der), context=BIND_CONTEXT)
    except InvalidSignature:
        raise CAError("KEM binding signature is invalid") from None
    return sign_pub, kem_pub


# ---------- approve and renew ----------

def _require_pki(home) -> None: # if Sub-CA key does not exist -> CAError("No PKI here yet") (init-pki not executed yet)
    if not (pki.pki_dir(home) / "sub.key.json").exists():
        raise CAError("no PKI here yet: run init-pki first")


def check_approvable(home, user: str): # Check everything before asking for the password: Existing PKI, a valid pending request (CSR, KEM key and binding), and no certificates yet for that name
    """Everything approve() can check without the Sub-CA key: the PKI exists, a valid request is
    pending and the name has no certificates yet. The CLI calls it before asking for the
    passphrase. Returns (sign_pub, kem_pub, request fingerprint)."""
    _require_pki(home)
    req = _read_request(home, user)                 # validates the name before any path is built
    if pki.cert_dir(home, user).exists():
        raise CAError(f"{user!r} already has certificates")
    sign_pub, kem_pub = _check_request(req, user)
    return sign_pub, kem_pub, request_fingerprint(user, util.spki(sign_pub), util.spki(kem_pub))


def approve(home, user: str, sub_pass: str, confirmed_fp: str, now=None) -> None: # Checks request, opens Sub-CA and issues 2 certificates that are written at the same time: first in a temp-folder that
    # then gets renamed so a user never ends up with only one of the two certificates
    """Check the pending request and issue the user's sign and KEM certificates. `confirmed_fp`
    is the request fingerprint the admin confirmed with the user: only those keys are certified."""
    # The file is read again here, so compare: it may have been swapped since the admin confirmed.
    sign_pub, kem_pub, request_fp = check_approvable(home, user)
    if request_fp != confirmed_fp:
        raise CAError("the request does not match the confirmed fingerprint: refusing to approve")
    final = pki.cert_dir(home, user)

    sub_key, sub_cert = open_ca_key(home, "sub", sub_pass)
    # The CA sets every field itself; nothing requested in the CSR is copied.
    sign_cert = pki.issue_user_cert(sub_key, sub_cert, user, sign_pub, "sign", now)
    kem_cert = pki.issue_user_cert(sub_key, sub_cert, user, kem_pub, "kem", now)

    # All or nothing: write both into certs/<u>.tmp/, then rename the folder into place.
    tmp = final.with_name(f"{user}.tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    try:
        for purpose, cert in (("sign", sign_cert), ("kem", kem_cert)):
            pki.write_pem(tmp / f"{purpose}.crt.pem", cert)
        os.rename(tmp, final)                       # fails if certs/<u> appeared meanwhile
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    request_path(home, user).unlink()


def check_renewable(home, user: str) -> dict: # Checks for the PKI to exist and that the user already has certificates before asking for the password
    """What renew() can check without the Sub-CA key: the PKI exists and the user has
    certificates. The CLI calls it before asking for the passphrase. Returns them by purpose."""
    util.valid_username(user)
    _require_pki(home)
    try:
        return {p: pki.load_cert(home, user, p) for p in pki.PURPOSES}
    except FileNotFoundError:
        raise CAError(f"{user!r} has no certificates to renew") from None


def renew(home, user: str, sub_pass: str, now=None) -> None: # Issues new certificates for the same user keys with a new validity period (e.g. when they expire))
    """Issue fresh certificates for the user's existing keys (e.g. after they expired)."""
    old = check_renewable(home, user)
    sub_key, sub_cert = open_ca_key(home, "sub", sub_pass)
    # certs/ is in the shared folder: only re-certify keys this Sub-CA already certified for
    # this user. Expiry is ignored on purpose (that is what renewing is for).
    for purpose, cert in old.items():
        try:
            cert.verify_directly_issued_by(sub_cert)
            issued_here = pki.common_name(cert.subject) == user
        except Exception:  # noqa: BLE001  InvalidSignature, ValueError, TypeError: all mean "not ours"
            issued_here = False
        if not issued_here:
            raise CAError(f"{purpose} certificate was not issued by this CA for {user!r}: refusing to renew")
    for purpose in pki.PURPOSES:                    # same keys, new validity window
        cert = pki.issue_user_cert(sub_key, sub_cert, user, old[purpose].public_key(), purpose, now)
        pki.write_pem(pki.cert_dir(home, user) / f"{purpose}.crt.pem", cert)
        