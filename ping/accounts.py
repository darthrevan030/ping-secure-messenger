"""Sign-up and login.

    signup: claim the name -> derive keys from the password -> generate the user's
            ML-DSA-65 and ML-KEM-768 keys -> seal them -> pin the Root -> write the
            certification request (last). The user is then "pending" until the CA approves.
    login:  check the password -> open the sealed files -> check the certificates
            against the pinned Root -> return a keystore.Session for messaging.
"""
import json
import shutil
from collections.abc import Callable
from pathlib import Path

from cryptography.exceptions import InvalidTag

from ping import auth, ca, keystore, pki, util

MAX_ACCOUNT_FILE = 4096 #  Max. file size 4KB when reading account.json (So that a huge file does not force the program to crash) 
# Used for unknown users so that a failed login always costs one Scrypt derivation:
# timing must not reveal whether the username exists.
_DUMMY_SALT = b"ping/no-such-user"


class LoginError(Exception): # Wrong username or password: same message for both, so it never reveals whether the user exists
    """Wrong username or password (deliberately the same message for both)."""


class PendingApproval(Exception): # Account exists, but CA has not issued certificates yet
    """The account exists, but the CA has not issued its certificates yet."""


class TamperedError(Exception): # An encrypted file (keys or Root pin) fails AES-GCM authentication: it was changed or swapped
    """A sealed file (keys or trust pin) failed authentication: it was changed or swapped."""


class CertificateProblem(Exception): # Your own certificates do not verify (expired, another Root, or not certifying your keys)
    """The user's own certificates do not verify (expired, wrong Root, not their keys...)."""


# ---------- sign-up ----------

def signup(home, username: str, password: str, confirm_root_fp: Callable[[str], bool]) -> str: # Creates an account: checks name, derives K_auth and K_file from password
    # Generates ML-DSA and ML-KEM keys and stores them encrypted, pins Root (If fingerprint has been confirmed) and swrites the request for the CA last.
    # If something fails, deletes everything it created, so the name is free again.  
    """Create the account and the certification request. Returns the request fingerprint, which
    the user gives to the admin. Raises ValueError (bad input, name taken, no PKI) or
    RuntimeError (sign-up aborted at the fingerprint prompt)."""
    home = Path(home)
    user = check_signup(home, username)
    auth.check_password_policy(password)
    try:
        root_cert = pki.load_ca_cert(home, "root")
    except FileNotFoundError:
        raise ValueError("no PKI here yet: the admin must run init-pki first") from None

    # The user checks this fingerprint against the one the admin announced (out of band).
    root_fp = pki.root_fingerprint(root_cert)
    if not confirm_root_fp(root_fp):
        raise RuntimeError("sign-up aborted: Root fingerprint not confirmed")

    # Claim the name: an exclusive mkdir fails if someone else got there first.
    udir = keystore.user_dir(home, user)
    udir.parent.mkdir(parents=True, exist_ok=True)
    try:
        udir.mkdir()
    except FileExistsError:
        raise ValueError(f"the username {user!r} is already taken") from None

    try:
        salt = auth.new_salt()
        k_auth, k_file = auth.derive(password, salt)                    # Scrypt + HKDF split
        util.trace(f"Scrypt(n={auth.SCRYPT['n']}, r={auth.SCRYPT['r']}) + HKDF -> K_auth, K_file (32 B each)")
        account = {"v": 1, "user": user, "salt": util.b64e(salt),
                   "verifier": util.b64e(auth.make_verifier(k_auth))}
        util.atomic_write(udir / "account.json", json.dumps(account).encode())

        keys = keystore.generate_user_keys()
        util.trace(f"ML-DSA-65.KeyGen (pk {len(keys.sign_pub_der)} B) + ML-KEM-768.KeyGen (ek {len(keys.kem_pub_der)} B)")
        keystore.write_user_keys(home, user, keys, k_file)               # sealed under K_file
        keystore.write_trust(home, user, root_fp, k_file)                # the pin, sealed too
        util.trace("AES-256-GCM seal sign.key.json, kem.key.json, trust.json under K_file")

        request = ca.build_request(user, keys.sign_priv, keys.kem_priv.public_key())
        util.trace("CSR signed with ML-DSA-65; KEM binding signed (context ping/v1/kem-bind)")
        # Written last and exclusively: a request exists only for a complete account.
        util.create_exclusive(ca.request_path(home, user), json.dumps(request).encode())
    except BaseException:
        shutil.rmtree(udir, ignore_errors=True)    # release the name: no half-created accounts
        raise
    # From the keys in memory, never from the request file: that one can be replaced.
    return ca.request_fingerprint(user, keys.sign_pub_der, keys.kem_pub_der)


def check_signup(home, username: str) -> str: # What can be checked before asking for the password: valid username, PKI already existing and name to be valid to use (not taken yet)
    """What sign-up can check before the password is typed: a valid name, an existing PKI and
    a free name. The CLI calls it right after asking for the username. Returns the name."""
    home = Path(home)
    user = util.valid_username(username)
    if not (pki.pki_dir(home) / "root.crt.pem").exists():
        raise ValueError("no PKI here yet: the admin must run init-pki first")
    if _name_taken(home, user):
        raise ValueError(f"the username {user!r} is already taken")
    return user


def _name_taken(home: Path, user: str) -> bool: # Check if the name is already being used (its user folder exists), or there is a pending request or certificate for this name
    return any(p.exists() for p in (keystore.user_dir(home, user), ca.request_path(home, user),
                                    pki.cert_dir(home, user)))


# ---------- login ----------

def login(home, username: str, password: str) -> keystore.Session: # Checks the password, opens encrypted files, verifies certificates against pinned Root 
    # and returns Session that will be used by the messenger app 
    home = Path(home)
    try:
        user = util.valid_username(username)
        account = _read_account(home, user)
    except (ValueError, OSError, util.TooLarge):
        account = None
    if account is None:
        auth.derive(password, _DUMMY_SALT)          # same cost as a real attempt
        raise LoginError("wrong username or password")

    # 1. Password.
    k_auth, k_file = auth.derive(password, account["salt"])
    if not auth.check_verifier(k_auth, account["verifier"]):
        raise LoginError("wrong username or password")
    util.trace("Scrypt + HKDF; HMAC verifier == stored ✔")

    # 2. Sealed files. The password is right, so a failure here means the file was changed.
    try:
        root_fp = keystore.read_trust(home, user, k_file)
        keys = keystore.load_user_keys(home, user, k_file)
    except (InvalidTag, ValueError, util.TooLarge) as e:
        raise TamperedError(f"your key files were modified or swapped ({type(e).__name__}): "
                            "refusing to log in") from None
    except FileNotFoundError:
        raise TamperedError("one of your key files is missing: refusing to log in") from None
    util.trace("AES-256-GCM open trust.json, sign.key.json, kem.key.json ✔")

    # 3. Certificates: issued yet?
    try:
        certs = {p: pki.load_cert(home, user, p) for p in pki.PURPOSES}
    except FileNotFoundError:
        fp = ca.request_fingerprint(user, keys.sign_pub_der, keys.kem_pub_der)
        raise PendingApproval("your account is waiting for the CA to approve it "
                              f"(request fingerprint for the admin: {fp})") from None

    # 4. They must verify against MY pinned Root and certify MY keys.
    at = util.now()
    for purpose, cert in certs.items():
        try:
            pki.verify_chain(home, cert, purpose, user, root_fp, at)
        except pki.ChainError as e:
            if "certificate expired" in str(e):
                raise CertificateProblem(f"certificate expired: ask the CA to renew ({e})") from None
            raise CertificateProblem(f"your {purpose} certificate is not valid: {e}") from None
    for purpose, own_der in (("sign", keys.sign_pub_der), ("kem", keys.kem_pub_der)):
        if util.spki(certs[purpose].public_key()) != own_der:
            raise CertificateProblem(f"{purpose} certificate does not match your key")
    util.trace("own sign and KEM certificates verify and match the local keys ✔")

    return keystore.Session(home=home, user=user, keys=keys, pinned_root_fp=root_fp, k_file=k_file)


def _read_account(home: Path, user: str): # Reads account.json with a maximum size and checks the format: returns salt and verifier 
    path = keystore.user_dir(home, user) / "account.json"
    if not path.exists():
        return None
    acc = json.loads(util.read_limited(path, MAX_ACCOUNT_FILE))
    if not isinstance(acc, dict) or acc.get("v") != 1 or acc.get("user") != user \
            or not all(isinstance(acc.get(k), str) for k in ("salt", "verifier")):
        raise ValueError("account.json is malformed")
    return {"salt": util.b64d(acc["salt"]), "verifier": util.b64d(acc["verifier"])}


def fingerprints(session: keystore.Session) -> dict: # Returns public key fingerprints and pinned Root for fingerprints command (no secrets: only public values) 
    """For the CLI's `fingerprints` command: public values only."""
    return {"sign": util.fingerprint(session.keys.sign_pub_der),
            "kem": util.fingerprint(session.keys.kem_pub_der),
            "root (pinned)": session.pinned_root_fp}

