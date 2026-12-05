"""Attack demo for the defense.

    uv run python scripts/tamper_demo.py

Builds a real installation (Root CA -> Sub-CA, users alice, bobby, carol and mallory,
all signed up and approved through the real flows) in a temporary folder, then runs
ten attacks. Each line says which check stopped it:

    ATTACK <name> → REJECTED: <reason>

If any attack got through, the line says ACCEPTED and the script exits with code 1.
Everything an attack changes is restored before the next one, so they are independent.
"""
import contextlib
import datetime as dt
import json
import shutil
import sys
import tempfile
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mlkem

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ping import accounts, keystore, messaging, pki, util  # noqa: E402
from tests.messaging_helpers import forge  # noqa: E402  (hand-built envelopes, on purpose)
from tests.real_env import RealEnv  # noqa: E402


# ---------- small helpers ----------

@contextlib.contextmanager
def replaced(path: Path, new_bytes: bytes): # During an attack replaces a file's content and, when it finishes, leaves
    """Put new_bytes in path for the duration of the attack, then restore the original."""
    original = path.read_bytes()
    path.write_bytes(new_bytes)
    try:
        yield
    finally:
        path.write_bytes(original)


def opened_as(session, peer, filename): # Opens the conversation as user and reports what that user sees for one file: rejected (and why) or message arrived
    """What `session` sees for one envelope file: (rejected, reason)."""
    for item in messaging.open_conversation(session, peer):
        if isinstance(item, messaging.Message) and item.file == filename:
            return False, f"delivered as a message: {item.text!r}"
        if isinstance(item, messaging.Rejected) and item.file == filename:
            return True, item.reason
    return True, "not shown at all"


def refused(fn, *errors): # Executes an operation and counts the attack as stopped if the expected error is raised
    """Run fn; an expected exception means the attack was stopped."""
    try:
        fn()
    except errors as e:
        return True, str(e)
    return False, "the operation succeeded"


def rogue_pki(): # Creates a second PKI controlled by the attacker with zero relationship with Ping's PKI
    """A second, unrelated Root -> Sub-CA that the attacker controls."""
    root_key, root = pki.create_root()
    sub_key, sub = pki.create_sub(root_key, root)
    return root, sub_key, sub


def pem(cert) -> bytes: # Converts a certificate to PEM text, to write it to a file
    return cert.public_bytes(ser.Encoding.PEM)


# ---------- the ten attacks ----------

def attacks(env, s): # Defines 10 attacks (functions) and returns them with their names
    home = env.home
    alice, bobby, carol, mallory = s["alice"], s["bobby"], s["carol"], s["mallory"]

    def cert_dir(user): # Path to a user's certificate folder
        return pki.cert_dir(home, user)

    def key_file(user): # Path to a user's signing key file
        return keystore.user_dir(home, user) / "sign.key.json"

    def flip_header_byte(): # Changes time in header of a message already sent
        mid = messaging.send(alice, "bobby", "meet at 10")
        path = messaging.conv_dir(home, "alice", "bobby") / f"{mid}.json"
        env_ = json.loads(path.read_text())
        env_["header"]["ts"] += 1                   # one changed value in the signed header
        path.write_text(json.dumps(env_))
        return opened_as(bobby, "alice", path.name)

    def forge_sender():
        # mallory is a real user with a valid certificate, but writes "alice" as the sender
        # and even copies alice's key fingerprint into the header.
        path = forge(mallory, bobby, {"bobby": "send money to mallory", "alice": "send money to mallory"},
                     header={"sender": "alice", "sender_sign_fp": util.fingerprint(alice.keys.sign_pub_der)},
                     dest=("alice", "bobby"))
        return opened_as(bobby, "alice", path.name)

    def copy_into_other_conversation(): # Copies a message from alice to bobby into the alice–carol conversation
        mid = messaging.send(alice, "bobby", "for bobby only")
        src = messaging.conv_dir(home, "alice", "bobby") / f"{mid}.json"
        dst = messaging.conv_dir(home, "alice", "carol") / src.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())
        return opened_as(carol, "alice", dst.name)

    def rogue_kem_cert_for_bobby(): # Replaces Bobby's ML-KEM certificate with one from the fake CA
        _, sub_key, sub = rogue_pki()
        fake_ek = mlkem.MLKEM768PrivateKey.generate().public_key()   # the attacker holds its private key
        fake = pki.issue_user_cert(sub_key, sub, "bobby", fake_ek, "kem")
        with replaced(cert_dir("bobby") / "kem.crt.pem", pem(fake)):
            return refused(lambda: messaging.send(alice, "bobby", "secret"), pki.ChainError)

    def rogue_root_file(): # Changes Root's certificate with the fake Root's
        root, _, _ = rogue_pki()
        with replaced(pki.pki_dir(home) / "root.crt.pem", pem(root)):
            return refused(lambda: messaging.send(alice, "bobby", "secret"), pki.ChainError)

    def read_after_expiry(): # Moves the clock forward for more than a year and reads the message
        mid = messaging.send(alice, "bobby", "old news")
        later = util.now() + dt.timedelta(days=pki.USER_DAYS + 30)
        with mock.patch.object(util, "now", lambda: later):
            return opened_as(bobby, "alice", f"{mid}.json")

    def kem_cert_as_signing_cert(): # Uses ML-KEM certificate from Alice as her signing certificate
        mid = messaging.send(alice, "bobby", "signed by alice")
        kem_pem = (cert_dir("alice") / "kem.crt.pem").read_bytes()
        with replaced(cert_dir("alice") / "sign.crt.pem", kem_pem):
            return opened_as(bobby, "alice", f"{mid}.json")

    def wrong_password(): #  login with an wrong password
        return refused(lambda: accounts.login(home, "alice", "not-alices-password"), accounts.LoginError)

    def flip_byte_in_key_file(): # Changes a byte in the encrypted key file
        path = key_file("alice")
        c = json.loads(path.read_text())
        ct = bytearray(util.b64d(c["ct"]))
        ct[len(ct) // 2] ^= 1
        c["ct"] = util.b64e(bytes(ct))
        with replaced(path, json.dumps(c).encode()):
            return refused(lambda: accounts.login(home, "alice", env.PASSWORD), accounts.TamperedError)

    def bobbys_key_file_over_alices(): # Copies Bobby's key file over Alice's (fails AES-GCM, the owner goes in AAD)
        bobs = key_file("bobby").read_bytes()
        with replaced(key_file("alice"), bobs):
            return refused(lambda: accounts.login(home, "alice", env.PASSWORD), accounts.TamperedError)

    return [
        ("flip a byte in a message header", flip_header_byte),
        ("forge the sender (mallory as alice)", forge_sender),
        ("copy a message into another conversation", copy_into_other_conversation),
        ("rogue-CA KEM certificate for bobby", rogue_kem_cert_for_bobby),
        ("swap the Root certificate file", rogue_root_file),
        ("read after the certificates expired", read_after_expiry),
        ("KEM certificate used as signing certificate", kem_cert_as_signing_cert),
        ("log in with a wrong password", wrong_password),
        ("flip a byte in a sealed key file", flip_byte_in_key_file),
        ("copy bobby's key file over alice's", bobbys_key_file_over_alices),
    ]


def run(home=None) -> list[tuple[str, bool, str]]: # Creates a real installation in a temporary folder · fresh conversations
    """Set up a fresh installation in `home` (a temporary folder if None) and run every attack."""
    tmp = None
    if home is None:
        tmp = tempfile.mkdtemp(prefix="ping-demo-")
        home = Path(tmp) / "home"
    try:
        env = RealEnv(home)
        sessions = {u: env.add_user(u) for u in ("alice", "bobby", "carol", "mallory")}
        results = []
        for name, attack in attacks(env, sessions):
            try:
                rejected, reason = attack()
            except Exception as e:  # noqa: BLE001  an attack that crashes the app is not a rejection
                rejected, reason = False, f"crashed: {type(e).__name__}: {e}"
            results.append((name, rejected, reason))
            shutil.rmtree(messaging.mail_dir(home), ignore_errors=True)   # fresh conversations each time
        return results
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def main() -> int: # Prints ATTACK ... ->REJECTED: <reason> and exits with 1 if any attack got through
    print("Setting up: Root CA, Sub-CA, users alice, bobby, carol, mallory (real Scrypt, a few seconds)...\n")
    results = run()
    for name, rejected, reason in results:
        print(f"ATTACK {name} → REJECTED: {reason}" if rejected else f"ATTACK {name} → ACCEPTED ({reason})")
    stopped = sum(r for _, r, _ in results)
    print(f"\n{stopped}/{len(results)} attacks rejected.")
    return 0 if stopped == len(results) else 1


if __name__ == "__main__":
    util.utf8_stdio()
    sys.exit(main())
