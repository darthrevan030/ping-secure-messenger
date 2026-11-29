"""Attack demo for the defense (plan B, Task 5).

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

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives import serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import mlkem  # noqa: E402

from ping import accounts, cli, messaging, pki, util  # noqa: E402
from tests.messaging_helpers import forge  # noqa: E402  (hand-built envelopes, on purpose)
from tests.real_env import RealEnv  # noqa: E402


# ---------- small helpers ----------

@contextlib.contextmanager
def replaced(path: Path, new_bytes: bytes):
    """Put new_bytes in path for the duration of the attack, then restore the original."""
    original = path.read_bytes()
    path.write_bytes(new_bytes)
    try:
        yield
    finally:
        path.write_bytes(original)


def opened_as(session, peer, filename):
    """What `session` sees for one envelope file: (rejected, reason)."""
    for item in messaging.open_conversation(session, peer):
        if isinstance(item, messaging.Message) and item.file == filename:
            return False, f"delivered as a message: {item.text!r}"
        if isinstance(item, messaging.Rejected) and item.file == filename:
            return True, item.reason
    return True, "not shown at all"


def refused(fn, *errors):
    """Run fn; an expected exception means the attack was stopped."""
    try:
        fn()
    except errors as e:
        return True, str(e)
    return False, "the operation succeeded"


def rogue_pki():
    """A second, unrelated Root -> Sub-CA that the attacker controls."""
    root_key, root = pki.create_root()
    sub_key, sub = pki.create_sub(root_key, root)
    return root, sub_key, sub


def pem(cert) -> bytes:
    return cert.public_bytes(ser.Encoding.PEM)


# ---------- the ten attacks ----------

def attacks(env, s):
    home = env.home
    alice, bobby, carol, mallory = s["alice"], s["bobby"], s["carol"], s["mallory"]
    certs = home / "certs"

    def flip_header_byte():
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

    def copy_into_other_conversation():
        mid = messaging.send(alice, "bobby", "for bobby only")
        src = messaging.conv_dir(home, "alice", "bobby") / f"{mid}.json"
        dst = messaging.conv_dir(home, "alice", "carol") / src.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())
        return opened_as(carol, "alice", dst.name)

    def rogue_kem_cert_for_bobby():
        _, sub_key, sub = rogue_pki()
        fake_ek = mlkem.MLKEM768PrivateKey.generate().public_key()   # the attacker holds its private key
        fake = pki.issue_user_cert(sub_key, sub, "bobby", fake_ek, "kem")
        with replaced(certs / "bobby" / "kem.crt.pem", pem(fake)):
            return refused(lambda: messaging.send(alice, "bobby", "secret"), pki.ChainError)

    def rogue_root_file():
        root, _, _ = rogue_pki()
        with replaced(home / "pki" / "root.crt.pem", pem(root)):
            return refused(lambda: messaging.send(alice, "bobby", "secret"), pki.ChainError)

    def read_after_expiry():
        mid = messaging.send(alice, "bobby", "old news")
        later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=pki.USER_DAYS + 30)
        real_now = messaging._now
        messaging._now = lambda: later
        try:
            return opened_as(bobby, "alice", f"{mid}.json")
        finally:
            messaging._now = real_now

    def kem_cert_as_signing_cert():
        mid = messaging.send(alice, "bobby", "signed by alice")
        kem_pem = (certs / "alice" / "kem.crt.pem").read_bytes()
        with replaced(certs / "alice" / "sign.crt.pem", kem_pem):
            return opened_as(bobby, "alice", f"{mid}.json")

    def wrong_password():
        return refused(lambda: accounts.login(home, "alice", "not-alices-password"), accounts.LoginError)

    def flip_byte_in_key_file():
        path = home / "users" / "alice" / "sign.key.json"
        c = json.loads(path.read_text())
        ct = bytearray(util.b64d(c["ct"]))
        ct[len(ct) // 2] ^= 1
        c["ct"] = util.b64e(bytes(ct))
        with replaced(path, json.dumps(c).encode()):
            return refused(lambda: accounts.login(home, "alice", env.PASSWORD), accounts.TamperedError)

    def bobbys_key_file_over_alices():
        bobs = (home / "users" / "bobby" / "sign.key.json").read_bytes()
        with replaced(home / "users" / "alice" / "sign.key.json", bobs):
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


def run(home=None) -> list[tuple[str, bool, str]]:
    """Set up a fresh installation in `home` (a temporary folder if None) and run every attack."""
    tmp = None
    if home is None:
        tmp = tempfile.mkdtemp(prefix="ping-demo-")
        home = Path(tmp) / "home"
    try:
        env = RealEnv(home)
        cli.bridge_messaging(home)        # until Person A's Task 9; harmless afterwards
        sessions = {u: env.add_user(u) for u in ("alice", "bobby", "carol", "mallory")}
        results = []
        for name, attack in attacks(env, sessions):
            try:
                rejected, reason = attack()
            except Exception as e:  # noqa: BLE001  an attack that crashes the app is not a rejection
                rejected, reason = False, f"crashed: {type(e).__name__}: {e}"
            results.append((name, rejected, reason))
            shutil.rmtree(Path(home) / "mail", ignore_errors=True)   # fresh conversations each time
        return results
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    print("Setting up: Root CA, Sub-CA, users alice, bobby, carol, mallory (real Scrypt, a few seconds)...\n")
    results = run()
    for name, rejected, reason in results:
        print(f"ATTACK {name} → REJECTED: {reason}" if rejected else f"ATTACK {name} → ACCEPTED ({reason})")
    stopped = sum(r for _, r, _ in results)
    print(f"\n{stopped}/{len(results)} attacks rejected.")
    return 0 if stopped == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
