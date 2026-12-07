"""Every user and admin flow, driven through the real command line.

    uv run python scripts/flow_check.py

Each command runs `python -m ping` as a fresh process with the real Scrypt parameters, in a
temporary folder that is deleted afterwards (./ping_data is never touched). Prints PASS / FAIL
per check and exits 1 if any failed. Takes about half a minute.
"""
import contextlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from ping import util  # noqa: E402

APPROVED = ("alice", "bobby")
PENDING = "carol"                           # signs up, never approved
HELLO, UNICODE, REPLY = "hello bobby", "héllo 🙂 ünïcode", "hi alice!"


class Abort(Exception):
    """A step that later sections depend on failed."""


# ---------- helpers ----------

@contextlib.contextmanager
def altered(path: Path, content: bytes | None):
    """Replace `path` with `content` (None deletes it) inside the block, then restore it."""
    original = path.read_bytes() if path.exists() else None
    if content is None:
        path.unlink()
    else:
        path.write_bytes(content)
    try:
        yield
    finally:
        if original is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(original)


def edited(path: Path, change) -> bytes:
    """The bytes of JSON file `path` after `change(data)`; the file itself is left alone."""
    data = json.loads(path.read_text())
    change(data)
    return json.dumps(data).encode()


def contents(folder: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in folder.iterdir()}


class Flows:
    """One installation under `base`, its secrets, and the recorded results."""

    def __init__(self, base: Path):
        self.base = base
        self.home = base / "home"
        self.conv = self.home / "mail" / "alice__bobby"
        self.root_pp, self.sub_pp, self.pw = (secrets.token_urlsafe(16) for _ in range(3))
        self.root_fp = ""
        self.request_fps: dict[str, str] = {}       # what each user gives the admin
        self.results: list[tuple[str, bool]] = []

    def check(self, name: str, ok: bool, detail: str = "", *, required: bool = False) -> None:
        self.results.append((name, ok))
        print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"\n     -> {detail.strip()[-600:]}"))
        if required and not ok:
            raise Abort(name)

    def step(self, name: str, args: list[str], lines=(), *, code: int = 0, says=(), never=(),
             home: Path | None = None, trace: bool = False, required: bool = False) -> str:
        """Run `python -m ping <args>`, answering its prompts with `lines`. Passes if the exit
        code is `code`, the output contains every `says` and no `never`, and nothing crashed."""
        cmd = [sys.executable, "-m", "ping", "--home", str(home or self.home),
               *(["--trace"] if trace else []), *args]
        # Piped input: the CLI reads passwords as plain lines. It talks UTF-8 on every OS.
        p = subprocess.run(cmd, input="".join(f"{line}\n" for line in lines), capture_output=True,
                           encoding="utf-8", cwd=REPO, timeout=120)
        ok = (p.returncode == code and "Traceback" not in p.stderr
              and all(s in p.stdout for s in says) and not any(s in p.stdout for s in never))
        self.check(name, ok, p.stdout + p.stderr, required=required)
        return p.stdout

    def init_pki(self, name: str, home: Path | None = None, **expect) -> str:
        r, s = self.root_pp, self.sub_pp
        return self.step(name, ["init-pki"], [r, r, s, s], home=home, **expect)

    def login(self, user: str, *menu: str, password: str | None = None):
        """step() arguments: log in as `user`, type the `menu` lines, log out."""
        return ["login"], [user, password or self.pw, *menu, "logout"]

    def reads(self, user: str, peer: str):
        return self.login(user, f"open {peer}", "/back")


# ---------- sections ----------

def section_init_pki(f: Flows) -> None:
    """init-pki"""
    f.step("ca list before init-pki is refused", ["ca", "list"], code=1, says=["init-pki"])
    r, s = f.root_pp, f.sub_pp
    for what, lines, says in (
        ("a mismatched repeat", [r, r + "x", s, s], "do not match"),
        ("a short passphrase", ["short", "short", s, s], "at least 12"),
        ("equal Root and Sub-CA passphrases", [r, r, r, r], "must differ"),
    ):
        f.step(f"init-pki refuses {what}", ["init-pki"], lines, code=1, says=[says])
    f.check("a refused init-pki leaves no pki/", not (f.home / "pki").exists())

    out = f.init_pki("init-pki creates the PKI", required=True)
    f.root_fp = out.strip().splitlines()[-1].strip()
    f.check("init-pki prints the Root fingerprint", bool(re.fullmatch(r"[0-9a-f]{64}", f.root_fp)),
            out, required=True)
    before = contents(f.home / "pki")
    f.init_pki("init-pki refuses to run twice", code=1, says=["already exists"])
    f.check("... and leaves the PKI files unchanged", contents(f.home / "pki") == before)
    f.step("ca list starts empty", ["ca", "list"], says=["no pending requests"])


def section_signup(f: Flows) -> None:
    """sign-up"""
    pw = f.pw
    for what, lines, says in (
        ("an invalid username", ["Bob"], "invalid username"),
        ("a short password", ["alice", "short", "short"], "at least 12"),
        ("mismatched passwords", ["alice", pw, pw + "x"], "do not match"),
        ("an unconfirmed Root fingerprint", ["alice", pw, pw, "n"], "aborted"),
    ):
        f.step(f"signup refuses {what}", ["signup"], lines, code=1, says=[says])
    f.check("a refused signup leaves no account behind", not (f.home / "users" / "alice").exists())
    for user in (*APPROVED, PENDING):
        out = f.step(f"signup {user}", ["signup"], [user, pw, pw, "y"],
                     says=[f.root_fp, f"ca approve {user}"], required=True)
        f.request_fps[user] = out.strip().splitlines()[-2].strip()
    f.step("signup refuses a taken name", ["signup"], ["alice", pw, pw, "y"], code=1, says=["already taken"])


def section_ca(f: Flows) -> None:
    """CA commands"""
    s = f.sub_pp
    f.step("ca list shows every pending sign-up", ["ca", "list"], says=[*APPROVED, PENDING])
    for what, args, lines, says in (
        ("approve with a wrong passphrase", ["approve", "alice"], ["y", "wrong-passphrase"], "wrong sub-CA passphrase"),
        ("approve with an unconfirmed request fingerprint", ["approve", "alice"], ["n"], "not confirmed"),
        ("approve ../x", ["approve", "../x"], [s], "invalid username"),
        ("approve without a request", ["approve", "nobody"], [s], "no pending request"),
        ("renew without certificates", ["renew", PENDING], [s], "no certificates"),
    ):
        f.step(f"ca refuses {what}", ["ca", *args], lines, code=1, says=[says])
    f.check("a refused approval keeps the request and issues nothing",
            (f.home / "requests/alice.json").exists() and not (f.home / "certs/alice").exists())
    for user in APPROVED:
        f.step(f"ca approve {user}", ["ca", "approve", user], ["y", s],
               says=[f.request_fps[user], "Approved"], required=True)
    f.step("ca list then shows only the pending user", ["ca", "list"], says=[PENDING], never=APPROVED)


def section_chat(f: Flows) -> None:
    """login and chat"""
    wrong = f.step("login refuses a wrong password", *f.login("alice", password="wrong password!"),
                   code=1, says=["wrong username or password"])
    unknown = f.step("login refuses an unknown user", *f.login("nosuchuser"),
                     code=1, says=["wrong username or password"])
    f.check("... with exactly the same output", wrong == unknown, wrong + unknown)
    f.step("login refuses a pending user", *f.login(PENDING), code=1, says=["waiting for the CA"])

    out = f.step("alice's session", *f.login(
        "alice", "help", "fingerprints", "chats", "open alice", "open", "bogus",
        f"open {PENDING}", "hi", "/back", "open nosuchuser", "hi", "/back",
        "open bobby", HELLO, UNICODE, "x" * 4097, "/refresh", "/back", "chats"), required=True)
    for name, text in (
        ("fingerprints shows the pinned Root", f.root_fp),
        ("chats is empty at first", "no conversations yet"),
        ("open refuses yourself", "no conversation with yourself"),
        ("open without a peer shows usage", "usage: open <peer>"),
        ("an unknown command is reported", "unknown command 'bogus'"),
        ("sending to a pending user is explained", f"{PENDING} has no certificate"),
        ("sending to an unknown user is explained", "nosuchuser has no certificate"),
        ("a message over 4096 bytes is refused", "must be 1-4096 bytes"),
        ("/refresh shows the sent messages", f"alice: {UNICODE}"),
        ("chats then lists bobby", "alice> bobby"),
    ):
        f.check(name, text in out, out)
    f.check("exactly two messages were sent", out.count("(sent)") == 2, out, required=True)

    f.step("bobby reads alice's messages and replies, with --trace",
           *f.login("bobby", "open alice", REPLY, "/back"), trace=True,
           says=[f"alice: {HELLO}", f"alice: {UNICODE}", "[trace]", "decapsulate", "(sent)"], required=True)
    f.step("alice sees the reply, with no warnings", *f.reads("alice", "bobby"),
           says=[f"bobby: {REPLY}"], never=["REJECTED", "MISSING"])


def section_disk(f: Flows) -> None:
    """what is on disk"""
    f.check("one envelope per message", len(list(f.conv.glob("*.json"))) == 3, required=True)
    blob = b"".join(p.read_bytes() for p in f.home.rglob("*") if p.is_file())
    f.check("no message text on disk", not any(t.encode() in blob for t in (HELLO, UNICODE, REPLY)))
    f.check("no password or passphrase on disk",
            not any(s.encode() in blob for s in (f.pw, f.root_pp, f.sub_pp)))
    if os.name == "posix":                  # Windows has no owner/group/other permission bits
        loose = [str(p.relative_to(f.home)) for p in f.home.rglob("*.key.json") if p.stat().st_mode & 0o077]
        f.check("private key files are 0600", not loose, str(loose))


def section_tampering(f: Flows) -> None:
    """tampering, seen through the CLI (each change is undone afterwards)"""
    rogue = f.base / "rogue"
    f.init_pki("setup: an unrelated installation", home=rogue, required=True)
    headers = {p: json.loads(p.read_text())["header"] for p in f.conv.glob("*.json")}
    by_alice = {h["seq"]: p for p, h in headers.items() if h["sender"] == "alice"}
    users = f.home / "users" / "alice"
    bobby_reads, alice_logs_in = f.reads("bobby", "alice"), f.login("alice")

    for name, path, content, (args, lines), code, says in (
        ("a modified message is rejected, the others still shown", by_alice[1],
         edited(by_alice[1], lambda e: e["header"].update(ts=e["header"]["ts"] + 1)),
         bobby_reads, 0, ["bad signature", f"alice: {HELLO}", f"bobby: {REPLY}"]),
        ("a deleted message is reported missing", by_alice[0], None,
         bobby_reads, 0, ["MISSING: 1 message(s) from alice before seq 1"]),
        ("a junk file is rejected, the messages still shown", f.conv / "junk.json", os.urandom(300),
         bobby_reads, 0, ["REJECTED (junk.json)", f"alice: {HELLO}"]),
        ("a modified key file stops login", users / "sign.key.json",
         edited(users / "sign.key.json", lambda k: k.update(owner="bobby")),
         alice_logs_in, 1, ["modified or swapped"]),
        ("a malformed account.json gives the generic login error", users / "account.json",
         edited(users / "account.json", lambda a: a.pop("salt")),
         alice_logs_in, 1, ["wrong username or password"]),
        ("a swapped Root certificate stops login (pin)", f.home / "pki/root.crt.pem",
         (rogue / "pki/root.crt.pem").read_bytes(), alice_logs_in, 1, ["does not match pin"]),
    ):
        with altered(path, content):
            f.step(name, args, lines, code=code, says=says)


def section_renewal(f: Flows) -> None:
    """renewal"""
    f.step("ca renew alice", ["ca", "renew", "alice"], [f.sub_pp], says=["Renewed"])
    f.step("the history is still readable after renewal", *f.reads("bobby", "alice"),
           says=[f"alice: {HELLO}"], never=["REJECTED"])

    # The attacker's own installation issues "bobby" certificates for the attacker's keys,
    # which are planted in the shared folder before the admin renews bobby.
    attacker = f.base / "attacker"
    f.init_pki("setup: the attacker's own installation", home=attacker, required=True)
    f.step("setup: the attacker signs up as bobby", ["signup"], ["bobby", f.pw, f.pw, "y"],
           home=attacker, required=True)
    f.step("setup: the attacker approves it", ["ca", "approve", "bobby"], ["y", f.sub_pp],
           home=attacker, required=True)
    with contextlib.ExitStack() as stack:
        for purpose in ("sign", "kem"):
            cert = Path("certs", "bobby", f"{purpose}.crt.pem")
            stack.enter_context(altered(f.home / cert, (attacker / cert).read_bytes()))
        f.step("renew refuses certificates this CA did not issue", ["ca", "renew", "bobby"], [f.sub_pp],
               code=1, says=["not issued by this CA"])


def section_session(f: Flows) -> None:
    """the interactive session (no command given)"""
    f.step("one session: help, ca list, /logout from a chat, an error, quit", [], [
        "help", "ca list", "login", "alice", f.pw, "open bobby", "/logout", "bogus", "quit",
    ], says=["Type help", "init-pki", PENDING, f"alice: {HELLO}", "Bye.", "invalid choice: 'bogus'"])


SECTIONS = (section_init_pki, section_signup, section_ca, section_chat,
            section_disk, section_tampering, section_renewal, section_session)


# ---------- entry point ----------

def run(base: Path) -> list[tuple[str, bool]]:
    """Run every section in order against a fresh installation under `base`."""
    f = Flows(base)
    try:
        for section in SECTIONS:
            print(f"\n== {section.__doc__} ==")
            section(f)
    except Abort as e:
        print(f"\nStopped: {e!s} failed, and the remaining checks depend on it.")
    return f.results


def main() -> int:
    print("Running every flow through `python -m ping` (real Scrypt, about half a minute)...")
    base = Path(tempfile.mkdtemp(prefix="ping-flows-"))
    try:
        results = run(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    passed = sum(ok for _, ok in results)
    print(f"\n{passed}/{len(results)} checks passed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    util.utf8_stdio()
    sys.exit(main())
