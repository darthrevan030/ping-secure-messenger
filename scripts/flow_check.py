"""Every user and admin flow, driven through the real command line.

    uv run python scripts/flow_check.py

Each step runs `python -m ping` as a fresh process with the real Scrypt parameters, in a
temporary folder that is deleted afterwards (your ./ping_data is never touched). Covers
init-pki, sign-up, ca list / approve / renew, login, the chat menu, what ends up on disk,
tampering seen through the CLI, and renewal. Prints PASS / FAIL per check and exits 1 if
any check failed. Takes about half a minute.
"""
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


def run(base: Path) -> list[tuple[str, bool]]:
    home = base / "home"
    root_pp, sub_pp, pw = (secrets.token_urlsafe(16) for _ in range(3))
    results = []

    def ping(args, *lines, trace=False, at=home):
        cmd = [sys.executable, "-m", "ping", "--home", str(at)] + (["--trace"] if trace else []) + args
        # start_new_session: no controlling terminal, so getpass reads the scripted lines from stdin
        p = subprocess.run(cmd, input="".join(line + "\n" for line in lines), capture_output=True,
                           text=True, cwd=REPO, start_new_session=True, timeout=120)
        if "Traceback" in p.stdout + p.stderr:
            print(f"!!! TRACEBACK in {args}:\n{p.stderr[-2000:]}")
        return p.returncode, p.stdout

    def check(name, ok, detail=""):
        results.append((name, ok))
        print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"\n     -> {detail.strip()[-600:]}"))

    def new_pki(at):
        return ping(["init-pki"], root_pp, root_pp, sub_pp, sub_pp, at=at)

    # ---- init-pki ----
    c, o = ping(["ca", "list"])
    check("ca list before init-pki -> error", c == 1 and "init-pki" in o, o)
    c, o = ping(["init-pki"], root_pp, root_pp + "x", sub_pp, sub_pp)
    check("init-pki: mismatched repeat refused", c == 1 and "do not match" in o, o)
    c, o = ping(["init-pki"], "short", "short", sub_pp, sub_pp)
    check("init-pki: short passphrase refused", c == 1 and "12" in o, o)
    c, o = ping(["init-pki"], root_pp, root_pp, root_pp, root_pp)
    check("init-pki: equal Root and Sub-CA passphrases refused", c == 1 and "differ" in o, o)
    check("failed init-pki leaves no pki/", not (home / "pki").exists())
    c, o = new_pki(home)
    fp = o.strip().splitlines()[-1].strip() if o.strip() else ""
    check("init-pki succeeds and prints the Root fingerprint", c == 0 and len(fp) == 64, o)
    before = {p.name: p.read_bytes() for p in (home / "pki").iterdir()}
    c, o = new_pki(home)
    check("init-pki twice refused, files unchanged",
          c == 1 and before == {p.name: p.read_bytes() for p in (home / "pki").iterdir()}, o)
    c, o = ping(["ca", "list"])
    check("ca list empty", c == 0 and "no pending" in o, o)

    # ---- sign-up ----
    c, o = ping(["signup"], "Bob")
    check("signup: bad username refused", c == 1 and "invalid username" in o, o)
    c, o = ping(["signup"], "alice", "short", "short")
    check("signup: short password refused", c == 1 and "12" in o, o)
    c, o = ping(["signup"], "alice", pw, pw + "x")
    check("signup: mismatched passwords refused", c == 1 and "do not match" in o, o)
    c, o = ping(["signup"], "alice", pw, pw, "n")
    check("signup: fingerprint not confirmed -> aborted, nothing left",
          c == 1 and "aborted" in o and not (home / "users" / "alice").exists(), o)
    for u in ("alice", "bobby", "carol"):
        c, o = ping(["signup"], u, pw, pw, "y")
        check(f"signup {u}", c == 0 and fp in o and "ca approve" in o, o)
    c, o = ping(["signup"], "alice", pw, pw, "y")
    check("signup: taken name refused", c == 1 and "taken" in o, o)

    # ---- CA ----
    c, o = ping(["ca", "list"])
    check("ca list shows 3 pending", o.split() == ["alice", "bobby", "carol"], o)
    c, o = ping(["ca", "approve", "alice"], "wrong-sub-passphrase")
    check("approve: wrong passphrase refused, request kept",
          c == 1 and "passphrase" in o and (home / "requests/alice.json").exists()
          and not (home / "certs/alice").exists(), o)
    c, o = ping(["ca", "approve", "../x"], sub_pp)
    check("approve ../x refused", c == 1 and "invalid username" in o, o)
    c, o = ping(["ca", "approve", "nobody"], sub_pp)
    check("approve without request refused", c == 1 and "no pending request" in o, o)
    for u in ("alice", "bobby"):
        c, o = ping(["ca", "approve", u], sub_pp)
        check(f"approve {u}", c == 0 and "Approved" in o, o)
    c, o = ping(["ca", "list"])
    check("ca list now only carol", o.split() == ["carol"], o)
    c, o = ping(["ca", "renew", "carol"], sub_pp)
    check("renew without certificates refused", c == 1 and "no certificates" in o, o)

    # ---- login and the chat menu ----
    c, o1 = ping(["login"], "alice", "wrong password here")
    c2, o2 = ping(["login"], "nosuchuser", pw)
    check("wrong password and unknown user: same message",
          c == c2 == 1 and o1 == o2 and "error: wrong username or password" in o1, o1 + o2)
    c, o = ping(["login"], "carol", pw)
    check("pending user cannot log in", c == 1 and "waiting for the CA" in o, o)
    c, o = ping(["login"], "alice", pw, "help", "fingerprints", "chats", "open alice", "open", "bogus",
                "open carol", "hello carol", "/back",
                "open nosuchuser", "hi", "/back",
                "open bobby", "hello bobby", "héllo 🙂 ünïcode", "x" * 4097, "/refresh", "/back",
                "chats", "logout")
    errors = re.findall(r"error: [^\n]*", o)
    check("alice session exits 0", c == 0, o)
    check("fingerprints shows sign, kem and the pinned Root", "root (pinned)" in o and fp in o, o)
    check("chats empty at first", "no conversations yet" in o, o)
    check("open self refused", "no conversation with yourself" in o, o)
    check("'open' without peer -> usage", "usage: open <peer>" in o, o)
    check("unknown command handled", "unknown command 'bogus'" in o, o)
    check("send to pending carol / unknown user explained",
          any("carol has no certificate" in e for e in errors)
          and any("nosuchuser has no certificate" in e for e in errors), o)
    check("too-long message refused", any("4096" in e for e in errors), o)
    check("two messages sent", o.count("(sent)") == 2, o)
    check("after /refresh alice sees her messages", "alice: hello bobby" in o and "héllo 🙂 ünïcode" in o, o)
    check("chats lists bobby", "alice> bobby" in o, o)

    c, o = ping(["login"], "bobby", pw, "chats", "open alice", "hi alice!", "/back", "logout", trace=True)
    check("bobby reads alice's messages", c == 0 and "alice: hello bobby" in o and "alice: héllo 🙂 ünïcode" in o, o)
    check("--trace shows verify and decrypt", "[trace]" in o and "decapsulate" in o, o)
    c, o = ping(["login"], "alice", pw, "open bobby", "/back", "logout")
    check("alice sees bobby's reply, no warnings",
          "bobby: hi alice!" in o and "REJECTED" not in o and "MISSING" not in o, o)

    # ---- what is on disk ----
    mail = sorted((home / "mail" / "alice__bobby").glob("*.json"))
    check("3 envelopes on disk", len(mail) == 3, str(mail))
    blob = b"".join(p.read_bytes() for p in home.rglob("*") if p.is_file())
    check("no plaintext message on disk",
          all(t.encode() not in blob for t in ("hello bobby", "ünïcode", "hi alice")))
    check("no password or passphrase on disk", all(s.encode() not in blob for s in (pw, root_pp, sub_pp)))
    loose = [str(p.relative_to(home)) for p in home.rglob("*.key.json") if p.stat().st_mode & 0o077]
    check("key files are 0600", not loose, str(loose))

    # ---- tampering, seen through the CLI (each change is undone afterwards) ----
    def bobby_reads_alice():
        return ping(["login"], "bobby", pw, "open alice", "/back", "logout")[1]

    original = mail[0].read_bytes()
    env = json.loads(original)
    env["header"]["ts"] += 1
    mail[0].write_text(json.dumps(env))
    o = bobby_reads_alice()
    check("tampered envelope -> REJECTED bad signature, others still shown",
          "bad signature" in o and o.count("alice:") + o.count("bobby:") >= 2, o)
    mail[0].write_bytes(original)

    headers = {p: json.loads(p.read_text())["header"] for p in mail}
    first = next(p for p, h in headers.items() if h["sender"] == "alice" and h["seq"] == 0)
    original = first.read_bytes()
    first.unlink()
    o = bobby_reads_alice()
    check("deleted message -> MISSING warning", "MISSING: 1 message(s) from alice before seq 1" in o, o)
    first.write_bytes(original)

    junk = home / "mail" / "alice__bobby" / "junk.json"
    junk.write_bytes(os.urandom(300))
    o = bobby_reads_alice()
    check("junk file rejected, messages still shown", "REJECTED (junk.json)" in o and "alice: hello bobby" in o, o)
    junk.unlink()

    def login_with(path, change):
        original = path.read_bytes()
        data = json.loads(original)
        change(data)
        path.write_text(json.dumps(data))
        try:
            return ping(["login"], "alice", pw)
        finally:
            path.write_bytes(original)

    c, o = login_with(home / "users/alice/sign.key.json", lambda k: k.update(owner="bobby"))
    check("tampered key file -> login refused as tampered", c == 1 and "modified or swapped" in o, o)
    c, o = login_with(home / "users/alice/account.json", lambda a: a.pop("salt"))
    check("account.json missing salt -> generic login error", c == 1 and "wrong username or password" in o, o)

    new_pki(base / "rogue")
    root_file = home / "pki/root.crt.pem"
    original = root_file.read_bytes()
    root_file.write_bytes((base / "rogue/pki/root.crt.pem").read_bytes())
    c, o = ping(["login"], "alice", pw)
    check("swapped Root file -> login refused (pin)", c == 1 and "pin" in o, o)
    root_file.write_bytes(original)

    # ---- renewal ----
    c, o = ping(["ca", "renew", "alice"], sub_pp)
    check("renew alice", c == 0 and "Renewed" in o, o)
    o = bobby_reads_alice()
    check("history still readable after renewal", "alice: hello bobby" in o and "REJECTED" not in o, o)

    # An attacker's own installation issues "bobby" certificates for the attacker's keys,
    # which are then planted in the shared folder before the admin renews bobby.
    attacker = base / "attacker"
    new_pki(attacker)
    ping(["signup"], "bobby", pw, pw, "y", at=attacker)
    ping(["ca", "approve", "bobby"], sub_pp, at=attacker)
    real = {p: (home / f"certs/bobby/{p}.crt.pem").read_bytes() for p in ("sign", "kem")}
    for p in ("sign", "kem"):
        (home / f"certs/bobby/{p}.crt.pem").write_bytes((attacker / f"certs/bobby/{p}.crt.pem").read_bytes())
    c, o = ping(["ca", "renew", "bobby"], sub_pp)
    check("renew refuses certificates this CA did not issue", c == 1 and "not issued by this CA" in o, o)
    for p in ("sign", "kem"):
        (home / f"certs/bobby/{p}.crt.pem").write_bytes(real[p])

    return results


def main() -> int:
    print("Running every flow through `python -m ping` (real Scrypt, about half a minute)...\n")
    base = Path(tempfile.mkdtemp(prefix="ping-flows-"))
    try:
        results = run(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    passed = sum(ok for _, ok in results)
    print(f"\n{passed}/{len(results)} checks passed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
