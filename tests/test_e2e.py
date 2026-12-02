"""End to end through cli.main(), the way the demo runs it:
init-pki -> sign-up -> ca approve -> login -> send -> read, then expiry and `ca renew`."""
import datetime as dt
import logging
import secrets

import pytest
from cryptography.hazmat.primitives import serialization as ser

from ping import accounts, messaging, pki
from tests.test_cli import run


@pytest.fixture
def install(tmp_home):
    w = dict(home=tmp_home, root=secrets.token_urlsafe(16), sub=secrets.token_urlsafe(16),
             pw=secrets.token_urlsafe(16))
    code, s = run(tmp_home, ["init-pki"], [w["root"], w["root"], w["sub"], w["sub"]], trace=True)
    assert code == 0, s.text
    return w


def signup(w, user):
    code, s = run(w["home"], ["signup"], [w["pw"], w["pw"]], [user, "y"], trace=True)
    assert code == 0, s.text


def approve(w, user):
    code, s = run(w["home"], ["ca", "approve", user], [w["sub"]], trace=True)
    assert code == 0, s.text


def chat(w, user, peer, *lines):
    """Log in as `user`, open the conversation with `peer`, send `lines`; returns the output."""
    code, s = run(w["home"], ["login"], [w["pw"]], [user, f"open {peer}", *lines, "/back", "logout"],
                  trace=True)
    assert code == 0, s.text
    return s.text


def move_clocks(monkeypatch, days):
    """Every module's idea of "now" jumps forward together (login, reading, and the CA)."""
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)
    for mod in (accounts, messaging, pki):
        monkeypatch.setattr(mod, "_now", lambda: later)


def test_signup_approve_login_send_read_without_leaking_secrets(install, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    w, h = install, install["home"]
    for u in ("alice", "bobby"):
        signup(w, u)
    code, s = run(h, ["ca", "list"])
    assert s.text.split() == ["alice", "bobby"]

    code, s = run(h, ["login"], [w["pw"]], ["alice"])
    assert code == 1 and "waiting for the CA" in s.text        # not approved yet

    for u in ("alice", "bobby"):
        approve(w, u)
    assert "(sent)" in chat(w, "alice", "bobby", "hi bobby, it's alice")
    out = chat(w, "bobby", "alice", "hi alice")
    assert "alice: hi bobby, it's alice" in out
    out = chat(w, "alice", "bobby")
    assert "alice: hi bobby, it's alice" in out and "bobby: hi alice" in out
    assert "REJECTED" not in out and "MISSING" not in out

    printed = capsys.readouterr().out + caplog.text
    assert "[trace]" in printed
    leaks = [w["pw"], w["root"], w["sub"]]
    for u in ("alice", "bobby"):
        session = accounts.login(h, u, w["pw"])
        leaks.append(session.k_file.hex())
        for priv in (session.keys.sign_priv, session.keys.kem_priv):
            leaks.append(priv.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8,
                                            ser.NoEncryption()).hex())
    for secret in leaks:
        assert secret not in printed


def test_expired_certificates_then_renewal_restores_the_history(install, monkeypatch):
    w, h = install, install["home"]
    for u in ("alice", "bobby"):
        signup(w, u)
        approve(w, u)
    chat(w, "alice", "bobby", "written last year")

    move_clocks(monkeypatch, pki.USER_DAYS + 30)
    code, s = run(h, ["login"], [w["pw"]], ["bobby"])
    assert code == 1 and "certificate expired: ask the CA to renew" in s.text

    code, s = run(h, ["ca", "renew", "bobby"], [w["sub"]])
    assert code == 0, s.text
    out = chat(w, "bobby", "alice")                           # alice is still expired
    assert "REJECTED" in out and "sender certificate invalid" in out
    assert "written last year" not in out

    code, s = run(h, ["ca", "renew", "alice"], [w["sub"]])
    assert code == 0, s.text
    out = chat(w, "bobby", "alice")                           # same keys: the old message verifies again
    assert "alice: written last year" in out and "REJECTED" not in out
