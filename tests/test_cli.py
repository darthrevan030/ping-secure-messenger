import datetime as dt
import io
import json
import re
import secrets
import shutil
import sys

import pytest
from cryptography.hazmat.primitives import serialization as ser

from ping import ca, cli, keystore, messaging, util


class Script:
    """Feeds scripted answers to getpass and input, and records everything printed."""

    def __init__(self, secrets_=(), inputs=()):
        self.secrets, self.inputs, self.lines = list(secrets_), list(inputs), []
        self.asked = []                         # every password prompt shown

    def getpass(self, prompt=""):
        self.asked.append(prompt)
        return self.secrets.pop(0)

    def input_fn(self, prompt=""):
        if not self.inputs:
            raise EOFError
        item = self.inputs.pop(0)
        if isinstance(item, BaseException):     # e.g. KeyboardInterrupt() = Ctrl+C
            raise item
        return item

    def out(self, *parts):
        self.lines.append(" ".join(str(p) for p in parts))

    @property
    def text(self):
        return "\n".join(self.lines)


def run(home, argv, secrets_=(), inputs=(), trace=False):
    s = Script(secrets_, inputs)
    code = cli.main((["--trace"] if trace else []) + ["--home", str(home)] + argv,
                    getpass=s.getpass, input_fn=s.input_fn, out=s.out)
    return code, s


@pytest.fixture
def world(tmp_home):
    """init-pki, alice and bobby signed up and approved, all through main()."""
    w = dict(home=tmp_home, root=secrets.token_urlsafe(16), sub=secrets.token_urlsafe(16),
             pw=secrets.token_urlsafe(16))
    code, s = run(tmp_home, ["init-pki"], [w["root"], w["root"], w["sub"], w["sub"]])
    assert code == 0, s.text
    for u in ("alice", "bobby"):
        code, s = run(tmp_home, ["signup"], [w["pw"], w["pw"]], [u, "y"])
        assert code == 0, s.text
        code, s = run(tmp_home, ["ca", "approve", u], [w["sub"]], ["y"])
        assert code == 0, s.text
    return w


def test_render_each_item_type():
    ts = 1795776000                                          # 2026-11-27 10:40 UTC
    msg = messaging.Message("id", 0, "alice", ts, "hola", "f.json")
    assert cli.render(msg, tz=dt.timezone.utc) == "[2026-11-27 10:40] alice: hola"
    madrid = dt.timezone(dt.timedelta(hours=1))
    assert cli.render(msg, tz=madrid) == "[2026-11-27 11:40] alice: hola"
    local = dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")   # default: this computer's zone
    assert cli.render(msg) == f"[{local}] alice: hola"
    assert cli.render(messaging.Rejected("x.json", "bad signature")) == "⚠ REJECTED (x.json): bad signature"
    assert cli.render(messaging.Warning("MISSING", "1 message missing")) == "1 message missing"


def test_full_flow_through_main(world):
    h, pw = world["home"], world["pw"]
    code, s = run(h, ["login"], [pw], ["alice", "open bobby", "hello bob, from alice", "/back", "logout"])
    assert code == 0, s.text
    assert "(sent)" in s.text
    code, s = run(h, ["login"], [pw], ["bobby", "open alice", "/back", "logout"])
    assert code == 0, s.text
    assert "alice: hello bob, from alice" in s.text
    assert "REJECTED" not in s.text


def test_signup_aborted_at_fingerprint_prompt(world):
    code, s = run(world["home"], ["signup"], [world["pw"], world["pw"]], ["carol", "n"])
    assert code == 1 and "aborted" in s.text
    assert not (world["home"] / "users" / "carol").exists()


def test_chats_lists_only_my_conversations(world):
    h, pw = world["home"], world["pw"]
    run(h, ["login"], [pw], ["alice", "open bobby", "hi", "/back", "logout"])
    (h / "mail" / "carol__dave").mkdir()                     # two other users
    (h / "mail" / "Junk Name").mkdir()                       # junk is ignored
    (h / "mail" / "alice__").mkdir()
    code, s = run(h, ["login"], [pw], ["alice", "chats", "logout"])
    assert "bobby" in s.lines
    assert not any(x in s.text for x in ("carol", "dave", "Junk"))


def test_fingerprints_command(world):
    code, s = run(world["home"], ["login"], [world["pw"]], ["alice", "fingerprints", "logout"])
    assert "root (pinned)" in s.text and "sign" in s.text and "kem" in s.text


def test_wrong_login_prints_one_generic_line_and_exits_1(world):
    for user, pw in (("alice", "wrong-password-123"), ("nobody", world["pw"])):
        code, s = run(world["home"], ["login"], [pw], [user])
        assert code == 1
        assert s.lines == ["error: wrong username or password"]


def test_ca_commands_on_missing_pki(tmp_home):
    code, s = run(tmp_home, ["ca", "list"])
    assert code == 1 and "init-pki" in s.text
    code, s = run(tmp_home, ["ca", "approve", "alice"], ["whatever-passphrase"])
    assert code == 1 and s.text.startswith("error:")


def test_init_pki_twice_exits_1(world):
    code, s = run(world["home"], ["init-pki"], [world["root"]] * 2 + [world["sub"]] * 2)
    assert code == 1 and "already exists" in s.text


def test_ca_list_and_renew(world):
    run(world["home"], ["signup"], [world["pw"], world["pw"]], ["carol", "y"])
    code, s = run(world["home"], ["ca", "list"])
    assert s.lines == ["carol"]
    code, s = run(world["home"], ["ca", "renew", "alice"], [world["sub"]])
    assert code == 0 and "Renewed" in s.text


def test_trace_flag_prints_crypto_lines_without_secrets(world, capsys):
    h, pw = world["home"], world["pw"]
    code, s = run(h, ["login"], [pw], ["alice", "open bobby", "traced message", "/back", "logout"], trace=True)
    printed = capsys.readouterr().out                        # util.trace prints to stdout
    assert code == 0
    assert "[trace]" in printed
    assert "HMAC verifier" in printed                        # login steps
    assert "verified bobby's KEM certificate" in printed     # messaging steps
    from ping import accounts
    session = accounts.login(h, "alice", pw)
    leaks = [pw, world["sub"], world["root"], session.k_file.hex()]
    for priv in (session.keys.sign_priv, session.keys.kem_priv):
        leaks.append(priv.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()).hex())
    for secret in leaks:
        assert secret not in printed and secret not in s.text


def test_unknown_command_and_missing_peer_do_not_traceback(world):
    code, s = run(world["home"], ["frobnicate"])
    assert code == 1 and s.text.startswith("error:")
    code, s = run(world["home"], ["login"], [world["pw"]],
                  ["alice", "dance", "open", "open zed", "open ../x", "open alice", "logout"])
    assert code == 0
    assert "unknown command" in s.text and "usage: open <peer>" in s.text
    assert s.text.count("error:") >= 3                       # zed (no cert), ../x, yourself
    assert "Traceback" not in s.text


def test_eof_in_menu_logs_out(world):
    code, s = run(world["home"], ["login"], [world["pw"]], ["alice"])     # no more input
    assert code == 0 and "Bye." in s.text


def test_mismatched_password_at_signup(world):
    code, s = run(world["home"], ["signup"], [world["pw"], world["pw"] + "x"], ["carol"])
    assert code == 1 and "do not match" in s.text


def test_util_trace_is_off_after_main(world):
    run(world["home"], ["ca", "list"], trace=True)
    assert util._trace_on is False


def test_read_secret_reads_a_plain_line_when_input_is_piped(monkeypatch):
    # Piped input (scripts, CI): getpass would warn and grab /dev/tty on POSIX, or read the
    # console instead of the pipe on Windows. A plain line works the same everywhere.
    monkeypatch.setattr(sys, "stdin", io.StringIO("piped secret\n"))
    monkeypatch.setattr(cli._getpass, "getpass", lambda prompt="": pytest.fail("getpass used"))
    assert cli.read_secret("Password: ") == "piped secret"


def test_read_secret_uses_getpass_at_a_terminal(monkeypatch):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr(sys, "stdin", Terminal())
    monkeypatch.setattr(cli._getpass, "getpass", lambda prompt="": "hidden")
    assert cli.read_secret("Password: ") == "hidden"


# ---------- the interactive session (no command given) ----------

def test_repl_runs_the_whole_flow_in_one_session(tmp_home):
    r, s, pw = (secrets.token_urlsafe(16) for _ in range(3))
    code, out = run(tmp_home, [], [r, r, s, s, pw, pw, pw, pw, s, s, pw, pw], [
        "init-pki",
        "signup", "alice", "y", "signup", "bobby", "y",
        "ca list", "ca approve alice", "y", "ca approve bobby", "y",
        "login", "alice", "open bobby", "hi from the repl", "/back", "logout",
        "login", "bobby", "open alice", "/back", "logout",
        "quit", "this line is never read",
    ])
    assert code == 0, out.text
    assert "Root fingerprint" in out.text and "alice\nbobby" in out.lines
    assert "alice: hi from the repl" in out.text
    assert out.text.count("Bye.") == 2                     # logout returns to the ping> prompt
    assert "this line is never read" not in out.text and "error" not in out.text


def test_repl_errors_do_not_end_the_session(tmp_home):
    code, out = run(tmp_home, [], ["any-passphrase"], [
        "bogus", 'signup "unclosed', "ca approve ../x", "--trace", "ca list",
    ])                                                     # then EOF (Ctrl+D)
    assert code == 0
    errors = [line for line in out.lines if line.startswith("error:")]
    assert len(errors) == 5, out.text                      # one line each, the session goes on
    assert "invalid choice: 'bogus'" in errors[0] and "init-pki" in errors[-1]


def test_repl_help_lists_every_command(tmp_home):
    code, out = run(tmp_home, [], [], ["help", "quit"])
    for word in (*cli.COMMANDS, "trace on|off", "quit"):
        assert word in out.text


def test_repl_trace_toggle(tmp_home, capsys):
    r, s = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
    code, out = run(tmp_home, [], [r, r, s, s], ["trace on", "init-pki", "trace off", "quit"])
    assert code == 0 and "trace is on" in out.text and "trace is off" in out.text
    assert "[trace]" in capsys.readouterr().out
    assert util._trace_on is False


def test_repl_ctrl_c_at_the_prompt_keeps_the_session(tmp_home):
    code, out = run(tmp_home, [], [], [KeyboardInterrupt(), "help", "quit"])
    assert code == 0 and "init-pki" in out.text


# ---------- logging out from inside a conversation ----------

def test_logout_from_a_conversation_returns_to_the_session_for_the_next_user(world):
    h, pw = world["home"], world["pw"]
    code, out = run(h, [], [pw, pw], [
        "login", "alice", "open bobby", "hi bobby", "/logout",
        "login", "bobby", "open alice", "/logout",          # any user, same session
        "quit",
    ])
    assert code == 0, out.text
    assert out.text.count("Bye.") == 2
    assert "alice: hi bobby" in out.text                   # bobby read it after alice logged out


def test_logout_from_a_conversation_ends_a_one_command_login(world):
    code, out = run(world["home"], ["login"], [world["pw"]],
                    ["alice", "open bobby", "/logout", "fingerprints"])
    assert code == 0 and "Bye." in out.text
    assert "root (pinned)" not in out.text                 # nothing after /logout was run
    assert "(sent)" not in out.text                        # /logout is a command, not a message


def test_mistyped_slash_command_is_never_sent(world):
    h, pw = world["home"], world["pw"]
    code, out = run(h, ["login"], [pw], ["alice", "open bobby", "/logut", "/back", "logout"])
    assert "unknown command '/logut'" in out.text and "(sent)" not in out.text
    code, out = run(h, ["login"], [pw], ["bobby", "open alice", "/back", "logout"])
    assert "/logut" not in out.text and "no messages yet" in out.text


# ---------- checks that happen before any password is typed ----------

def test_ca_approve_checks_before_asking_the_passphrase(world, tmp_path):
    for home, user, text in ((world["home"], "nobody", "no pending request"),
                             (world["home"], "alice", "no pending request"),   # already approved
                             (tmp_path / "empty", "alice", "no PKI here yet")):
        code, s = run(home, ["ca", "approve", user])                  # no passphrase scripted
        assert code == 1 and text in s.text, s.text
        assert s.asked == []


def test_ca_approve_shows_the_fingerprint_the_user_got_at_signup(world):
    h = world["home"]
    _, s = run(h, ["signup"], [world["pw"], world["pw"]], ["carol", "y"])
    request_fp = s.lines[-2].strip()
    assert re.fullmatch(r"[0-9a-f]{64}", request_fp)
    for answer in ("n", ""):                                  # the default is no
        code, s = run(h, ["ca", "approve", "carol"], inputs=[answer])
        assert code == 1 and "not confirmed" in s.text
        assert f"  {request_fp}" in s.lines
        assert s.asked == [] and not (h / "certs" / "carol").exists()
    code, s = run(h, ["ca", "approve", "carol"], [world["sub"]], ["y"])
    assert code == 0 and "Approved carol" in s.text


def test_ca_approve_checks_the_whole_request_before_asking_anything(world):
    h = world["home"]
    run(h, ["signup"], [world["pw"], world["pw"]], ["carol", "y"])
    path = ca.request_path(h, "carol")
    req = json.loads(path.read_text())
    req["bind"] = util.b64e(bytes(3309))
    path.write_text(json.dumps(req))
    code, s = run(h, ["ca", "approve", "carol"])
    assert code == 1 and s.lines == ["error: KEM binding signature is invalid"]
    assert s.asked == []


def test_ca_approve_refuses_a_request_swapped_at_the_passphrase_prompt(world):
    h = world["home"]
    run(h, ["signup"], [world["pw"], world["pw"]], ["carol", "y"])
    mallory = keystore.generate_user_keys()
    fake = ca.build_request("carol", mallory.sign_priv, mallory.kem_priv.public_key())
    s = Script(inputs=["y"])

    def swap_then_answer(prompt=""):
        ca.request_path(h, "carol").write_text(json.dumps(fake))
        return world["sub"]

    code = cli.main(["--home", str(h), "ca", "approve", "carol"],
                    getpass=swap_then_answer, input_fn=s.input_fn, out=s.out)
    assert code == 1 and "does not match the confirmed fingerprint" in s.text
    assert not (h / "certs" / "carol").exists()


def test_ca_renew_checks_before_asking_the_passphrase(world, tmp_path):
    for home, user, text in ((world["home"], "nobody", "no certificates to renew"),
                             (tmp_path / "empty", "alice", "no PKI here yet")):
        code, s = run(home, ["ca", "renew", user])
        assert code == 1 and text in s.text, s.text
        assert s.asked == []


def test_signup_checks_name_and_pki_before_the_password(world, tmp_path):
    for home, user, text in ((world["home"], "alice", "already taken"),
                             (world["home"], "Bad Name", "invalid username"),
                             (tmp_path / "empty", "carol", "no PKI here yet")):
        code, s = run(home, ["signup"], inputs=[user])
        assert code == 1 and text in s.text, s.text
        assert s.asked == []


def test_open_unknown_peer_is_refused_before_typing(world):
    # "hello?" would have been typed into the conversation and lost; now it is a menu
    # command, refused as unknown, and nothing is written to disk.
    code, s = run(world["home"], ["login"], [world["pw"]], ["alice", "open nobody", "hello?", "logout"])
    assert code == 0
    assert "nobody has no certificate" in s.text
    assert "--- conversation with nobody ---" not in s.text
    assert not (world["home"] / "mail").exists() or not any((world["home"] / "mail").iterdir())


def test_open_peer_without_certificates_but_with_history_still_opens(world):
    run(world["home"], ["login"], [world["pw"]], ["alice", "open bobby", "hi bobby", "/back", "logout"])
    shutil.rmtree(world["home"] / "certs" / "bobby")                  # e.g. removed by an admin
    code, s = run(world["home"], ["login"], [world["pw"]], ["alice", "open bobby", "/back", "logout"])
    assert "--- conversation with bobby ---" in s.text


def test_ca_without_subcommand_has_a_readable_error(world):
    code, s = run(world["home"], ["ca"])
    assert code == 1
    assert "ca needs a subcommand: list, approve <user> or renew <user>" in s.text
    assert "ca_cmd" not in s.text


def test_every_password_prompt_says_typing_is_hidden(world):
    _, s = run(world["home"], ["signup"], [world["pw"], world["pw"]], ["carol", "y"])
    _, s2 = run(world["home"], ["ca", "approve", "carol"], [world["sub"]], ["y"])
    _, s3 = run(world["home"], ["login"], [world["pw"]], ["carol", "logout"])
    prompts = s.asked + s2.asked + s3.asked
    assert len(prompts) == 4
    assert all("typing is hidden" in p for p in prompts), prompts
