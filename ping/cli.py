"""Command-line interface: one command per run, or an interactive session.

    uv run python -m ping [--home DIR] [--trace]            -> interactive session (ping> prompt)
    uv run python -m ping [--home DIR] [--trace] init-pki
    uv run python -m ping [--home DIR] [--trace] ca list | ca approve <u> | ca renew <u>
    uv run python -m ping [--home DIR] [--trace] signup
    uv run python -m ping [--home DIR] [--trace] login      -> menu: chats, open <peer>, fingerprints, logout

The interactive session takes the same commands, typed at the prompt. Passwords and
passphrases are only read through `getpass` (never echoed in clear, never taken from the
command line). Every handled error prints one line, never a traceback.
"""
import argparse
import contextlib
import datetime as dt
import getpass as _getpass
import shlex
import sys
from pathlib import Path

from ping import accounts, ca, messaging, pki, util

DEFAULT_HOME = "./ping_data" # Default data folder (./ping_data) when --home is not given
 
# Errors a user can cause or meet: shown as one line, exit code 1.
HANDLED = (ValueError, FileExistsError, FileNotFoundError, RuntimeError, ca.CAError, # Errors that a user can cause or find: show them in a line with 'error:...' instead of traceback
           accounts.LoginError, accounts.PendingApproval, accounts.TamperedError,
           accounts.CertificateProblem, pki.ChainError, util.TooLarge)


# ---------- password input ----------

def read_secret(prompt: str) -> str: # Asks for password without showing it in terminal (getpass)
    """getpass at a terminal (nothing echoed). When input is piped (scripts, CI) read a plain
    line instead, the same on every OS: getpass would otherwise warn and open /dev/tty on
    macOS and Linux, or wait for the keyboard instead of reading the pipe on Windows."""
    if sys.stdin.isatty():
        return _getpass.getpass(prompt)
    return input(prompt)


# ---------- rendering ----------

def render(item, tz=None) -> str: # Converts conversation elements into lines: message(local time), message rejected(REJECTED) or a warning
    """One line per item. Times are shown in the computer's local time zone (tz=None)."""
    if isinstance(item, messaging.Message):
        when = dt.datetime.fromtimestamp(item.ts, dt.timezone.utc).astimezone(tz).strftime("%Y-%m-%d %H:%M")
        return f"[{when}] {item.sender}: {item.text}"
    if isinstance(item, messaging.Rejected):
        return f"⚠ REJECTED ({item.file}): {item.reason}"
    if isinstance(item, messaging.Warning):
        return item.text
    return str(item)


def my_conversations(home, me: str) -> list[str]: # Makes a list of the people you are having a conversation with, looking after mail/<a>__<b> folder (ignores non-valid names)
    """Peers I have a conversation with: mail/<a>__<b>/ with me as a or b."""
    peers = []
    d = messaging.mail_dir(home)
    for p in sorted(d.iterdir()) if d.is_dir() else []:
        a, sep, b = p.name.partition("__")
        if not (sep and p.is_dir()):
            continue
        try:
            util.valid_username(a), util.valid_username(b)
        except ValueError:
            continue                                  # junk directory names are ignored
        if a < b and me in (a, b):
            peers.append(b if a == me else a)
    return peers


# ---------- commands ----------
# Fixed texts: the hidden-typing warning and the menu and chat help
HIDDEN = "typing is hidden"          # getpass echoes nothing, not even asterisks
MENU_HELP = "Commands: chats, open <peer>, fingerprints, logout"
CHAT_HELP = "type a message and press Enter; /refresh reloads, /back leaves, /logout logs out"

def _new_secret(getpass, label: str) -> str: # Asks twice for passwords and if they don't match raise an error
    first = getpass(f"{label} ({ca.MIN_PASSPHRASE}+ characters, {HIDDEN}): ")
    if getpass(f"  repeat it ({HIDDEN}): ") != first:
        raise ValueError("the two entries do not match")
    return first


def _cmd_init_pki(args, getpass, input_fn, out) -> int: # Asks for the Root and Sub-CA passphrases, creates PKI and prints Root fingerprint
    root_pass = _new_secret(getpass, "New Root CA passphrase")
    sub_pass = _new_secret(getpass, "New Sub-CA passphrase")
    out("Creating the Root CA (ML-DSA-87) and the Sub-CA (ML-DSA-65)...")
    fp = ca.init_pki(args.home, root_pass, sub_pass)
    out(f"Done. Root fingerprint (users must confirm it at sign-up):\n  {fp}")
    return 0


def _cmd_ca(args, getpass, input_fn, out) -> int: # Runs ca list / approve / renew, checking everything it can (and confirming the request fingerprint) before asking for the Sub-CA passphrase
    if args.ca_cmd == "list":
        if not pki.pki_dir(args.home).exists():
            raise ValueError("no PKI here yet: run init-pki first")
        pending = ca.list_pending(args.home)
        out("\n".join(pending) if pending else "(no pending requests)")
        return 0
    if args.ca_cmd == "approve":                 # fail before the passphrase is typed
        _, _, request_fp = ca.check_approvable(args.home, args.user)
        out(f"Request fingerprint for {args.user}:")
        out(f"  {request_fp}")
        if input_fn(f"Does it match the one {args.user} gave you in person? [y/N] ").strip().lower() != "y":
            raise ca.CAError("approval aborted: request fingerprint not confirmed")
    else:
        ca.check_renewable(args.home, args.user)
    sub_pass = getpass(f"Sub-CA passphrase ({HIDDEN}): ")
    if args.ca_cmd == "approve":
        ca.approve(args.home, args.user, sub_pass, request_fp)
        out(f"Approved {args.user}: sign and KEM certificates issued (valid 1 year).")
    else:
        ca.renew(args.home, args.user, sub_pass)
        out(f"Renewed {args.user}'s certificates (same keys, new validity).")
    return 0


def _cmd_signup(args, getpass, input_fn, out) -> int: #  Asks for name, checks it, asks twice for the password … only continues if you answer 'y'
    user = accounts.check_signup(args.home, input_fn("Username: ").strip())   # before the password
    password = _new_secret(getpass, "Password")

    def confirm(fp: str) -> bool:
        out("Root CA fingerprint of this installation:")
        out(f"  {fp}")
        return input_fn("Does it match the one the admin gave you? [y/N] ").strip().lower() == "y"

    request_fp = accounts.signup(args.home, user, password, confirm)
    out(f"Account {user!r} created. Your request fingerprint (give it to the admin in person):")
    out(f"  {request_fp}")
    out(f"Then ask the admin to run: ca approve {user}")
    return 0


def _cmd_login(args, getpass, input_fn, out) -> int: # Asks username and password, logs in and opens the menu
    user = input_fn("Username: ").strip()
    session = accounts.login(args.home, user, getpass(f"Password ({HIDDEN}): "))
    out(f"Logged in as {session.user}. {MENU_HELP}")
    _menu(session, input_fn, out)
    return 0


def _menu(session, input_fn, out) -> None: # Repeats the menu till logout
    """The logged-in menu, until the user logs out (here or from inside a conversation)."""
    while not _menu_command(session, input_fn, out):
        pass
    out("Bye.")


def _menu_command(session, input_fn, out) -> bool: # Reads and executes the menu command asked
    """Read and run one menu command. True means log out."""
    try:
        line = input_fn(f"{session.user}> ").strip()
    except EOFError:
        return True
    cmd, _, rest = line.partition(" ")
    peer = rest.strip()
    try:
        if cmd == "logout":
            return True
        if cmd == "open" and peer:
            _check_peer(session, peer)               # before anything can be typed and lost
            return _conversation(session, peer, input_fn, out)
        if cmd == "open":
            out("usage: open <peer>")
        elif cmd == "chats":
            peers = my_conversations(session.home, session.user)
            out("\n".join(peers) if peers else "(no conversations yet: try `open <peer>`)")
        elif cmd == "fingerprints":
            for label, fp in accounts.fingerprints(session).items():
                out(f"  {label:14} {fp}")
        elif cmd in ("", "help"):
            out(MENU_HELP)
        else:
            out(f"unknown command {cmd!r}. {MENU_HELP}")
    except HANDLED as e:
        out(f"error: {e}")
    return False


def _check_peer(session, peer: str) -> None: # Checks if the other user is valid before opening a conversation (you are not trying to message yourself, valid certificates,...)
    """Refuse to open a conversation nobody can take part in: an invalid name, yourself, or a
    user with no certificates and no earlier messages (unknown, or not approved yet). A peer
    whose certificates are gone but who has a history can still be opened to read it."""
    util.valid_username(peer)
    if peer == session.user:
        raise ValueError("no conversation with yourself")
    if not pki.cert_dir(session.home, peer).exists() and \
            not messaging.conv_dir(session.home, session.user, peer).exists():
        raise ValueError(f"{peer} has no certificate (unknown user, or not approved by the CA yet)")


def _conversation(session, peer: str, input_fn, out) -> bool: # Shows the conversation and allows to write messages
    """Show the conversation, then send each line typed. Returns True for /logout."""
    def show():
        items = messaging.open_conversation(session, peer)
        out(f"--- conversation with {peer} ---")
        for item in items:
            out(render(item))
        if not items:
            out("(no messages yet)")
        out(f"--- {CHAT_HELP} ---")

    show()
    while True:
        try:
            text = input_fn(f"{session.user} -> {peer}> ").strip()
        except EOFError:
            return False
        if text == "/logout":
            return True
        if text == "/back":
            return False
        if text == "/refresh":
            show()
        elif text.startswith("/"):               # a mistyped command must never reach the peer
            out(f"unknown command {text!r}: {CHAT_HELP}")
        elif text:
            try:
                messaging.send(session, peer, text)
                out("(sent)")
            except HANDLED as e:
                out(f"error: {e}")


# ---------- entry point ----------

class _ArgError(Exception): # Error raised for a mistyped argument instead of closing the program
    pass


class _Parser(argparse.ArgumentParser): # Mistyped arguments raise error instead of closing the program
    """Bad arguments raise instead of exiting, so main() can print one line and return 1."""
    def error(self, message):
        if "ca_cmd" in message:                  # argparse would name the internal variable
            message = "ca needs a subcommand: list, approve <user> or renew <user>"
        raise _ArgError(message)


# Each command: its handler and one line of help (shared by --help and the session's `help`).
COMMANDS = { # Each command with its function and help text
    "init-pki": (_cmd_init_pki, "create the Root CA and the Sub-CA (admin)"),
    "ca": (_cmd_ca, "ca list | ca approve <user> | ca renew <user> (admin)"),
    "signup": (_cmd_signup, "create an account"),
    "login": (_cmd_login, "log in and chat"),
}
TRACE_HELP = "print each cryptographic step"


def _parser() -> argparse.ArgumentParser: # Defines the commands and command line options 
    p = _Parser(prog="ping", description="Ping: post-quantum secure messenger. "
                "Without a command it starts an interactive session.")
    p.add_argument("--home", default=DEFAULT_HOME, help=f"data directory (default {DEFAULT_HOME})")
    p.add_argument("--trace", action="store_true", help=TRACE_HELP)
    sub = p.add_subparsers(dest="cmd")           # no command: the interactive session
    parsers = {name: sub.add_parser(name, help=help_) for name, (_, help_) in COMMANDS.items()}
    casub = parsers["ca"].add_subparsers(dest="ca_cmd", required=True)
    casub.add_parser("list", help="pending requests")
    for name in ("approve", "renew"):
        casub.add_parser(name).add_argument("user")
    return p


def main(argv=None, *, getpass=read_secret, input_fn=input, out=print) -> int: # Entry point: with no command it opens the interactive ping> session, otherwise it runs the command
    args, code = _parse(argv, out)
    if args is None:
        return code
    if args.cmd is None:
        return _session(args, getpass, input_fn, out)
    return _run(args, getpass, input_fn, out)


def _parse(argv, out, help_hint: str = "--help") -> tuple[argparse.Namespace | None, int]: # Interprets the arguments, if there is an error or --help asked shows it and returns the exit code
    """(arguments, 0), or (None, exit code) once --help or a usage error has been printed."""
    try:
        return _parser().parse_args(argv), 0
    except _ArgError as e:
        out(f"error: {e} (try {help_hint})")
        return None, 1
    except SystemExit as e:                      # --help printed the usage
        return None, int(e.code or 0)


def _run(args, getpass, input_fn, out) -> int: # Executes the command with --trace if asked and turns any known error into one error line
    """Run one command. A handled error prints one line and returns 1, never a traceback."""
    util.set_trace(args.trace)
    try:
        return COMMANDS[args.cmd][0](args, getpass, input_fn, out)
    except HANDLED as e:
        out(f"error: {e}")
        return 1
    except (KeyboardInterrupt, EOFError):
        out("\ncancelled")
        return 1
    finally:
        util.set_trace(False)


# ---------- interactive session ----------

def _session(args, getpass, input_fn, out) -> int: # Interactive session ping>: same commands + trace on/off, help, quit
    """The same commands, typed at a `ping>` prompt against one data folder. `login` opens the
    chat menu and `logout` comes back here. An error, or Ctrl+C inside a command, ends only
    that command."""
    with contextlib.suppress(ImportError):
        import readline  # noqa: F401  arrow keys and history in input() (not available on Windows)
    out(f"Ping, data folder {Path(args.home).resolve()}")
    out("Type help for the commands, quit to leave.")
    trace = args.trace
    while True:
        try:
            line = input_fn("ping> ").strip()
        except KeyboardInterrupt:                # Ctrl+C clears the line, as in Python's REPL
            out("")
            continue
        except EOFError:                         # Ctrl+D, or Ctrl+Z then Enter on Windows
            out("")
            return 0
        if line in ("quit", "exit"):
            return 0
        if line in ("help", "?"):
            _session_help(out)
        elif line in ("trace on", "trace off"):
            trace = line == "trace on"
            out(f"trace is {'on' if trace else 'off'}")
        elif line:
            _session_command(line, args.home, trace, getpass, input_fn, out)


def _session_command(line: str, home, trace: bool, getpass, input_fn, out) -> None: #  Executes a written line in the interactive session with its folder and session trace 
    try:
        words = shlex.split(line)
    except ValueError as e:                      # e.g. an unclosed quote
        out(f"error: {e}")
        return
    args, _ = _parse(words, out, help_hint="help")
    if args is None:
        return
    if args.cmd is None:                         # only options were typed
        out("error: type a command (help lists them)")
        return
    args.home, args.trace = home, trace          # the session's folder and trace setting
    _run(args, getpass, input_fn, out)


def _session_help(out) -> None: # Prints command list
    for name, (_, help_) in COMMANDS.items():
        out(f"  {name:13} {help_}")
    out(f"  {'trace on|off':13} {TRACE_HELP}")
    out(f"  {'help':13} this list")
    out(f"  {'quit':13} leave the session")
