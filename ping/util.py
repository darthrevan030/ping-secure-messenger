"""Shared helpers: clock, canonical JSON, base64url, key encoding, safe file I/O, trace output."""

import base64
import datetime as dt
import hashlib
import io
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser

_USERNAME = re.compile(r"^[a-z0-9_]{3,32}$")
# Windows cannot create files or folders with these names (users/con/, requests/nul.json, ...).
# They are refused on every OS, so a data folder made on one system works on the others.
_WINDOWS_DEVICES = {"con", "prn", "aux", "nul"} | {f"{d}{i}" for d in ("com", "lpt") for i in range(10)}
_trace_on = False


class TooLarge(Exception):
    """A file exceeds its size limit (checked before reading or parsing)."""


def now() -> dt.datetime:
    """The one clock every module uses (tests move it by patching util.now)."""
    return dt.datetime.now(dt.timezone.utc)


def canon(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def spki(public_key) -> bytes:
    """Public key as SubjectPublicKeyInfo DER: the bytes every fingerprint is taken over."""
    return public_key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)


def valid_username(s: str) -> str:
    if not isinstance(s, str) or not _USERNAME.fullmatch(s) or s in _WINDOWS_DEVICES:
        raise ValueError("invalid username (use 3-32 chars of a-z, 0-9, _; not a device name like con or nul)")
    return s


def atomic_write(path, data: bytes, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)          # nothing after os.replace can fail, so tmp is still there
        raise


def create_exclusive(path, data: bytes) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def read_limited(path, limit: int) -> bytes:
    if os.stat(path).st_size > limit:
        raise TooLarge(f"{Path(path).name} exceeds {limit} bytes")
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise TooLarge(f"{Path(path).name} exceeds {limit} bytes")
    return data


def utf8_stdio() -> None:
    """Make stdin, stdout and stderr UTF-8 on every OS. Without this, Windows uses its legacy
    code page (e.g. cp1252) whenever input or output is redirected, and printing ⚠, ✔ or an
    emoji in a message crashes. A no-op on macOS, Linux and a real Windows console."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        # Skip streams an IDE or test runner replaced, and None under pythonw (no console).
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")


def set_trace(on: bool) -> None:
    global _trace_on
    _trace_on = on


def trace(msg: str) -> None:
    if _trace_on:
        print(f"[trace] {msg}")
