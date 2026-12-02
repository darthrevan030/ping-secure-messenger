import importlib.util
import re
from pathlib import Path

import pytest

from ping import messaging, pki

_spec = importlib.util.spec_from_file_location(
    "tamper_demo", Path(__file__).resolve().parent.parent / "scripts" / "tamper_demo.py")
tamper_demo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tamper_demo)


@pytest.fixture(autouse=True)
def restore_messaging_pki(monkeypatch):
    monkeypatch.setattr(messaging, "pki", messaging.pki)   # the demo installs the bridge


def test_every_attack_is_rejected(tmp_home):
    results = tamper_demo.run(tmp_home)
    names = [n for n, _, _ in results]
    assert len(results) == 10 and len(set(names)) == 10
    for name, rejected, reason in results:
        assert rejected is True, f"{name}: {reason}"
        assert reason.strip()


def test_main_output_format(capsys, monkeypatch, tmp_home):
    real_run = tamper_demo.run
    monkeypatch.setattr(tamper_demo, "run", lambda home=None: real_run(tmp_home))
    assert tamper_demo.main() == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("ATTACK")]
    assert len(lines) == 10
    for line in lines:
        assert re.match(r"^ATTACK .+ → REJECTED: .+$", line), line


def test_demo_reports_failure_when_a_check_is_removed(capsys, monkeypatch, tmp_home):
    """Proves the demo can fail: with chain verification switched off, the rogue-certificate
    attacks get through and main() says ACCEPTED and exits 1."""
    monkeypatch.setattr(pki, "verify_chain", lambda *args, **kwargs: None)
    real_run = tamper_demo.run
    monkeypatch.setattr(tamper_demo, "run", lambda home=None: real_run(tmp_home))
    assert tamper_demo.main() == 1
    out = capsys.readouterr().out
    assert "ATTACK swap the Root certificate file → ACCEPTED" in out
    assert "ATTACK rogue-CA KEM certificate for bobby → ACCEPTED" in out
