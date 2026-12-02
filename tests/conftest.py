import datetime as dt

import pytest

from ping import auth, pki, util
from tests.real_env import RealEnv


@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch):
    monkeypatch.setitem(auth.SCRYPT, "n", 2**4)


@pytest.fixture
def tmp_home(tmp_path):
    return tmp_path / "home"


@pytest.fixture
def env(tmp_home):
    return RealEnv(tmp_home)


@pytest.fixture
def past_expiry(monkeypatch):
    """Call it to move the clock past every user certificate; returns that time."""

    def go():
        later = util.now() + dt.timedelta(days=pki.USER_DAYS + 30)
        monkeypatch.setattr(util, "now", lambda: later)
        return later

    return go


@pytest.fixture
def alice(env):
    return env.add_user("alice")


@pytest.fixture
def bob(env):
    return env.add_user("bobby")


@pytest.fixture
def carol(env):
    return env.add_user("carol")
