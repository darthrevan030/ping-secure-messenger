import datetime as dt

import pytest

from ping import auth


@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch):
    monkeypatch.setitem(auth.SCRYPT, "n", 2**4)


@pytest.fixture
def tmp_home(tmp_path):
    return tmp_path / "home"


@pytest.fixture
def env(tmp_home):
    from tests.real_env import RealEnv

    return RealEnv(tmp_home)


@pytest.fixture
def past_expiry(monkeypatch):
    """Call it to move messaging's clock past every user certificate; returns that time."""
    from ping import messaging, pki

    def go():
        later = messaging._now() + dt.timedelta(days=pki.USER_DAYS + 30)
        monkeypatch.setattr(messaging, "_now", lambda: later)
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
