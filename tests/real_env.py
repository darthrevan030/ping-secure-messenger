"""Test helper: a real PKI home with users made through the real flows
(ca.init_pki -> accounts.signup -> ca.approve -> accounts.login).

Passphrases are generated at random on each run: none is written in the code.
"""
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mldsa

from ping import accounts, ca, pki, util


class RealEnv:
    def __init__(self, home):
        self.home = Path(home)
        self.ROOT_PASS = secrets.token_urlsafe(16)
        self.SUB_PASS = secrets.token_urlsafe(16)
        self.PASSWORD = secrets.token_urlsafe(16)   # one password for every test user
        self.root_fp = ca.init_pki(self.home, self.ROOT_PASS, self.SUB_PASS)
        # An unrelated Root -> Sub-CA the attacker controls: (sub_key, sub_cert).
        self.rogue = pki.create_sub(*pki.create_root())

    def signup(self, name, password=None):
        accounts.signup(self.home, name, password or self.PASSWORD, lambda fp: fp == self.root_fp)

    def add_user(self, name, password=None, *, issuer=None):
        """Sign up, approve and log in: returns the user's keystore.Session.

        issuer=env.rogue then replaces both certificates with ones the rogue Sub-CA issued
        for the same keys (the session still pins the real Root)."""
        self.signup(name, password)
        ca.approve(self.home, name, self.SUB_PASS)
        session = accounts.login(self.home, name, password or self.PASSWORD)
        if issuer is not None:
            sub_key, sub_cert = issuer
            for purpose, pub in (("sign", session.keys.sign_priv.public_key()),
                                 ("kem", session.keys.kem_priv.public_key())):
                self.write_cert(name, purpose, pki.issue_user_cert(sub_key, sub_cert, name, pub, purpose))
        return session

    def rotate_sign_key(self, name):
        """The real Sub-CA certifies a *different* signing key for `name` (a key rotation)."""
        sub_key, sub_cert = ca._open_ca_key(self.home, "sub", self.SUB_PASS)
        pub = mldsa.MLDSA65PrivateKey.generate().public_key()
        self.write_cert(name, "sign", pki.issue_user_cert(sub_key, sub_cert, name, pub, "sign"))

    def write_cert(self, name, purpose, cert):
        util.atomic_write(self.home / "certs" / name / f"{purpose}.crt.pem",
                          cert.public_bytes(ser.Encoding.PEM), 0o644)
