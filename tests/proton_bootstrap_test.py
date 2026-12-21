"""proton-bootstrap with stand-ins for the Proton library: what it does before the
first prompt, and what it says when the login cannot go ahead."""
import importlib.machinery
import importlib.util
import sys
import types
from pathlib import Path

import pytest

BIN = Path(__file__).resolve().parent.parent / "etc/proteus/bin"


class NotReachable(Exception):
    pass


class Api:
    logged_in = False
    error = None
    account_name, user_tier = "user", 2

    def __init__(self, **kw):
        pass

    def is_user_logged_in(self):
        return self.logged_in

    async def login(self, username, password):
        if self.error:
            raise self.error
        return types.SimpleNamespace(success=True, twofa_required=False)


@pytest.fixture
def boot(monkeypatch):
    def mod(name, **attrs):
        m = types.ModuleType(name)
        m.__dict__.update(attrs)
        monkeypatch.setitem(sys.modules, name, m)
    for pkg in ("proton", "proton.session", "proton.vpn", "proton.vpn.core"):
        mod(pkg)
    mod("proton.session.exceptions", ProtonAPINotReachable=NotReachable)
    mod("proton.sso", ProtonSSO=type("ProtonSSO", (), {}))
    mod("proton.vpn.core.api", ProtonVPNAPI=Api)
    mod("proton.vpn.core.session_holder", SessionHolder=type("SessionHolder", (), {}),
        ClientTypeMetadata=lambda **kw: types.SimpleNamespace(**kw))
    monkeypatch.syspath_prepend(str(BIN))
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    loader = importlib.machinery.SourceFileLoader("proton_bootstrap", str(BIN / "proton-bootstrap"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("proton_bootstrap", loader))
    loader.exec_module(m)
    m.calls = []

    def run(cmd, **kw):
        m.calls.append(" ".join(cmd))
        return types.SimpleNamespace(returncode=0, stderr="")
    monkeypatch.setattr(m.subprocess, "run", run)
    monkeypatch.setattr(m.os, "geteuid", lambda: 0)
    monkeypatch.setattr(m.getpass, "getpass", lambda prompt: "x")
    monkeypatch.setattr(Api, "error", None)
    monkeypatch.setattr(Api, "logged_in", False)
    return m


def test_the_firewall_set_is_refilled_before_the_first_prompt(boot, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda p: boot.calls.append(p) or "user")
    assert boot.main() == 0
    assert boot.calls == ["systemctl start proteus-proton-api-whitelist.service",
                          "Proton username: "]


def test_a_valid_session_asks_nothing(boot, monkeypatch):
    monkeypatch.setattr(Api, "logged_in", True)
    assert boot.main() == 0
    assert boot.calls == []


def test_an_unreachable_api_is_one_plain_message(boot, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda p: "user")
    monkeypatch.setattr(Api, "error", NotReachable("No working transports found"))
    assert boot.main() == 3
    assert "vpn-api.proton.me" in capsys.readouterr().err


def test_no_terminal_is_one_plain_message(boot, monkeypatch, capsys):
    def eof(prompt):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert boot.main() == 2
    assert "ssh -t" in capsys.readouterr().err


def test_a_failed_refresh_is_reported_and_the_login_goes_on(boot, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda p: "user")
    monkeypatch.setattr(boot.subprocess, "run",
                        lambda *a, **k: types.SimpleNamespace(returncode=1, stderr="no such unit"))
    assert boot.main() == 0
    assert "no such unit" in capsys.readouterr().err
