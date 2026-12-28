from __future__ import annotations

from types import SimpleNamespace

import pytest

from csb.cli.runtime import DELEGATED_ENV, command_path, is_root_only, maybe_delegate
from csb.errors import ConfigError

PW = SimpleNamespace(pw_uid=999, pw_gid=989, pw_dir="/home/csb")  # gid != uid on purpose (D5)


def _go(argv, *, euid=0, env=None, user="csb", which=lambda n: "/usr/bin/" + n if n == "setpriv" else None):
    calls = []
    chdirs = []
    done = maybe_delegate(argv, user, euid=euid, environ=env or {}, exe=["/usr/bin/csb"], which=which,
                          lookup=lambda n: PW, execve=lambda f, a, e: calls.append((f, a, e)),
                          chdir=chdirs.append)
    return done, calls


def test_h11_root_delegates_setpriv() -> None:
    chdirs: list[str] = []
    calls: list[tuple[str, list[str], dict[str, str]]] = []
    done = maybe_delegate(["--config", "/c.toml", "sessions"], "csb", euid=0, environ={},
                          exe=["/usr/bin/csb"], which=lambda n: "/usr/bin/" + n if n == "setpriv" else None,
                          lookup=lambda n: PW, execve=lambda f, a, e: calls.append((f, a, e)),
                          chdir=chdirs.append)
    f, a, e = calls[0]
    assert done and f == "setpriv"
    assert chdirs == ["/home/csb"]
    assert a[:7] == ["setpriv", "--reuid=999", "--regid=989", "--init-groups", "--inh-caps=-all", "--bounding-set=-all", "--no-new-privs"]
    assert a[7:] == ["/usr/bin/csb", "--config", "/c.toml", "sessions"]
    assert e[DELEGATED_ENV] == "1" and e["HOME"] == "/home/csb"


def test_h11_runuser_fallback_and_none() -> None:
    _, calls = _go(["sessions"], which=lambda n: "/x/runuser" if n == "runuser" else None)
    assert calls[0][1][:5] == ["runuser", "-u", "csb", "--", "/usr/bin/csb"]
    with pytest.raises(ConfigError):
        _go(["sessions"], which=lambda n: None)


def test_h11_root_only_and_noop_cases() -> None:
    for argv in (["service", "install"], ["--config", "x", "service", "harden", "--check"], ["doctor"], ["--json", "doctor", "--prod"]):
        assert is_root_only(argv) and _go(argv) == (False, [])
    assert not is_root_only(["service", "status"])
    assert command_path(["--config", "service", "on"]) == ("on", None)
    assert _go(["sessions"], euid=1000) == (False, [])
    assert _go(["sessions"], user="root") == (False, [])


def test_h11_loop_guard() -> None:
    with pytest.raises(ConfigError):
        _go(["sessions"], env={DELEGATED_ENV: "1"})
    assert _go(["sessions"], euid=1000, env={DELEGATED_ENV: "1"}) == (False, [])


def test_h11_csbu_equivalent() -> None:
    """One entrypoint: delegation argv never depends on argv[0] (csb vs csbu)."""
    import sys
    a = _go(["sessions"])[1]
    old = sys.argv[0]
    try:
        sys.argv[0] = "/usr/local/bin/csbu"
        b = _go(["sessions"])[1]
    finally:
        sys.argv[0] = old
    assert a == b


def test_d5_delegated_process_uses_service_users_primary_gid() -> None:
    _, calls = _go(["sessions"])
    assert "--regid=989" in calls[0][1] and "--regid=999" not in calls[0][1]
