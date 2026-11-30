import pytest
from hypothesis import given
from hypothesis import strategies as st

from csb.domain.classification import classify, redact, token_match
from csb.errors import PolicyDeniedError


class P:
    read_allowlist = ("ls *", "cat *", "tail *", "uptime", "systemctl status *", "find *", "sed *", "env *", "python3 *")
    deny_patterns = ("rm -rf /*", "mkfs*", "dd if=*")
    forbid_metachars_in_read = True


class A:
    read_patterns = ("pm2 status",)


_A = A()


def c(*argv, p=P, a=_A):
    return classify("prod-db", list(argv), p, a)


def test_read_allowlisted():
    r = c("ls", "-l", "/var/log")
    assert r.command_class == "read" and r.matched_rule == "ls *" and not r.denied
    assert c("uptime").command_class == "read"
    assert c("ls").command_class == "read"
    assert c("systemctl", "status", "nginx").command_class == "read"


def test_alias_pattern():
    assert c("pm2", "status").matched_rule == "pm2 status"
    assert c("pm2", "restart").command_class == "exec"


def test_not_allowlisted_is_exec():
    r = c("rm", "file")
    assert r.command_class == "exec" and not r.denied and r.matched_rule is None
    assert c("uptime", "-x").command_class == "exec"
    assert c("systemctl", "restart", "x").command_class == "exec"


@pytest.mark.parametrize("argv", [["rm", "-rf", "/"], ["rm", "-rf", "/etc"], ["mkfs.ext4", "/dev/sda"], ["dd", "if=/dev/zero", "of=/dev/sda"]])
def test_deny(argv):
    r = c(*argv)
    assert r.denied and r.deny_rule and r.command_class == "exec"


@pytest.mark.parametrize("bad", ["a;b", "a&b", "a|b", "a`b`", "$(id)", "a>b", "a<b", "a\nb", "$HOME", "(x)"])
def test_metachar_never_read(bad):
    assert c("ls", bad).command_class == "exec"


def test_metachar_check_can_be_disabled():
    class P2(P):
        forbid_metachars_in_read = False
    assert c("ls", "a;b", p=P2).command_class == "read"


@pytest.mark.parametrize("argv", [["env", "x"], ["python3", "-c", "1"], ["/usr/bin/env", "ls"]])
def test_interpreters_never_read(argv):
    assert c(*argv).command_class == "exec"


@pytest.mark.parametrize("argv", [["find", "/", "-delete"], ["find", ".", "-exec", "rm", "{}", ";"], ["sed", "-i", "s/a/b/", "f"], ["sed", "-i.bak", "s/a/b/", "f"]])
def test_unsafe_flags_exec(argv):
    assert c(*argv).command_class == "exec"


def test_safe_find_read():
    assert c("find", "/var", "-name", "x").command_class == "read"


@pytest.mark.parametrize("argv", [[], [""], ["ls", "a\0b"], ["ls", "x" * 4097], ["ls"] + ["x" * 4000] * 5])
def test_invalid_argv(argv):
    with pytest.raises(PolicyDeniedError):
        c(*argv)


def test_token_match():
    assert token_match("ls *", ["ls"]) and token_match("ls *", ["ls", "a", "b"])
    assert not token_match("ls *", ["lsx"])
    assert token_match("uptime", ["uptime"]) and not token_match("uptime", ["uptime", "a"])
    assert not token_match("", ["x"])
    assert not token_match("a 'b", ["a", "b"])


def test_redact_and_truncate():
    pats = (r"(?i)password\s*=\s*\S+",)
    assert redact("x password=abc y", pats, 100) == "x [REDACTED] y"
    out = redact("a" * 10, (), 4)
    assert out.startswith("aaaa") and out != "a" * 10
    assert "secret1234" not in redact("password=secret1234", (r"password=\S+",), 12)


argv_st = st.lists(st.text(min_size=1, max_size=20).filter(lambda s: "\0" not in s), min_size=1, max_size=6)


@given(argv_st, st.sampled_from(";&|`$<>()\n"), st.integers(0, 5))
def test_prop_metachar_never_read(argv, ch, idx):
    argv = list(argv)
    i = idx % len(argv)
    argv[i] = argv[i] + ch
    assert c("ls", *argv).command_class == "exec"


@given(argv_st)
def test_prop_deterministic(argv):
    assert c(*argv) == c(*argv)


@given(argv_st, st.text(min_size=1, max_size=8).filter(lambda s: "\0" not in s and "'" not in s and '"' not in s and "\\" not in s and not s.isspace()))
def test_prop_extra_deny_never_exec_to_read(argv, pat):
    class P2(P):
        deny_patterns = P.deny_patterns + (pat + "*",)
    before, after = c(*argv), c(*argv, p=P2)
    if before.command_class == "exec":
        assert after.command_class == "exec"
    if after.command_class == "read":
        assert before.command_class == "read" and not after.denied
