import json
import shlex

import pytest

from csb.domain import exec_wire as w


def req(**kw):
    base = {"v": 1, "op": "exec", "alias": "web", "argv": ["ls"], "timeout_s": 5, "max_output_bytes": 1024}
    base.update(kw)
    return base


def code(obj):
    with pytest.raises(w.WireError) as e:
        w.parse_request(obj)
    return e.value.code, e.value.message


def test_frame_roundtrip():
    f = w.encode_frame({"a": "é"})
    n = w.frame_length(f[:4], 1000)
    assert json.loads(f[4:4 + n]) == {"a": "é"} and len(f) == 4 + n


@pytest.mark.parametrize("hdr", [b"\0\0\0\0", b"\0\0\x04\x01", b"\0\0", b"\xff\xff\xff\xff"])
def test_frame_length_rejects(hdr):
    with pytest.raises(w.WireError):
        w.frame_length(hdr, 1024)


def test_frame_length_boundary():
    assert w.frame_length(b"\0\0\x04\0", 1024) == 1024


@pytest.mark.parametrize("body", [b"\xff\xfe", b"{", b"[1]", b'"x"', b"1", b"null", b"[" * 100000])
def test_decode_body_rejects(body):
    with pytest.raises(w.WireError) as e:
        w.decode_body(body)
    assert e.value.code == "executor_unavailable"


def test_parse_ok():
    r = w.parse_request(req())
    assert (r.op, r.alias, r.argv, r.timeout_s, r.max_output_bytes) == ("exec", "web", ("ls",), 5, 1024)


@pytest.mark.parametrize("v", [0, 2, "1", True, None, 1.0])
def test_bad_version(v):
    assert code(req(v=v))[0] == "executor_unavailable"


@pytest.mark.parametrize("op", ["", "EXEC", "shell", None, 1])
def test_bad_op(op):
    assert code(req(op=op))[0] == "executor_unavailable"


@pytest.mark.parametrize("alias", ["", "-x", ".x", "a b", "a;b", "a/b", "a" * 65, None, 5, "a\n", "é", "web\0"])
def test_bad_alias(alias):
    assert code(req(alias=alias))[0] == "alias_not_allowed"
    assert code(req(op="probe", alias=alias))[0] == "alias_not_allowed"


@pytest.mark.parametrize("alias", ["a", "_a", "web-1.prod_x", "a" * 64, "0"])
def test_good_alias(alias):
    assert w.parse_request(req(alias=alias)).alias == alias


@pytest.mark.parametrize("argv", [
    [], "ls", None, [""], [1], ["a\0b"], [None], ["x"] * 257, ["x" * 8193], ["x" * 8192] * 9, [["a"]], ["\ud800"],
])
def test_bad_argv(argv):
    assert code(req(argv=argv)) == ("ssh_error", "invalid_argv")


def test_argv_limits_inclusive():
    assert len(w.parse_request(req(argv=["x"] * 256)).argv) == 256
    assert len(w.parse_request(req(argv=["x" * 8192] * 8)).argv) == 8
    assert code(req(argv=["x" * 8192] * 8 + ["y"]))[0] == "ssh_error"


def test_argv_bytes_not_chars():
    assert code(req(argv=["é" * 4097]))[0] == "ssh_error"


@pytest.mark.parametrize("k,v", [("timeout_s", 0), ("timeout_s", -1), ("timeout_s", "5"), ("timeout_s", True), ("timeout_s", 1.5),
                                 ("max_output_bytes", 0), ("max_output_bytes", None)])
def test_bad_limits(k, v):
    assert code(req(**{k: v}))[0] == "ssh_error"


def test_set_on_and_status():
    assert w.parse_request({"v": 1, "op": "set_on", "on": True, "reason": "r"}).on is True
    assert w.parse_request({"v": 1, "op": "status"}).op == "status"
    for bad in ({"on": 1}, {"on": "true"}, {}, {"on": True, "reason": 5}):
        assert code({"v": 1, "op": "set_on", **bad})[0] == "executor_unavailable"


def test_clamp_only_lowers():
    assert w.clamp(10**9, 600) == 600 and w.clamp(5, 600) == 5


@pytest.mark.parametrize("peer,op,on,exp", [
    (0, "set_on", True, True), (2, "set_on", True, True), (2, "exec", False, True),
    (1, "exec", False, True), (1, "probe", False, True), (1, "status", False, True), (1, "set_on", False, True),
    (1, "set_on", True, False), (9, "status", False, False), (9, "set_on", False, False),
])
def test_permitted_matrix(peer, op, on, exp):
    assert w.permitted(op, on, peer, 1, 2) is exp


def test_permitted_unknown_users_never_match():
    assert w.permitted("exec", False, 5, None, None) is False
    assert w.permitted("exec", False, 0, None, None) is True


@pytest.mark.parametrize("kw,exp", [
    ({}, True), ({"file_uid": 1}, False), ({"dir_uid": 1}, False), ({"file_mode": 0o664}, False), ({"file_mode": 0o646}, False),
    ({"dir_mode": 0o775}, False), ({"dir_mode": 0o757}, False), ({"file_mode": 0o600, "dir_mode": 0o700}, True),
])
def test_config_perms(kw, exp):
    base = {"file_uid": 0, "file_mode": 0o644, "dir_uid": 0, "dir_mode": 0o755}
    assert w.config_perms_ok(**{**base, **kw}) is exp


def test_state_perms():
    assert w.state_perms_ok(uid=5, mode=0o600, euid=5)
    assert not w.state_perms_ok(uid=5, mode=0o640, euid=5)
    assert not w.state_perms_ok(uid=6, mode=0o600, euid=5)


EVIL = ["echo", "a; rm -rf /", "$(id)", "`id`", "it's", 'q"q', "x\ny", "a b", "*", "-n", "\\", "&& true", "> /tmp/x", "é"]


def test_remote_command_roundtrips_through_shell_parsing():
    assert shlex.split(w.remote_command(tuple(EVIL))) == EVIL


def test_ssh_argv_exact():
    a = w.ssh_argv("ssh", 7, "web", ("ls", "a b"))
    assert a == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=7", "-o",
                 "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no",
                 "-o", "ControlPath=none", "-T", "--", "web", "ls 'a b'"]


def test_alias_never_before_double_dash():
    a = w.ssh_argv("ssh", 7, "web", ("x",))
    assert a.index("--") < a.index("web")


def test_child_env_minimal():
    e = w.child_env({"PATH": "/p", "HOME": "/h", "SECRET": "s", "SSH_AUTH_SOCK": "/evil"}, None)
    assert e == {"PATH": "/p", "HOME": "/h", "LANG": "C.UTF-8"}
    assert w.child_env({"PATH": "/p"}, "/a.sock")["SSH_AUTH_SOCK"] == "/a.sock"


def out(status=0, err=b"", trunc=False):
    return w.RunOutcome(status, b"", err, trunc, 1)


def test_classify_failure():
    assert w.classify_failure("a", out(0)) is None
    assert w.classify_failure("a", out(1, b"Host key verification failed.")) is None  # remote's own exit status
    e = w.classify_failure("web", out(255, b"Host key verification failed.\n"))
    assert e.code == "host_key_mismatch" and "ssh web" in e.message
    assert w.classify_failure("a", out(255, b"@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @")).code == "host_key_mismatch"
    assert w.classify_failure("a", out(255, b"Connection refused")).code == "ssh_error"
    assert w.classify_failure("a", out(255, b"x", trunc=True)) is None


def test_clip_and_result_fields():
    assert w.clip("abcdef", 3) == "abc…" and w.clip("ab", 3) == "ab"
    f = w.result_fields(w.RunOutcome(1, b"\xffok", b"e", True, 4))
    assert f == {"exit_status": 1, "stdout": "\ufffdok", "stderr": "e", "truncated": True, "duration_ms": 4}


def test_ssh_argv_never_forces_host_key_policy():
    a = " ".join(w.ssh_argv("ssh", 7, "web", ("x",)))
    assert "HostKey" not in a and "UserKnownHosts" not in a and "BatchMode=yes" in a


def test_chain_perms():
    d = (0, 0o40755, False)
    assert w.chain_perms_ok([d, d, (0, 0o100644, False)])
    assert not w.chain_perms_ok([d, (5, 0o40755, False), (0, 0o100644, False)])  # foreign-owned dir
    assert not w.chain_perms_ok([d, (0, 0o40775, False)])  # group-writable dir
    assert w.chain_perms_ok([(0, 0o41777, False), d])  # sticky root dir (/tmp)
    assert not w.chain_perms_ok([(0, 0o41777, False), (5, 0o40755, False)])
    assert not w.chain_perms_ok([d, (5, 0o120777, True)])  # symlink owned by someone else
    assert w.chain_perms_ok([d, (0, 0o120777, True)])
