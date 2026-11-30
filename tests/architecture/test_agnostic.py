"""Agnostic guard (STUDY §17.8): forbidden tokens (sha256 list), IP literals, hostnames."""
import hashlib
from pathlib import Path

from tests.architecture import _scan as s

LIST = Path(__file__).with_name("forbidden_tokens.txt")


def h(t: str) -> str: return hashlib.sha256(t.lower().encode()).hexdigest()


def test_repo_is_agnostic():
    bad = s.agnostic_violations(s.ROOT, s.load_forbidden(LIST))
    assert bad == [], "\n".join(bad)


def test_forbidden_list_is_hashes_only():
    for ln in LIST.read_text().splitlines():
        v = ln.split("#")[0].strip()
        assert not v or (len(v) == 64 and set(v) <= set("0123456789abcdef")), "list must hold sha256 hashes only"


def _repo(tmp_path, text, name="f.txt"):
    (tmp_path / name).write_text(text)
    return tmp_path


# positive controls
def test_control_forbidden_token_caught(tmp_path):
    root = _repo(tmp_path, "see the AcmeWidget_prod deploy\n")
    assert s.agnostic_violations(root, {h("acmewidget")})        # camelCase/word split
    assert s.agnostic_violations(root, {h("acmewidgetprod")})    # n-gram
    assert not s.agnostic_violations(root, {h("other")})


def test_control_ipv4_caught_and_docs_ranges_ok(tmp_path):
    assert s.agnostic_violations(_repo(tmp_path, "host 10." + "1.2.3\n"), set())
    assert s.agnostic_violations(_repo(tmp_path, "host 8.8." + "8.8\n"), set())
    ok = "a 198.51.100.7 b 203.0.113.9 c 192.0.2.1 d 127.0.0.1 e 0.0.0.0\n"
    assert s.agnostic_violations(_repo(tmp_path, ok), set()) == []


def test_control_ipv6_caught(tmp_path):
    assert s.agnostic_violations(_repo(tmp_path, "addr 2606:4700:4700::1111\n"), set())
    assert s.agnostic_violations(_repo(tmp_path, "addr 2001:db8::1 ::1\n"), set()) == []


def test_control_hostname_caught_and_allowlist_ok(tmp_path):
    assert s.agnostic_violations(_repo(tmp_path, "curl https://internal.mycorp.com/x\n"), set())
    ok = "https://ntfy.sh a.example.com claude.ai code.claude.com developers.cloudflare.com myteam.cloudflareaccess.com api.telegram.org github.com anthropic.com localhost\n"
    assert s.agnostic_violations(_repo(tmp_path, ok), set()) == []


def test_control_env_extra_list(tmp_path, monkeypatch):
    extra = tmp_path / "extra.txt"; extra.write_text(h("zzsecret") + "\n")
    monkeypatch.setenv("CSB_FORBIDDEN_TOKENS_FILE", str(extra))
    assert h("zzsecret") in s.load_forbidden(LIST)
