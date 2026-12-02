"""The executor holds the owner's keys: its module may depend only on stdlib, config.schema, domain wire/audit-chain/boot, errors and ssh_runner."""
from tests.architecture import _scan as s

OK = ("csb.config.schema", "csb.domain.exec_wire", "csb.domain.audit_chain", "csb.domain.boot", "csb.errors", "csb.adapters.ssh_runner")


def violations(src):
    bad = []
    for f in (src / "csb" / "adapters").glob("executor_server.py"):
        for m, ln in s.imports(f):
            if not (s._stdlib(m) or m == "csb.domain" or any(m == o or m.startswith(o + ".") for o in OK)):
                bad.append(f"{f}:{ln} executor_server imports {m}")
    return bad


def test_executor_server_imports_minimal(src): assert violations(src) == []


def test_control_extra_import_caught(seeded):
    assert violations(seeded({"adapters/executor_server.py": "import socket\nfrom csb.adapters.oauth_store_sqlite import X\n"}))
    assert violations(seeded({"adapters/executor_server.py": "import socket\nfrom csb.adapters.ssh_runner import run_ssh\n"})) == []
