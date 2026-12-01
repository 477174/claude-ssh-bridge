"""Each config constant is declared once, in config/schema.py."""
from tests.architecture import _scan as s


def test_schema_constants_discovered(src):
    c = s.schema_constants(src)
    assert {"DEFAULT_PORT", "MCP_PATH", "CLAUDE_REDIRECT_URI", "ACCESS_JWT_HEADER"} <= set(c)


def test_single_declaration(src): assert s.duplicate_constant_violations(src) == []


def test_control_duplicate_literals_caught(seeded):
    root = seeded({
        "config/schema.py": 'DEFAULT_PORT = 8765\nEXECUTOR_SOCKET_PATH = "/run/csb/executor.sock"\nSCHEMA_VERSION = 1\n',
        "application/x.py": 'PORT = 8765\n',
        "adapters/y.py": 'p = "/run/csb/executor.sock"\n',
    })
    v = s.duplicate_constant_violations(root)
    assert len(v) == 2


def test_control_docstring_and_import_use_ok(seeded):
    root = seeded({"config/schema.py": 'EXECUTOR_SOCKET_PATH = "/run/csb/executor.sock"\n',
                   "application/x.py": '"""/run/csb/executor.sock"""\nfrom csb.config.schema import EXECUTOR_SOCKET_PATH\n'})
    assert s.duplicate_constant_violations(root) == []
