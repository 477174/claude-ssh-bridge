"""Each config constant is declared once, in config/schema.py."""
from tests.architecture import _scan as s


def test_schema_constants_discovered(src):
    c = s.schema_constants(src)
    assert {"DEFAULT_PORT", "MCP_PATH", "CLAUDE_REDIRECT_URI", "GATE_PATH", "ACCESS_JWT_HEADER"} <= set(c)


def test_single_declaration(src): assert s.duplicate_constant_violations(src) == []


def test_control_duplicate_literals_caught(seeded):
    root = seeded({
        "config/schema.py": 'DEFAULT_PORT = 8765\nGATE_PATH = "/usr/local/sbin/csb-gate"\nSCHEMA_VERSION = 1\n',
        "application/x.py": 'PORT = 8765\n',
        "adapters/y.py": 'p = "/usr/local/sbin/csb-gate"\n',
    })
    v = s.duplicate_constant_violations(root)
    assert len(v) == 2


def test_control_docstring_and_import_use_ok(seeded):
    root = seeded({"config/schema.py": 'GATE_PATH = "/usr/local/sbin/csb-gate"\n',
                   "application/x.py": '"""/usr/local/sbin/csb-gate"""\nfrom csb.config.schema import GATE_PATH\n'})
    assert s.duplicate_constant_violations(root) == []
