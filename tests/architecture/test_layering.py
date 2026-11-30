"""domain/application import no adapters; only composition imports adapters."""
from tests.architecture import _scan as s


def test_domain_pure(src): assert s.domain_violations(src) == []
def test_application_layering(src): assert s.application_violations(src) == []
def test_only_composition_imports_adapters(src): assert s.adapter_import_violations(src) == []


# positive controls
def test_control_domain_importing_adapter_caught(seeded):
    assert s.domain_violations(seeded({"domain/x.py": "from csb.adapters.clock import SystemClock\n"}))
    assert s.domain_violations(seeded({"domain/y.py": "import httpx\n"}))


def test_control_domain_stdlib_and_events_ok(seeded):
    assert s.domain_violations(seeded({"domain/z.py": "import hashlib\nfrom csb.events import Event\nfrom csb.errors import CsbError\n"})) == []


def test_control_application_importing_adapter_caught(seeded):
    assert s.application_violations(seeded({"application/a.py": "from csb.adapters import clock\n"}))
    assert s.application_violations(seeded({"application/b.py": "import csb.cli.main\n"}))


def test_control_application_allowed_ok(seeded):
    assert s.application_violations(seeded({"application/c.py": "from csb.ports import Clock\nfrom csb.config.schema import Config\nfrom csb.domain.approval import grant\n"})) == []


def test_control_cli_importing_adapter_caught(seeded):
    assert s.adapter_import_violations(seeded({"cli/cmd.py": "from csb.adapters.audit_file import X\n", "composition.py": "from csb.adapters import clock\n"}))


def test_control_domain_ports_and_adapters_caught(seeded):
    assert s.domain_violations(seeded({"domain/p.py": "from csb.ports import Clock\n"}))
    assert s.domain_violations(seeded({"domain/q.py": "import csb.adapters.clock\n"}))
