"""subprocess/socket only in adapters; never shell=True / os.system / os.popen."""
from tests.architecture import _scan as s


def test_no_subprocess_outside_adapters(src): assert s.subprocess_violations(src) == []
def test_no_shell(src): assert s.shell_violations(src) == []


def test_control_subprocess_in_domain_caught(seeded):
    assert s.subprocess_violations(seeded({"application/x.py": "import subprocess\n"}))
    assert s.subprocess_violations(seeded({"cli/x.py": "import asyncio\nasyncio.create_subprocess_exec('ls')\n"}))
    assert s.subprocess_violations(seeded({"domain/s.py": "import socket\n"}))


def test_control_subprocess_in_adapters_allowed(seeded):
    root = seeded({"adapters/x.py": "import subprocess\nsubprocess.run(['ls'])\n"})
    assert s.subprocess_violations(root) == [] and s.shell_violations(root) == []


def test_control_shell_true_caught_even_in_adapters(seeded):
    assert s.shell_violations(seeded({"adapters/a.py": "import subprocess\nsubprocess.run('ls', shell=True)\n"}))
    assert s.shell_violations(seeded({"adapters/b.py": "import os\nos.system('ls')\n"}))
    assert s.shell_violations(seeded({"adapters/c.py": "import os\nos.popen('ls')\n"}))
