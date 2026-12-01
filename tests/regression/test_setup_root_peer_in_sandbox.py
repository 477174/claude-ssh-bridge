"""Real install finding: the hardened user unit runs in a user namespace that maps only the service uid, so a ROOT peer (the setup wizard,
`csb target install`) is seen by SO_PEERCRED as the overflow uid and was refused ("peer not allowed")."""
from __future__ import annotations

import pytest

from csb.adapters.control_socket import _root_unmapped


@pytest.mark.parametrize("uid_map,expected", [
    ("         0          0 4294967295\n", False),           # host namespace: root maps to root
    ("       997        997          1\n", True),            # unit sandbox: only the service user is mapped
    ("         0       1000          1\n", False),           # a container where root exists
    ("", False), ("garbage", False),
])
def test_root_unmapped_detection(uid_map, expected):
    assert _root_unmapped(uid_map) is expected
