from csb.adapters.host_probe import SystemHostProbe, hostkey_check_disabled


def test_parse():
    assert hostkey_check_disabled("stricthostkeychecking ask\nuserknownhostsfile ~/.ssh/known_hosts ~/.ssh/known_hosts2\n") is None
    assert "StrictHostKeyChecking no" in hostkey_check_disabled("stricthostkeychecking no\n")
    assert "/dev/null" in hostkey_check_disabled("stricthostkeychecking ask\nuserknownhostsfile /dev/null\n")


def test_warnings_per_alias(tmp_path):
    out = {"a": "userknownhostsfile /dev/null\n", "b": "stricthostkeychecking yes\n"}
    p = SystemHostProbe(owner_home=tmp_path, run=lambda argv, _i: (0, out[argv[-1]], ""))
    assert p.hostkey_warnings(["a", "b"]) == ["a: UserKnownHostsFile /dev/null"]


async def test_doctor_probe_skips_when_owner_config_unreadable(monkeypatch):
    from csb.composition import _hostkey_probe
    from tests.fakes.samples import sample_config

    def boom(self, aliases): raise PermissionError("x")
    monkeypatch.setattr(SystemHostProbe, "hostkey_warnings", boom)
    assert (await _hostkey_probe(sample_config()))[0][1] == "ok"
