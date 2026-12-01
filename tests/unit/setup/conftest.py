from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from csb.application.setup import SetupRunner
from csb.application.setup_steps import default_steps
from csb.ports import SetupContext, SetupOptions
from tests.fakes.ports import FakeClock, FakeEventBus, FakeSshConfigResolver
from tests.fakes.setup import FakeSetupPrompter, make_world_fakes

CFG = Path("/etc/csb/config.toml")


class Rig:
    def __init__(self, opts: SetupOptions | None = None, prompter: FakeSetupPrompter | None = None, world=None) -> None:
        self.w, self.probe, self.prov, self.daemon, self.host = make_world_fakes(world)
        self.opts = opts or SetupOptions(aliases=("web", "db"), hostname="csb.example.com", tunnel_name="t1")
        self.prompter = prompter or FakeSetupPrompter()
        self.bus, self.clock = FakeEventBus(), FakeClock()
        self.steps = default_steps(self.probe, self.prov, self.daemon, self.prompter, self.opts, host=self.host, resolver=FakeSshConfigResolver())
        self.runner = SetupRunner(self.steps, self.prompter, self.bus, self.clock)

    def ctx(self, **opts) -> SetupContext:
        o = replace(self.opts, **opts)
        return SetupContext(opts=o, config_path=CFG, answers={})

    def step(self, sid: str):
        return next(s for s in self.steps if s.id == sid)


@pytest.fixture
def rig():
    return Rig()
