"""Test-only: runs the REAL `cmd_setup.run_setup` + TtyPrompter + SetupRunner + default_steps against the fake host world.
World state is pickled after every completed step so a killed run resumes by detection. Usage: _wizard_driver.py STATE [flags]."""
from __future__ import annotations

import pickle
import sys
from pathlib import Path
from types import SimpleNamespace

from csb.adapters.event_bus import InProcessEventBus
from csb.application.setup import SetupRunner
from csb.application.setup_steps import default_steps
from csb.cli import cmd_setup, ui
from csb.cli.setup_prompter import TtyPrompter
from csb.cli.ui import render_setup as rs
from csb.events import SetupStepCompleted, SetupStepFailed
from csb.ports import SetupOptions
from tests.fakes.ports import FakeClock
from tests.fakes.setup import World, make_world_fakes


def _save(state: Path, w: World) -> None:
    tmp = state.with_suffix(".tmp")
    tmp.write_bytes(pickle.dumps(w))
    tmp.replace(state)  # atomic: the test SIGKILLs at any moment


def main(argv: list[str]) -> int:
    state, flags = Path(argv[0]), argv[1:]
    w: World = pickle.loads(state.read_bytes()) if state.exists() else World(grants="--grant" in flags)
    _, probe, prov, daemon, host = make_world_fakes(w)
    if "--grant-on-bridge" in flags:  # a client connects as soon as the bridge is switched on
        orig = host.set_bridge

        async def set_bridge(on: bool) -> None:
            await orig(on)
            w.grants = w.grants or on
        host.set_bridge = set_bridge  # type: ignore[method-assign]
    opts = SetupOptions(check_only="--check" in flags, first_grant_timeout_s=0 if "--no-wait" in flags else 30)
    u = ui.make_console(sys.stderr)
    st = SimpleNamespace(view=lambda err=False: u, config=Path("/etc/csb/config.toml"), yes=False)
    prompter = TtyPrompter(u, poll_s=0.1, opts=opts)
    bus = InProcessEventBus()

    async def save(ev: object) -> None:
        _save(state, w)

    async def show(ev: object) -> None:
        rs.event_line(u, ev)
    for t in (SetupStepCompleted, SetupStepFailed):
        bus.subscribe(t, save)
        bus.subscribe(t, show)
    runner = SetupRunner(default_steps(probe, prov, daemon, prompter, opts, host=host),
                         prompter, bus, FakeClock())
    euid = 1000 if "--non-root" in flags else 0
    rc = cmd_setup.run_setup(st, opts, euid=euid, interactive=True, prompter=prompter, runner=runner)
    if "--check" not in flags and euid == 0:
        _save(state, w)
    print(f"CALLS {[c[0] for c in w.calls]}", file=sys.stderr)
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
