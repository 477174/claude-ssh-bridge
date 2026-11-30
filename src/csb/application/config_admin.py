"""CheckDrift (publishes ConfigDriftDetected) and ConfigApply (regenerate artefacts)."""
from __future__ import annotations

from collections.abc import Callable, Sequence

from csb.errors import ConfigDriftError
from csb.events import ConfigDriftDetected
from csb.ports import Clock, EventBus


class CheckDrift:
    def __init__(self, *, detect: Callable[[], Sequence[str]], clock: Clock, bus: EventBus) -> None:
        self._detect, self._clock, self._bus = detect, clock, bus

    async def run(self, *, raise_on_drift: bool = False) -> list[str]:
        bad = list(self._detect())
        for art in bad:
            await self._bus.publish(ConfigDriftDetected(at=self._clock.now(), artefact=art))
        if bad and raise_on_drift:
            raise ConfigDriftError("generated artefacts differ from config.toml: " + ", ".join(bad), artefacts=bad)
        return bad


class ConfigApply:
    """`csb config apply [--dry-run]`: the only writer of generated artefacts."""

    def __init__(self, *, apply: Callable[[bool], Sequence[str]]) -> None:
        self._apply = apply

    def run(self, *, dry_run: bool = False) -> list[str]:
        return list(self._apply(dry_run))
