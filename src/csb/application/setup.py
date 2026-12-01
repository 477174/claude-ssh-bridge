"""SetupRunner: resumable-by-detection orchestration of SetupSteps (ports only; no state file)."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from csb.errors import ConfigError, CsbError, SetupBlockedError
from csb.events import Event, SetupStepCompleted, SetupStepFailed
from csb.ports import Clock, EventBus, SetupContext, SetupPrompter, SetupStep, StepState

AUDIT_READY_AFTER = "config"  # events are buffered until this step is done (the audit sink needs the state dir)


@dataclass(frozen=True, slots=True)
class StepResult:
    step: SetupStep
    changed: bool
    state: StepState


def toposort(steps: Sequence[SetupStep]) -> list[SetupStep]:
    by_id = {s.id: s for s in steps}
    if len(by_id) != len(steps):
        raise ConfigError("duplicate setup step id")
    out: list[SetupStep] = []
    seen: dict[str, int] = {}

    def visit(s: SetupStep) -> None:
        if seen.get(s.id) == 2:
            return
        if seen.get(s.id) == 1:
            raise ConfigError(f"setup step cycle at {s.id}")
        seen[s.id] = 1
        for n in s.needs:
            if n not in by_id:
                raise ConfigError(f"setup step {s.id} needs unknown step {n}")
            visit(by_id[n])
        seen[s.id] = 2
        out.append(s)

    for s in steps:
        visit(s)
    return out


class SetupRunner:
    def __init__(self, steps: Sequence[SetupStep], prompter: SetupPrompter, bus: EventBus, clock: Clock,
                 progress: Callable[[SetupStep, str], None] | None = None) -> None:
        self._steps = toposort(steps)
        self._prompter, self._bus, self._clock, self._progress = prompter, bus, clock, progress
        self._buf: list[Event] = []
        self._ready = False

    @property
    def steps(self) -> list[SetupStep]:
        return list(self._steps)

    async def plan(self, ctx: SetupContext) -> list[tuple[SetupStep, StepState]]:
        """Read-only. A step whose need is pending/blocked is reported blocked-by-dependency only if the need is blocked."""
        out: list[tuple[SetupStep, StepState]] = []
        st: dict[str, StepState] = {}
        for s in self._steps:
            state = await s.detect(ctx)
            bad = next((n for n in s.needs if st[n].status == "blocked"), None)
            if bad is not None and state.status != "done":
                state = StepState("blocked", f"needs {bad}", st[bad].fix_hint)
            st[s.id] = state
            out.append((s, state))
        return out

    async def check(self, ctx: SetupContext) -> tuple[list[tuple[SetupStep, StepState]], bool]:
        p = await self.plan(ctx)
        return p, all(x.status == "done" for _, x in p)

    def _dependents(self, ids: set[str]) -> set[str]:
        dep = set(ids)
        for s in self._steps:  # topo order => one pass is transitive
            if any(n in dep for n in s.needs):
                dep.add(s.id)
        return dep - ids

    async def _emit(self, ev: Event) -> None:
        if self._ready:
            await self._bus.publish(ev)
        else:
            self._buf.append(ev)

    async def _flush(self) -> None:
        self._ready = True
        buf, self._buf = self._buf, []
        for ev in buf:
            await self._bus.publish(ev)

    async def _fail(self, s: SetupStep, code: str, msg: str) -> None:
        await self._emit(SetupStepFailed(at=self._clock.now(), step=s.id, code=code, message=msg))

    async def run(self, ctx: SetupContext) -> list[StepResult]:
        known = {s.id for s in self._steps}
        forced = set(ctx.opts.reconfigure)
        if forced - known:
            raise ConfigError(f"unknown setup step(s): {', '.join(sorted(forced - known))}")
        recheck = self._dependents(forced)
        self._buf, self._ready = [], False
        results: list[StepResult] = []
        try:
            for s in self._steps:
                results.append(await self._one(s, ctx, s.id in forced, s.id in recheck))
                if s.id == AUDIT_READY_AFTER:
                    await self._flush()
            return results
        finally:
            if not self._ready:  # stopped before config: best effort, never mask the real error
                try:
                    await self._flush()
                except Exception:  # noqa: BLE001
                    self._buf = []

    async def _one(self, s: SetupStep, ctx: SetupContext, force: bool, recheck: bool) -> StepResult:
        t0 = self._clock.monotonic()
        note = self._progress or (lambda *_: None)
        state = await s.detect(ctx)
        if recheck and state.status == "done":
            state = await s.verify(ctx)
        if state.status == "done" and not force:
            note(s, "skipped")
            await self._emit(SetupStepCompleted(at=self._clock.now(), step=s.id, changed=False, duration_ms=0))
            return StepResult(s, False, state)
        if state.status == "blocked":
            await self._fail(s, SetupBlockedError.code, state.detail or "blocked")
            raise SetupBlockedError(state.detail or f"step {s.id} blocked", step=s.id, fix_hint=state.fix_hint or "")
        note(s, "running")
        try:
            await s.run(ctx)
            after = await s.verify(ctx)
            if after.status != "done":
                raise SetupBlockedError(after.detail or f"step {s.id} did not verify", step=s.id, fix_hint=after.fix_hint or "")
        except CsbError as e:
            await self._fail(s, e.code, str(e))
            raise
        except Exception as e:
            await self._fail(s, CsbError.code, type(e).__name__)
            raise
        ms = int((self._clock.monotonic() - t0) * 1000)
        note(s, "done")
        await self._emit(SetupStepCompleted(at=self._clock.now(), step=s.id, changed=True, duration_ms=ms))
        return StepResult(s, True, after)
