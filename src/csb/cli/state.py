"""Per-invocation CLI state: global flags, output, error rendering, async bridge."""
from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

import click
import typer

from csb.cli.runtime import Confirm, Runtime, real_runtime
from csb.config.schema import Config
from csb.errors import CsbError, UserAbortError

T = TypeVar("T")


@dataclass
class State:
    config: Path | None = None
    json: bool = False
    quiet: bool = False
    verbose: bool = False
    yes: bool = False
    injected: Runtime | None = None
    _rt: Runtime | None = field(default=None, repr=False)
    _app: Any = field(default=None, repr=False)
    _store: Any = field(default=None, repr=False)

    @property
    def rt(self) -> Runtime:
        if self._rt is None:
            self._rt = self.injected or real_runtime()
        return self._rt

    def reset(self, config: Path | None) -> None:
        self.config, self._app, self._store = config, None, None

    @property
    def store(self) -> Any:
        if self._store is None:
            self._store = self.rt.store(self.config)
        return self._store

    def cfg(self) -> Config:
        return self.store.load()  # type: ignore[no-any-return]

    def app(self, confirm: Confirm | None = None) -> Any:
        """The wired composition.App (built once per invocation; `confirm` = target-install plan confirmation)."""
        if self._app is None:
            self._app = self.rt.build(self.config, confirm=confirm)
        return self._app

    def run(self, coro: Awaitable[T]) -> T:
        async def _await() -> T:
            return await coro
        return asyncio.run(_await())

    # ---- output ----
    def out(self, data: Any, text: str | None = None) -> None:
        if self.json:
            typer.echo(json.dumps({"ok": True, "data": data}, default=str, sort_keys=True))
        elif text is not None and not self.quiet:
            typer.echo(text.rstrip("\n"))

    def info(self, msg: str) -> None:
        if not self.json and not self.quiet:
            typer.echo(msg, err=True)

    def debug(self, msg: str) -> None:
        if self.verbose and not self.json:
            typer.echo(msg, err=True)

    def table(self, rows: Sequence[Sequence[str]], header: Sequence[str]) -> str:
        allrows = [list(header), *[[str(c) for c in r] for r in rows]]
        w = [max(len(r[i]) for r in allrows) for i in range(len(header))]
        return "\n".join("  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip() for r in allrows)

    def confirm(self, prompt: str, *, assume_yes: bool = False) -> bool:
        """Default-no confirmation. `assume_yes` (only where the spec allows) short-circuits."""
        if assume_yes:
            return True
        return bool(typer.confirm(prompt, default=False))

    def fail(self, e: CsbError) -> typer.Exit:
        if self.json:
            typer.echo(json.dumps({"ok": False, "error": {"code": e.code, "message": str(e)}}, sort_keys=True))
        else:
            typer.echo(f"error[{e.code}]: {e}", err=True)
        return typer.Exit(e.exit_code)

    @contextmanager
    def guard(self) -> Iterator[None]:
        try:
            yield
        except CsbError as e:
            raise self.fail(e) from None
        except (typer.Abort, click.exceptions.Abort, EOFError, KeyboardInterrupt):
            raise self.fail(UserAbortError("aborted")) from None


def S(ctx: typer.Context) -> State:
    st = ctx.find_root().obj
    assert isinstance(st, State)
    return st
