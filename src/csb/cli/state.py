"""Per-invocation CLI state: global flags, output, error rendering, async bridge."""
from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Awaitable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypeVar

import click
import typer

from csb.cli import ui
from csb.cli.runtime import Confirm, Runtime, real_runtime
from csb.cli.ui.tables import render_table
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
    def view(self, *, err: bool = False) -> ui.Ui:
        return ui.make_console(sys.stderr if err else sys.stdout)

    def now(self) -> datetime:
        return datetime.now(timezone.utc)

    def out(self, data: Any, text: str | None = None, *, kind: str | None = None) -> None:
        if self.json:
            typer.echo(json.dumps({"ok": True, "data": data}, default=str, sort_keys=True))
        elif self.quiet:
            return
        elif kind in ui.RENDERERS:
            ui.RENDERERS[kind](self.view(), data, self.now())
        elif text is not None:
            ui.render_generic(self.view(), text)

    def info(self, msg: str) -> None:
        if not self.json and not self.quiet:
            typer.echo(msg, err=True)

    def debug(self, msg: str) -> None:
        if self.verbose and not self.json:
            typer.echo(msg, err=True)

    def table(self, rows: Sequence[Sequence[str]], header: Sequence[str]) -> str:
        return render_table(self.view(), rows, header)

    def confirm(self, prompt: str, *, assume_yes: bool = False) -> bool:
        """Default-no confirmation. `assume_yes` (only where the spec allows) short-circuits."""
        if assume_yes:
            return True
        return bool(typer.confirm(prompt, default=False))

    def show_plan(self, title: str, text: str) -> None:
        """Plan/preview shown before a confirmation (panel on TTY, plain lines otherwise) on stderr."""
        u = self.view(err=True)
        ui.panels.draw_section(u, ui.panels.Section(title, [ui.panels.Row("", ln) for ln in text.splitlines()], empty="-"))

    def fail(self, e: CsbError) -> typer.Exit:
        if self.json:
            typer.echo(json.dumps({"ok": False, "error": {"code": e.code, "message": str(e)}}, sort_keys=True))
        else:
            ui.render_failure(self.view(err=True), e.code, str(e))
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
