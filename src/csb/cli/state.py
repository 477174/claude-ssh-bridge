"""Per-invocation CLI state: global flags, output, error rendering, async bridge."""
from __future__ import annotations

import asyncio
import json
from collections.abc import Coroutine, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

import click
import typer

from csb import errors as _errors
from csb.cli.runtime import Services, build_services
from csb.config.schema import Config
from csb.errors import CsbError, UserAbortError

T = TypeVar("T")


class ServerNotRunningError(CsbError):
    code = "server_not_running"
    exit_code = 1


def error_from_reply(err: dict[str, Any]) -> CsbError:
    """Rebuild the typed error (code + exit code) from a control-socket error reply."""
    code = str(err.get("code", "internal"))
    for v in vars(_errors).values():
        if isinstance(v, type) and issubclass(v, CsbError) and v.code == code:
            return v(str(err.get("message", "")))
    e = CsbError(str(err.get("message", code)))
    e.code = code
    return e


@dataclass
class State:
    config: Path | None = None
    json: bool = False
    quiet: bool = False
    verbose: bool = False
    yes: bool = False
    injected: Services | None = None
    _svc: Services | None = field(default=None, repr=False)

    @property
    def svc(self) -> Services:
        if self._svc is None:
            self._svc = self.injected or build_services(self.config)
        return self._svc

    def cfg(self) -> Config:
        return self.svc.store.load()  # type: ignore[no-any-return]

    def run(self, coro: Coroutine[Any, Any, T]) -> T:
        return asyncio.run(coro)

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
        except click.exceptions.Abort:
            raise self.fail(UserAbortError("aborted")) from None


def S(ctx: typer.Context) -> State:
    st = ctx.find_root().obj
    assert isinstance(st, State)
    return st
