"""`csb init` is replaced by `sudo csb setup` (Amendment 13): kept as a pointer so old muscle memory gets a clear message."""
from __future__ import annotations

import typer

from csb.cli.state import S
from csb.errors import ConfigError


def register(app: typer.Typer) -> None:
    @app.command("init")
    def init(ctx: typer.Context) -> None:
        """Replaced by `sudo csb setup`."""
        st = S(ctx)
        with st.guard():
            raise ConfigError("`csb init` is gone: run `sudo csb setup` (asks only which aliases to expose + one TOTP code)",
                              fix_hint="sudo csb setup")
