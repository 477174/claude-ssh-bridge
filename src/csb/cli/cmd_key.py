"""csb key generate|rotate|show-pub."""
from __future__ import annotations

from typing import Annotated

import typer

from csb.cli.state import S

key_app = typer.Typer(help="Bridge ssh key (ed25519, 0600)", no_args_is_help=True)


@key_app.command("generate")
def generate(ctx: typer.Context, force: Annotated[bool, typer.Option("--force")] = False) -> None:
    st = S(ctx)
    with st.guard():
        pub = st.app().keys.generate(force=force)
        st.out({"public_key": pub}, pub)


@key_app.command("rotate")
def rotate(ctx: typer.Context, commit: Annotated[bool, typer.Option("--commit")] = False) -> None:
    """Without --commit: stage a new key and print its pub line. With --commit: swap it in."""
    st = S(ctx)
    with st.guard():
        pub = st.app().keys.rotate(commit=commit)
        if commit:
            st.out({"committed": True, "public_key": pub},
                   "new key active; remove the old key line from targets (csb target install <alias>)")
        else:
            st.out({"committed": False, "public_key": pub},
                   f"{pub}\nnext: csb target install <alias> for every alias, then csb key rotate --commit")


@key_app.command("show-pub")
def show_pub(ctx: typer.Context) -> None:
    st = S(ctx)
    with st.guard():
        pub = st.app().keys.show_pub()
        st.out({"public_key": pub}, pub)


def register(app: typer.Typer) -> None:
    app.add_typer(key_app, name="key")
