"""csb key generate|rotate|show-pub."""
from __future__ import annotations

import os
from typing import Annotated

import typer

from csb.cli.helpers import pub_path, read_pub
from csb.cli.state import S
from csb.config.loader import expand
from csb.errors import ConfigError

key_app = typer.Typer(help="Bridge ssh key (ed25519, 0600)", no_args_is_help=True)


@key_app.command("generate")
def generate(ctx: typer.Context, force: Annotated[bool, typer.Option("--force")] = False) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        path = expand(cfg.ssh.key_path)
        if path.exists() and not force:
            raise ConfigError(f"key {path} exists; use --force or `csb key rotate`")
        pub = st.run(st.svc.keygen(path, force=force))
        st.out({"path": str(path), "public_key": pub}, pub)


@key_app.command("rotate")
def rotate(ctx: typer.Context, commit: Annotated[bool, typer.Option("--commit")] = False) -> None:
    """Without --commit: generate `<key>.new` and print its pub line. With --commit: swap it in."""
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        path = expand(cfg.ssh.key_path)
        new = path.with_name(path.name + ".new")
        new_pub = new.with_name(new.name + ".pub")
        if commit:
            if not new.exists() or not new_pub.exists():
                raise ConfigError("no pending key; run `csb key rotate` first")
            os.replace(new, path)
            os.replace(new_pub, pub_path(cfg))
            st.out({"committed": True, "public_key": read_pub(cfg)},
                   "new key active; remove the old key line from targets (csb target install <alias>)")
            return
        pub = st.run(st.svc.keygen(new, force=True))
        st.out({"path": str(new), "public_key": pub, "committed": False},
               f"{pub}\nnext: csb target install <alias> for every alias, then csb key rotate --commit")


@key_app.command("show-pub")
def show_pub(ctx: typer.Context) -> None:
    st = S(ctx)
    with st.guard():
        pub = read_pub(st.cfg())
        st.out({"public_key": pub}, pub)


def register(app: typer.Typer) -> None:
    app.add_typer(key_app, name="key")
