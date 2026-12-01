"""csb secrets encrypt|set-passphrase|reset|status (H14). Prompts come from `app.passphrase` (TTY only), never args/env."""
from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer

from csb.cli.state import S
from csb.errors import ConfigError

secrets_app = typer.Typer(help="Secrets at rest (encrypted vault)", no_args_is_help=True)


def migrate(app: Any) -> tuple[list[str], bool]:
    """The `secrets encrypt` use case on an open vault: plaintext ssh key + tunnel credential -> vault; legacy plaintext TOTP discarded."""
    paths = dict(app.plaintext_secret_paths)
    totp_old = "totp" in paths and Path(paths["totp"]).exists()
    return list(app.vault.migrate_plaintext(paths, discard=("totp",))), totp_old


@secrets_app.command("encrypt")
def encrypt(ctx: typer.Context,
            rotate: Annotated[bool, typer.Option("--rotate", help="also rotate SSH key + ticket keys afterwards")] = False) -> None:
    """Create the vault (new passphrase twice) and migrate plaintext secrets into it; plaintext is verified then shredded."""
    st = S(ctx)
    with st.guard():
        app = st.app()
        v = app.vault
        if not v.exists():
            v.init(app.passphrase.prompt_new())
        elif not v.unlocked:
            v.unlock(app.passphrase.prompt_unlock())
        done, totp_old = migrate(app)
        msg = "migrated: " + (", ".join(done) or "nothing")
        if totp_old:  # a plaintext TOTP secret was exposed on disk: never carried into the vault
            msg += "\nTOTP secret DISCARDED (was plaintext): after `csb on` run `csb auth totp enroll` for a NEW one"
        if rotate:
            msg += "\nnext: csb key rotate; csb target install <alias> (rotates ticket keys); old plaintext copies may persist in backups/snapshots"
        v.lock("cli")
        st.out({"migrated": done, "totp_discarded": totp_old, "rotate_advised": rotate}, msg)


@secrets_app.command("set-passphrase")
def set_passphrase(ctx: typer.Context) -> None:
    st = S(ctx)
    with st.guard():
        app = st.app()
        old = app.passphrase.prompt_unlock()
        app.vault.change_passphrase(old, app.passphrase.prompt_new())
        st.out({"changed": True}, "passphrase changed (vault re-wrapped; secrets untouched)")


@secrets_app.command("reset")
def reset(ctx: typer.Context) -> None:
    """DESTROYS the vault. Lost passphrase recovery: re-provision SSH key, ticket keys, TOTP, tunnel credential."""
    st = S(ctx)
    with st.guard():
        if not st.confirm("Destroy the vault and every encrypted secret? This cannot be undone.", assume_yes=st.yes):
            raise ConfigError("not confirmed")
        st.app().vault.reset()
        st.out({"reset": True}, "vault destroyed; next: csb secrets encrypt")


def register(app: typer.Typer) -> None:
    app.add_typer(secrets_app, name="secrets")
