"""csb config show|validate|set|edit|apply."""
from __future__ import annotations

import json
from typing import Annotated, Any

import typer

from csb.cli.helpers import apply_artefacts, drift_list
from csb.cli.state import S
from csb.config.loader import parse_config
from csb.config.schema import Config
from csb.config.store import atomic_write
from csb.errors import ConfigDriftError, ConfigError

config_app = typer.Typer(help="Config SSOT: show/validate/set/edit/apply", no_args_is_help=True)


def _coerce(raw: str) -> Any:
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def set_path(data: dict[str, Any], key: str, value: Any) -> None:
    parts = key.split(".")
    cur: Any = data
    for p in parts[:-1]:
        if not isinstance(cur, dict) or p not in cur:
            raise ConfigError(f"unknown config path: {key}")
        cur = cur[p]
    if not isinstance(cur, dict):
        raise ConfigError(f"unknown config path: {key}")
    # optional (None) fields are absent from the dump; schema validation (extra=forbid) rejects typos
    cur[parts[-1]] = value


@config_app.command("show")
def show(ctx: typer.Context, schema: Annotated[bool, typer.Option("--schema")] = False,
         effective: Annotated[bool, typer.Option("--effective")] = False) -> None:
    st = S(ctx)
    with st.guard():
        if schema:
            sch = Config.model_json_schema()
            st.out(sch, json.dumps(sch, indent=2))
            return
        cfg = st.cfg()
        data = cfg.model_dump(mode="json", exclude_none=True)
        if effective or st.json:
            st.out(data, json.dumps(data, indent=2, sort_keys=True))
        else:
            st.out(data, st.svc.store.path().read_text(encoding="utf-8"))


@config_app.command("validate")
def validate(ctx: typer.Context, strict: Annotated[bool, typer.Option("--strict")] = False) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()  # schema + semantics + perms
        st.svc.validate_auth(cfg)
        bad = drift_list(st, cfg) if strict else []
        if bad:
            raise ConfigDriftError("generated artefacts differ from config.toml: " + ", ".join(bad), artefacts=bad)
        st.out({"valid": True, "strict": strict}, "config OK")


@config_app.command("set")
def set_(ctx: typer.Context, key: Annotated[str, typer.Argument(help="dotted path, e.g. server.port")],
         value: Annotated[str, typer.Argument(help="JSON value or bare string")]) -> None:
    st = S(ctx)
    with st.guard():
        data = st.cfg().model_dump(mode="json", exclude_none=True)
        set_path(data, key, _coerce(value))
        try:
            new = Config.model_validate(data)
        except Exception as e:  # pydantic ValidationError
            raise ConfigError(f"invalid value for {key}: {e}") from e
        st.svc.store.save(new)  # validates semantics, atomic 0600
        st.out({"key": key}, f"set {key}; run `csb config apply` to regenerate artefacts")


@config_app.command("edit")
def edit(ctx: typer.Context) -> None:
    st = S(ctx)
    with st.guard():
        path = st.svc.store.path()
        original = path.read_text(encoding="utf-8")
        tmp = path.with_name(f".{path.name}.edit")
        atomic_write(tmp, original, 0o600)
        try:
            st.run(st.svc.edit_file(tmp))
            text = tmp.read_text(encoding="utf-8")
            parse_config(text)  # validate BEFORE replacing
            atomic_write(path, text, 0o600)
        finally:
            tmp.unlink(missing_ok=True)
        st.out({"edited": True}, "config updated; run `csb config apply` to regenerate artefacts")


@config_app.command("apply")
def apply(ctx: typer.Context, dry_run: Annotated[bool, typer.Option("--dry-run")] = False) -> None:
    st = S(ctx)
    with st.guard():
        changed = apply_artefacts(st, st.cfg(), dry_run=dry_run)
        verb = "would write" if dry_run else "wrote"
        st.out({"changed": changed, "dry_run": dry_run},
               "\n".join(f"{verb} {p}" for p in changed) or "artefacts up to date")


def register(app: typer.Typer) -> None:
    app.add_typer(config_app, name="config")
