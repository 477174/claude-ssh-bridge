"""csb alias add|remove|list|test."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any

import typer

from csb.cli import sshconf
from csb.cli.state import S, State
from csb.config.loader import ALIAS_RE
from csb.config.schema import AliasCfg
from csb.errors import ConfigError, HostKeyMismatchError, SshError

alias_app = typer.Typer(help="Manage allowed ssh aliases", no_args_is_help=True)
USER_SSH_CONFIG = Path("~/.ssh/config")


async def ssh_effective(st: State, name: str, ssh_bin: str) -> dict[str, str]:
    """User's effective ssh settings via the SshConfigResolver port (`ssh -G`); in-process reader only if ssh is missing."""
    try:
        h = await st.rt.ssh_resolver(ssh_bin).resolve(name)
    except SshError as e:
        if not e.details.get("missing_binary"):
            raise
        st.info("warning: ssh binary not found; falling back to the built-in ~/.ssh/config reader "
                "(HostName/User/Port/ProxyJump only; Include/Match ignored)")
        return sshconf.effective(name, USER_SSH_CONFIG.expanduser())
    return {"hostname": h.hostname, **({"user": h.user} if h.user else {}), "port": str(h.port),
            "proxyjump": h.proxy_jump or "none"}


def build_draft(name: str, host: str | None, user: str | None, port: int | None, proxy_jump: str | None,
                cidrs: list[str], eff: Mapping[str, str] | None = None) -> AliasCfg:
    """Alias without a pin yet (host_key fields are filled by AliasAdmin.add after confirmation). `eff` = ssh -G settings."""
    eff = eff or {}
    h, u = host or eff.get("hostname"), user or eff.get("user")
    if not h or not u:
        raise ConfigError("host/user unknown: pass --host and --user or define the alias in ~/.ssh/config")
    pj = proxy_jump or (eff.get("proxyjump") if eff.get("proxyjump", "none") != "none" else None)
    try:
        return AliasCfg(host=h, user=u, port=port or int(eff.get("port", 22)), proxy_jump=pj, host_key="",
                        host_key_fingerprint="", egress_cidrs=tuple(cidrs))
    except ValueError as e:
        raise ConfigError(f"invalid alias settings: {e}") from e


async def add_alias(st: State, app: Any, name: str, draft: AliasCfg, yes_fp: str | None) -> AliasCfg:
    async def confirm(alias: str, fp: str) -> bool:
        if yes_fp is not None:  # explicit pin that does not match the scan is a hard error, never a prompt
            raise HostKeyMismatchError(f"scanned fingerprint {fp} does not match --yes-fingerprint")
        typer.echo(f"{alias}: {draft.host}:{draft.port} ssh-ed25519 {fp}")
        return st.confirm("Verify this fingerprint out-of-band. Pin it?")
    return await app.aliases.add(name, draft, confirm=confirm, expected_fingerprint=yes_fp)  # type: ignore[no-any-return]


@alias_app.command("add")
def add(ctx: typer.Context, name: str,
        from_ssh_config: Annotated[bool, typer.Option("--from-ssh-config/--no-from-ssh-config")] = True,
        host: Annotated[str | None, typer.Option("--host")] = None,
        user: Annotated[str | None, typer.Option("--user")] = None,
        port: Annotated[int | None, typer.Option("--port")] = None,
        proxy_jump: Annotated[str | None, typer.Option("--proxy-jump")] = None,
        egress_cidr: Annotated[list[str] | None, typer.Option("--egress-cidr")] = None,
        yes_fingerprint: Annotated[str | None, typer.Option("--yes-fingerprint", metavar="SHA256:...")] = None,
        ) -> None:
    st = S(ctx)
    with st.guard():
        if not ALIAS_RE.match(name):
            raise ConfigError(f"invalid alias name {name!r}")
        eff = st.run(ssh_effective(st, name, st.cfg().ssh.ssh_bin)) if from_ssh_config and not (host and user) else {}
        draft = build_draft(name, host, user, port, proxy_jump, list(egress_cidr or []), eff)
        if not draft.egress_cidrs:
            st.info("warning: no --egress-cidr: authorized_keys needs from=; set allow_any_source or add CIDRs")
        pinned = st.run(add_alias(st, st.app(), name, draft, yes_fingerprint))
        st.out({"alias": name, "host_key_fingerprint": pinned.host_key_fingerprint},
               f"alias {name} added; pinned {pinned.host_key_fingerprint}\nnext: csb target install {name}")


@alias_app.command("remove")
def remove(ctx: typer.Context, name: str) -> None:
    st = S(ctx)
    with st.guard():
        hint = st.app().aliases.remove(name)
        st.out({"removed": name, "hint": hint}, hint)


@alias_app.command("list")
def list_(ctx: typer.Context) -> None:
    st = S(ctx)
    with st.guard():
        rows = st.app().aliases.list()
        text = st.table([[r["alias"], f'{r["user"]}@{r["host"]}:{r["port"]}', ",".join(r["egress_cidrs"]) or "-",
                          r["fingerprint"]] for r in rows], ["ALIAS", "TARGET", "EGRESS", "FINGERPRINT"])
        st.out(rows, text)


@alias_app.command("test")
def test(ctx: typer.Context, name: Annotated[str | None, typer.Argument()] = None,
         all_: Annotated[bool, typer.Option("--all")] = False) -> None:
    st = S(ctx)
    with st.guard():
        if all_ == (name is not None):
            raise typer.BadParameter("give exactly one of NAME or --all")
        app = st.app()
        names = [r["alias"] for r in app.aliases.list()] if all_ else [str(name)]
        results: list[dict[str, Any]] = []

        async def go() -> None:
            for n in names:
                try:
                    r = await app.aliases.test(n)
                    results.append({**r, "detail": r.get("output", "")})
                except SshError as e:
                    results.append({"alias": n, "ok": False, "detail": f"{e.code}: {e}"})
        st.run(go())
        text = "\n".join(f'{r["alias"]}: {"ok" if r["ok"] else "FAIL"} {r["detail"]}' for r in results)
        if not all(r["ok"] for r in results):
            raise SshError(text)
        st.out(results, text)


def register(app: typer.Typer) -> None:
    app.add_typer(alias_app, name="alias")
