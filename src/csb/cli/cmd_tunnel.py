"""csb tunnel setup|status."""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Annotated, Any

import typer

from csb.application.tunnel_admin import TunnelRotator
from csb.cli.state import S
from csb.config.loader import expand
from csb.config.schema import CLAUDE_REDIRECT_URI, Config
from csb.errors import ConfigError, InsecurePermissionsError

tunnel_app = typer.Typer(help="Tunnel provisioning/status", no_args_is_help=True)

DASHBOARD_STEPS = (
    "1. Create/reuse a named tunnel and route <hostname> to it (DNS CNAME).\n"
    "2. Create an Access application for <hostname> with a policy for your email(s) + MFA; copy the AUD tag.\n"
    "3. Enable Managed OAuth / MCP portal and allow redirect URI: " + CLAUDE_REDIRECT_URI + "\n"
    "4. Put audience/team_domain into config (`csb config set auth.audience <AUD>`), then `csb config apply`.")


def read_token(path: str) -> str:
    p = expand(path)
    try:
        mode = stat.S_IMODE(os.stat(p).st_mode)
        tok = p.read_text(encoding="utf-8").strip()
    except OSError as e:
        raise ConfigError(f"cannot read api token file {p}") from e
    if mode & 0o077:
        raise InsecurePermissionsError(f"api token file {p} must be 0600", path=str(p))
    if not tok:
        raise ConfigError(f"api token file {p} is empty")
    return tok


@tunnel_app.command("setup")
def setup(ctx: typer.Context, tunnel_name: Annotated[str | None, typer.Option("--tunnel-name")] = None,
          hostname: Annotated[str | None, typer.Option("--hostname")] = None,
          api_token_file: Annotated[Path | None, typer.Option("--api-token-file")] = None,
          no_api: Annotated[bool, typer.Option("--no-api")] = False,
          apply: Annotated[bool, typer.Option("--apply", help="make changes (default: dry-run)")] = False) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        host = hostname or cfg.tunnel.hostname
        if cfg.tunnel.provider == "none":
            txt = (f"provider 'none': point your reverse proxy/tunnel for {host} to "
                   f"http://127.0.0.1:{cfg.server.port}{cfg.server.path}; csb does no ingress management.")
            st.out({"provider": "none", "hostname": host, "port": cfg.server.port}, txt)
            return
        name = tunnel_name or cfg.tunnel.name
        if not name:
            raise ConfigError("tunnel name required (--tunnel-name or tunnel.name)")
        if cfg.auth.provider == "builtin":  # no Cloudflare Access / API token: only route + verify the tunnel with cloudflared
            result: dict[str, Any] = {"provider": "cloudflare", "api": False, "dry_run": not apply, "hostname": host, "tunnel": name}
            if apply:
                st.store.save(_persist(cfg, name, host, ""))
                st.run(st.app().tunnel_admin.setup())
            st.out(result, ("applied" if apply else "dry-run (no changes made); re-run with --apply") + f": {host} via tunnel {name} (builtin auth: no Access provisioning)")
            return
        token_path = str(api_token_file) if api_token_file else cfg.tunnel.api_token_file
        if no_api or not token_path:
            st.out({"provider": "cloudflare", "api": False, "steps": DASHBOARD_STEPS}, DASHBOARD_STEPS.replace("<hostname>", host))
            return
        token = read_token(token_path)
        api = st.rt.cf_api(token, cfg.tunnel.account_id, not apply)
        result = {"dry_run": not apply, "hostname": host, "tunnel": name}

        async def provision() -> None:
            result["audience"] = await api.ensure_access_app(host, list(cfg.auth.allowed_emails), True)
            await api.ensure_mcp_portal(host, CLAUDE_REDIRECT_URI)
        st.run(provision())
        if apply:  # persist name/hostname/aud first: TunnelAdmin.setup reads the config
            st.store.save(_persist(cfg, name, host, str(result["audience"])))
            st.run(st.app().tunnel_admin.setup())
        st.out(result, ("applied" if apply else "dry-run (no changes made); re-run with --apply") + f": {host} via tunnel {name}")


def _persist(cfg: Config, name: str, host: str, aud: str) -> Config:
    return cfg.model_copy(update={
        "tunnel": cfg.tunnel.model_copy(update={"name": name, "hostname": host}),
        "auth": cfg.auth.model_copy(update={"audience": aud or cfg.auth.audience})})


@tunnel_app.command("status")
def status(ctx: typer.Context) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        s = st.run(st.app().tunnel_admin.status())
        d = {"provider": cfg.tunnel.provider, "cloudflared_version": s.cloudflared_version,
             "process_running": s.process_running, "ingress_active": s.ingress_active, "connections": s.connections}
        st.out(d, "\n".join(f"{k}: {v}" for k, v in d.items()))


@tunnel_app.command("rotate-credential")
def rotate_credential(
        ctx: typer.Context,
        method: Annotated[str, typer.Option("--method", help="api|cert|auto")] = "auto",
        cert: Annotated[Path | None, typer.Option("--cert", help="cert.pem (default ~/.cloudflared/cert.pem)")] = None) -> None:
    """New connector secret (API token preferred, cert.pem fallback). Clears the post-panic `csb on` block."""
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        a = st.app()
        cert_path = cert or Path(os.path.expanduser("~/.cloudflared/cert.pem"))
        api = None
        if cfg.tunnel.api_token_file and method != "cert":
            api = st.rt.cf_api(read_token(cfg.tunnel.api_token_file), cfg.tunnel.account_id, False)
        rot = TunnelRotator(
            cfg=cfg, store=st.store, audit=a.audit, clock=a.clock, tunnel=a.tunnel, cert_ops=a.tunnel,  # type: ignore[arg-type]
            vault=getattr(a, "vault", None),
            credentials_file=expand(cfg.tunnel.credentials_file) if cfg.tunnel.credentials_file else None)
        rep = st.run(rot.rotate(method=method, api=api, cert=cert_path, confirm=st.confirm))  # type: ignore[arg-type]
        text = f"credential rotated via {rep.method} (tunnel {rep.tunnel}); restarted: {rep.restarted}"
        if rep.config_set:
            text += f"\nconfig not writable here; run as root: {rep.config_set}"
        text += "\nnext: delete any old credential copies and cert.pem (`csb doctor` lists them)"
        st.out({"method": rep.method, "tunnel": rep.tunnel, "restarted": rep.restarted,
                "config_set": rep.config_set}, text)
        if getattr(a, "vault", None) is None:
            st.info("note: no vault wired; credential written to tunnel.credentials_file (0600)")


def register(app: typer.Typer) -> None:
    app.add_typer(tunnel_app, name="tunnel")
