"""csb init (interactive wizard or --non-interactive)."""
from __future__ import annotations

from typing import Annotated, Any

import typer

from csb.cli.cmd_alias import add_alias, build_draft, ssh_effective
from csb.cli.cmd_auth import enrol_flow
from csb.cli.helpers import apply_artefacts, ensure_service_user
from csb.cli.state import S
from csb.config.loader import expand
from csb.config.schema import DEFAULT_PORT, AuditCfg, AuthCfg, Config, ServerCfg, SshCfg, TunnelCfg
from csb.errors import ConfigError, CsbError


def _need(value: Any, flag: str, prompt: str, interactive: bool, default: Any = None) -> Any:
    if value not in (None, [], ()):
        return value
    if not interactive:
        if default is not None:
            return default
        raise ConfigError(f"--{flag} is required with --non-interactive")
    return typer.prompt(prompt, default=default)


def _connector_steps(host: str) -> str:
    return (f"Claude connector: Settings > Connectors > Add custom connector, URL https://{host}/mcp, "
            "OAuth client: \"Use Claude's published identity\". Log in with your TOTP code, then run `csb consent <code>` here.")


def _enrol(st: Any, *, inter: bool, skip: bool, separate_user: bool) -> tuple[dict[str, Any] | None, str]:
    """TOTP enrolment at init. Deferred (with a clear message) when --no-totp, non-interactive, separate service user or failure."""
    later = "TOTP NOT enrolled yet: start csb, then run `csb auth totp enroll` (login is impossible until then; `csb doctor` FAILs)."
    if skip:
        return None, later
    if not inter:
        return None, later + " (non-interactive init does not enrol)"
    if separate_user:
        return None, "Service user owns the TOTP secret: start the service, then run `csb auth totp enroll`."
    try:
        data = enrol_flow(st, reset=False, code=None, show_secret=False)
    except CsbError as e:
        return None, f"{later} ({e})"
    return data, "TOTP enrolment confirmed." if data["confirmed"] else "TOTP NOT confirmed: `csb auth totp show-uri` then `csb auth totp confirm <code>`."


def register(app: typer.Typer) -> None:
    @app.command("init")
    def init(
        ctx: typer.Context,
        non_interactive: Annotated[bool, typer.Option("--non-interactive")] = False,
        auth_provider: Annotated[str | None, typer.Option("--auth-provider", help="builtin (default)|cloudflare_access|oidc_jwt")] = None,
        team_domain: Annotated[str | None, typer.Option("--team-domain")] = None,
        audience: Annotated[str | None, typer.Option("--audience")] = None,
        issuer: Annotated[str | None, typer.Option("--issuer")] = None,
        jwks_url: Annotated[str | None, typer.Option("--jwks-url")] = None,
        email: Annotated[list[str] | None, typer.Option("--email")] = None,
        tunnel_provider: Annotated[str | None, typer.Option("--tunnel-provider", help="cloudflare|none")] = None,
        hostname: Annotated[str | None, typer.Option("--hostname")] = None,
        tunnel_name: Annotated[str | None, typer.Option("--tunnel-name")] = None,
        port: Annotated[int | None, typer.Option("--port")] = None,
        import_aliases: Annotated[str | None, typer.Option("--import-aliases", help="a,b,c from ~/.ssh/config")] = None,
        no_service_user: Annotated[bool, typer.Option("--no-service-user")] = False,
        no_totp: Annotated[bool, typer.Option("--no-totp", help="builtin: skip TOTP enrolment now (run `csb auth totp enroll` later)")] = False,
        force: Annotated[bool, typer.Option("--force")] = False,
    ) -> None:
        st = S(ctx)
        with st.guard():
            inter = not non_interactive
            store = st.store
            if store.path().exists() and not force:
                raise ConfigError(f"{store.path()} exists; use --force to overwrite")
            ap = _need(auth_provider, "auth-provider", "Auth provider (builtin/cloudflare_access/oidc_jwt)", inter, "builtin")
            if ap not in ("builtin", "cloudflare_access", "oidc_jwt"):
                raise ConfigError("--auth-provider must be builtin, cloudflare_access or oidc_jwt")
            emails: list[str] = []
            aud = ""
            td = iss = jw = None
            if ap != "builtin":
                emails = _need(email, "email", "Allowed email (comma separated)", inter)
                emails = [e.strip() for e in (emails.split(",") if isinstance(emails, str) else emails) if e.strip()]
                aud = _need(audience, "audience", "Audience (Access AUD tag / OIDC aud)", inter)
            if ap == "cloudflare_access":
                td = _need(team_domain, "team-domain", "Team domain (e.g. myteam.cloudflareaccess.com)", inter)
            elif ap == "oidc_jwt":
                iss = _need(issuer, "issuer", "OIDC issuer URL", inter)
                jw = _need(jwks_url, "jwks-url", "JWKS URL", inter)
            tp = _need(tunnel_provider, "tunnel-provider", "Tunnel provider (cloudflare/none)", inter, "cloudflare")
            if tp not in ("cloudflare", "none"):
                raise ConfigError("--tunnel-provider must be cloudflare or none")
            host = _need(hostname, "hostname", "Public hostname (e.g. csb.example.com)", inter)
            tname = tunnel_name
            if tp == "cloudflare":
                tname = _need(tunnel_name, "tunnel-name", "Tunnel name", inter)
            prt = port or (int(typer.prompt("Local port", default=DEFAULT_PORT)) if inter else DEFAULT_PORT)
            sdir = store.state_dir()  # artefacts/key/audit live under the state dir of the chosen config
            try:
                cfg = Config(
                    server=ServerCfg(port=prt),
                    ssh=SshCfg(key_path=str(sdir / "ssh" / "id_ed25519"), known_hosts_path=str(sdir / "ssh" / "known_hosts")),
                    audit=AuditCfg(path=str(sdir / "audit.jsonl")),
                    auth=AuthCfg(provider=ap, allowed_emails=tuple(emails), audience=aud, team_domain=td,
                                 issuer=iss, jwks_url=jw),
                    tunnel=TunnelCfg(provider=tp, hostname=host, name=tname))
            except Exception as e:  # pydantic ValidationError
                raise ConfigError(f"invalid settings: {e}") from e
            st.rt.validate_providers(cfg)
            for d in (store.state_dir(), store.state_dir() / "ssh"):
                d.mkdir(parents=True, exist_ok=True, mode=0o700)
            store.save(cfg)
            key = expand(cfg.ssh.key_path)
            pub = None if key.exists() else st.rt.keygen(key)
            user_state = None if no_service_user else ensure_service_user(st, cfg.server.service_user, interactive=inter)
            apply_artefacts(st, cfg)
            names = [a.strip() for a in (import_aliases or "").split(",") if a.strip()]
            for name in names:
                st.run(add_alias(st, st.app(), name, build_draft(name, None, None, None, None, [], st.run(ssh_effective(st, name, cfg.ssh.ssh_bin))), None))
            totp: dict[str, Any] | None = None
            msg = f"wrote {store.path()}\nnext: csb alias add <name>; csb target install <name>; csb tunnel setup"
            if ap == "builtin":
                totp, note = _enrol(st, inter=inter, skip=no_totp, separate_user=user_state == "created")
                msg += f"\n{note}\n" + _connector_steps(host)
            st.out({"config": str(store.path()), "public_key": pub, "aliases": names, "service_user": user_state,
                    "totp_confirmed": bool(totp and totp["confirmed"])}, msg)
