"""csb alias add|remove|list|test."""
from __future__ import annotations

from typing import Annotated

import typer

from csb.cli.helpers import apply_artefacts
from csb.cli.state import S, State
from csb.config.loader import ALIAS_RE
from csb.config.schema import AliasCfg, Config
from csb.errors import ConfigError, HostKeyMismatchError, SshError

alias_app = typer.Typer(help="Manage allowed ssh aliases", no_args_is_help=True)
PENDING_KEY = "ssh-ed25519 AAAA"  # placeholder while scanning; never persisted
PENDING_FP = "SHA256:pending"
GATE_OK = "csb-gate ok"


async def pin_alias(st: State, cfg: Config, name: str, a: AliasCfg, yes_fp: str | None) -> Config:
    """keyscan -> fingerprint confirmation -> store host_key + fingerprint. Returns the new config (not saved)."""
    tmp = AliasCfg(**{**a.model_dump(), "host_key": PENDING_KEY, "host_key_fingerprint": PENDING_FP})
    probe_cfg = cfg.model_copy(update={"aliases": {**cfg.aliases, name: tmp}})
    line, fp = await st.svc.executor(probe_cfg).scan_host_key(name)
    parts = line.split()
    if len(parts) < 3:
        raise SshError("unparseable host key line from scan")
    if yes_fp is not None:
        if yes_fp != fp:
            raise HostKeyMismatchError(f"fingerprint {fp} does not match --yes-fingerprint")
    else:
        typer.echo(f"{name}: {a.host}:{a.port} ssh-ed25519 {fp}")
        if not st.confirm("Verify this fingerprint out-of-band. Pin it?"):
            raise ConfigError("fingerprint not confirmed", alias=name) from None
    pinned = AliasCfg(**{**a.model_dump(), "host_key": f"{parts[-2]} {parts[-1]}", "host_key_fingerprint": fp})
    return cfg.model_copy(update={"aliases": {**cfg.aliases, name: pinned}})


async def build_alias(st: State, name: str, host: str | None, user: str | None, port: int | None,
                      proxy_jump: str | None, cidrs: list[str], from_ssh_config: bool) -> AliasCfg:
    eff: dict[str, str] = {}
    if from_ssh_config and not (host and user):
        eff = dict(await st.svc.ssh_effective(name))
    h, u = host or eff.get("hostname"), user or eff.get("user")
    if not h or not u:
        raise ConfigError("host/user unknown: pass --host and --user or define the alias in ~/.ssh/config")
    pj = proxy_jump or (eff.get("proxyjump") if eff.get("proxyjump", "none") != "none" else None)
    return AliasCfg(host=h, user=u, port=port or int(eff.get("port", 22)), proxy_jump=pj,
                    host_key=PENDING_KEY, host_key_fingerprint=PENDING_FP, egress_cidrs=tuple(cidrs))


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
        cfg = st.cfg()
        if name in cfg.aliases:
            raise ConfigError(f"alias {name!r} already exists; remove it first")
        a = st.run(build_alias(st, name, host, user, port, proxy_jump, list(egress_cidr or []), from_ssh_config))
        if not a.egress_cidrs:
            st.info("warning: no --egress-cidr: authorized_keys needs from=; set allow_any_source or add CIDRs")
        new = st.run(pin_alias(st, cfg, name, a, yes_fingerprint))
        st.svc.store.save(new)
        apply_artefacts(st, new)
        pinned = new.aliases[name]
        st.out({"alias": name, "host_key_fingerprint": pinned.host_key_fingerprint},
               f"alias {name} added; pinned {pinned.host_key_fingerprint}\n"
               f"next: csb target install {name}")


@alias_app.command("remove")
def remove(ctx: typer.Context, name: str) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        if name not in cfg.aliases:
            raise ConfigError(f"unknown alias {name!r}")
        users = [n for n, a in cfg.aliases.items() if a.proxy_jump == name]
        if users:
            raise ConfigError(f"alias {name!r} is proxy_jump of: {', '.join(users)}")
        new = cfg.model_copy(update={"aliases": {n: a for n, a in cfg.aliases.items() if n != name}})
        st.svc.store.save(new)
        apply_artefacts(st, new)
        st.out({"removed": name}, f"alias {name} removed (pin dropped); also run: csb target uninstall {name}")


@alias_app.command("list")
def list_(ctx: typer.Context) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        rows = [{"alias": n, "host": a.host, "user": a.user, "port": a.port, "proxy_jump": a.proxy_jump,
                 "egress_cidrs": list(a.egress_cidrs), "fingerprint": a.host_key_fingerprint,
                 "read_without_approval": a.read_without_approval, "allow_any_source": a.allow_any_source}
                for n, a in sorted(cfg.aliases.items())]
        text = st.table([[r["alias"], f'{r["user"]}@{r["host"]}:{r["port"]}', ",".join(r["egress_cidrs"]) or "-",
                          r["fingerprint"]] for r in rows], ["ALIAS", "TARGET", "EGRESS", "FINGERPRINT"])
        st.out(rows, text)


@alias_app.command("test")
def test(ctx: typer.Context, name: Annotated[str | None, typer.Argument()] = None,
         all_: Annotated[bool, typer.Option("--all")] = False) -> None:
    st = S(ctx)
    with st.guard():
        cfg = st.cfg()
        if all_ == (name is not None):
            raise typer.BadParameter("give exactly one of NAME or --all")
        names = sorted(cfg.aliases) if all_ else [str(name)]
        for n in names:
            if n not in cfg.aliases:
                raise ConfigError(f"unknown alias {n!r}")
        ex = st.svc.executor(cfg)
        results: list[dict[str, object]] = []
        first: SshError | None = None

        async def go() -> None:
            nonlocal first
            for n in names:
                try:
                    r = await ex.probe(n)
                    ok = r.exit_status == 0 and GATE_OK in r.stdout
                    results.append({"alias": n, "ok": ok, "detail": r.stdout.strip() or r.stderr.strip()})
                    if not ok and first is None:
                        first = SshError(f"probe failed for {n}: {(r.stderr or r.stdout).strip()[:200]}")
                except (SshError, HostKeyMismatchError) as e:
                    results.append({"alias": n, "ok": False, "detail": f"{e.code}: {e}"})
                    first = first or e
        st.run(go())
        text = "\n".join(f'{r["alias"]}: {"ok" if r["ok"] else "FAIL"} {r["detail"]}' for r in results)
        if first is not None:
            raise first.__class__(text)
        st.out(results, text)


def register(app: typer.Typer) -> None:
    app.add_typer(alias_app, name="alias")
