"""csb target authorized-key|plan|install|uninstall|status|refresh-source|rotate-ticket-key|prune-backups."""
from __future__ import annotations

import os
from typing import Annotated, Any

import typer

from csb.cli.state import S, State
from csb.config.generators import authorized_keys
from csb.domain.egress import egress_allowed, refreshed_cidrs
from csb.errors import AliasNotAllowedError, ConfigError, UserAbortError

target_app = typer.Typer(help="Install/inspect the restricted key + gate on a target", no_args_is_help=True)
Via = Annotated[str | None, typer.Option("--via", help="existing ssh alias with admin access (default: the alias itself)")]


def _confirm_cb(st: State, assume_yes: bool):  # type: ignore[no-untyped-def]
    async def confirm(plan: str) -> bool:
        st.show_plan("Plan", plan)
        return st.confirm("Apply this plan to the target?", assume_yes=assume_yes)
    return confirm


def _admin(st: State, assume_yes: bool | None = None) -> Any:
    """TargetAdmin: as root the owner's own ssh context + the unlocked daemon's vault (never an App built as root); else the App's."""
    confirm = _confirm_cb(st, st.yes if assume_yes is None else assume_yes)
    if os.geteuid() == 0 and st.rt.root_targets is not None:
        return st.rt.root_targets(st.config, confirm)
    return st.app(confirm).targets


@target_app.command("authorized-key")
def authorized_key(ctx: typer.Context, alias: str) -> None:
    st = S(ctx)
    with st.guard():
        app = st.app()
        a = app.cfg.aliases.get(alias)
        if a is None:
            raise AliasNotAllowedError(f"alias {alias!r} is not configured", alias=alias)
        line = authorized_keys.render(app.keys.show_pub(), a.egress_cidrs, allow_any_source=a.allow_any_source)
        st.out({"alias": alias, "authorized_key": line}, line)


@target_app.command("plan")
def plan(ctx: typer.Context, alias: str, via: Via = None) -> None:
    st = S(ctx)
    with st.guard():
        text = _admin(st).plan(alias, via=via or alias)
        st.out({"alias": alias, "plan": text}, text)


@target_app.command("install")
def install(ctx: typer.Context, alias: str, via: Via = None,
            dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
            new_key: Annotated[bool, typer.Option("--new-key", help="also replace an existing ticket key on the target")] = False,
            yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
    st = S(ctx)
    with st.guard():
        text = st.run(_admin(st, yes or st.yes).install(alias, via=via or alias, dry_run=dry_run, new_key=new_key))
        if dry_run:
            st.out({"alias": alias, "dry_run": True, "plan": text}, text)
        else:
            st.out({"alias": alias, "installed": True}, f"installed on {alias}; verify: csb alias test {alias}")


@target_app.command("uninstall")
def uninstall(ctx: typer.Context, alias: str, via: Via = None,
              yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
    st = S(ctx)
    with st.guard():
        st.run(_admin(st, yes or st.yes).uninstall(alias, via=via or alias))
        st.out({"alias": alias, "installed": False}, f"uninstalled from {alias}")


@target_app.command("status")
def status(ctx: typer.Context, alias: str, via: Via = None) -> None:
    st = S(ctx)
    with st.guard():
        res = dict(st.run(_admin(st).status(alias, via=via or alias)))
        st.out({"alias": alias, **res}, "\n".join(f"{k}: {v}" for k, v in res.items()))


@target_app.command("rotate-ticket-key")
def rotate_ticket_key(ctx: typer.Context, alias: str, via: Via = None,
                      yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
    """New ticket key: pushed to the target (root 0600, nonce store cleared), then used for new tickets. Needs your own ssh access (--via)."""
    st = S(ctx)
    with st.guard():
        st.run(_admin(st, yes or st.yes).rotate_ticket_key(alias, via=via or alias))
        st.out({"alias": alias, "rotated": True}, f"ticket key rotated on {alias}; verify: csb doctor")


@target_app.command("prune-backups")
def prune_backups(ctx: typer.Context, alias: str, via: Via = None,
                  keep: Annotated[int, typer.Option("--keep", min=0, help="newest csb backups to keep per file")] = 1,
                  dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
                  yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
    """Delete old csb-created *.csb-bak.<ts> backups (authorized_keys, gate.conf, csb-gate) on the target; nothing else is touched."""
    st = S(ctx)
    with st.guard():
        paths = list(st.run(_admin(st, yes or st.yes).prune_backups(alias, via=via or alias, keep=keep, dry_run=dry_run)))
        st.out({"alias": alias, "dry_run": dry_run, "paths": paths},
               "\n".join(f"{'would remove' if dry_run else 'removed'} {p}" for p in paths) or "nothing to prune")


@target_app.command("refresh-source")
def refresh_source(ctx: typer.Context, alias: Annotated[str | None, typer.Argument()] = None, via: Via = None,
                   all_: Annotated[bool, typer.Option("--all", help="every alias without allow_any_source")] = False,
                   keep_previous: Annotated[bool, typer.Option("--keep-previous", help="keep the old CIDRs next to the new one")] = False,
                   yes: Annotated[bool, typer.Option("--yes")] = False) -> None:
    """Egress IP changed: update egress_cidrs, re-install the csb authorized_keys block via your own ssh access, re-probe."""
    st = S(ctx)
    with st.guard():
        if (alias is None) == (not all_):
            raise ConfigError("give exactly one of <alias> or --all")
        app = st.app()
        cfg = app.cfg
        names = sorted(n for n, a in cfg.aliases.items() if not a.allow_any_source) if all_ else [alias or ""]
        changes: dict[str, tuple[str, ...]] = {}
        for n in names:
            if n not in cfg.aliases:
                raise AliasNotAllowedError(f"alias {n!r} is not configured", alias=n)
            ip = st.run(st.rt.egress_ip(app, n))
            if ip is None:
                raise ConfigError(f"cannot determine the current egress IP for {n!r}", alias=n)
            try:
                if not egress_allowed(ip, cfg.aliases[n].egress_cidrs):
                    changes[n] = refreshed_cidrs(ip, cfg.aliases[n].egress_cidrs, keep_previous)
            except ValueError as e:
                raise ConfigError(f"egress check returned an invalid IP for {n!r}") from e
        if not changes:
            st.out({"changed": []}, "egress IP already within every alias's egress_cidrs; nothing to do")
            return
        summary = "\n".join(f"  {n}: {', '.join(cfg.aliases[n].egress_cidrs) or '(none)'} -> {', '.join(c)}" for n, c in changes.items())
        if not st.confirm(f"Update egress_cidrs and re-install the csb authorized_keys block on the target(s)?\n{summary}\n",
                          assume_yes=yes or st.yes):
            raise UserAbortError("declined")
        store = st.store
        new = cfg.model_copy(update={"aliases": {n: a.model_copy(update={"egress_cidrs": changes[n]}) if n in changes else a
                                                 for n, a in cfg.aliases.items()}})
        store.save(new)
        st.reset(st.config)  # rebuild the app from the new config
        results: dict[str, Any] = {}
        try:
            app2 = st.app(_confirm_cb(st, True))  # already confirmed above
            for n, cidrs in changes.items():
                st.run(app2.targets.install(n, via=via or n))
                results[n] = {"egress_cidrs": list(cidrs), "installed": True}
        except BaseException:
            store.save(cfg)  # keep config consistent with what the targets accept
            raise
        for n in changes:
            results[n]["probe"] = st.run(app2.aliases.test(n))
        ok = all(r["probe"]["ok"] for r in results.values())
        st.out({"changed": results, "ok": ok},
               "\n".join(f"{n}: {r['egress_cidrs']} installed; probe {'ok' if r['probe']['ok'] else 'FAILED'}" for n, r in results.items())
               + "\nnext: as the service user run `csb config apply` (generated artefacts embed the config hash) and restart the service")
        if not ok:
            raise ConfigError("re-probe failed after refresh; run `csb doctor`")


def register(app: typer.Typer) -> None:
    app.add_typer(target_app, name="target")
