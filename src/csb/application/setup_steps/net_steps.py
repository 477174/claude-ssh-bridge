"""Config-side steps: aliases, executor, tunnel (reuse/create + DNS route + credential copy), config."""
from __future__ import annotations

from pathlib import Path

from csb.errors import ConfigError, SetupBlockedError
from csb.ports import SetupContext, StepState

from .base import Step, cfg_of, done, pending
from .render import render_config


def owner_of(step: Step, ctx: SetupContext) -> str:
    return str(ctx.answers.get("owner") or ctx.opts.owner or step.d.host.owner_name())


class Aliases(Step):
    """The ONLY question besides TOTP: which of the OWNER's ssh aliases to expose."""
    id, title, needs = "aliases", "Aliases to expose", ("preflight",)

    async def detect(self, ctx: SetupContext) -> StepState:
        cfg = cfg_of(self.d, ctx)
        have = tuple(cfg.aliases) if cfg else ()
        if have and (ctx.opts.aliases is None or set(ctx.opts.aliases) == set(have)):
            ctx.answers["aliases"] = have
            return done(", ".join(have))
        return pending("none selected")

    async def run(self, ctx: SetupContext) -> None:
        cfg = cfg_of(self.d, ctx)
        configured = tuple(cfg.aliases) if cfg else ()
        cands = list(await self.d.probe.ssh_aliases())
        if ctx.opts.aliases is not None:
            bad = [a for a in ctx.opts.aliases if a not in cands]
            if bad:
                raise ConfigError(f"unknown ssh alias(es): {', '.join(bad)}", fix_hint="define them in the owner's ssh config")
            chosen = list(ctx.opts.aliases)
        else:
            chosen = self.d.prompter.checklist("Aliases to expose to the bridge", "only these hosts become reachable (from the owner's ssh config)",
                                               [(a, "") for a in cands], [a for a in configured if a in cands])
        if not chosen:
            raise SetupBlockedError("no alias selected", step=self.id, fix_hint="csb setup --aliases a,b")
        ctx.answers["aliases"] = tuple(chosen)

    async def verify(self, ctx: SetupContext) -> StepState:
        return done() if ctx.answers.get("aliases") else pending("none selected")


class Executor(Step):
    """Owner detection: the account whose ~/.ssh the executor uses (--owner > SUDO_USER > root). No question."""
    id, title, needs = "executor", "Executor owner", ("preflight",)

    async def detect(self, ctx: SetupContext) -> StepState:
        owner = owner_of(self, ctx)
        cfg = cfg_of(self.d, ctx)
        if cfg and cfg.executor.owner == owner:
            ctx.answers["owner"] = owner
            return done(owner)
        return pending(f"owner -> {owner}")

    async def run(self, ctx: SetupContext) -> None:
        ctx.answers["owner"] = owner_of(self, ctx)

    async def verify(self, ctx: SetupContext) -> StepState:
        return done(str(ctx.answers["owner"])) if ctx.answers.get("owner") else pending("owner unknown")


class Tunnel(Step):
    id, title, needs = "tunnel", "Tunnel, DNS, credential", ("cloudflared", "service_user")

    def _state(self, ctx: SetupContext) -> tuple[str | None, str | None, bool, bool]:
        cfg, o, h = cfg_of(self.d, ctx), ctx.opts, self.d.host
        name = o.tunnel_name or (cfg.tunnel.name if cfg else None)
        hostname = o.hostname or (cfg.tunnel.hostname if cfg else None)
        creds = bool(name and h.creds_present(o.service_user, name))
        return name, hostname, creds, bool(hostname and h.dns_routed(hostname))

    async def detect(self, ctx: SetupContext) -> StepState:
        cfg = cfg_of(self.d, ctx)
        name, hostname, creds, dns = self._state(ctx)
        if cfg and cfg.tunnel.name == name and cfg.tunnel.hostname == hostname and creds and dns:
            ctx.answers.update(hostname=hostname, tunnel_name=name)
            return done(hostname or "")
        return pending("tunnel/credential/DNS incomplete")

    async def run(self, ctx: SetupContext) -> None:
        o, info = ctx.opts, self.d.probe.cloudflared()
        name, hostname, creds_ok, dns_ok = self._state(ctx)
        src: Path | None = None
        if not creds_ok:
            usable = [t for t in info.tunnels if t[2] is not None]
            pick = next((t for t in usable if t[0] == name), None) if name else (usable[0] if usable else None)
            if pick:
                name, _tid, src = pick
            elif info.cert_pem:
                name = name or f"csb-{self.d.host.owner_name()}"
                _tid, src = self.d.prov.create_tunnel(name)
            else:
                raise SetupBlockedError("no tunnel and no cloudflared login", step=self.id,
                                        fix_hint="run `sudo cloudflared tunnel login`, then re-run")
        if hostname is None:
            proposal = f"csb-{self.d.host.owner_name()}.{info.zones[0]}" if info.zones else None
            hostname = proposal if (proposal and o.assume_yes) else self.d.prompter.text(
                "Public hostname", "the address Claude connects to", proposal)
        assert name is not None
        if src is not None:
            self.d.prov.copy_tunnel_credentials(src, o.service_user)  # -> the service user's STATE dir (never the root-owned config dir)
        if not dns_ok or hostname != self._state(ctx)[1]:
            self.d.prov.route_dns(name, hostname)
        ctx.answers.update(hostname=hostname, tunnel_name=name)

    async def verify(self, ctx: SetupContext) -> StepState:
        a, h = ctx.answers, self.d.host
        ok = a.get("hostname") and a.get("tunnel_name") and h.creds_present(ctx.opts.service_user, a["tunnel_name"]) and h.dns_routed(a["hostname"])
        return done() if ok else pending("incomplete")


class Config(Step):
    id, title, needs = "config", "Configuration", ("install", "aliases", "executor", "tunnel")

    async def detect(self, ctx: SetupContext) -> StepState:
        st = self.d.host.config_state(ctx.config_path)
        if st.status != "ok":
            return pending(st.detail or st.status)
        a = ctx.answers
        if a.get("migrated") and not a.get("config_written"):
            return pending("converted config needs re-apply with the new install")
        if ((a.get("aliases") and set(a["aliases"]) != set(st.cfg.aliases))
                or (a.get("hostname") and a["hostname"] != st.cfg.tunnel.hostname)
                or (a.get("owner") and a["owner"] != st.cfg.executor.owner)):
            return pending("differs from selected answers")
        return done()

    async def run(self, ctx: SetupContext) -> None:
        a = ctx.answers
        text = render_config(cfg_of(self.d, ctx), service_user=ctx.opts.service_user, hostname=a["hostname"], tunnel_name=a["tunnel_name"],
                             owner=str(a["owner"]), aliases=list(a["aliases"]))
        self.d.prov.write_config(ctx.opts.service_user, ctx.config_path, text)  # root-owned, group service user, 0640; then `config apply`
        a["config_written"] = True
