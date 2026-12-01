"""Config-side steps: aliases, tunnel, hostkeys, config, creds, dns, egress."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from csb.errors import ConfigError, SetupBlockedError
from csb.ports import SetupContext, StepState

from .base import Step, blocked, cfg_of, done, pending
from .render import render_config


def _cidr(ip: str) -> str:
    return f"{ip}/{128 if ':' in ip else 32}"


class Aliases(Step):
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
            chosen = self.d.prompter.checklist("Aliases to expose to the bridge", "only these hosts become reachable",
                                               [(a, "") for a in cands], [a for a in configured if a in cands])
        if not chosen:
            raise SetupBlockedError("no alias selected", step=self.id, fix_hint="csb setup --aliases a,b")
        ctx.answers["aliases"] = tuple(chosen)

    async def verify(self, ctx: SetupContext) -> StepState:
        return done() if ctx.answers.get("aliases") else pending("none selected")


class Tunnel(Step):
    id, title, needs = "tunnel", "Tunnel + hostname", ("cloudflared",)

    async def detect(self, ctx: SetupContext) -> StepState:
        cfg = cfg_of(self.d, ctx)
        if cfg and cfg.tunnel.name and cfg.tunnel.credentials_file:
            if (ctx.opts.hostname in (None, cfg.tunnel.hostname)) and (ctx.opts.tunnel_name in (None, cfg.tunnel.name)):
                ctx.answers.update(hostname=cfg.tunnel.hostname, tunnel_name=cfg.tunnel.name)
                return done(cfg.tunnel.hostname)
        return pending("no tunnel/hostname configured")

    async def run(self, ctx: SetupContext) -> None:
        info, o = self.d.probe.cloudflared(), ctx.opts
        usable = [t for t in info.tunnels if t[2] is not None]
        pick = next((t for t in usable if t[0] == o.tunnel_name), None) if o.tunnel_name else (usable[0] if usable else None)
        if pick:
            name, _tid, creds = pick
        elif info.cert_pem:
            name = o.tunnel_name or f"csb-{self.d.host.owner_name()}"
            _tid, creds = self.d.prov.create_tunnel(name)
        else:
            raise SetupBlockedError("no tunnel and no cloudflared login", step=self.id, fix_hint="run `sudo cloudflared tunnel login`, then re-run")
        hostname = o.hostname
        if hostname is None:
            proposal = f"csb-{self.d.host.owner_name()}.{info.zones[0]}" if info.zones else None
            if proposal and o.assume_yes and len(info.zones) == 1:
                hostname = proposal
            else:  # ask only when ambiguous (several zones) or nothing to propose; --yes with several zones accepts the first
                hostname = proposal if (proposal and o.assume_yes) else self.d.prompter.text(
                    "Public hostname", "the address Claude connects to", proposal)
        ctx.answers.update(hostname=hostname, tunnel_name=name, tunnel_creds_src=str(creds))

    async def verify(self, ctx: SetupContext) -> StepState:
        return done() if ctx.answers.get("hostname") and ctx.answers.get("tunnel_name") else pending("incomplete")


class HostKeys(Step):
    id, title, needs = "hostkeys", "Host keys", ("aliases",)

    async def detect(self, ctx: SetupContext) -> StepState:
        cfg = cfg_of(self.d, ctx)
        names = ctx.answers.get("aliases", ())
        if cfg and names and all(n in cfg.aliases and cfg.aliases[n].host_key for n in names):
            return done()
        if names and all(n in ctx.answers.get("hostkeys", {}) for n in names):
            return done()
        return pending("not pinned")

    async def run(self, ctx: SetupContext) -> None:
        cfg = cfg_of(self.d, ctx)
        pins: dict[str, tuple[str, str]] = ctx.answers.setdefault("hostkeys", {})
        for a in ctx.answers["aliases"]:
            if a in pins or (cfg and a in cfg.aliases and cfg.aliases[a].host_key):
                continue
            chk = await self.d.probe.host_key(a)
            if chk.status != "match":
                ok = (not ctx.opts.assume_yes) and self.d.prompter.confirm(
                    f"Pin {chk.status} host key of {a} ({chk.fingerprint})?", "the key differs from / is absent in known_hosts", False)
                if not ok:
                    raise SetupBlockedError(f"host key of {a} not trusted", step=self.id,
                                            fix_hint=f"verify the fingerprint {chk.fingerprint} out of band, then re-run interactively")
            pins[a] = (chk.fingerprint, await self.d.host.host_key_line(a))


class Config(Step):
    id, title, needs = "config", "Configuration", ("install", "aliases", "tunnel", "hostkeys")

    async def _egress(self) -> tuple[str, ...]:
        ip = await self.d.probe.egress_ip()
        return (_cidr(ip),) if ip else ()

    async def detect(self, ctx: SetupContext) -> StepState:
        st = self.d.host.config_state(ctx.config_path)
        if st.status != "ok":
            return pending(st.detail or st.status)
        a = ctx.answers
        if (a.get("aliases") and set(a["aliases"]) != set(st.cfg.aliases)) or (a.get("hostname") and a["hostname"] != st.cfg.tunnel.hostname):
            return pending("differs from selected answers")
        return done()

    async def _write(self, ctx: SetupContext, cidrs: tuple[str, ...]) -> None:
        cfg, a = cfg_of(self.d, ctx), ctx.answers
        pins = a.get("hostkeys", {})
        al: dict[str, dict[str, Any]] = {}
        for n in a["aliases"]:
            r = await self.d.resolver.resolve(n)
            e: dict[str, Any] = {"host": r.hostname, "user": r.user or self.d.host.owner_name(), "port": r.port, "egress_cidrs": list(cidrs)}
            if n in pins:
                e["host_key_fingerprint"], e["host_key"] = pins[n]
            al[n] = e
        text = render_config(cfg, service_user=ctx.opts.service_user, hostname=a["hostname"], tunnel_name=a["tunnel_name"],
                             credentials_file=str(self.d.host.creds_path(ctx.opts.service_user, a["tunnel_name"])), aliases=al)
        self.d.prov.write_config(ctx.opts.service_user, ctx.config_path, text)

    async def run(self, ctx: SetupContext) -> None:
        await self._write(ctx, await self._egress())


class Creds(Step):
    id, title, needs = "creds", "Tunnel credentials", ("tunnel", "config")

    async def detect(self, ctx: SetupContext) -> StepState:
        n = ctx.answers.get("tunnel_name")
        return done() if n and self.d.host.creds_present(ctx.opts.service_user, n) else pending("not copied")

    async def run(self, ctx: SetupContext) -> None:
        a = ctx.answers
        src = a.get("tunnel_creds_src")
        if not src:
            src = next((t[2] for t in self.d.probe.cloudflared().tunnels if t[0] == a["tunnel_name"] and t[2]), None)
        if not src:
            raise SetupBlockedError("tunnel credentials not found", step=self.id, fix_hint="re-create the tunnel: `sudo csb setup --reconfigure tunnel`")
        self.d.prov.copy_tunnel_credentials(Path(src), ctx.opts.service_user)


class Dns(Step):
    id, title, needs = "dns", "DNS route", ("tunnel",)

    async def detect(self, ctx: SetupContext) -> StepState:
        h = ctx.answers.get("hostname")
        return done() if h and self.d.host.dns_routed(h) else pending("not routed")

    async def run(self, ctx: SetupContext) -> None:
        self.d.prov.route_dns(ctx.answers["tunnel_name"], ctx.answers["hostname"])


class Egress(Step):
    id, title, needs = "egress", "Egress pin", ("config",)

    async def detect(self, ctx: SetupContext) -> StepState:
        ip = await self.d.probe.egress_ip()
        if not ip:
            return blocked("cannot determine the egress IP", "check connectivity, then re-run `sudo csb setup`")
        cfg = cfg_of(self.d, ctx)
        if cfg and all(tuple(a.egress_cidrs) == (_cidr(ip),) for a in cfg.aliases.values()):
            return done(ip)
        return pending(f"egress is {ip}")

    async def run(self, ctx: SetupContext) -> None:
        cfg, ip = cfg_of(self.d, ctx), await self.d.probe.egress_ip()
        if cfg is None or not ip:
            raise SetupBlockedError("config or egress unavailable", step=self.id, fix_hint="re-run `sudo csb setup`")
        ctx.answers.setdefault("aliases", tuple(cfg.aliases))
        ctx.answers.setdefault("hostname", cfg.tunnel.hostname)
        ctx.answers.setdefault("tunnel_name", cfg.tunnel.name)
        await Config(self.d)._write(ctx, (_cidr(ip),))
