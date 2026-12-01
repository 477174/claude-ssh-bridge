"""Host-level steps: preflight, service_user, install, cloudflared, unit, harden."""
from __future__ import annotations

from csb.errors import CsbError, SetupBlockedError
from csb.ports import SetupContext, StepState

from .base import Step, blocked, done, pending


class Preflight(Step):
    id, title, needs = "preflight", "Preflight checks", ()

    async def detect(self, ctx: SetupContext) -> StepState:
        h = self.d.host
        if not h.is_root():
            return blocked("not running as root", self.d.rerun_command)
        miss = list(h.missing_tools())
        if miss:
            return blocked("missing: " + ", ".join(miss), "install the missing tools: " + ", ".join(miss))
        return done()

    async def run(self, ctx: SetupContext) -> None:
        st = await self.detect(ctx)
        raise SetupBlockedError(st.detail, step=self.id, fix_hint=st.fix_hint or "")


class ServiceUser(Step):
    id, title, needs = "service_user", "Service user", ("preflight",)

    async def detect(self, ctx: SetupContext) -> StepState:
        u = ctx.opts.service_user
        return done(u) if self.d.host.service_user_exists(u) else pending(f"user {u} missing")

    async def run(self, ctx: SetupContext) -> None:
        self.d.prov.ensure_service_user(ctx.opts.service_user)


class Install(Step):
    id, title, needs = "install", "Install tree", ("service_user",)

    async def detect(self, ctx: SetupContext) -> StepState:
        return done() if self.d.host.install_ok(ctx.opts.service_user) else pending("tree/pointers missing or outdated")

    async def run(self, ctx: SetupContext) -> None:
        root = self.d.prov.install_tree(ctx.opts.service_user)
        self.d.prov.write_pointers(ctx.config_path, root)
        ctx.answers["install_root"] = str(root)


class Cloudflared(Step):
    id, title, needs = "cloudflared", "cloudflared", ("preflight",)

    async def detect(self, ctx: SetupContext) -> StepState:
        i = self.d.probe.cloudflared()
        if not i.binary:
            return pending("not installed")
        if i.latest is None:
            return done(f"{i.version} (latest unknown/offline)")
        return done(i.version or "") if i.version == i.latest else pending(f"{i.version} -> {i.latest}")

    async def run(self, ctx: SetupContext) -> None:
        try:
            ctx.answers["cloudflared_version"] = self.d.prov.update_cloudflared()
        except CsbError:
            if not self.d.probe.cloudflared().binary:
                raise
            ctx.answers.setdefault("warnings", []).append("cloudflared update failed; keeping the installed version")

    async def verify(self, ctx: SetupContext) -> StepState:
        return done() if self.d.probe.cloudflared().binary else pending("not installed")


class Unit(Step):
    id, title, needs = "unit", "systemd unit", ("install", "config")

    async def detect(self, ctx: SetupContext) -> StepState:
        return done() if self.d.host.unit_ready() else pending("unit/linger/enable missing")

    async def run(self, ctx: SetupContext) -> None:
        self.d.prov.install_unit(ctx.opts.service_user)


class Harden(Step):
    id, title, needs = "harden", "Hardening", ("unit",)

    def _allow(self, ctx: SetupContext) -> bool:
        return bool(ctx.answers.get("allow_wsl_automount", ctx.opts.allow_wsl_automount))

    async def detect(self, ctx: SetupContext) -> StepState:
        return done() if self.d.host.harden_clean(allow_wsl_automount=self._allow(ctx)) else pending("hardening items pending")

    async def run(self, ctx: SetupContext) -> None:
        allow = ctx.opts.allow_wsl_automount
        p = self.d.probe
        if not allow and not ctx.opts.assume_yes and p.is_wsl() and p.mnt_writable_exposed():
            allow = self.d.prompter.confirm(
                "Change WSL automount (affects the whole distro)?",
                "/mnt/c is writable from the service; the fix changes automount options for every process in this distro", False)
        ctx.answers["allow_wsl_automount"] = allow
        ctx.answers["harden_actions"] = list(self.d.prov.harden(allow_wsl_automount=allow))
