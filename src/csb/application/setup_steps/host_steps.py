"""Host-level steps: legacy, preflight, service_user, install, cloudflared, units."""
from __future__ import annotations

from csb.errors import CsbError, SetupBlockedError
from csb.ports import SetupContext, StepState

from .base import Step, blocked, done, pending


class Legacy(Step):
    """Runs FIRST when an old (gate/vault) install is found; also standalone as `csb migrate`."""
    id, title, needs = "legacy", "Old installation cleanup", ()

    def _dry(self, ctx: SetupContext) -> bool:
        return bool(ctx.answers.get("dry_run"))

    async def detect(self, ctx: SetupContext) -> StepState:
        inv = self.d.host.legacy_found()
        reloc = self.d.migrate is not None and self.d.migrate.needs_relocation(ctx)
        if not (inv.targets or inv.local_paths or inv.old_config or reloc):
            return done("none found")
        if reloc and not (inv.targets or inv.local_paths or inv.old_config):
            if not self._dry(ctx) and not self.d.host.is_root():
                return blocked("config is in a location the service user controls; root needed to move it", self.d.rerun_command)
            return pending("config must move to a root-owned location")
        if self._dry(ctx):  # must be PENDING: a "done" detect makes the runner skip run() and the plan is never printed
            return pending(f"dry run: {len(inv.targets)} target(s), {len(inv.local_paths)} local artefact(s)")
        if not self.d.host.is_root():
            return blocked("old installation found; root needed to migrate", self.d.rerun_command)
        return pending(f"{len(inv.targets)} target(s), {len(inv.local_paths)} local artefact(s)")

    async def verify(self, ctx: SetupContext) -> StepState:
        return done("dry run") if self._dry(ctx) else await self.detect(ctx)

    async def run(self, ctx: SetupContext) -> None:
        if self.d.migrate is None:
            raise SetupBlockedError("migration unavailable", step=self.id, fix_hint="sudo csb migrate")
        rep = await self.d.migrate.run(ctx, dry_run=self._dry(ctx))
        if rep is not None and rep.skipped_targets:
            self.d.prompter.notice("Targets NOT cleaned (finish them by hand; their csb key is gone locally, stale lines are inert)",
                                   [f"{a}: {why}" for a, why in rep.skipped_targets])


class Preflight(Step):
    id, title, needs = "preflight", "Preflight checks", ("legacy",)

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


class Units(Step):
    """Daemon unit (hardened, linger) + executor socket/service units + host hardening (audit seal; WSL automount only when allowed)."""
    id, title, needs = "units", "systemd units", ("install", "config", "executor")

    def _allow(self, ctx: SetupContext) -> bool:
        return bool(ctx.answers.get("allow_wsl_automount", ctx.opts.allow_wsl_automount))

    async def detect(self, ctx: SetupContext) -> StepState:
        if not self.d.host.unit_ready():
            return pending("daemon/executor units, linger or enable missing")
        return done() if self.d.host.harden_clean(allow_wsl_automount=self._allow(ctx)) else pending("hardening items pending")

    async def run(self, ctx: SetupContext) -> None:
        user = ctx.opts.service_user
        owner = str(ctx.answers.get("owner") or self.d.host.owner_name())
        self.d.prov.install_unit(user)
        self.d.prov.install_executor_units(owner, user)
        allow = ctx.opts.allow_wsl_automount
        p = self.d.probe
        if not allow and not ctx.opts.assume_yes and p.is_wsl() and p.mnt_writable_exposed():
            allow = self.d.prompter.confirm(
                "Change WSL automount (affects the whole distro)?",
                "/mnt/c is writable from the service; the fix changes automount options for every process in this distro", False)
        ctx.answers["allow_wsl_automount"] = allow
        ctx.answers["harden_actions"] = list(self.d.prov.harden(allow_wsl_automount=allow))
