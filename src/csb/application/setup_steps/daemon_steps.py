"""Daemon-side steps: totp, connector, doctor. Secrets (TOTP code/URI) never leave locals."""
from __future__ import annotations

from csb.config.generators.connector import claude_steps
from csb.config.schema import MCP_PATH
from csb.errors import CsbError, SetupBlockedError
from csb.ports import SetupContext, StepState

from .base import Step, cfg_of, done, pending

TOTP_ATTEMPTS = 3


class Totp(Step):
    id, title, needs = "totp", "Authenticator (TOTP)", ("units",)

    async def detect(self, ctx: SetupContext) -> StepState:
        return done() if self.d.host.totp_confirmed() else pending("not confirmed")

    async def run(self, ctx: SetupContext) -> None:
        uri = await self.d.daemon.enrol_totp()
        self.d.prompter.show_qr(uri)  # terminal only, never written to a file
        del uri
        last: CsbError | None = None
        for _ in range(TOTP_ATTEMPTS):
            code = self.d.prompter.code("6-digit code from your authenticator", "proves the authenticator works")
            try:
                await self.d.daemon.confirm_totp(code)
                return
            except CsbError as e:
                last = e
            finally:
                del code
        raise SetupBlockedError("TOTP code rejected", step=self.id, fix_hint="re-run `sudo csb setup --reconfigure totp` and scan the new QR") from last


class Connector(Step):
    """Prints the exact Claude instructions and waits for the first authorized grant. No consent prompt (TOTP alone authorizes)."""
    id, title, needs = "connector", "Connector (Claude)", ("totp", "tunnel", "units")

    def _url(self, ctx: SetupContext) -> str | None:
        h = ctx.answers.get("hostname")
        if not h:
            cfg = cfg_of(self.d, ctx)
            h = cfg.tunnel.hostname if cfg else None
        if h:
            ctx.answers["connector_url"] = f"https://{h}{MCP_PATH}"
        return ctx.answers.get("connector_url")

    async def detect(self, ctx: SetupContext) -> StepState:
        self._url(ctx)
        return done("client authorized") if await self.d.host.has_grants() else pending("no client authorized yet")

    async def run(self, ctx: SetupContext) -> None:
        url = self._url(ctx)
        if not url:
            raise SetupBlockedError("no hostname", step=self.id, fix_hint="sudo csb setup --reconfigure tunnel")
        h, p = self.d.host, self.d.prompter
        set_bridge = getattr(h, "set_bridge", None)  # optional adapter extension: tunnel + executor ON while waiting (see docs/contract-requests/SM-D.md)
        was_on = await h.executor_on()
        if set_bridge is not None and not was_on:
            await set_bridge(True)
        p.notice("Add the connector in Claude", claude_steps(url))
        granted = False
        try:
            if ctx.opts.first_grant_timeout_s > 0:
                granted = await p.wait_first_grant(h.has_grants, ctx.opts.first_grant_timeout_s)
        finally:
            if set_bridge is not None and not was_on and not granted:
                await set_bridge(False)  # nothing was granted: nothing to lose by switching off
        ctx.answers["first_grant"] = granted
        p.notice("Connected" if granted else "No client connected yet",
                 ["The bridge is ON; run `sudo csb off` when you are done." if granted and not was_on
                  else "Connect later with the steps above, then `sudo csb on`."])

    async def verify(self, ctx: SetupContext) -> StepState:
        return done("authorized" if ctx.answers["first_grant"] else "skipped") if "first_grant" in ctx.answers else await self.detect(ctx)


class Doctor(Step):
    id, title = "doctor", "Doctor + alias probes"
    needs = ("preflight", "service_user", "install", "cloudflared", "aliases", "executor", "tunnel", "config", "units", "totp", "connector")

    async def detect(self, ctx: SetupContext) -> StepState:
        f = list(await self.d.host.doctor_failures())
        ctx.answers["doctor_failures"] = f
        if f:
            return pending(f"{len(f)} failing: " + "; ".join(f))
        if not ctx.opts.check_only and not ctx.answers.get("aliases_probed"):
            return pending("alias probes pending")
        return done()

    async def run(self, ctx: SetupContext) -> None:
        owner = str(ctx.answers.get("owner") or self.d.host.owner_name())
        bad = [a for a in ctx.answers.get("aliases", ()) if not await self.d.host.alias_test(a)]  # executor ON temporarily, restored
        ctx.answers["aliases_probed"] = True
        if bad:
            raise SetupBlockedError("alias probe failed: " + ", ".join(bad), step=self.id,
                                    fix_hint=f"as {owner}, run `ssh {bad[0]} true` once (accepts the host key, checks the key/agent)")
        f = list(await self.d.host.doctor_failures())
        if f:
            raise SetupBlockedError("doctor reports failures: " + "; ".join(f), step=self.id, fix_hint="csb doctor")
