"""Daemon-side steps: daemon, keys, totp, targets, aliastest, connector, doctor. Secrets (passphrase, TOTP code/URI) never leave locals."""
from __future__ import annotations

from csb.config.schema import MCP_PATH
from csb.errors import CsbError, SetupBlockedError
from csb.ports import PendingConsent, SetupContext, StepState

from .base import Step, done, pending

TOTP_ATTEMPTS = 3
CLAUDE_STEPS = ("Claude Desktop: Settings > Connectors > Add custom connector, paste the URL, "
                "sign in with your authenticator code, then come back here.")


class Daemon(Step):
    id, title, needs = "daemon", "Daemon unlocked", ("unit",)

    async def detect(self, ctx: SetupContext) -> StepState:
        dc = self.d.daemon
        if not dc.reachable():
            return pending("daemon not running")
        return pending("locked") if dc.locked() else done()

    async def run(self, ctx: SetupContext) -> None:
        creating = not self.d.host.vault_exists()
        p = self.d.prompter
        pw = (p.secret_twice("Choose the unlock passphrase", "encrypts the vault; asked every time the bridge is switched on") if creating
              else p.secret("Unlock passphrase", "unlocks the existing vault"))
        try:
            await self.d.daemon.start_unlocked(pw)
        finally:
            del pw


class Keys(Step):
    id, title, needs = "keys", "Bridge + ticket keys", ("daemon", "config")

    async def detect(self, ctx: SetupContext) -> StepState:
        return done() if self.d.host.keys_present() else pending("keys missing")

    async def run(self, ctx: SetupContext) -> None:
        await self.d.host.ensure_keys()


class Totp(Step):
    id, title, needs = "totp", "Authenticator (TOTP)", ("daemon",)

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


class Targets(Step):
    id, title, needs = "targets", "Target gates", ("daemon", "hostkeys", "aliases", "keys")

    async def _missing(self, ctx: SetupContext) -> list[str]:
        declined = set(ctx.answers.get("targets_declined", ()))
        return [a for a in ctx.answers.get("aliases", ()) if a not in declined and not await self.d.host.target_installed(a)]

    async def detect(self, ctx: SetupContext) -> StepState:
        if not ctx.answers.get("aliases"):
            return pending("no aliases")
        m = await self._missing(ctx)
        return pending("to install: " + ", ".join(m)) if m else done()

    async def run(self, ctx: SetupContext) -> None:
        declined: list[str] = ctx.answers.setdefault("targets_declined", [])
        for a in await self._missing(ctx):
            plan = await self.d.host.target_plan(a)
            if not ctx.opts.assume_yes and not self.d.prompter.confirm(f"Install on {a}?", plan, True):
                declined.append(a)
                continue
            await self.d.host.install_target(a)


class AliasTest(Step):
    id, title, needs = "aliastest", "Alias test", ("targets",)

    async def _failing(self, ctx: SetupContext) -> list[str]:
        declined = set(ctx.answers.get("targets_declined", ()))
        return [a for a in ctx.answers.get("aliases", ()) if a not in declined and not await self.d.host.alias_test(a)]

    async def detect(self, ctx: SetupContext) -> StepState:
        f = await self._failing(ctx)
        return pending("failing: " + ", ".join(f)) if f else done()

    async def run(self, ctx: SetupContext) -> None:
        f = await self._failing(ctx)
        if f:
            raise SetupBlockedError("alias test failed: " + ", ".join(f), step=self.id, fix_hint=f"csb alias test {f[0]}")


class Connector(Step):
    id, title, needs = "connector", "Connector + consent", ("totp", "dns")

    def _url(self, ctx: SetupContext) -> str | None:
        h = ctx.answers.get("hostname")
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
        p, dc = self.d.prompter, self.d.daemon
        await self.d.host.bridge_on()  # the client can only reach us (and a doctor can only see the vault) while the bridge is ON
        p.notice("Add the connector in Claude Desktop", [f"URL: {url}", *CLAUDE_STEPS.splitlines()])
        if ctx.opts.skip_consent:
            ctx.answers["consent"] = "skipped"
            return

        async def poll() -> PendingConsent | None:
            pc = await dc.pending_consents()
            return pc[0] if pc else None

        pc = await p.wait_consent(poll, ctx.opts.consent_timeout_s)
        if pc is None:
            ctx.answers["consent"] = "skipped"  # later: csb pending / csb approve
            return
        ok = p.confirm(f"Approve {pc.client_name} from {pc.ip or 'unknown IP'}?", "authorizes this client to use the bridge", False)
        await dc.decide_consent(pc.consent_request_id, ok)
        ctx.answers["consent"] = "approved" if ok else "denied"

    async def verify(self, ctx: SetupContext) -> StepState:
        return done(str(ctx.answers.get("consent", ""))) if ctx.answers.get("consent") else await self.detect(ctx)


class Doctor(Step):
    id, title = "doctor", "Doctor"
    needs = ("preflight", "service_user", "install", "cloudflared", "aliases", "tunnel", "hostkeys", "config", "creds", "dns", "egress",
             "keys", "unit", "harden", "daemon", "totp", "targets", "aliastest", "connector")

    async def detect(self, ctx: SetupContext) -> StepState:
        f = await self.d.host.doctor_failures()
        ctx.answers["doctor_failures"] = list(f)
        return pending(f"{len(f)} failing: " + "; ".join(f)) if f else done()

    async def run(self, ctx: SetupContext) -> None:
        f = await self.d.host.doctor_failures()
        if f:
            raise SetupBlockedError("doctor reports failures: " + "; ".join(f), step=self.id, fix_hint="csb doctor")
