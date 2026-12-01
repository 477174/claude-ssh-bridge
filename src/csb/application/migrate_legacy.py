"""MigrateLegacy: v1 (gate/vault) install -> simple model, Amendment 13 §8. Fail-safe order, idempotent, `dry_run` supported.

stop + revoke -> copy the tunnel credential into the service user's state dir -> clean targets/local artefacts (LegacyCleaner)
-> convert the v1 config to schema 2 (written LAST: until then a re-run still sees the v1 config and finishes the job)."""
from __future__ import annotations

import tomllib
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, ValidationError

from csb.application.setup_steps.render import to_toml
from csb.config.schema import Config
from csb.errors import MigrationError, SetupBlockedError
from csb.events import GrantsRevoked, LegacyCleaned
from csb.ports import (
    Clock,
    EventBus,
    HostProvisioner,
    LegacyCleaner,
    LegacyInventory,
    LegacyReport,
    SetupContext,
    SetupHost,
    SetupPrompter,
)


class OldConfigView(Protocol):
    @property
    def path(self) -> Path: ...
    @property
    def text(self) -> str: ...


class LegacyFiles(Protocol):
    """Filesystem side of the migration (adapter: SystemLegacyFiles)."""
    def old_config(self, ctx_config: Path) -> OldConfigView | None: ...
    def old_credentials(self, inv: LegacyInventory) -> Path | None: ...
    def backup_config(self, old: OldConfigView) -> Path: ...  # copy to <path>.v1.bak (root 0600); returns it
    def install_config(self, path: Path, text: str, service_user: str) -> None: ...  # root-owned, group service user 0640, atomic, no apply
    def needs_relocation(self, ctx_config: Path) -> bool: ...
    def relocate_config(self, ctx_config: Path) -> Path | None: ...  # untrusted-location v2 config -> ctx_config (+backup, pointer); returns old path
    def retire_config(self, old: OldConfigView, new_path: Path) -> None: ...  # remove the old file when it is not the new path


def _filter(model: type[BaseModel], data: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in data.items():
        f = model.model_fields.get(k)
        if f is None:
            continue
        sub = f.annotation
        if isinstance(v, dict) and k == "aliases":
            out[k] = {n: {kk: vv for kk, vv in dict(a).items() if kk in {"read_patterns"}} for n, a in v.items() if isinstance(a, dict)}
        elif isinstance(v, dict) and isinstance(sub, type) and issubclass(sub, BaseModel):
            out[k] = _filter(sub, v)
        else:
            out[k] = v
    return out


_STATE_RELATIVE = (("tunnel", "credentials_file"), ("audit", "path"), ("auth", "builtin", "totp_secret_file"), ("auth", "builtin", "store_path"))


def v1_to_v2(text: str, *, owner: str) -> str:
    """Pure: v1 config text -> schema-2 TOML. Drops removed keys (offending values are dropped one by one), aliases keep name + read_patterns,
    secret/state paths become state-relative, executor.owner is set. Raises MigrationError when the result is not a valid v2 config."""
    try:
        raw = tomllib.loads(text)
    except ValueError as e:
        raise MigrationError("old config is not valid TOML") from e
    data = _filter(Config, raw)
    data["schema_version"] = 2
    data.setdefault("executor", {})["owner"] = owner
    data.setdefault("auth", {})["provider"] = "builtin"
    for path in _STATE_RELATIVE:
        node: Any = data
        for k in path[:-1]:
            node = node.get(k) if isinstance(node, dict) else None
        if isinstance(node, dict):
            node.pop(path[-1], None)
    if "credentials_file" in raw.get("tunnel", {}):
        data.setdefault("tunnel", {})["credentials_file"] = "tunnel-credentials.json"
    for _ in range(25):  # drop values the new schema rejects (e.g. old approval.mode), keep everything valid
        try:
            Config.model_validate(data)
            return to_toml(data)
        except ValidationError as e:
            err = e.errors()[0]
            loc = list(err["loc"])
            for i, part in enumerate(loc):
                if isinstance(part, int):  # a rejected list item (e.g. approval.channels = ["elicitation", "cli"]): drop the whole list
                    loc = loc[:i]
                    break
            d: Any = data
            for lk in loc[:-1]:
                d = d.get(lk) if isinstance(d, dict) else None
            if err["type"] == "missing" or loc[0] == "aliases" or not isinstance(d, dict) or loc[-1] not in d:  # never silently drop aliases
                raise MigrationError("old config cannot be converted: " + ".".join(str(x) for x in loc) + f" ({err['type']})") from None
            del d[loc[-1]]
    raise MigrationError("old config cannot be converted")


def _kind(p: Path) -> str:
    return "totp_seed" if p.name.startswith("totp") or "totp" in p.name.lower() else "local_path"


class MigrateLegacy:
    def __init__(self, *, host: SetupHost, cleaner: LegacyCleaner, prov: HostProvisioner, files: LegacyFiles, bus: EventBus, clock: Clock,
                 prompter: SetupPrompter, stop_services: Callable[[], Awaitable[None]], revoke_all: Callable[[], Awaitable[int]]) -> None:
        self.host, self.cleaner, self.prov, self.files = host, cleaner, prov, files
        self.bus, self.clock, self.prompter = bus, clock, prompter
        self.stop_services, self.revoke_all = stop_services, revoke_all

    @staticmethod
    def plan_lines(inv: LegacyInventory) -> list[str]:
        out = [f"target {a}: remove the csb block from authorized_keys (backup first), csb-gate, /etc/csb gate files" for a in inv.targets]
        out += [f"delete {p}" for p in inv.local_paths]
        if any(_kind(p) == "totp_seed" for p in inv.local_paths) or inv.old_config:
            out.append("TOTP: the old seed is discarded; you will enrol a new one")
        if inv.old_config:
            out.append("convert the old config to schema 2 (backup kept as config.toml.v1.bak)")
        return out

    def needs_relocation(self, ctx: SetupContext) -> bool:
        return self.files.needs_relocation(ctx.config_path)

    async def run(self, ctx: SetupContext, *, dry_run: bool = False) -> LegacyReport | None:
        if not dry_run:
            moved = self.files.relocate_config(ctx.config_path)
            if moved is not None:
                ctx.answers["config_relocated_from"] = str(moved)
                self.prompter.notice("Config relocated", [f"{moved} -> {ctx.config_path} (root-owned; backup {ctx.config_path}.relocated.bak)"])
        inv = self.host.legacy_found()
        if not (inv.targets or inv.local_paths or inv.old_config):
            return None
        owner = self.host.owner_name()
        self.prompter.notice("Old (gate/vault) installation found", self.plan_lines(inv))
        if dry_run:
            rep = await self.cleaner.clean(inv, owner=owner, dry_run=True)
            self.prompter.notice("Dry run: nothing changed", [f"would clean target {a}" for a in rep.cleaned_targets]
                                 + [f"skip {a}: {why}" for a, why in rep.skipped_targets] + [f"would delete {p}" for p in rep.removed_paths])
            return rep
        if not ctx.opts.assume_yes and not self.prompter.confirm("Migrate now?", "removes the old gate/vault artefacts (targets keep every non-csb line)", True):
            raise MigrationError("migration declined")
        user = ctx.opts.service_user
        await self.stop_services()  # 1. panic-equivalent
        n = await self.revoke_all()
        await self.bus.publish(GrantsRevoked(at=self.clock.now(), reason="migration", count=n))
        old = self.files.old_config(ctx.config_path)
        src = self.files.old_credentials(inv)  # 5. (before the old copy is deleted)
        if src is not None and self.host.service_user_exists(user):
            try:
                self.prov.copy_tunnel_credentials(src, user)
            except SetupBlockedError as e:  # e.g. shredded by a failed first `csb on`: nothing to keep; the tunnel step re-creates it
                self.prompter.notice("Old tunnel credential unusable; the tunnel will be re-created by setup", [str(e)])
        rep = await self.cleaner.clean(inv, owner=owner, dry_run=False)  # 2-4
        for a in rep.cleaned_targets:
            await self.bus.publish(LegacyCleaned(at=self.clock.now(), kind="target", ref=a))
        for p in rep.removed_paths:
            await self.bus.publish(LegacyCleaned(at=self.clock.now(), kind=_kind(p), ref=str(p)))  # type: ignore[arg-type]
        if old is not None:  # 6. last
            text = v1_to_v2(old.text, owner=owner)
            self.files.backup_config(old)
            self.files.install_config(ctx.config_path, text, user)
            self.files.retire_config(old, ctx.config_path)
        ctx.answers["migrated"] = True
        ctx.answers["migration_skipped"] = list(rep.skipped_targets)
        return rep
