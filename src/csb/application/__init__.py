"""Application layer: use cases. Imports only domain, ports, events, errors, config.schema (hexagonal).
Wired to adapters by `csb.composition` (the only module that imports adapters). CLI reads this API through
`csb.composition.build(...)`; see docs/APPLICATION-API.md.

Public use cases (constructor args are keyword-only and injected by composition):

  SetBridgeState.enable(*, actor="cli", clear_panic=False) -> BridgeStatus   # raises PanicLockedError while locked
  SetBridgeState.disable(*, actor="cli") -> BridgeStatus                      # same use case the idle loop calls
  Panic.trigger(*, actor="cli") -> PanicReport                               # disable + ingress off + key revoked + steps
  Status.get() -> StatusReport (.as_dict()) ; Status.brief() -> dict
  BridgeStateService.view() -> BridgeStatus ; .ensure_serving() (BridgeDisabledError/PanicLockedError)
  ExecuteCommand.execute(*, tool, alias, argv, reason, caller) / .poll(*, approval_id, caller)   (via BridgeFacade: ToolFacade)
  DecideApproval.apply(approval_id, decision) / .cancel_all(reason)
  CheckDrift.run(*, raise_on_drift=False) -> list[str] ; ConfigApply.run(*, dry_run=False) -> list[str]
  AliasAdmin.list() / .add(name, draft, *, confirm, expected_fingerprint=None) / .remove(name) / .test(name)
  TargetAdmin.plan(alias, *, via) / .install(alias, *, via, dry_run=False) / .uninstall(alias, *, via) / .status(alias, *, via)
  TunnelAdmin.setup() / .status() ; ServiceAdmin.install(*, start=True) / .uninstall() / .status() / .start() / .stop()
  KeyAdmin.generate(*, force=False) / .show_pub() / .rotate(*, commit=False)
  Serve.run(run_server, stop_server, *, start_enabled=False)
"""
from .alias_admin import AliasAdmin
from .bridge_state import BridgeStateService, BridgeStatus, SetBridgeState
from .config_admin import CheckDrift, ConfigApply
from .decide_approval import ApprovalBook, DecideApproval
from .execute_command import MCP_WAIT_S, EgressResolver, ExecuteCommand
from .facade import BridgeFacade
from .idle import IdleMonitor
from .key_admin import KeyAdmin, KeyStore
from .panic import Panic, PanicReport
from .request_approval import MAX_PENDING_APPROVALS, RequestApproval
from .serve import Serve
from .status import Metrics, Status, StatusCache, StatusReport
from .subscribers import AuditedBus, NotifySubscriber, wire
from .target_admin import TargetAdmin, TargetPayload
from .tunnel_admin import ServiceAdmin, TunnelAdmin

__all__ = [
    "MAX_PENDING_APPROVALS",
    "MCP_WAIT_S",
    "AliasAdmin",
    "ApprovalBook",
    "AuditedBus",
    "BridgeFacade",
    "BridgeStateService",
    "BridgeStatus",
    "CheckDrift",
    "ConfigApply",
    "DecideApproval",
    "EgressResolver",
    "ExecuteCommand",
    "IdleMonitor",
    "KeyAdmin",
    "KeyStore",
    "Metrics",
    "NotifySubscriber",
    "Panic",
    "PanicReport",
    "RequestApproval",
    "Serve",
    "ServiceAdmin",
    "SetBridgeState",
    "Status",
    "StatusCache",
    "StatusReport",
    "TargetAdmin",
    "TargetPayload",
    "TunnelAdmin",
    "wire",
]
