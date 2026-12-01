"""Failure code / doctor check -> next-step hint. Data table; None = explicitly no hint."""
from __future__ import annotations

HINTS: dict[str, str | None] = {
    "internal": None,
    "config_invalid": "csb doctor",
    "insecure_permissions": "csb doctor --fix",
    "config_drift": "csb config apply",
    "alias_not_allowed": "csb alias list",
    "policy_denied": "csb alias list",
    "rate_limited": "wait and retry",
    "bridge_disabled": "sudo csb on",
    "panic_locked": "sudo csb on --clear-panic",
    "access_denied": "run as the owner account or root (executor peer check)",
    "invalid_token": "reconnect the connector in your MCP client",
    "approval_denied": None,
    "approval_expired": "request the command again; csb pending",
    "approval_replay": "request the command again",
    "approval_not_found": "csb pending",
    "client_registration_rejected": "csb clients",
    "login_locked": "wait for the lockout to expire; csb status",
    "session_not_found": "csb sessions",
    "too_many_pending": "retry later; csb clients",
    "setup_blocked": "fix the cause shown above, then re-run: sudo csb setup",
    "migration_failed": "sudo csb migrate",
    "executor_unavailable": "systemctl status csb-executor.socket; sudo csb doctor",
    "ssh_error": "csb alias test <alias>; ssh <alias> as the owner",
    "ssh_timeout": "csb alias test <alias>",
    "host_key_mismatch": "run `ssh <alias>` once as the owner and verify the host key",
    "output_too_large": "narrow the command output",
    "tunnel_error": "csb tunnel status",
    "cloudflare_api_error": "csb doctor",
    "totp_not_enrolled": "csb auth totp enroll",
    "oauth_store_error": "csb doctor",
    "audit_tampered": "csb audit verify",
    "doctor_failed": "csb doctor",
    "user_abort": None,
    # doctor checks / extra reasons
    "ssh_alias": "ssh <alias> once as the owner (host key), or set executor.ssh_auth_sock for passphrase keys",
    "executor.socket": "systemctl status csb-executor.socket",
    "executor.state": "sudo csb on  |  sudo csb off",
    "executor.aliases": "csb alias list; the executor re-reads the root-owned config",
    "executor.owner": "sudo csb setup",
    "tunnel_credential_destroyed": "csb tunnel rotate-credential",
    "config.drift": "csb config apply (or csb doctor --fix)",
}


def hint_for(key: str) -> str | None:
    return HINTS.get(key)
