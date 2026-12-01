"""Failure code / doctor check -> next-step hint. Data table; None = explicitly no hint."""
from __future__ import annotations

HINTS: dict[str, str | None] = {
    "internal": None,
    "config_invalid": "csb doctor",
    "insecure_permissions": "csb doctor --fix",
    "config_drift": "csb config accept",
    "alias_not_allowed": "csb alias list",
    "policy_denied": "csb alias show <alias>",
    "rate_limited": "wait and retry",
    "bridge_disabled": "csb on",
    "panic_locked": "csb on --clear-panic",
    "access_denied": "csb auth status",
    "invalid_token": "csb auth login",
    "approval_denied": None,
    "approval_expired": "request the command again; csb pending",
    "approval_replay": "request the command again",
    "approval_not_found": "csb pending",
    "egress_mismatch": "csb alias show <alias>  (egress_cidrs)",
    "client_registration_rejected": "csb clients",
    "login_locked": "wait for the lockout to expire; csb status",
    "consent_not_found": "csb pending",
    "session_not_found": "csb sessions",
    "ticket_error": "csb doctor",
    "too_many_pending": "retry later; csb clients",
    "bridge_locked": "csb on",
    "setup_blocked": "fix the cause shown above, then re-run: sudo csb setup",
    "unlock_failed": "retry; csb secrets reset if forgotten",
    "weak_passphrase": "use >=12 chars, mixed",
    "ssh_error": "csb target test <alias>",
    "ssh_timeout": "csb target test <alias>",
    "host_key_mismatch": "run: csb target refresh-source <alias>",
    "output_too_large": "narrow the command output",
    "tunnel_error": "csb tunnel status",
    "cloudflare_api_error": "csb doctor",
    "target_install_error": "csb target install <alias>",
    "totp_not_enrolled": "csb auth enroll",
    "oauth_store_error": "csb doctor",
    "audit_tampered": "csb audit verify",
    "doctor_failed": "csb doctor",
    "user_abort": None,
    # doctor checks / extra reasons
    "gate_version!=2": "csb target install <alias>",
    "tunnel_credential_destroyed": "csb tunnel rotate-credential",
    "config.drift": "csb config accept (or csb doctor --fix)",
}


def hint_for(key: str) -> str | None:
    return HINTS.get(key)
