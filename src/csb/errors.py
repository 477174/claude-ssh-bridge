"""Frozen error taxonomy. Every error has a stable `code` (used in JSON/CLI/audit) and exit code."""
from __future__ import annotations


class CsbError(Exception):
    code: str = "internal"
    exit_code: int = 1

    def __init__(self, message: str = "", **details: object) -> None:
        super().__init__(message or self.code)
        self.details = details


class ConfigError(CsbError): code = "config_invalid"; exit_code = 2
class InsecurePermissionsError(ConfigError): code = "insecure_permissions"; exit_code = 2
class ConfigDriftError(ConfigError): code = "config_drift"; exit_code = 2
class AliasNotAllowedError(CsbError): code = "alias_not_allowed"; exit_code = 10
class PolicyDeniedError(CsbError): code = "policy_denied"; exit_code = 11
class RateLimitedError(CsbError): code = "rate_limited"; exit_code = 12
class BridgeDisabledError(CsbError): code = "bridge_disabled"; exit_code = 13
class PanicLockedError(BridgeDisabledError): code = "panic_locked"; exit_code = 13
class AccessDeniedError(CsbError): code = "access_denied"; exit_code = 14
class InvalidTokenError(AccessDeniedError): code = "invalid_token"; exit_code = 14
class ApprovalDeniedError(CsbError): code = "approval_denied"; exit_code = 15
class ApprovalExpiredError(CsbError): code = "approval_expired"; exit_code = 15
class ApprovalReplayError(CsbError): code = "approval_replay"; exit_code = 15
class ApprovalNotFoundError(CsbError): code = "approval_not_found"; exit_code = 15
class EgressMismatchError(CsbError): code = "egress_mismatch"; exit_code = 24  # current egress IP not in alias.egress_cidrs; serving refused
class ClientRegistrationError(CsbError): code = "client_registration_rejected"; exit_code = 16  # DCR/CIMD refused (redirect_uri not allowlisted, cap, rate)
class LoginLockedError(CsbError): code = "login_locked"; exit_code = 17  # details: retry_after_s
class ConsentNotFoundError(CsbError): code = "consent_not_found"; exit_code = 18
class SessionNotFoundError(CsbError): code = "session_not_found"; exit_code = 19
class TicketError(CsbError): code = "ticket_error"; exit_code = 25  # H1: ticket key missing/unreadable on the bridge side => no command can be sent (fail closed)
class TooManyPendingError(CsbError): code = "too_many_pending"; exit_code = 26  # H9: pending authorization transactions cap (per client / global) => 429 temporarily_unavailable
class BridgeLockedError(CsbError): code = "bridge_locked"; exit_code = 27  # H14: vault locked (boot/off/panic); `csb on` with the passphrase required
class UnlockFailedError(CsbError): code = "unlock_failed"; exit_code = 28  # H14: wrong passphrase or rate-limited; details: retry_after_s; never says which secret/why
class WeakPassphraseError(CsbError): code = "weak_passphrase"; exit_code = 29  # H14: set-passphrase below min length/entropy
class SshError(CsbError): code = "ssh_error"; exit_code = 20
class SshTimeoutError(SshError): code = "ssh_timeout"; exit_code = 21
class HostKeyMismatchError(SshError): code = "host_key_mismatch"; exit_code = 22
class OutputTooLargeError(SshError): code = "output_too_large"; exit_code = 23
class TunnelError(CsbError): code = "tunnel_error"; exit_code = 30
class CloudflareApiError(CsbError): code = "cloudflare_api_error"; exit_code = 31
class TargetInstallError(CsbError): code = "target_install_error"; exit_code = 40
class TotpNotEnrolledError(ConfigError): code = "totp_not_enrolled"; exit_code = 2
class OAuthStoreError(CsbError): code = "oauth_store_error"; exit_code = 51  # corrupt/unwritable oauth.db => builtin auth fails closed
class AuditTamperedError(CsbError): code = "audit_tampered"; exit_code = 50
class DoctorFailedError(CsbError): code = "doctor_failed"; exit_code = 60
class SetupBlockedError(CsbError): code = "setup_blocked"; exit_code = 70  # Amendment 10: a wizard step cannot proceed; details: step, fix_hint
class UserAbortError(CsbError): code = "user_abort"; exit_code = 130
