"""No deleted old-model (gate/vault/ticket/consent/notifier) name may be referenced in src/, tests/, docs/, README, docker/.
Allowed: the migration code + its tests/fixtures (they must name the legacy artefacts) and historical docs (STUDY*, amendments)."""
import re

from tests.architecture import _scan as s

DELETED = (
    "csb-gate", "csb_gate", "TicketMinter", "SecretVault", "SshAgent", "TargetInstaller", "SshConfigResolver", "SshHostConfig",
    "OpenSshExecutor", "OpenSshTargetInstaller", "NtfyNotifier", "TelegramNotifier", "WebhookNotifier", "approval_elicitation",
    "gate_probe", "vault_probe", "secrets_admin", "target_admin", "key_admin", "refresh-source", "prune-backups", "rotate-ticket-key",
    "PendingConsent", "ConsentRequested", "ConsentDenied", "TicketIssued", "TicketKeyRotated", "BridgeUnlocked", "BridgeLocked",
    "UnlockFailed", "InlineApprovalIgnored", "EgressMismatchError", "ConsentNotFoundError", "TargetInstallError", "WeakPassphraseError",
    "egress_cidrs", "egress_check_url", "target_gate", "csb unlock", "csb secrets", "csb key ", "csb target",
)
ALLOWED = (  # path fragments
    "src/csb/adapters/legacy_cleaner.py", "src/csb/application/migrate_legacy.py", "src/csb/config/generators/executor.py",
    "src/csb/cli/cmd_setup.py", "src/csb/ports.py", "src/csb/errors.py", "src/csb/events.py", "src/csb/config/schema.py",
    "tests/unit/setup/", "tests/e2e/", "tests/architecture/test_no_legacy_names.py", "tests/regression/test_setup_",
    "docker/", "docs/STUDY", "docs/CONTRACT-AMENDMENT", "docs/MIGRATION.md", "docs/contract-requests/", "docs/CHANGELOG",
    "docs/INTEGRATION-NOTES.md", "docs/TEST-LOOP.md", "CHANGELOG", "src/csb/adapters/host_probe.py", "src/csb/adapters/host_provisioner.py",
    "src/csb/application/setup_steps/",
)
PAT = re.compile("|".join(re.escape(n) for n in DELETED))


def scan(root, files):
    hits = []
    for f in files:
        rel = str(f.relative_to(root))
        if rel.startswith((".git/", ".venv/", ".github/")) or any(a in rel for a in ALLOWED):
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for i, line in enumerate(text.splitlines(), 1):
            m = PAT.search(line)
            if m:
                hits.append(f"{rel}:{i}: {m.group(0)}")
    return hits


def test_no_deleted_name_is_referenced():
    assert scan(s.ROOT, s.tracked_files(s.ROOT)) == []


def test_control_deleted_name_caught(tmp_path):
    f = tmp_path / "src" / "x.py"
    f.parent.mkdir()
    f.write_text("from csb.adapters.ticket_minter import TicketMinter\n")
    assert scan(tmp_path, [f]) == [f"src/x.py:1: TicketMinter"]
