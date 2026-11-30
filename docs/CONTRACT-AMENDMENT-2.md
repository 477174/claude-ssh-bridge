# Contract Amendment 2

Source: wave-2 integration (WP5 application/composition, WP8 CLI/doctor, E2EFIX https e2e). Frozen files changed: `ports.py`, `schema.py` (`errors.py`, `events.py` unchanged, re-recorded). Hashes: `tests/architecture/frozen_hashes.json`.

| # | Decision | Where applied |
|---|---|---|
| a | `[bridge] egress_check_url: str = DEFAULT_EGRESS_CHECK_URL` (`https://api.ipify.org`, neutral/replaceable). Must be https; `""` = check disabled, valid only if EVERY alias has `allow_any_source=true` (else config error, `Config` model validator). `CSB_EGRESS_ECHO_URL` env and the local-source-address fallback removed. `EgressIp(clock, url)` caches one IP; any failure/non-IP body => unknown => `EgressMismatchError(reason="unknown")` for aliases with from= restrictions (mismatch => `reason="mismatch"`) | schema.py, composition.py, execute_command.py, docker config + fake-access `/ip`, docs |
| b | `composition.build` calls `validate_providers(cfg)` first (auth provider `validate_config`, unknown tunnel/auth/channel, missing notifier sections): fail closed, no exemption (e2e uses https since E2EFIX) | composition.py, INTEGRATION-NOTES |
| c | `composition.build_cf_api(token, account_id, *, dry_run)`, `composition.validate_providers(cfg)`; CLI `Runtime` uses them directly (`tunnel setup --api-token-file`, `config validate`, `init`) | composition.py, cli/runtime.py |
| d | Port `SshConfigResolver.resolve(alias) -> SshHostConfig(hostname,user,port,proxy_jump,identity_files)`; adapter `adapters/ssh_config_resolver.py` (`ssh -G -- alias` via argv, no shell, timeout). `alias add`/`init --import-aliases` use it through `Runtime.ssh_resolver`; in-process reader `cli/sshconf.py` only if `ssh` is missing (`SshError.details["missing_binary"]`), with warning. Fake + contract suite + harness entry | ports.py, adapters, cli/cmd_alias.py, tests |
| e | Port `ServiceUserManager` (`exists`, `plan_create`, `async create`); adapter `adapters/service_user.py` (Linux `sudo -n useradd --system --create-home --shell /usr/sbin/nologin`; macOS `sudo -n sysadminctl -addUser`), ctor `confirm(plan)`, `UserAbortError` unless True. `csb init` and `csb service install --create-user` use it; declined/unavailable => degraded same-user mode + loud warning. `target install --create-user` removed (CLI/docs) | ports.py, adapters, cli/helpers.py, cmd_init/cmd_service/cmd_target |
| f | `csb serve --allow-uid <uid>` (repeatable) => `composition.serve(allowed_uids=)`; default `{euid, 0}` | cmd_bridge.py, runtime.py |
| g | `target install` writes `gate.conf` `mode=enforce`: `deny=` patterns from config ALWAYS enforced target-side; `read=` informational. Gate accepts `enforce|readonly|open` (`open` = legacy alias of enforce) | composition.py, config/generators/gate.py, resources/csb-gate.sh, tests, docs |
| h | INTEGRATION-NOTES https bullet corrected (no exemption) | docs |
| i | Forbidden-token re-scan of plaintext (sha256 compare of candidate words) | see commit |
| j | frozen hashes re-recorded | tests/architecture/frozen_hashes.json |
