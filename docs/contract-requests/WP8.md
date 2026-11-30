# Contract requests from WP8 (CLI + doctor)

No frozen file is edited. CLI coded against WP5 `wp/WP5` @ 9bdcafe (`composition.build/run_op/serve/control_socket_path/EgressIp/FileKeyStore`, `application.*`).
The CLI reaches adapters only through `csb.cli.runtime.Runtime` (real impl = `real_runtime()` over `csb.composition`; tests inject fakes).

## For WP5 / composition (soft requests; CLI degrades gracefully when absent)
1. `composition.build_cf_api(token: str, account_id: str | None, *, dry_run: bool) -> CloudflareApi` (wraps `CloudflareApiClient`). Needed by `csb tunnel setup --api-token-file [--apply]`. Absent => CLI exits 1 "provider API client not available".
2. `composition.validate_providers(cfg: Config) -> None` calling `jwks_verifier.validate_config(cfg.auth)` + registry/channel checks. Absent => CLI falls back to registry membership + `split_channels` only (no auth-field hooks).
3. `csb target install --create-user`: `TargetInstaller.install` has no such parameter; flag is accepted and refused (exit 2).
4. Service user creation (`useradd --system` / macOS role account) is subprocess work not exposed by composition; `service install`/`init` only warn when `server.service_user` does not exist.
5. `csb serve` has no `--allow-uid` (composition.serve takes `allowed_uids`); say if the CLI should expose it.
6. e2e JWKS over http (WP5 contract-request #4): `csb config validate`/`doctor` JWKS check will FAIL for `http://fake-access:8080/...`; needs the same exemption.

## Behaviour notes (no action)
- `alias add --from-ssh-config` uses an in-process `~/.ssh/config` reader (`cli/sshconf.py`: HostName/User/Port/ProxyJump, first-value-wins, Host patterns incl. `!`; `Include`/`Match` ignored) because the CLI may not spawn `ssh -G`.
- `config show|validate|set|edit|apply` and `connector instructions` use the store only (no `composition.build`), so `config apply` works as the service user before the server is configured end-to-end.
- `on` without a daemon: `run_op` writes state/ingress locally, then the CLI starts the unit through `App.service_admin().start()` (warning if not installed).
- `doctor` JWT self-test (`cli/selftest.py`) mints with a local key via PyJWT; it validates algorithm/claims plumbing, not the adapter itself.
