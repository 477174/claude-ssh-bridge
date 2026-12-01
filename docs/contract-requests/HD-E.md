# HD-E contract/ownership requests

1. `pyproject.toml` (WP-U/K owner): add `csbu = "csb.cli.main:app"` under `[project.scripts]` (one entrypoint; delegation is argv0-independent, test `h11_csbu_equivalent`).
2. `composition.py` (WP-W): export `root_ops()` returning the `csb.adapters.root_checks` module (needs `harden`, `run_argv`, `check_mnt_writable`, `check_unit_text`, `check_exposure`, `skipped`); `real_runtime()` already picks it up via `getattr(c, "root_ops", ...)`. Also `default_config_path()` should delegate to `csb.config.loader.discover_config_path()` (H11 order).
3. `cli/cmd_doctor.py` / `application/doctor.py` (WP-U/F): root doctor merges `RootCheck`s (mnt_writable FAIL, unit_inaccessible_paths WARN, unit_exposure WARN>5.0; non-root => `root_checks.skipped(...)`).
4. `config/generators/service.py` (frozen/not E): hardening is injected by `SystemdUserSupervisor.install` (`harden_systemd_unit`), so the generator needs no change. `service.mdwe` config key not added (schema frozen): supervisor param `mdwe=True`; schema addition would need a request to WP-W.
5. `csb service install` writing `/etc/csb/config-path` is done by `service harden` (`root_checks.write_pointer`), not install (install is root-only-but-user-unit).
