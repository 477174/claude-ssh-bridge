# HD-A contract requests / wiring (WP-A)

## Requests (frozen files)
1. `ports.TicketMinter.rotate(alias, key: str | None = None)` (or a separate `install_key(alias, key_hex)`): `rotate-ticket-key` must be "target first, local second" (STUDY §1). The frozen `rotate()` generates AND replaces the local key before the push, so a declined/failed push leaves bridge!=target until `csb target rotate-ticket-key` is re-run. `TargetAdmin.rotate_ticket_key` uses today's `rotate()`; once extended, switch to: generate new key; push; `minter.install_key(alias, new)`.
2. `config/generators/gate.py` (not WP-A owned): `render_conf` should emit `alias=<name>`, optional `skew=`, and accept only `enforce|readonly` (its Literal still has `open`). WP-A's installer already injects `alias=<alias>` when missing and refuses `mode=open`, so wiring works without this.
3. Doctor `gate_deps`: ping cannot prove `sha256sum` exists on the target; `gate_probe` reports version/key/skew only (missing `sha256sum` => gate fails closed: ping ok, ticket exec refused).

## Wiring for WP-W
* `composition.py`: `TargetAdmin(installer=..., aliases=..., payload=..., minter=<TicketMinter>, bus=bus, clock=clock)` (new kwargs optional; without `minter` no key is pushed).
* doctor extras: `adapters.gate_probe.build_gate_probe(ssh, lambda: <aliases with target_gate>, clock, cfg.ticket.skew_s)` -> `DoctorEnv.extra`.
* `app.targets.install(alias, via=, dry_run=, new_key=)`, `.rotate_ticket_key(alias, via=)`, `.prune_backups(alias, via=, keep=, dry_run=)`; CLI `csb target rotate-ticket-key|prune-backups` already in `cmd_target.py`.
* Gate conf from `payload()`: `gate.render_conf("enforce", ...)`; optional lines `hostkey_pub=`, `skew=` (gate defaults: `/etc/ssh/ssh_host_ed25519_key.pub`, 5).
* Outside WP-A and still v1-shaped (B/W): tests/regression/test_t4_shell_injection.py, tests/contract/test_ssh_openssh.py, tests/unit/application/test_composition.py, tests/fakes/fixtures.py, tests/fakes/ports.py `FakeTargetInstaller` (lacks `ticket_key`, `rotate_ticket_key`, `prune_backups`). `tests/unit/config/test_gate_sh.py` (v1 gate) deleted: superseded by `tests/unit/test_gate_v2_vectors.py`.
* Target account: the gate runs as the ssh user; `/etc/csb/ticket.key` is root 0600 (spec) => target user must be root (Q5) or the gate fails closed ("no ticket key").
