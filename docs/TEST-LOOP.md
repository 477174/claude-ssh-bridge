# Test loop

All commands run from the repo root with `uv` on Python 3.12. Dev tools live in the `dev` dependency group (`[dependency-groups]` in `pyproject.toml`), so `--group dev` is required in addition to `--all-extras`.

## 0. Setup
```sh
uv python find 3.12 || uv python install 3.12
uv sync --python 3.12 --all-extras --group dev
```
Needed on the host for the non-unit tiers: `ssh` (openssh-client), `dash`, `docker` (+ compose plugin). With `CSB_REQUIRE_ALL=1` a missing binary is a failure, not a skip.

## 1. Static checks (from `pyproject.toml`: ruff line-length 100/py312, mypy strict)
```sh
uv run ruff check .
uv run mypy src
shellcheck -s sh src/csb/resources/csb-gate.sh docker/sshd-target/entrypoint.sh docker/csb/entrypoint.sh install.sh   # CI job `shellcheck`
```

## 2. Tiers
```sh
# unit (pure; no docker)
uv run pytest -m "not integration and not e2e and not prod" tests/unit -q

# contract suites against the FAKES and the REAL adapters (real ones need `ssh`; the real ssh executor/installer need docker sshd)
uv run pytest tests/contract -q

# architecture + agnostic guard (layering, frozen hashes, no subprocess outside adapters, forbidden tokens)
uv run pytest tests/architecture -q

# regression (T1..T15)
uv run pytest tests/regression -q

# integration (real openssh <-> docker sshd container, MCP server, gate under dash/sh)
uv run pytest -m integration tests -q

# e2e (compose stack: sshd-target + bridge + fake-access (https, throwaway CA) + mcp-sim)
uv run pytest -m e2e tests/e2e -q
#   profiles: CSB_E2E_PROFILE=oidc|builtin (unset = both, sequentially; CI matrix runs one each)
#   builtin = built-in OAuth AS: mcp-sim does the real dance (DCR, /authorize, TOTP from a per-run test secret, `csb consent`, PKCE token, refresh rotation/reuse, lockout, revoke, panic)
#   H1/H2/H14 (hardening): 3 sshd targets (web-1/web-strict/web-inline; gate v2 `mode=enforce`, per-alias ticket key via /shared), vault provisioned at first start
#   (`csb secrets encrypt` + `csb on`, passphrase fed on a pty by docker/mcp-sim/ptyrun.py; test passphrase generated per run in /shared/passphrase).
#   "Reboot" = mcp-sim writes /data/ctl/reboot; the bridge entrypoint kills the service user's processes (serve, ssh-agent), wipes /data/run/csb and restarts serve LOCKED.
#   A real `docker compose restart csb` also stays locked (marker /data/.provisioned: only the first start unlocks) but would detach mcp-sim's shared netns.
#   or by hand (same stack, exit code = mcp-sim; add CSB_E2E_PROFILE=builtin for the OAuth profile):
docker compose -f docker/compose.e2e.yml up --build --abort-on-container-exit --exit-code-from mcp-sim
docker compose -f docker/compose.e2e.yml logs --no-color | tail -n 400      # after a failure
docker compose -f docker/compose.e2e.yml down -v --remove-orphans           # always clean up
```

## 3. Re-recording frozen contracts (only via a contract amendment)
`tests/architecture/frozen_hashes.json` holds sha256 of `ports.py`, `events.py`, `errors.py`, `config/schema.py`. After an amendment:
```sh
uv run python - <<'PY'
import json, hashlib
p = "tests/architecture/frozen_hashes.json"; d = json.load(open(p))
for k in d: d[k] = hashlib.sha256(open(k, "rb").read()).hexdigest()
open(p, "w").write(json.dumps(d, indent=2) + "\n")
PY
```

## 4. Final gate (nothing may skip)
```sh
export CSB_REQUIRE_ALL=1
uv run ruff check . && uv run mypy src
uv run pytest tests -q            # every tier incl. integration + e2e; coverage: add --cov=csb
uv run pytest tests/unit --cov=csb.domain --cov-fail-under=90 -q
```
Optional prod smoke (needs a live deployment): `CSB_PROD=1 uv run pytest -m prod tests/prod -q`.
