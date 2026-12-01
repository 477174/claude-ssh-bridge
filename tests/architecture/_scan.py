"""AST/text scanners used by the architecture guards. Every scanner takes a root so positive controls can seed violations."""
from __future__ import annotations

import ast
import hashlib
import ipaddress
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PKG = "csb"


def py_files(src: Path, sub: str = "") -> list[Path]:
    return sorted((src / PKG / sub).rglob("*.py")) if (src / PKG / sub).exists() else []


def imports(path: Path) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for n in ast.walk(ast.parse(path.read_text())):
        if isinstance(n, ast.Import):
            out += [(a.name, n.lineno) for a in n.names]
        elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
            out.append((n.module, n.lineno))
            out += [(f"{n.module}.{a.name}", n.lineno) for a in n.names]
    return out


# ---- layering ----
DOMAIN_OK = {"csb.events", "csb.errors"}
APP_OK_PREFIX = ("csb.domain", "csb.ports", "csb.events", "csb.errors", "csb.config.schema", "csb.config.generators.connector", "csb.application")


def _stdlib(mod: str) -> bool:
    import sys
    return mod.split(".")[0] in sys.stdlib_module_names or mod.split(".")[0] == "__future__"


def domain_violations(src: Path) -> list[str]:
    bad = []
    for f in py_files(src, "domain"):
        for m, ln in imports(f):
            if _stdlib(m) or m == "csb.domain" or m.startswith(("csb.domain.", *(f"{d}." for d in DOMAIN_OK))) or m in DOMAIN_OK:
                continue
            bad.append(f"{f}:{ln} domain imports {m}")
    return bad


def application_violations(src: Path) -> list[str]:
    bad = []
    for f in py_files(src, "application"):
        for m, ln in imports(f):
            if _stdlib(m) or m.startswith(APP_OK_PREFIX) or m == "csb.config":
                continue
            if m.split(".")[0] == "csb" or m.split(".")[0] in {"httpx", "mcp", "jwt", "typer", "uvicorn"}:
                bad.append(f"{f}:{ln} application imports {m}")
            elif not _stdlib(m) and m.split(".")[0] != "pydantic":
                bad.append(f"{f}:{ln} application imports third-party {m}")
    return bad


def adapter_import_violations(src: Path) -> list[str]:
    """Only composition.py (and cli/main.py via composition) may import csb.adapters.*; adapters may import each other."""
    allowed = {"composition.py"}
    bad = []
    for f in py_files(src):
        rel = f.relative_to(src / PKG)
        if rel.parts[0] == "adapters" or rel.name in allowed:
            continue
        for m, ln in imports(f):
            if m == "csb.adapters" or m.startswith("csb.adapters."):
                bad.append(f"{f}:{ln} imports {m}")
    return bad


# ---- subprocess / shell ----
SUBPROC_MODS = {"subprocess", "socket"}
SUBPROC_CALLS = {"create_subprocess_exec", "create_subprocess_shell", "Popen", "system", "popen", "run", "call",
                 "check_call", "check_output", "spawnl", "spawnv", "posix_spawn"}


def subprocess_violations(src: Path) -> list[str]:
    bad = []
    for f in py_files(src):
        if f.relative_to(src / PKG).parts[0] == "adapters":
            continue
        tree = ast.parse(f.read_text())
        for m, ln in imports(f):
            if m.split(".")[0] in SUBPROC_MODS:
                bad.append(f"{f}:{ln} imports {m} outside adapters")
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                fn = n.func
                nm = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
                if nm in ("create_subprocess_exec", "create_subprocess_shell", "Popen"):
                    bad.append(f"{f}:{n.lineno} {nm}() outside adapters")
    return bad


def shell_violations(src: Path) -> list[str]:
    """shell=True / os.system / os.popen anywhere in src (adapters included)."""
    bad = []
    for f in py_files(src):
        for n in ast.walk(ast.parse(f.read_text())):
            if isinstance(n, ast.Call):
                for kw in n.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value:
                        bad.append(f"{f}:{n.lineno} shell=True")
                fn = n.func
                if (isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "os"
                        and fn.attr in ("system", "popen")):
                    bad.append(f"{f}:{n.lineno} os.{fn.attr}")
                if isinstance(fn, ast.Attribute) and fn.attr == "create_subprocess_shell":
                    bad.append(f"{f}:{n.lineno} create_subprocess_shell")
    return bad


# ---- single declaration of constants ----
def schema_constants(src: Path) -> dict[str, object]:
    out: dict[str, object] = {}
    for n in ast.parse((src / PKG / "config/schema.py").read_text()).body:
        if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name) and n.targets[0].id.isupper() \
                and isinstance(n.value, ast.Constant) and n.targets[0].id != "SCHEMA_VERSION":
            v = n.value.value
            if (isinstance(v, str) and len(v) >= 4) or (isinstance(v, int) and not isinstance(v, bool) and v >= 1024):
                out[n.targets[0].id] = v
    return out


def _docstring_nodes(tree: ast.AST) -> set[int]:
    ids = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and n.body \
                and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant):
            ids.add(id(n.body[0].value))
    return ids


def duplicate_constant_violations(src: Path) -> list[str]:
    consts = schema_constants(src)
    bad = []
    for f in py_files(src):
        if f.relative_to(src / PKG).as_posix() == "config/schema.py":
            continue
        tree = ast.parse(f.read_text())
        skip = _docstring_nodes(tree)
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and id(n) not in skip:
                for name, v in consts.items():
                    if type(n.value) is type(v) and n.value == v:
                        bad.append(f"{f}:{n.lineno} literal {v!r} duplicates schema.{name}")
    return bad


# ---- events ----
def declared_events(src: Path) -> list[str]:
    for n in ast.parse((src / PKG / "events.py").read_text()).body:
        tgt = n.targets[0] if isinstance(n, ast.Assign) else n.target if isinstance(n, ast.AnnAssign) else None
        if getattr(tgt, "id", "") == "ALL_EVENTS" and n.value is not None:
            return [e.id for e in n.value.elts]  # type: ignore[attr-defined]
    raise AssertionError("ALL_EVENTS not found")


def _name(node: ast.AST) -> str:
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""


def event_usage(src: Path) -> tuple[set[str], set[str]]:
    produced, consumed = set(), set()
    for f in py_files(src):
        if f.name == "events.py" and f.parent.name == PKG:
            continue
        for n in ast.walk(ast.parse(f.read_text())):
            if isinstance(n, ast.Call) and _name(n.func).lstrip("_") in ("publish", "emit") and n.args:  # emit = the vault's sync event hook
                a = n.args[0]
                if isinstance(a, ast.Call):
                    produced.add(_name(a.func))
            if isinstance(n, ast.Call) and _name(n.func) == "subscribe" and n.args:
                consumed.add(_name(n.args[0]))
    return produced, consumed


def event_violations(src: Path) -> list[str]:
    produced, consumed = event_usage(src)
    return ([f"{e}: no producer publish({e}(...))" for e in declared_events(src) if e not in produced]
            + [f"{e}: no consumer subscribe({e}, ...)" for e in declared_events(src) if e not in consumed])


# ---- frozen contracts ----
FROZEN = ("src/csb/ports.py", "src/csb/events.py", "src/csb/errors.py", "src/csb/config/schema.py")


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---- agnostic ----
HOST_ALLOW = ("example.com", "example.org", "example.net", "localhost", "cloudflareaccess.com", "ntfy.sh",
              "github.com", "claude.ai", "code.claude.com", "developers.cloudflare.com", "api.telegram.org",
              "anthropic.com", "githubusercontent.com", "ipify.org", "python.org", "cloudflare.com", "apple.com")
TLDS = "com|org|net|cloud|xyz|info|biz"
HOST_RE = re.compile(rf"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:{TLDS}))(?![\w(-])", re.IGNORECASE)
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.?\d)")
IPV6_RE = re.compile(r"(?<![\w:.])([0-9a-f:]*:[0-9a-f:]*)(?![\w:])", re.IGNORECASE)
SKIP_SUFFIX = (".lock", ".png", ".jpg", ".ico", ".pyc")


def tracked_files(root: Path) -> list[Path]:
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, check=True).stdout.decode().split("\0")
        files = [root / p for p in out if p]
    except (OSError, subprocess.CalledProcessError):
        files = [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]
    return [f for f in files if f.is_file() and not f.name.endswith(SKIP_SUFFIX)]


def ip_ok(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return True  # not an address (e.g. version string with >255 octet)
    nets = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "0.0.0.0/32", "2001:db8::/32", "::1/128", "::/128"]
    return any(ip in ipaddress.ip_network(n) for n in nets)


def _is_v6(s: str) -> bool:
    try:
        ipaddress.IPv6Address(s)
    except ValueError:
        return False
    return True


def host_ok(h: str) -> bool:
    h = h.lower()
    return any(h == a or h.endswith("." + a) for a in HOST_ALLOW)


def load_forbidden(path: Path) -> set[str]:
    hs = {ln.split("#")[0].strip().lower() for ln in path.read_text().splitlines()} if path.exists() else set()
    extra = os.environ.get("CSB_FORBIDDEN_TOKENS_FILE")
    if extra and Path(extra).exists():
        hs |= {ln.split("#")[0].strip().lower() for ln in Path(extra).read_text().splitlines()}
    return {h for h in hs if h}


def token_hashes(text: str, max_n: int = 3) -> set[str]:
    """sha256 of every lowercased alnum-word n-gram (concatenated) and of whole identifier runs."""
    out: set[str] = set()
    for run in re.findall(r"[A-Za-z0-9_.\-/]+", text):
        words = re.findall(r"[a-z0-9]+", run.lower())
        out.add(hashlib.sha256("".join(words).encode()).hexdigest())
        for i in range(len(words)):
            for n in range(1, max_n + 1):
                if i + n <= len(words):
                    out.add(hashlib.sha256("".join(words[i:i + n]).encode()).hexdigest())
        # camelCase split
    for run in re.findall(r"[A-Za-z][a-z0-9]+|[A-Z]+(?![a-z])|\d+", text):
        out.add(hashlib.sha256(run.lower().encode()).hexdigest())
    return out


def agnostic_violations(root: Path, forbidden: set[str]) -> list[str]:
    bad = []
    for f in tracked_files(root):
        if f.name in ("forbidden_tokens.txt", "test_agnostic.py"):
            continue
        try:
            text = f.read_text()
        except (UnicodeDecodeError, OSError):
            continue
        rel = f.relative_to(root)
        if forbidden and (token_hashes(text) & forbidden):
            bad.append(f"{rel}: forbidden token")
        for m in IPV4_RE.findall(text):
            if not ip_ok(m):
                bad.append(f"{rel}: IPv4 literal {m}")
        for m in IPV6_RE.findall(text):
            if m.count(":") >= 2 and _is_v6(m) and not ip_ok(m):
                bad.append(f"{rel}: IPv6 literal {m}")
        for m in HOST_RE.findall(text):
            if not host_ok(m):
                bad.append(f"{rel}: hostname {m}")
    return bad
