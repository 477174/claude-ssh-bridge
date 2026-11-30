"""Pure command classification (read | exec | denied) and redaction."""
from __future__ import annotations

import fnmatch
import posixpath
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from csb.errors import PolicyDeniedError
from csb.events import CommandClass

MAX_ARG_CHARS = 4096
MAX_TOTAL_BYTES = 16 * 1024
METACHARS = frozenset(";&|`$<>()\n\r")
INTERPRETERS = ("sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "python*", "perl*", "ruby*", "node*",
                "php*", "lua*", "awk", "gawk", "env", "sudo", "doas", "su", "xargs", "eval", "exec", "nohup",
                "time", "timeout", "nice", "watch", "busybox")
# argv[0] basename -> argv tokens (exact, or "-x*" prefix glob) that make an otherwise-read command exec.
UNSAFE_FLAGS: dict[str, tuple[str, ...]] = {
    "find": ("-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint*", "-fls"),
    "sed": ("-i*", "--in-place*"),
    "sort": ("-o", "-o*", "--output*"),
    "tee": ("*",),
    "journalctl": ("--vacuum*", "--rotate", "--flush"),
    "docker": ("exec", "run", "rm", "kill", "stop", "restart", "start", "cp"),
    "less": ("*",),
}


class PolicyLike(Protocol):  # csb.config.schema.PolicyCfg
    @property
    def read_allowlist(self) -> Sequence[str]: ...
    @property
    def deny_patterns(self) -> Sequence[str]: ...
    @property
    def forbid_metachars_in_read(self) -> bool: ...


class AliasLike(Protocol):  # csb.config.schema.AliasCfg
    @property
    def read_patterns(self) -> Sequence[str]: ...


@dataclass(frozen=True, slots=True)
class Classification:
    command_class: CommandClass
    matched_rule: str | None
    denied: bool
    deny_rule: str | None


def validate_argv(argv: Sequence[str]) -> None:
    if not argv or not argv[0]:
        raise PolicyDeniedError("empty argv")
    total = 0
    for a in argv:
        if not isinstance(a, str) or len(a) > MAX_ARG_CHARS or "\0" in a:
            raise PolicyDeniedError("invalid argument")
        total += len(a.encode("utf-8", "surrogatepass"))
    if total > MAX_TOTAL_BYTES:
        raise PolicyDeniedError("argv too large")


def token_match(pattern: str, argv: Sequence[str]) -> bool:
    """Token-wise fnmatch. A final pattern token ending in '*' matches that token and swallows the rest."""
    try:
        pt = shlex.split(pattern)
    except ValueError:
        return False
    if not pt:
        return False
    if len(argv) < len(pt) - (1 if pt[-1] == "*" else 0):
        return False
    for i, p in enumerate(pt):
        last = i == len(pt) - 1
        if i >= len(argv):
            return last and p == "*"
        if not fnmatch.fnmatchcase(argv[i], p):
            return False
        if last and p.endswith("*"):
            return True
    return len(argv) == len(pt)


def _deny_rule(argv: Sequence[str], patterns: Sequence[str]) -> str | None:
    joined = shlex.join(argv)
    for p in patterns:
        if token_match(p, argv) or fnmatch.fnmatchcase(joined, p):
            return p
    return None


def _is_interpreter(arg0: str) -> bool:
    base = posixpath.basename(arg0).lower()
    return any(fnmatch.fnmatchcase(base, i) for i in INTERPRETERS)


def _unsafe_flag(argv: Sequence[str]) -> bool:
    flags = UNSAFE_FLAGS.get(posixpath.basename(argv[0]), ())
    return any(fnmatch.fnmatchcase(a, f) for a in argv[1:] for f in flags)


def _has_meta(argv: Sequence[str]) -> bool:
    return any(c in METACHARS for a in argv for c in a)


def classify(alias: str, argv: Sequence[str], policy: PolicyLike, alias_cfg: AliasLike) -> Classification:
    validate_argv(argv)
    rule = _deny_rule(argv, policy.deny_patterns)
    if rule is not None:
        return Classification("exec", None, True, rule)
    if _is_interpreter(argv[0]) or _unsafe_flag(argv):
        return Classification("exec", None, False, None)
    if policy.forbid_metachars_in_read and _has_meta(argv):
        return Classification("exec", None, False, None)
    for p in (*policy.read_allowlist, *alias_cfg.read_patterns):
        if token_match(p, argv):
            return Classification("read", p, False, None)
    return Classification("exec", None, False, None)


def redact(text: str, patterns: Sequence[str], max_chars: int) -> str:
    """Redact regex matches first, then truncate (so a secret cut at the boundary is never leaked)."""
    for p in patterns:
        text = re.sub(p, "[REDACTED]", text)
    if len(text) > max_chars:
        text = text[:max_chars] + "…[truncated]"
    return text
