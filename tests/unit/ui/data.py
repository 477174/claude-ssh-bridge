STATUS = {
    "enabled": True, "panic_locked": False, "executor": {"on": True, "since": "2025-01-01T10:00:00+00:00", "aliases": ["web-1"], "inflight": 0},
    "approval_mode": "writes", "uptime_s": 7500, "idle_elapsed_s": 120,
    "idle_limit_s": 1800, "last_call": {"ts": "2025-01-01T09:00:00+00:00"},
    "tunnel": {"provider": "cloudflared", "hostname": "csb.example.com", "version": "2025.1.0", "min_version": "2024.6.0",
               "connector_up": True, "credential": "present"},
    "auth": {"provider": "builtin", "totp_confirmed": True},
    "sessions": {"count": 2, "newest": "2025-01-01T11:00:00+00:00", "expiring_soon": 1},
    "pending_approvals": [{"id": "abcdef123456", "alias": "web-1", "expires_at": "2025-01-01T12:12:00+00:00",
                           "argv": ["rm", "-rf", "/tmp/x y"]}],
    "security": {"window": "24h", "events": {"LoginLockedOut": 3, "TokenReuseDetected": 1}},
}
DOCTOR = {"checks": [{"name": "config.load", "status": "PASS", "detail": "ok"},
                     {"name": "config.drift", "status": "WARN", "detail": "drifted"},
                     {"name": "executor.socket", "status": "PASS", "detail": "/run/csb/executor.sock reachable"},
                     {"name": "ssh.web-1", "status": "FAIL", "detail": "host key unknown or changed: run `ssh web-1` once"},
                     {"name": "tunnel.cloudflared", "status": "FAIL", "detail": "not found"},
                     {"name": "audit.chain", "status": "PASS", "detail": "intact"}],
          "summary": {"pass": 3, "warn": 1, "fail": 2, "ok": False}}
APPROVAL = {"id": "abcdef123456", "alias": "web-1", "class": "exec", "reason": "cleanup\nnow",
            "argv": ["echo", "a;b\nc", "é", "rm", "-rf", "/"], "caller": "claude", "ip": "198.51.100.2",
            "expires_at": "2025-01-01T12:05:00+00:00"}
SESSIONS = [{"id": "s1234567890", "client_name": "claude", "ip": "198.51.100.2", "created_at": "2025-01-01T09:00:00+00:00",
             "expires_at": "2025-01-01T12:30:00+00:00"}]
