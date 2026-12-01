STATUS = {
    "enabled": True, "panic_locked": False, "locked": False, "key_revoked": False, "uptime_s": 7500, "idle_elapsed_s": 120,
    "idle_limit_s": 1800, "last_call": {"ts": "2025-01-01T09:00:00+00:00"},
    "tunnel": {"provider": "cloudflared", "hostname": "csb.example.com", "version": "2025.1.0", "min_version": "2024.6.0",
               "connector_up": True, "credential": "present"},
    "auth": {"provider": "builtin", "totp_confirmed": True},
    "sessions": {"count": 2, "newest": "2025-01-01T11:00:00+00:00", "expiring_soon": 1},
    "pending_approvals": [{"id": "abcdef123456", "alias": "web-1", "host": "203.0.113.5", "expires_at": "2025-01-01T12:12:00+00:00",
                           "argv": ["rm", "-rf", "/tmp/x y"]}],
    "security": {"window": "24h", "events": {"UnlockFailed": 3, "LoginFailed": 1}},
    "egress": {"current": "203.0.113.7", "aliases": {"web-1": True, "db-1": False}},
}
DOCTOR = {"checks": [{"name": "config.load", "status": "PASS", "detail": "ok"},
                     {"name": "config.drift", "status": "WARN", "detail": "drifted"},
                     {"name": "tunnel.cloudflared", "status": "FAIL", "detail": "not found"},
                     {"name": "audit.chain", "status": "PASS", "detail": "intact"}],
          "summary": {"pass": 2, "warn": 1, "fail": 1, "ok": False}}
APPROVAL = {"id": "abcdef123456", "alias": "web-1", "host": "203.0.113.5", "user": "ops", "class": "exec", "reason": "cleanup\nnow",
            "argv": ["echo", "a;b\nc", "é", "rm", "-rf", "/"], "caller": "claude", "ip": "198.51.100.2",
            "expires_at": "2025-01-01T12:05:00+00:00"}
SESSIONS = [{"id": "s1234567890", "client_name": "claude", "ip": "198.51.100.2", "created_at": "2025-01-01T09:00:00+00:00",
             "expires_at": "2025-01-01T12:30:00+00:00"}]
