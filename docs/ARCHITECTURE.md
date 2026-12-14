# Architecture

XEISAAS is deliberately small: one Python process, one HTML template, and the
system tools already on the box.

```
                 ┌─────────────────────────────────────────────┐
   browser ──────►│ nginx :80/443                               │
                 │  /       → 127.0.0.1:8080 (panel)           │
                 │  /term/  → 127.0.0.1:7681 (ttyd, auth_req)  │
                 └───────────────┬─────────────────────────────┘
                                 │
              ┌──────────────────┴──────────────────┐
              ▼                                     ▼
     app.py (waitress, 8 threads)          ttyd ──► tmux "main"
     • session auth (Flask)                • persistent root shell
     • /api/* endpoints                    • survives disconnects
     • inline HTML/CSS/JS
              │
              ├─► systemctl / journalctl / docker / mariadb / crontab
              ├─► filesystem (files, editor, uploads)
              ├─► tar backups → /root/backups
              └─► lxc (tenants) ──► tenant-agent :8081
```

## State

| File | Purpose |
| --- | --- |
| `config.json` | session secret, username, password hash, optional AI key |
| `apps.json` | list of apps managed from the Apps tab |
| `perf_hist.json` | CPU/RAM samples (1/min), persisted so charts survive restarts |

Nothing else is written outside `/root/backups` and `/srv/apps`.

## Authentication

- Single user (`config.json`), password stored as SHA-256.
- Session cookie signed with `config.json → secret`.
- Login throttling: 5 attempts / 15 minutes per client IP (in memory).
- CSRF token per session, required on all mutating `/api/*` calls
  (`X-CSRF` header or `csrf` form field).

The ttyd terminal is **not** exposed publicly: nginx asks the panel
(`/api/check`, session-based) before proxying to ttyd.

## Tenants

`/api/tenants*` shells out to `lxc`. Each tenant is a container with
`limits.cpu` / `limits.memory` and a static address on the LXD bridge.
Host-side proxies expose SSH (`220N`) and the tenant terminal (`770N`).
`scripts/xeisaas-reinstall.sh` recreates a tenant and registers a fresh agent
token in `/etc/tenant-agent.json`; `tenant-agent/agent.py` authenticates
power/reinstall requests with those tokens.

## Why one file?

The whole panel is easy to audit, copy and run on any VPS:

```bash
scp app.py root@host:/opt/xeisaas/ && systemctl restart xeisaas
```

No build step, no frontend bundler, no database — just Python and the system.
