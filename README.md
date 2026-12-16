# XEISAAS

[![License: MIT](https://img.shields.io/badge/license-MIT-3b82f6.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org)
[![Flask](https://img.shields.io/badge/Flask-waitress-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![Platform](https://img.shields.io/badge/platform-Ubuntu%2022.04%20%7C%2024.04-E95420?logo=ubuntu&logoColor=white)](#requirements)

**Self-hosted SaaS control plane for VPS fleets** — a single-file Flask panel that manages the host and its LXD tenants from one glassmorphism web console.

No Kubernetes, no orchestrator, no external database. One Python file, nginx, ttyd and LXD.

![XEISAAS — host panel](assets/banner.png)

## Screenshots

**Host panel — live telemetry, performance history and hardware specs**

![Host panel overview](assets/screenshot.png)

```
browser ──► nginx ──► app.py (waitress, 127.0.0.1:8080) ──► systemd / docker / mariadb / lxc
              └────► ttyd (127.0.0.1:7681) ──► tmux (persistent root shell)
```

---

## Features

### Host panel
| Tab | What it does |
| --- | --- |
| **Overview** | Host hero (hostname, OS, uptime) with animated CPU/RAM/Disk gauges, hardware specs (vCPU, RAM, storage, live network speed) and a live performance chart (CPU + RAM history, 1-minute samples persisted to `perf_hist.json`) |
| **Terminal** | Embedded ttyd terminal on a persistent `tmux` session. Drag-select auto-copies, `Ctrl+V` pastes, `Ctrl+C` copies when text is selected (SIGINT otherwise) |
| **Files** | Browse, edit, upload (drag & drop), rename, download, delete, with modified times |
| **Services** | systemd unit status, start / stop / restart, quick logs |
| **Docker** | Container list, start / stop, logs |
| **Apps** | Per-app folders under `/srv/apps`, one command to create/start/stop |
| **Databases** | MariaDB database list, create / drop |
| **Cron** | Root crontab entries, add / remove |
| **Processes** | Live process table with kill and auto-refresh |
| **Logs** | Journal tails for common units, auto-refresh |
| **Network** | Interfaces and traffic |
| **Storage** | Disk usage, inodes, top directories |
| **Backups** | Full-system and files-only `tar.gz` backups with background jobs, download and delete |
| **Settings** | Change password, appearance, server details |
| **AI helper** | Optional: describe a task, get a shell command to review and run |

### Tenants (optional)
Each tenant is a full-root **LXD container** with its own limits, static bridge IP, SSH and a mini web panel:

| Feature | Details |
| --- | --- |
| Create | `lxc launch` with CPU / RAM / disk limits (profile `t2g` by default) |
| Power | Start / stop / restart from the host panel |
| Reinstall | Recreates the container from scratch with `scripts/xeos-reinstall.sh` |
| Access | SSH proxy on host port `2200+N`, web terminal behind session auth |
| Panel | Lightweight Flask panel inside the container (`tenant-app/app.py`) |
| Agent | `tenant-agent/agent.py` runs on the host (port 8081) with per-tenant tokens |

---

## Requirements

- Ubuntu 22.04 / 24.04 (any systemd distro works for the host panel)
- Python 3.10+
- `nginx` (TLS recommended), `tmux`
- `ttyd` — for the Terminal tab
- `lxd` — only for tenant management
- `docker`, `mariadb`, `cron` — only for those tabs

---

## Quick start (host panel only)

```bash
git clone https://github.com/imxeos/xeisaas.git
cd xeisaas
sudo ./install.sh
```

Then open `http://YOUR_IP/` and sign in:

```
username: admin
password: changeme
```

> **Change the password immediately** — Settings → Change password (or see below).

### Manual install

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-pip nginx tmux
sudo python3 -m pip install --break-system-packages -r requirements.txt

sudo mkdir -p /opt/xeisaas/assets
sudo cp app.py apps.json /opt/xeisaas/
sudo cp assets/* /opt/xeisaas/assets/

sudo cp deploy/xeisaas.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now xeisaas
```

The panel listens on `127.0.0.1:8080`. Publish it with nginx:

```bash
sudo cp deploy/nginx-xeisaas.conf /etc/nginx/sites-available/xeisaas
sudo ln -s /etc/nginx/sites-available/xeisaas /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

Edit `server_name` first. Put it behind TLS (certbot, Cloudflare tunnel, or a VPN) — the panel is root-equivalent.

### Terminal tab (ttyd)

```bash
# Ubuntu
sudo apt-get install -y ttyd tmux        # or build from https://github.com/tsl0922/ttyd

sudo cp deploy/xeisaas-ttyd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now xeisaas-ttyd
```

The unit serves ttyd on `127.0.0.1:7681` under `/term/`, and nginx protects it with `auth_request` so only signed-in panel users reach the shell:

```nginx
location = /__auth      { internal; proxy_pass http://127.0.0.1:8080/api/check; proxy_pass_request_body off; }
location /term/         { auth_request /__auth; proxy_pass http://127.0.0.1:7681/; ... }
```

Keep `XEOS_TERM_PATH=term/` (default) in sync with the ttyd `-b /term/` base path.

---

## Configuration

`/opt/xeisaas/config.json` (created on first run):

| key | meaning |
| --- | --- |
| `secret` | Flask session secret (generate a long random value) |
| `user` | panel username |
| `password_sha` | SHA-256 of the password — no plaintext stored |
| `ai` | optional API key for the AI helper |

Environment variables (systemd unit or shell):

| var | default | meaning |
| --- | --- | --- |
| `PORT` | `8080` | panel bind port (localhost) |
| `XEOS_ADMIN_PASSWORD` | `changeme` | password used when bootstrapping config.json |
| `XEOS_TERM_PATH` | `term/` | ttyd base path embedded in the Terminal tab |

### Change the password

From the UI: **Settings → Change password**.

Or from a shell:

```bash
sudo systemctl stop xeisaas
sudo python3 - <<'PY'
import json, hashlib
p = '/opt/xeisaas/config.json'
c = json.load(open(p))
c['password_sha'] = hashlib.sha256(b'YOUR-NEW-PASSWORD').hexdigest()
json.dump(c, open(p, 'w'), indent=2)
PY
sudo systemctl start xeisaas
```

---

## Backups

**Settings → Backups** offers two jobs, both streamed to `/root/backups`:

- **Full system backup** — `/` minus `/proc /sys /dev /run /tmp /var/cache /var/lib/docker/overlay2` and the backup directory itself (`--one-file-system`)
- **Files only** — `/etc /root /srv /var/www /home /opt`

Jobs run in the background (`tar.gz`), the list shows size and time, with **Download** and **Delete**. Backups live on the same disk — download them or sync them off-server (e.g. `rclone`).

---

## Tenants (LXD)

Enable this only if you want multi-tenant containers.

```bash
sudo apt-get install -y lxd
sudo lxd init
# profile used by the panel (adjust limits to taste)
sudo lxc profile create t2g 2>/dev/null || true
sudo lxc profile set t2g limits.cpu 2
sudo lxc profile set t2g limits.memory 2GB
```

1. Install the tenant panel source: `sudo cp tenant-app/app.py /root/tenant_app.py`
2. Install the reinstaller: `sudo install -m 755 scripts/xeos-reinstall.sh /usr/local/bin/`
3. Install and enable the host agent:

```bash
sudo mkdir -p /opt/xeisaas-tenant-agent
sudo cp tenant-agent/agent.py /opt/xeisaas-tenant-agent/
sudo cp deploy/xeisaas-tenant-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now xeisaas-tenant-agent
```

The agent listens on port `8081` with per-tenant tokens in `/etc/tenant-agent.json`; the reinstaller writes a fresh token for the container it recreates and restarts the agent.

Reinstaller environment: `TENANT_PROFILE`, `TENANT_IMAGE`, `TENANT_DISK`, `TENANT_IP_PREFIX`, `TENANT_SSH_PUBKEY`, `TENANT_APP_SRC`, `TENANT_CREDS_FILE`, `TENANT_USERS_FILE`.

Tenant networking uses LXD proxy devices:

- SSH: host `0.0.0.0:220N` → container `:22`
- Web: host `127.0.0.1:770N` → container `:7681`

Publish the tenant panel through nginx (example block in `deploy/nginx-xeisaas.conf` comments) or your own reverse proxy.

---

## Security

The panel runs as **root** on purpose — it manages services, files and containers.

- Bind to `127.0.0.1` and expose only through nginx with TLS.
- Use a strong password and a long random `secret`.
- Login throttling is built in (5 attempts / 15 min per IP).
- Optional extra layer: WireGuard / Tailscale / IP allowlist at nginx.
- Treat panel access as root shell access.
- Keep `config.json` out of git (already in `.gitignore`).

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

---

## Project layout

```
app.py                     # host panel (single file, inline template)
tenant-app/app.py          # tenant mini panel
tenant-agent/agent.py      # host-side agent for tenant power/reinstall
scripts/xeos-reinstall.sh  # recreate a tenant container
assets/                    # logos
deploy/                    # systemd units + nginx sample
install.sh                 # host installer
```

---

## Roadmap

- [x] Host panel (terminal, files, services, apps, database, cron, logs, backups)
- [x] Performance history + charts
- [x] LXD tenants with per-tenant panels and reinstall
- [ ] Bot hosting module
- [ ] Object-storage backups (S3 / Drive)
- [ ] Multi-user accounts and roles

---

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 imxeos.
