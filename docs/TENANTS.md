# Tenants (LXD)

Optional module: full-root containers managed from the host panel.

## 1. Host preparation

```bash
sudo apt-get install -y lxd
sudo lxd init            # accept defaults; use a bridge (e.g. lxdbr0)

# profile used by the panel / reinstaller
sudo lxc profile create t2g 2>/dev/null || true
sudo lxc profile set t2g limits.cpu 2
sudo lxc profile set t2g limits.memory 2GB
```

The reinstaller sets `root,size=` per container (`TENANT_DISK`, default `30GB`).

## 2. Files the panel expects

| Path | What |
| --- | --- |
| `/root/tenant_app.py` | tenant mini panel source (`tenant-app/app.py`) |
| `/usr/local/bin/xeisaas-reinstall.sh` | `scripts/xeisaas-reinstall.sh` |
| `/etc/tenant-agent.json` | agent tokens, written by the reinstaller |
| `/opt/xeisaas-tenant-agent/agent.py` | host agent (`tenant-agent/agent.py`) |

```bash
sudo cp tenant-app/app.py /root/tenant_app.py
sudo install -m 755 scripts/xeisaas-reinstall.sh /usr/local/bin/
sudo mkdir -p /opt/xeisaas-tenant-agent
sudo cp tenant-agent/agent.py /opt/xeisaas-tenant-agent/
sudo cp deploy/xeisaas-tenant-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now xeisaas-tenant-agent
```

## 3. Networking

| Proxy | Host side | Container side |
| --- | --- | --- |
| SSH | `0.0.0.0:220N` | `:22` |
| Terminal | `127.0.0.1:770N` | `:7681` |

`N` is the tenant number (`t1` → 1). The tenant panel itself listens on `:7780`
with `BASE=/<name>` and is reached through nginx (example block in
`deploy/nginx-xeisaas.conf`).

## 4. Reinstaller environment

| Var | Default | Meaning |
| --- | --- | --- |
| `TENANT_PROFILE` | `t2g` | LXD profile |
| `TENANT_IMAGE` | `ubuntu:22.04` | base image |
| `TENANT_DISK` | `30GB` | root disk |
| `TENANT_IP_PREFIX` | `10.121.112.1` | static IP prefix (`…1N`) |
| `TENANT_SSH_PUBKEY` | empty | admin key appended inside the container |
| `TENANT_APP_SRC` | `/root/tenant_app.py` | tenant panel source |
| `TENANT_CREDS_FILE` | `/root/tenant_web_creds.txt` | optional `name:password` list |
| `TENANT_USERS_FILE` | `/root/tenant_users.txt` | optional `name | … user=…` list |

Run it manually:

```bash
sudo /usr/local/bin/xeisaas-reinstall.sh t1
tail -f /var/log/xeisaas-reinstall.log
```

The panel calls the same script for **Reinstall** from the Servers tab.

## 5. Isolation notes

- Containers get `limits.cpu` / `limits.memory` and a fixed disk size.
- The panel never exposes the LXD socket to tenants; tenant panels talk only to
  their own container.
- Tenant terminal access goes through the host nginx + session auth, then a
  proxy device — no extra public ports.
