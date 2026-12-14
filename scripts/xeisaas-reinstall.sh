#!/bin/bash
# XEISAAS tenant reinstaller — recreates an LXD tenant container from scratch.
# Usage: xeos-reinstall.sh <tenant-name>
set -u
NAME="$1"
N="${NAME#t}"

# --- configurable ---
LXD_PROFILE="${TENANT_PROFILE:-t2g}"
LXD_IMAGE="${TENANT_IMAGE:-ubuntu:22.04}"
TENANT_DISK="${TENANT_DISK:-30GB}"
TENANT_IP_PREFIX="${TENANT_IP_PREFIX:-10.121.112.1}"
TENANT_PUBKEY="${TENANT_SSH_PUBKEY:-}"
CREDS_FILE="${TENANT_CREDS_FILE:-/root/tenant_web_creds.txt}"
USERS_FILE="${TENANT_USERS_FILE:-/root/tenant_users.txt}"
TENANT_APP_SRC="${TENANT_APP_SRC:-/root/tenant_app.py}"
# --------------------

IP="$TENANT_IP_PREFIX$N"
LOG=/var/log/xeisaas-reinstall.log
exec >> "$LOG" 2>&1
echo "=== reinstall $NAME $(date -u) ==="

PW=$(grep "^$NAME:" "$CREDS_FILE" 2>/dev/null | cut -d: -f2)
USER=$(grep "^$NAME |" "$USERS_FILE" 2>/dev/null | sed -E 's/.*user=([a-z]+).*/\1/')
[ -z "${USER:-}" ] && USER="$NAME"
[ -z "${PW:-}" ] && PW=$(openssl rand -base64 12 | tr -d '/+=' | cut -c1-14)
TOKEN=$(openssl rand -hex 24)

lxc stop "$NAME" --force 2>/dev/null
lxc delete -f "$NAME" 2>/dev/null
lxc launch "$LXD_IMAGE" "$NAME" -p default -p "$LXD_PROFILE" -d root,size="$TENANT_DISK"
lxc config device override "$NAME" eth0 ipv4.address="$IP" >/dev/null 2>&1
lxc config set "$NAME" boot.autostart true
lxc restart "$NAME" >/dev/null 2>&1
for i in $(seq 1 40); do lxc exec "$NAME" -- true 2>/dev/null && break; sleep 2; done

lxc exec "$NAME" -- bash -c "export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openssh-server ttyd python3-flask python3-psutil python3-waitress
echo 'root:$PW' | chpasswd
mkdir -p /root/.ssh /opt/tenant && chmod 700 /root/.ssh
${TENANT_PUBKEY:+echo '$TENANT_PUBKEY' >> /root/.ssh/authorized_keys}
chmod 600 /root/.ssh/authorized_keys 2>/dev/null || true
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
systemctl enable --now ssh"

cat > /tmp/ttyd.unit <<EOF
[Unit]
Description=XEISAAS tenant terminal
After=network.target
[Service]
ExecStart=/usr/bin/ttyd -W -p 7681 -b /$NAME/term /bin/bash -l
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF
cat > /tmp/panel.unit <<EOF
[Unit]
Description=XEISAAS tenant mini panel
After=network.target
[Service]
Environment=BASE=/$NAME TNAME=$NAME PORT=7780
ExecStart=/usr/bin/python3 /opt/tenant/app.py
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF
lxc file push /tmp/ttyd.unit "$NAME/etc/systemd/system/ttyd.service" >/dev/null 2>&1
lxc file push /tmp/panel.unit "$NAME/etc/systemd/system/tenant-panel.service" >/dev/null 2>&1
lxc file push "$TENANT_APP_SRC" "$NAME/opt/tenant/app.py" >/dev/null 2>&1

lxc exec "$NAME" -- python3 - <<PY
import json, hashlib, secrets, pathlib
cfg = {'user': '$USER', 'pass_sha': hashlib.sha256(b'$PW').hexdigest(), 'secret': secrets.token_hex(32), 'agent_token': '$TOKEN'}
pathlib.Path('/etc/tenant-panel.json').write_text(json.dumps(cfg))
PY
lxc exec "$NAME" -- systemctl daemon-reload
lxc exec "$NAME" -- systemctl enable tenant-panel ttyd
lxc exec "$NAME" -- systemctl restart tenant-panel ttyd

lxc config device remove "$NAME" ssh >/dev/null 2>&1
lxc config device remove "$NAME" "web$N" >/dev/null 2>&1
lxc config device add "$NAME" ssh proxy listen=tcp:0.0.0.0:220$N connect=tcp:$IP:22 >/dev/null 2>&1
lxc config device add "$NAME" "web$N" proxy listen=tcp:127.0.0.1:770$N connect=tcp:$IP:7681 >/dev/null 2>&1

python3 - "$TOKEN" "$NAME" <<'PY'
import json, sys, pathlib
tok, name = sys.argv[1], sys.argv[2]
p = pathlib.Path('/etc/tenant-agent.json')
c = json.loads(p.read_text()) if p.exists() else {'tokens': {}}
toks = {k: v for k, v in c.get('tokens', {}).items() if v != name}
toks[tok] = name
c['tokens'] = toks
p.write_text(json.dumps(c, indent=2))
PY
systemctl restart tenant-agent
echo "REINSTALL_DONE $NAME $(date -u)"
