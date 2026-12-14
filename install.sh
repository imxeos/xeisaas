#!/usr/bin/env bash
set -euo pipefail

APP_DIR=/opt/xeisaas
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "==> installing XEISAAS panel to $APP_DIR"
install -d "$APP_DIR" "$APP_DIR/assets"
install -m 0644 "$HERE/app.py" "$APP_DIR/app.py"
install -m 0644 "$HERE/apps.json" "$APP_DIR/apps.json"
cp -f "$HERE"/assets/* "$APP_DIR/assets/" 2>/dev/null || true
[ -f "$APP_DIR/config.json" ] || install -m 0600 "$HERE/config.example.json" "$APP_DIR/config.json" 2>/dev/null || true

if command -v apt-get >/dev/null; then
  apt-get update -y
  apt-get install -y python3 python3-pip nginx tmux
fi
python3 -m pip install --break-system-packages -r "$HERE/requirements.txt" \
  || python3 -m pip install -r "$HERE/requirements.txt"

install -m 0644 "$HERE/deploy/xeisaas.service" /etc/systemd/system/xeisaas.service
systemctl daemon-reload
systemctl enable --now xeisaas

if command -v nginx >/dev/null; then
  install -d /etc/nginx/sites-available /etc/nginx/sites-enabled
  install -m 0644 "$HERE/deploy/nginx-xeisaas.conf" /etc/nginx/sites-available/xeisaas
  ln -sf /etc/nginx/sites-available/xeisaas /etc/nginx/sites-enabled/xeisaas
  nginx -t && systemctl reload nginx || true
fi

echo
echo "  Panel:  http://127.0.0.1:${PORT:-8080}"
echo "  Login:  admin / changeme    (change it right away — Settings → Change password)"
echo
echo "  Optional:"
echo "    Terminal tab  → install ttyd, copy deploy/xeisaas-ttyd.service"
echo "    Tenants       → copy tenant-app/app.py to /root/tenant_app.py,"
echo "                    install scripts/xeos-reinstall.sh and the tenant agent unit"
