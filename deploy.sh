#!/bin/bash
# deploy.sh — One-shot setup on a fresh Ubuntu t3.small (Amazon Linux also works)
# Run as: bash deploy.sh YOUR_DOMAIN

set -e
DOMAIN=${1:-"localhost"}

echo "==> Installing system deps"
sudo apt-get update -y
sudo apt-get install -y python3 python3-pip python3-venv nginx certbot python3-certbot-nginx p0f

echo "==> Setting up Python venv"
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

echo "==> Configuring nginx"
sudo cp nginx.conf /etc/nginx/sites-available/nitro-id
sudo sed -i "s/YOUR_DOMAIN/$DOMAIN/g" /etc/nginx/sites-available/nitro-id
sudo ln -sf /etc/nginx/sites-available/nitro-id /etc/nginx/sites-enabled/nitro-id
sudo nginx -t && sudo systemctl reload nginx

echo "==> SSL certificate (skip if using IP / already have cert)"
# sudo certbot --nginx -d $DOMAIN --non-interactive --agree-tos -m admin@$DOMAIN

echo "==> Patching SERVER in id-generator.js"
sed -i "s|YOUR_SERVER_DOMAIN|$DOMAIN|g" id-generator.js

echo "==> Installing p0f as a systemd service (survives crash + reboot)"
IFACE=$(ip route | awk '/default/{print $5; exit}')   # auto-detect: eth0, ens5, etc.
cat > /tmp/p0f.service <<EOF
[Unit]
Description=p0f passive TCP/IP fingerprinter
After=network.target

[Service]
Type=forking
ExecStartPre=/bin/rm -f /tmp/p0f.sock
ExecStart=/usr/sbin/p0f -i ${IFACE} -s /tmp/p0f.sock -d -u www-data
ExecStartPost=/bin/chmod 660 /tmp/p0f.sock
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
sudo mv /tmp/p0f.service /etc/systemd/system/p0f.service
sudo systemctl daemon-reload
sudo systemctl enable p0f
sudo systemctl start p0f

echo "==> Starting gunicorn"
pkill gunicorn || true
nohup venv/bin/gunicorn -w 2 -b 127.0.0.1:8000 server:app \
  --access-logfile gunicorn-access.log \
  --error-logfile  gunicorn-error.log &

echo ""
echo "✅  Done!  Your script URL:"
echo "   https://$DOMAIN/id-generator.js"
echo ""
echo "Test page:"
echo "   https://$DOMAIN/test"
