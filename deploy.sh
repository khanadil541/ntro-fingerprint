#!/bin/bash
# deploy.sh — One-shot setup on a fresh Ubuntu t3.small (Amazon Linux also works)
# Run as: bash deploy.sh YOUR_DOMAIN

set -e
DOMAIN=${1:-"localhost"}

echo "==> Installing system deps"
sudo apt-get update -y
sudo apt-get install -y python3 python3-pip python3-venv nginx certbot python3-certbot-nginx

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
sed -i "s|YOUR_SERVER_DOMAIN|$DOMAIN|g" static/id-generator.js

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
