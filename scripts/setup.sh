#!/usr/bin/env bash
# One-command install. Creates .env with random passwords (no editing needed),
# picks a free port (never 8095), builds and starts everything.
# Afterwards open the web UI -> Settings to paste your domains-monitor token and load data.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v docker >/dev/null || { echo "Docker is not installed"; exit 1; }
mkdir -p data/import data/app
NEW=0
if [ ! -f .env ]; then
  rnd() { openssl rand -hex 12; }
  port="${APP_PORT:-8137}"
  while [ "$port" = 8095 ] || ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${port}\$"; do port=$((port+1)); done
  umask 077
  cat > .env <<ENV
APP_PORT=$port
APP_USER=admin
APP_PASS=$(rnd)
ALLOWED_HOSTS=
CH_PASSWORD=$(rnd)
DM_TOKEN=
ENV
  NEW=1
fi
docker compose up -d --build
set -a; . ./.env; set +a
HOST=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "SPF Search is running:  http://${HOST:-YOUR_SERVER_IP}:${APP_PORT}"
if [ "$NEW" = 1 ]; then
  echo "Login:  ${APP_USER} / ${APP_PASS}      (saved in .env - you can change it in the web UI)"
fi
echo "Next: open it -> Settings -> paste your domains-monitor token -> Import."
