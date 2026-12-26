#!/usr/bin/env bash
# PARASIITE standalone installer.
#   curl -fsSL https://github.com/sk1tzwzd/parasiite/releases/latest/download/install.sh | sudo bash
#
# Safe to re-run: an existing .env and data volume are kept.
# Optional environment overrides:
#   PARASIITE_DIR=/opt/parasiite   PARASIITE_DOMAIN=hack.example.com
#   ACME_EMAIL=you@example.com     ANTHROPIC_API_KEY=sk-...   ADMIN_PASSWORD=...
set -euo pipefail

PARASIITE_DIR="${PARASIITE_DIR:-/opt/parasiite}"
REPO="${PARASIITE_REPO:-sk1tzwzd/parasiite}"
REF="${PARASIITE_REF:-main}"
RAW="https://raw.githubusercontent.com/${REPO}/${REF}"

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root: sudo bash install.sh"
command -v curl >/dev/null 2>&1 || die "curl is required"

# 1. Docker Engine + Compose plugin
if ! command -v docker >/dev/null 2>&1; then
  say "Installing Docker"
  curl -fsSL https://get.docker.com | sh
  systemctl enable --now docker
fi
docker compose version >/dev/null 2>&1 || die "the Docker Compose v2 plugin is required (docker compose version failed)"

# 2. Stack files
mkdir -p "$PARASIITE_DIR/deploy"
cd "$PARASIITE_DIR"
if [ ! -f docker-compose.yml ]; then
  say "Fetching docker-compose.yml"
  curl -fsSL "$RAW/docker-compose.yml" -o docker-compose.yml
fi
if [ ! -f deploy/Caddyfile ]; then
  say "Fetching Caddyfile"
  curl -fsSL "$RAW/deploy/Caddyfile" -o deploy/Caddyfile
fi

# 3. Configuration (.env is created once and never overwritten)
if [ ! -f .env ]; then
  say "Creating .env"
  DOMAIN="${PARASIITE_DOMAIN:-}"
  if [ -z "$DOMAIN" ] && [ -t 0 ] && [ -z "${PARASIITE_NONINTERACTIVE:-}" ]; then
    read -r -p "Domain for the console (leave blank to serve on http://<server-ip>) [e.g. hack.example.com]: " DOMAIN || true
  fi
  DOMAIN="$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]' | sed 's#^https\?://##; s#/$##')"
  KEY="${ANTHROPIC_API_KEY:-}"
  if [ -z "$KEY" ] && [ -t 0 ] && [ -z "${PARASIITE_NONINTERACTIVE:-}" ]; then
    read -r -p "Analysis engine API key (Anthropic, or DeepSeek/Kimi with ANTHROPIC_BASE_URL; can be added later): " KEY || true
  fi
  ADMIN_PW="${ADMIN_PASSWORD:-$(openssl rand -base64 18 2>/dev/null | tr -d '/+=' | cut -c1-16 || true)}"
  [ -n "$ADMIN_PW" ] || ADMIN_PW="$(head -c 12 /dev/urandom | base64 | tr -d '/+=' | cut -c1-16)"
  IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
  [ -n "$IP" ] || IP="localhost"
  if [ -n "$DOMAIN" ]; then SITE_URL="https://$DOMAIN"; else SITE_URL="http://$IP"; fi
  umask 077
  cat > .env <<EOF
# PARASIITE configuration - keep this file private
PARASIITE_DOMAIN=$DOMAIN
ACME_EMAIL=${ACME_EMAIL:-admin@${DOMAIN:-parasiite.local}}
NEXT_PUBLIC_SITE_URL=$SITE_URL
PUBLIC_BASE_URL=$SITE_URL
AUTH_SECRET=$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
PARASIITE_VAULT_KEY=$(openssl rand -base64 32 2>/dev/null | tr -d '\n' || head -c 32 /dev/urandom | base64 | tr -d '\n')
SCANNER_TOOLS_TOKEN=$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
ADMIN_EMAIL=${ADMIN_EMAIL:-admin@parasiite.local}
ADMIN_PASSWORD=$ADMIN_PW
ANTHROPIC_API_KEY=$KEY
ANTHROPIC_BASE_URL=${ANTHROPIC_BASE_URL:-}
CLAUDE_MODEL=${CLAUDE_MODEL:-deepseek-chat}
SCANNER_CALLBACK_HOST=${SCANNER_CALLBACK_HOST:-${DOMAIN:-$IP}}
SOLO_MODE=1
SEED_DEMO=0
EOF
  umask 022
else
  say "Keeping existing .env"
fi

# 4. Pull + start
say "Pulling images"
docker compose pull
say "Starting PARASIITE"
docker compose up -d

set -a; . ./.env; set +a
echo
say "PARASIITE is starting"
if [ -n "${PARASIITE_DOMAIN:-}" ]; then
  echo "  Console : https://${PARASIITE_DOMAIN}"
else
  echo "  Console : http://$(hostname -I 2>/dev/null | awk '{print $1}')"
fi
echo "  Admin   : ${ADMIN_EMAIL:-admin@parasiite.local}"
echo "  Password: ${ADMIN_PASSWORD:-<see .env>}"
echo "  Config  : $PARASIITE_DIR/.env"
echo "  Logs    : docker compose -f $PARASIITE_DIR/docker-compose.yml logs -f parasiite-app"
