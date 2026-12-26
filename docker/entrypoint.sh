#!/bin/sh
set -e
DB_PATH="${DATABASE_URL#file:}"
if [ -z "$DB_PATH" ] || [ "$DB_PATH" = "$DATABASE_URL" ]; then
  DB_PATH="./prisma/prod.db"
fi
DB_DIR=$(dirname "$DB_PATH")
mkdir -p "$DB_DIR" 2>/dev/null || true

# Keep a short rolling pre-migration backup. The app is not serving yet.
if [ -f "$DB_PATH" ]; then
  mkdir -p "$DB_DIR/backups" 2>/dev/null || true
  cp "$DB_PATH" "$DB_DIR/backups/prod-$(date +%Y%m%d%H%M%S).db" 2>/dev/null || true
  ls -1t "$DB_DIR/backups"/prod-*.db 2>/dev/null | tail -n +6 | while read -r old; do
    rm -f "$old" 2>/dev/null || true
  done
fi

need_template=0
if [ ! -f "$DB_PATH" ]; then
  need_template=1
elif ! node -e "const fs=require('fs');const b=fs.readFileSync(process.env.DB_PATH);process.exit(b.includes('CREATE TABLE')&&b.includes('User')?0:1)" 2>/dev/null; then
  # Heuristic: if sqlite file has no User table string, replace from template on first auth deploy.
  # Prefer checking via prisma seed failure path below.
  :
fi

if [ ! -f "$DB_PATH" ] && [ -f ./prisma/template.db ]; then
  cp ./prisma/template.db "$DB_PATH"
fi

# Ensure schema is current. Prefer prisma migrate; fall back to ensure-schema.mjs
# (slim image may lack full prisma CLI deps like `effect`).
if [ -f ./node_modules/prisma/build/index.js ]; then
  node ./node_modules/prisma/build/index.js migrate deploy 2>/dev/null || true
fi
if [ -f ./prisma/ensure-schema.mjs ]; then
  node ./prisma/ensure-schema.mjs || true
fi

# Seed admin (and optionally demo). If User table missing, reset from template once then retry.
seed_once() {
  SEED_DEMO="${SEED_DEMO:-0}" node ./prisma/seed.mjs
}

if [ -f ./prisma/seed.mjs ]; then
  if ! seed_once 2>/tmp/parasiite-seed.err; then
    if grep -q "User.*does not exist\|P2021" /tmp/parasiite-seed.err 2>/dev/null && [ -f ./prisma/template.db ]; then
      echo "Auth schema missing — resetting DB from template.db"
      cp ./prisma/template.db "$DB_PATH"
      seed_once || true
    else
      cat /tmp/parasiite-seed.err || true
    fi
  fi
fi

exec "$@"
