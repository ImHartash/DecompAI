#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
docker compose up -d --build --wait
echo 'DecompAI API ready on http://127.0.0.1:8787'
echo 'Open /admin. Read the admin key with: docker compose exec -T api cat /data/admin-token'
