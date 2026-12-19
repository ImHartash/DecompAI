#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
docker compose up -d --build --wait
echo 'DecompAI API ready on http://127.0.0.1:8787'
echo 'Read the private sign-in path with: docker compose exec -T api cat /data/admin-path'
