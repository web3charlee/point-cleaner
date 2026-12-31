#!/usr/bin/env bash
# An app loads a key and deletes its key file. We take a point of it, then clean the point.
set -euo pipefail
cd "$(dirname "$0")/.."

boot=$(vx disk from-image docker.io/library/busybox:1.37 --name leaky-app --json | jq -r .id)
vx disk wait "$boot"

# The key is made up while the app runs, so no real or fake key is stored in this repository.
app='export API_KEY="sk_live_$(head -c 16 /dev/urandom | od -An -tx1 | tr -d " \n")"
echo "API_KEY=$API_KEY" > /app.env; sync; sleep 2; rm /app.env; sync
exec sleep 86400'
machine=$(vx machine create "$boot" --name leaky-app --memory 512M --json -- sh -c "$app" | jq -r .id)
vx machine wait "$machine" running
sleep 8

ask='tr "\0" "\n" < /proc/$(pidof sleep)/environ | grep API_KEY | cut -c1-20
ls /app.env 2>&1 || true'
echo "--- the running app, after it deleted its key file:"
vx machine exec "$machine" -- sh -c "$ask"

point=$(vx machine capture "$machine" --name dirty --json | jq -r .id)
vx point wait "$point"
python3 -m pointclean "$point" --name clean --check "$ask" --receipt receipt.json
