#!/bin/sh
# Start VulnWatch (if it is not already running) and open a PUBLIC https link to it, so employees/friends on
# other networks can use the install links. Uses a free Cloudflare quick tunnel (no account needed).
#   - Only this laptop is exposed, only while this script runs. Press Ctrl+C to stop sharing.
cd "$(dirname "$0")"
PORT="${PORT:-8080}"
command -v cloudflared >/dev/null || { echo "cloudflared not found. Install it:  brew install cloudflared"; exit 1; }
STARTED=""
if ! curl -s -o /dev/null "http://localhost:$PORT/api/platform"; then
  [ -d agent/dist ] && [ "$(ls agent/dist 2>/dev/null)" ] || ./agent/build.sh
  PORT=$PORT python3 server/app.py >/tmp/vulnwatch-server.log 2>&1 &
  STARTED=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null "http://localhost:$PORT/api/platform" && break; sleep 1; done
fi
cleanup() { [ -n "$STARTED" ] && kill "$STARTED" 2>/dev/null; kill 0 2>/dev/null; }
trap cleanup INT TERM EXIT
echo "Starting public tunnel..."
cloudflared tunnel --url "http://localhost:$PORT" 2>&1 | while IFS= read -r line; do
  url=$(echo "$line" | grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | head -1)
  if [ -n "$url" ]; then
    echo ""
    echo "============================================================"
    echo "  PUBLIC LINK : $url"
    echo "  Website: $url   |   Company login: $url/login"
    echo "  Platform admin (super admin)                  : $url/admin"
    echo "  Create the company, then send employees the links"
    echo "  from the Employees tab. Keep this window open."
    echo "============================================================"
  fi
done
