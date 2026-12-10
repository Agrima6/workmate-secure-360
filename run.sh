#!/bin/sh
# Start VulnWatch on http://localhost:8080  (needs only Python 3; Go only to rebuild agents)
cd "$(dirname "$0")"
[ -d agent/dist ] && [ "$(ls agent/dist 2>/dev/null)" ] || (command -v go >/dev/null && ./agent/build.sh) || echo "NOTE: agent binaries not built (install Go, run agent/build.sh)"
exec python3 server/app.py
