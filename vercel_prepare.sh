#!/bin/sh
# Run before deploying: builds the agents and copies large files to public/ so Vercel serves them directly.
set -e
cd "$(dirname "$0")"
command -v go >/dev/null && sh agent/build.sh
rm -rf public; mkdir -p public/download public/static
cp agent/dist/* public/download/
cp -R dashboard/landing dashboard/*.js dashboard/*.css dashboard/*.png dashboard/*.svg public/static/
echo "public/ is ready"
