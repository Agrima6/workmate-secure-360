#!/bin/sh
# Cross-compile the agent for all targets into agent/dist (no CGO, single binaries).
set -e
cd "$(dirname "$0")"; mkdir -p dist
b() { GOOS=$1 GOARCH=$2 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "dist/$3" .; echo "built dist/$3"; }
b windows amd64 vulnwatch-agent-windows-amd64.exe
b darwin  arm64 vulnwatch-agent-darwin-arm64
b darwin  amd64 vulnwatch-agent-darwin-amd64
b linux   amd64 vulnwatch-agent-linux-amd64
