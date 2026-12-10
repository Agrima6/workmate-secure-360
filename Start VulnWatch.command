#!/bin/sh
# Double-click on macOS: starts the server and opens the dashboard.
cd "$(dirname "$0")"
(sleep 2; open "http://localhost:8080/admin") &
./run.sh
