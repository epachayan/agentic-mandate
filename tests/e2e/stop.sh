#!/usr/bin/env bash
# Stops the processes started by run.sh.
W=${E2E_DIR:-/tmp/e2e}
[ -f "$W/pids" ] && xargs -r kill < "$W/pids" 2>/dev/null; rm -f "$W/pids"; sleep 2
