#!/usr/bin/env bash
# SSH-WS dashboard launcher; kept as .sh for compatibility with existing menu entries.
set -euo pipefail
exec /usr/bin/python3 "$(dirname -- "$0")/sshws-dashboard.py" "$@"
