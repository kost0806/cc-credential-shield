#!/bin/sh
# Launch the credential-shield hook with whichever Python 3 is available.
# Usage: run-hook.sh <HookEvent>   (hook input JSON is read from stdin)
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
for py in python3 python py; do
  if command -v "$py" >/dev/null 2>&1; then
    if [ "$py" = "py" ]; then
      exec py -3 "$DIR/shield.py" hook "$@"
    fi
    if "$py" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' >/dev/null 2>&1; then
      exec "$py" "$DIR/shield.py" hook "$@"
    fi
  fi
done
echo "credential-shield: Python 3.6+ not found; credentials are NOT being masked" >&2
exit 1
