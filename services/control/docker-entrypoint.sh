#!/bin/sh
set -eu

if [ "$(id -u)" -eq 0 ]; then
  printf '%s\n' 'CONTROL_RUNTIME_MUST_NOT_RUN_AS_ROOT' >&2
  exit 70
fi
exec node /app/dist/main.js
