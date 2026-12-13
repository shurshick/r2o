#!/bin/sh
# Совместимый вход для init и системных hooks. Правила и состояние ведёт Rust.
set -eu
ROOT=${R2O_DIR:-/opt/r2o}
CONF=${R2O_CONFIG:-$ROOT/config}
set -a
# shellcheck disable=SC1090
[ ! -r "$CONF" ] || . "$CONF"
set +a
export R2O_DIR="$ROOT"
if { [ "${1:-}" = policies ] || [ "${1:-}" = telegram-marks ]; } && [ -z "${R2O_POLICY_HELPER:-}" ]; then
    R2O_POLICY_HELPER=$(dirname -- "$0")/r2o-policy-mark.sh
    export R2O_POLICY_HELPER
fi

if [ -n "${R2O_DATAPATH_BIN:-}" ]; then
    exec "$R2O_DATAPATH_BIN" --platform "$@"
fi
exec "${R2O_MANAGER:-$ROOT/r2o-manager}" exec --root "$ROOT" --component r2o-datapath -- --platform "$@"
