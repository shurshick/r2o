#!/bin/sh
# telegram-reapply сохраняет остановленное состояние Telegram.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d)
cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    if [ "$result" -ne 0 ] && [ -f "$TEMP/events" ]; then cat "$TEMP/events" >&2; fi
    rm -rf "$TEMP"
    exit "$result"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$TEMP/root/state" "$TEMP/root/run" "$TEMP/runtime"
printf 'TG_ENABLED=1\nTG_MODE=local\nIPV6_ENABLED=0\nSTATE_DIR=%s\n' "$TEMP/root/state" > "$TEMP/root/config"
echo 'R2O_RCI_TOKEN_FILE=/opt/r2o/state/rci.token' >> "$TEMP/root/config"
cat > "$TEMP/manager" <<'EOF'
#!/bin/sh
printf 'manager:%s\n' "$*" >> "$EVENTS"
exit 3
EOF
cat > "$TEMP/firewall" <<'EOF'
#!/bin/sh
if [ "${1:-}" = ipv6-enabled ]; then printf '0\n'; exit 0; fi
[ "${R2O_RCI_TOKEN_FILE:-}" = /opt/r2o/state/rci.token ] || exit 1
printf 'firewall:%s\n' "$*" >> "$EVENTS"
[ "$1" = stop ]
EOF
chmod 0755 "$TEMP/manager" "$TEMP/firewall"

for action in telegram-reapply policies-apply; do
    : > "$TEMP/events"
    env EVENTS="$TEMP/events" R2O_DIR="$TEMP/root" R2O_CONFIG="$TEMP/root/config" \
        R2O_MANAGER="$TEMP/manager" R2O_FIREWALL="$TEMP/firewall" \
        R2O_TG_FIREWALL="$TEMP/firewall" R2O_PROC=/proc \
        R2O_RUNTIME_DIR="$TEMP/runtime" \
        sh "$ROOT/router/S99r2o" "$action"

    [ "$(cat "$TEMP/events")" = firewall:stop ] || {
        echo "$action установил правила без готового listener" >&2
        cat "$TEMP/events" >&2
        exit 1
    }
done
echo "telegram-reapply снимает оставшиеся правила и не запускает остановленный процесс"
