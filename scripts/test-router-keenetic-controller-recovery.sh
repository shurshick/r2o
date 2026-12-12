#!/bin/sh
set -eu

SOURCE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d)
export R2O_DIR=$WORK/root R2O_RUNTIME_DIR=$WORK/runtime R2O_PLATFORM=keenetic
export R2O_CONFIG=$R2O_DIR/config R2O_INIT=$WORK/S99r2o
export R2O_MANAGER=$R2O_DIR/r2o-manager R2O_NFQUEUE_STATUS=$WORK/queues
export R2O_TEST_LAUNCHES=$WORK/launches
RUN=$R2O_DIR/run
STATE=$R2O_DIR/state
worker=
datapath=
socket_owner=

cleanup() {
    result=$?
    trap - EXIT HUP INT TERM
    for pid in "$worker" "$socket_owner" "$datapath"; do
        [ -z "$pid" ] || kill -TERM "$pid" 2>/dev/null || true
    done
    for file in "$RUN/r2o-controller.pid" "$RUN/r2o-controller4.pid"; do
        if [ -s "$file" ]; then
            pid=$(cat "$file")
            if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || true)" = "$R2O_TEST_CONTROLLER" ]; then
                kill -TERM "$pid" 2>/dev/null || true
            fi
        fi
    done
    wait || true
    if [ "$result" -ne 0 ]; then
        for log in "$R2O_DIR"/log/*.log; do
            [ ! -f "$log" ] || cat "$log" >&2
        done
    fi
    rm -rf "$WORK"
    exit "$result"
}
trap cleanup EXIT HUP INT TERM

builds=$R2O_DIR/releases/test/builds
export R2O_TEST_CONTROLLER=$builds/r2o-controller-linux-test
mkdir -p "$builds" "$RUN" "$STATE" "$R2O_DIR/log" "$R2O_RUNTIME_DIR"
cp "$SOURCE/router/S99r2o" "$R2O_INIT"
cp "$(command -v sleep)" "$builds/r2o-datapath-linux-test"
cp "$(command -v sleep)" "$R2O_TEST_CONTROLLER"
printf 'MODE=apply\nIPV6_ENABLED=0\nLOG_EVERY=1\n' > "$R2O_CONFIG"
printf '2000 42 0 2 65535 0 0 0 1\n' > "$R2O_NFQUEUE_STATUS"
printf '{"schema":1,"boxes":[]}\n' > "$STATE/catalog.json"
cat > "$WORK/r2o-firewall.sh" <<'EOF'
#!/bin/sh
case "$1" in
    backend) echo iptables ;;
    ipv6-enabled) echo 0 ;;
    *) exit 2 ;;
esac
EOF
cat > "$R2O_MANAGER" <<'EOF'
#!/bin/sh
[ "$1" = exec ] && [ "$5" = r2o-controller ] && [ "$6" = -- ] || exit 2
shift 6
printf '%s\n' "$1" >> "$R2O_TEST_LAUNCHES"
exec "$R2O_TEST_CONTROLLER" 45
EOF
chmod 0755 "$R2O_INIT" "$WORK/r2o-firewall.sh" "$R2O_MANAGER"

"$builds/r2o-datapath-linux-test" 45 &
datapath=$!
printf '%s\n' "$datapath" > "$RUN/r2o-datapath.pid"
python3 - "$RUN/r2o-datapath4.sock" <<'PY' &
import socket
import sys
import time

with socket.socket(socket.AF_UNIX) as control:
    control.bind(sys.argv[1])
    control.listen()
    time.sleep(45)
PY
socket_owner=$!
for _ in $(seq 1 50); do
    [ ! -S "$RUN/r2o-datapath4.sock" ] || break
    sleep 0.1
done
test -S "$RUN/r2o-datapath4.sock"
"$R2O_TEST_CONTROLLER" 45 &
old_controller=$!
printf '%s\n' "$old_controller" > "$RUN/r2o-controller.pid"
# Wait for exec before SIGTERM. A forked shell can still be handling the
# signal with its inherited trap, outliving the 45-second datapath fixture.
for _ in $(seq 1 50); do
    [ "$(readlink "/proc/$old_controller/exe" 2>/dev/null || true)" != "$R2O_TEST_CONTROLLER" ] || break
    sleep 0.1
done
test "$(readlink "/proc/$old_controller/exe")" = "$R2O_TEST_CONTROLLER"
kill -TERM "$old_controller"
wait "$old_controller" 2>/dev/null || true

touch "$R2O_RUNTIME_DIR/supervisor-disabled"
"$R2O_INIT" recover-controller
rm "$R2O_RUNTIME_DIR/supervisor-disabled"
touch "$STATE/update-pending.json"
"$R2O_INIT" recover-controller
rm "$STATE/update-pending.json"
test ! -e "$R2O_TEST_LAUNCHES"

sh "$SOURCE/router/r2o-log-maintenance.sh" run &
worker=$!
for _ in $(seq 1 50); do
    [ ! -s "$R2O_TEST_LAUNCHES" ] || break
    sleep 0.1
done
test "$(cat "$R2O_TEST_LAUNCHES")" = --serve-both
# The next check must leave the recovered controller and original datapath running.
"$R2O_INIT" recover-controller
test "$(cat "$R2O_TEST_LAUNCHES")" = --serve-both
test "$(cat "$RUN/r2o-controller.pid")" != "$old_controller"
test "$(cat "$RUN/r2o-datapath.pid")" = "$datapath"
kill -0 "$datapath"
kill -TERM "$worker"
wait "$worker"
worker=

controller=$(cat "$RUN/r2o-controller.pid")
kill -TERM "$controller"
rm "$RUN/r2o-controller.pid"
mv "$RUN/r2o-datapath.pid" "$RUN/r2o-datapath4.pid"
"$R2O_INIT" recover-controller
test "$(tail -n 1 "$R2O_TEST_LAUNCHES")" = --serve
test "$(cat "$RUN/r2o-datapath4.pid")" = "$datapath"
kill -0 "$datapath"

echo 'Keenetic: periodic controller recovery, preserved datapath, split runtime and stop/update guards'
