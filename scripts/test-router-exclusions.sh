#!/bin/sh
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d)
trap 'rm -rf "$TEMP"' EXIT HUP INT TERM
export R2O_DIR="$TEMP/root" R2O_RUNTIME_DIR="$TEMP/runtime" R2O_CONFIG="$TEMP/config"
export R2O_DATAPATH_BIN="${R2O_DATAPATH_BIN:-$ROOT/target/release/r2o-datapath}"
export R2OC_TEST_BINARY="${R2OC_TEST_BINARY:-$ROOT/target/release/r2o-controller}"
export R2O_MANAGER="$TEMP/manager" R2O_FIREWALL="$TEMP/firewall"
state=$TEMP/custom
mkdir -p "$state/lists" "$R2O_DIR/run" "$R2O_RUNTIME_DIR"
printf 'MODE=off\nFW_BACKEND=nft\nSTATE_DIR=%s\nTG_ENABLED=0\n' "$state" > "$R2O_CONFIG"
cat > "$R2O_MANAGER" <<'EOF'
#!/bin/sh
[ "$1" = exec ] || exit 1
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done
shift
[ "$1" = --prune-excluded ] || exit 1
exec "$R2OC_TEST_BINARY" "$@"
EOF
cat > "$R2O_FIREWALL" <<'EOF'
#!/bin/sh
case "$1" in
    user-cidrs) exec "$R2O_DATAPATH_BIN" --platform user-cidrs ;;
    ipv6-enabled) echo 1 ;;
    down) echo down >> "$R2O_DIR/events" ;;
    *) echo "unexpected $1" >> "$R2O_DIR/events"; exit 1 ;;
esac
EOF
chmod +x "$R2O_MANAGER" "$R2O_FIREWALL"
cat > "$state/catalog.json" <<'EOF'
{"schema":1,"boxes":[{"id":"test","bindings":[
  {"kind":"name","target":"shared.example","endpoint":"192.0.2.9:443","family":4},
  {"kind":"name","target":"shared.example","endpoint":"198.51.100.1:443","family":4},
  {"kind":"addr","target":"192.0.2.10","family":4},
  {"kind":"name","target":"static.host.test","endpoint":"198.51.100.1:443","family":4},
  {"kind":"name","target":"host.test","endpoint":"[2001:db9::a]:443","family":6},
  {"kind":"name","target":"notHost.test","endpoint":"[2001:db9::a]:443","family":6},
  {"kind":"name","target":"site.ru","endpoint":"[2001:db9::a]:443","family":6},
  {"kind":"name","target":"proxy.example","endpoint":"[2001:db8::8]:5222","family":6}
]}]}
EOF
cp "$state/catalog.json" "$TEMP/before"
apply() { sh "$ROOT/router/S99r2o" exclusions-apply; }
printf '192.0.2.0/33\n' > "$state/user-cidr.txt"
if apply >/dev/null 2>&1; then exit 1; fi
[ ! -e "$R2O_DIR/events" ]
cmp "$TEMP/before" "$state/catalog.json"
printf '192.0.2.20/24 # VPN\n2001:db8::8\n#@r2o-host HOST.test.\n' > "$state/user-cidr.txt"
cp "$state/user-cidr.txt" "$TEMP/list"
printf '198.51.100.0/24\n' > "$state/lists/ru-cidr.txt"
printf 'd2k-http-plans 1\nstatic.host.test 4 split 1700000000\n' > "$state/http-plans.txt"
R2O_EXCLUDE_RU=0 apply
if grep -Fq 'static.host.test' "$state/http-plans.txt"; then exit 1; fi
if grep -Fq 'host.test' "$state/catalog.json"; then exit 1; fi
grep -qF 'site.ru' "$state/catalog.json"
grep -qF '198.51.100.1:443' "$state/catalog.json"
if grep -Eq '192\.0\.2\.|2001:db8|proxy\.example' "$state/catalog.json"; then exit 1; fi
apply
if grep -Eq 'site\.ru|198\.51\.100\.1:' "$state/catalog.json"; then exit 1; fi
grep -iqF 'nothost.test' "$state/catalog.json"
cp "$state/catalog.json" "$TEMP/after"
apply
cmp "$TEMP/after" "$state/catalog.json"
cmp "$TEMP/list" "$state/user-cidr.txt"
: > "$state/user-cidr.txt"
apply
cmp "$TEMP/after" "$state/catalog.json"
if grep -q unexpected "$R2O_DIR/events"; then exit 1; fi
echo "Исключения применены без запуска выключенного движка"
