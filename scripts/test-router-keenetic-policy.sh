#!/bin/sh
# Совместимость с одиночным выбором и снимки NDM для нескольких политик.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d)
cleanup() {
    result=$?
    rm -rf "$TEMP"
    exit "$result"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$TEMP/bin"
cat > "$TEMP/bin/ndmc" <<'EOF'
#!/bin/sh
if [ -n "${NDM_FIXTURE:-}" ]; then printf '%s\n' "$NDM_FIXTURE"; exit 0; fi
cat <<'OUT'
policy, name = Policy0, description = Guest:
    mark: 1234
policy, name = Policy1, description = Office:
    mark: 00ff
policy, name = Policy2, description = Duplicate:
    mark: 0222
policy, name = Policy3, description = Duplicate:
    mark: 0333
policy, name = Policy4, description = Policy5:
    mark: 0444
policy, name = Policy5:
    mark: 0555
OUT
EOF
chmod 0755 "$TEMP/bin/ndmc"
PATH="$TEMP/bin:$PATH"
export PATH
. "$ROOT/router/r2o-policy-mark.sh"

mark=$(r2o_keenetic_policy_mark Policy0)
[ "$mark" = 1234 ] || { echo "Policy0 mark: $mark" >&2; exit 1; }
mark=$(r2o_keenetic_policy_mark Guest)
[ "$mark" = 1234 ] || { echo "Guest mark: $mark" >&2; exit 1; }
mark=$(r2o_keenetic_policy_mark Office)
[ "$mark" = 00ff ] || { echo "Office mark: $mark" >&2; exit 1; }
[ "$(r2o_keenetic_policy_mark Policy5)" = 0555 ] || { echo "policy ID did not take precedence" >&2; exit 1; }
[ -z "$(r2o_keenetic_policy_mark Duplicate)" ] || { echo "ambiguous description returned a mark" >&2; exit 1; }
[ -z "$(r2o_keenetic_policy_mark Missing)" ] || { echo "missing policy returned a mark" >&2; exit 1; }

echo 'Адаптер читает метки NDM по ID и однозначному описанию'

# Полный путь через --platform с тем же адаптером, в том числе без локального RCI.
[ -n "${R2O_DATAPATH_BIN:-}" ] || exit 0
cat >"$TEMP/bin/curl" <<'EOF_CURL'
#!/bin/sh
[ -n "${RCI_FIXTURE:-}" ] || exit 7
printf '%s\n200' "$RCI_FIXTURE"
EOF_CURL
chmod 0755 "$TEMP/bin/curl"
mkdir -p "$TEMP/run"
export R2O_PLATFORM=keenetic R2O_DIR="$TEMP" R2O_RUN_DIR="$TEMP/run"
export R2O_CONFIG="$TEMP/config"
printf "KEENETIC_POLICY='Office'\n" >"$TEMP/config"
snapshot=$(sh "$ROOT/router/r2o-firewall.sh" policies)
printf '%s\n' "$snapshot" | grep -q '"selected":\["Policy1"\]'
snapshot=$(sh "$ROOT/router/r2o-firewall.sh" policies exclude 'Policy1,Policy3,@default')
printf '%s\n' "$snapshot" | grep -q '"mode":"exclude"'
printf '%s\n' "$snapshot" | grep -q '"selected":\["Policy1","Policy3","@default"\]'
if sh "$ROOT/router/r2o-firewall.sh" policies include Missing 2>/dev/null; then exit 1; fi
if NDM_FIXTURE='Ошибка NDM' sh "$ROOT/router/r2o-firewall.sh" policies include @default 2>/dev/null; then exit 1; fi
export RCI_FIXTURE='{"policy":[{"name":"Custom77","description":"Дома и в офисе","mark":"0xff0000af"}]}'
snapshot=$(sh "$ROOT/router/r2o-firewall.sh" policies)
printf '%s\n' "$snapshot" | grep -q '"missing":true'
printf '%s\n' "$snapshot" | grep -q '"title":"Дома и в офисе"'
printf "ONLY_MARK=0x44\n" >>"$TEMP/config"
if sh "$ROOT/router/r2o-firewall.sh" policies include Custom77 2>/dev/null; then exit 1; fi
if R2O_PLATFORM=openwrt sh "$ROOT/router/r2o-firewall.sh" policies 2>/dev/null; then exit 1; fi
echo 'Снимки NDM и RCI, множественный выбор и защита ONLY_MARK проверены'
