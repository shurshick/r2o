#!/bin/sh
# Одна таблица для всех политик. Сохраняем ID отдельно от описания с пробелами.
# Снимок живёт только в закрытом рабочем каталоге, никогда не исполняется как shell.
r2o_keenetic_policy_list() (
    command -v ndmc >/dev/null 2>&1 || exit 1
    dir=${R2O_RUNTIME_DIR:-${R2O_RUN_DIR:-}}
    cache=$dir/keenetic-policies.tsv
    now=$(date +%s) || exit 1
    ttl=${R2O_KEENETIC_POLICY_TTL:-60}
    case "$ttl" in ''|*[!0-9]*) ttl=60 ;; esac
    if [ -n "$dir" ] && [ ! -L "$dir" ] && [ ! -L "$cache" ] && [ -f "$cache" ] && [ "$ttl" -gt 0 ]; then
        IFS= read -r at <"$cache" || at=
        case "$at" in ''|*[!0-9]*) at=0 ;; esac
        if [ "$now" -ge "$at" ] && [ $((now-at)) -lt "$ttl" ]; then
            tail -n +2 "$cache"
            exit $?
        fi
    fi
    [ "${R2O_NDM_TRACE:-}" != 1 ] || echo 'r2o-ndmc: show ip policy' >&2
    raw=$(unset LD_PRELOAD LD_LIBRARY_PATH; ndmc -c "show ip policy" 2>/dev/null) || exit 1
    rows=$(printf '%s\n' "$raw" | awk '
        {gsub(/\033\[[0-9;]*m|\r/,"")}
        /policy, name = / {
            if (id != "") exit 1
            sub(/^.*policy, name = /,"")
            sub(/:[[:space:]]*$/,"")
            id=$0; sub(/,.*/,"",id); sub(/[[:space:]]+$/,"",id)
            desc=""
            if (sub(/^[^,]*,[[:space:]]*description = /,"")) {
                desc=$0; gsub(/[[:cntrl:]]/," ",desc)
            }
            if (id !~ /^[A-Za-z0-9_.-]+$/) exit 1
            next
        }
        id != "" && /^[[:space:]]*mark:/ {
            mark=$2; sub(/^0[xX]/,"",mark)
            if (mark !~ /^[[:xdigit:]]+$/ || length(mark)>8) exit 1
            printf "%s\t%s\t%s\n",id,mark,desc
            seen=1; id=""
        }
        NF {nonempty=1}
        END {if (id != "" || (nonempty && !seen)) exit 1}') || exit 1
    if [ -n "$dir" ] && [ ! -L "$dir" ] && [ -d "$dir" ] && [ "$ttl" -gt 0 ]; then
        umask 077
        if printf '%s\n%s\n' "$now" "$rows" >"$cache.$$"; then
            mv -f "$cache.$$" "$cache" || rm -f "$cache.$$"
        fi
    fi
    printf '%s\n' "$rows"
)

# Совместимость с адаптерами, запрашивающими одну метку.
r2o_keenetic_policy_mark() {
    r2o_keenetic_policy_list | awk -F '\t' -v want="$1" '
        $1==want {ids++; idmark=$2}
        $3==want {names++; namedmark=$2}
        END {if (ids==1) print idmark; else if (!ids && names==1) print namedmark}'
}

if [ "${1:-}" = --policy-snapshot ]; then
    # У монитора маршрутов есть общий кеш для IPv4 и IPv6. Для ручного
    # обновления из панели всегда читаем текущий снимок, без второго TTL.
    R2O_KEENETIC_POLICY_TTL=0 r2o_keenetic_policy_list
fi
