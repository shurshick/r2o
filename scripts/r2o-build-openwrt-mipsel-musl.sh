#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd)
NIGHTLY=nightly-2026-10-17
TARGET=mipsel-unknown-linux-musl
SDK_URL=https://downloads.openwrt.org/releases/25.12.5/targets/malta/le/openwrt-toolchain-25.12.5-malta-le_gcc-14.3.0_musl.Linux-x86_64.tar.zst
SDK_SHA256=5a02d679c1ff052745b419b564624380dd3e5f6218db64c65b8ec9df56e2c263
CACHE=${R2O_OPENWRT_TOOLCHAIN_CACHE:-${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/r2o/openwrt}
TARGET_DIR=${R2O_OPENWRT_CARGO_TARGET_DIR:-"$ROOT/target"}

for tool in cargo rustup curl sha256sum tar zstd find readelf; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "сборка OpenWrt: не найден обязательный инструмент: $tool" >&2
        exit 1
    }
done

if ! rustup toolchain list | grep -q "^${NIGHTLY}-"; then
    rustup toolchain install "$NIGHTLY" --profile minimal --component rust-src
elif ! rustup component list --toolchain "$NIGHTLY" --installed | grep -qx 'rust-src'; then
    rustup component add rust-src --toolchain "$NIGHTLY"
fi

if [ -n "${R2O_OPENWRT_MIPSEL_SDK:-}" ]; then
    SDK=$R2O_OPENWRT_MIPSEL_SDK
else
    mkdir -p "$CACHE"
    ARCHIVE="$CACHE/openwrt-mipsel-musl-toolchain-25.12.5.tar.zst"
    if ! printf '%s  %s\n' "$SDK_SHA256" "$ARCHIVE" | sha256sum -c --status 2>/dev/null; then
        PART="$ARCHIVE.part.$$"
        rm -f "$PART"
        curl --fail --location --silent --show-error --retry 3 --retry-all-errors \
            --proto '=https' --tlsv1.2 "$SDK_URL" -o "$PART"
        printf '%s  %s\n' "$SDK_SHA256" "$PART" | sha256sum -c --status || {
            rm -f "$PART"
            echo "сборка OpenWrt: SHA-256 SDK не совпал" >&2
            exit 1
        }
        mv -f "$PART" "$ARCHIVE"
    fi

    SDK_ROOT="$CACHE/openwrt-mipsel-musl-sdk"
    LINKER="$SDK_ROOT/bin/mipsel-openwrt-linux-musl-gcc"
    if [ ! -x "$LINKER" ]; then
        UNPACK_DIR=$(mktemp -d "$CACHE/.openwrt-mipsel-unpack.XXXXXX")
        trap 'rm -rf "$UNPACK_DIR"' EXIT HUP INT TERM
        tar --zstd -xf "$ARCHIVE" -C "$UNPACK_DIR"
        EXTRACTED_LINKER=$(find "$UNPACK_DIR" -path \
            '*/toolchain-mipsel_24kc_gcc-14.3.0_musl/bin/mipsel-openwrt-linux-musl-gcc' \
            -print -quit)
        if [ -z "$EXTRACTED_LINKER" ] || [ ! -x "$EXTRACTED_LINKER" ]; then
            echo "сборка OpenWrt: в SDK не найден MIPS little-endian компилятор" >&2
            exit 1
        fi
        EXTRACTED_SDK=${EXTRACTED_LINKER%/bin/mipsel-openwrt-linux-musl-gcc}
        mv "$EXTRACTED_SDK" "$SDK_ROOT"
        rm -rf "$UNPACK_DIR"
        trap - EXIT HUP INT TERM
    fi
    SDK="$SDK_ROOT"
fi

LINKER="$SDK/bin/mipsel-openwrt-linux-musl-gcc"
R2O_BUILD_TOOLCHAIN="OpenWrt 25.12.5 GCC $("$LINKER" -dumpfullversion)"
R2O_BUILD_ALLOCATOR=
export R2O_BUILD_TOOLCHAIN R2O_BUILD_ALLOCATOR
ARCHIVER="$SDK/bin/mipsel-openwrt-linux-musl-ar"
if [ ! -x "$LINKER" ] || [ ! -x "$ARCHIVER" ]; then
    echo "сборка OpenWrt: путь R2O_OPENWRT_MIPSEL_SDK должен указывать на каталог toolchain" >&2
    exit 1
fi

cd "$ROOT"
export CARGO_TARGET_DIR="$TARGET_DIR" STAGING_DIR="$SDK" CARGO_PROFILE_RELEASE_PANIC=abort
export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER="$LINKER"
export CC_mipsel_unknown_linux_musl="$LINKER" AR_mipsel_unknown_linux_musl="$ARCHIVER"
set -- --workspace
[ "${R2O_BUILD_WARP:-0}" = 1 ] || set -- "$@" --exclude r2o-warp
cargo +"$NIGHTLY" -Z build-std=std,panic_abort build \
    "$@" --exclude r2o-panel --release --locked --target "$TARGET"
# OpenWrt MIPSEL использует страницы по 4 КиБ и тот же предел при сборке пакетов.
PANEL_RUSTFLAGS="${CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_RUSTFLAGS:-} -Clink-arg=-Wl,-z,max-page-size=4096"
# Пороги встраивания MIR для компактной панели на GCC/musl MIPSEL.
# Проверены с мониторингом на nightly-2026-10-17. При смене nightly сверять размер ELF.
PANEL_RUSTFLAGS="$PANEL_RUSTFLAGS -Zinline-mir-threshold=100 -Zinline-mir-hint-threshold=150"
# Этот ABI ставится только на OpenWrt. Общие с Keenetic ABI сохраняют KeenDNS.
CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_RUSTFLAGS="$PANEL_RUSTFLAGS" \
    sh "$SCRIPT_DIR/r2o-build-panel-compact.sh" "$NIGHTLY" "$TARGET" --no-default-features

BIN_DIR="$TARGET_DIR/$TARGET/release"
for component in r2o-datapath r2o-controller r2o-telegram r2o-panel r2o-manager r2o-fetch; do
    BINARY="$BIN_DIR/$component"
    [ -x "$BINARY" ] || {
        echo "сборка OpenWrt: не создан исполняемый файл $component" >&2
        exit 1
    }
    readelf -h "$BINARY" | grep -q 'little endian' || {
        echo "сборка OpenWrt: $component не является MIPS little-endian ELF" >&2
        exit 1
    }
    readelf -h "$BINARY" | grep -q 'mips32r2' || {
        echo "сборка OpenWrt: $component собран не для MIPS32r2" >&2
        exit 1
    }
    readelf -l "$BINARY" | grep -Fq '[Requesting program interpreter: /lib/ld-musl-mipsel-sf.so.1]' || {
        echo "сборка OpenWrt: у $component неверный musl-загрузчик" >&2
        exit 1
    }
done


(cd "$BIN_DIR" && sha256sum r2o-datapath r2o-controller r2o-telegram r2o-panel r2o-manager r2o-fetch >SHA256SUMS)
(cd "$BIN_DIR" && sha256sum -c SHA256SUMS)
