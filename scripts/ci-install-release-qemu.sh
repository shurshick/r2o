#!/bin/sh
set -eu

dest=${1:?не задан каталог QEMU}
mkdir -p "$dest/bin"
pkg=qemu-user-static-11.1.4-1-x86_64.pkg.tar.zst
sha=ca3960899834df9a04dce1771ed49de4683568b84f85e4ad6813b0c1561ce030
verified=0
# Обычные зеркала хранят текущий выпуск, архив — предыдущие версии.
for mirror in https://geo.mirror.pkgbuild.com/extra/os/x86_64 \
    https://mirrors.edge.kernel.org/archlinux/extra/os/x86_64 \
    https://archive.archlinux.org/packages/q/qemu-user-static; do
    if curl --fail --proto '=https' --location --connect-timeout 10 --max-time 120 \
        --retry 1 --retry-all-errors "$mirror/$pkg" -o "$dest/$pkg" &&
        printf '%s  %s\n' "$sha" "$dest/$pkg" | sha256sum -c; then
        verified=1
        break
    fi
done
if [ "$verified" -ne 1 ]; then
    printf 'Не удалось скачать QEMU с ожидаемой контрольной суммой.\n' >&2
    exit 1
fi
tar --zstd -xf "$dest/$pkg" -C "$dest"
for cpu in aarch64 arm mips mipsel mips64el ppc64 riscv64 i386 x86_64; do
    ln -sf "../usr/bin/qemu-$cpu-static" "$dest/bin/qemu-$cpu"
done
