#!/bin/sh
# Regenera los objetos eBPF incluidos en el binario. Solo hace falta si cambias
# blackbox.bpf.c; para compilar blackbox no se necesita clang.
set -eu
cd "$(dirname "$0")"
for a in x86:x86_64 arm64:aarch64; do
    clang -O2 -g -target bpfel -mcpu=v3 -D__TARGET_ARCH_${a%%:*} -Wall -Werror -Wno-unused-function \
        -fdebug-prefix-map="$PWD"=. -c blackbox.bpf.c -o "blackbox.${a##*:}.o"
done
