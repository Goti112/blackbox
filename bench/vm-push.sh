#!/bin/bash
# Compila el binario estático y lo instala en la VM de pruebas ($1 = directorio de la VM).
set -e
cd "$(dirname "$0")/.."
cargo build -q --release --target x86_64-unknown-linux-musl
scp -q -i "$1/key" -P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null target/x86_64-unknown-linux-musl/release/blackbox ana@127.0.0.1:
"$1/v" "${2:-sudo ./blackbox install}"
