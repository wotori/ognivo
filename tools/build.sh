#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
export IDF_PATH="${IDF_PATH:-$root/.local/esp-idf}"
export IDF_TOOLS_PATH="${IDF_TOOLS_PATH:-$root/.local/idf-tools}"
if [[ -f "$root/.local/esp-env.sh" ]]; then source "$root/.local/esp-env.sh"; fi
source "$IDF_PATH/export.sh" >/dev/null
target=xtensa-esp32s3-none-elf
export CARGO_TARGET_DIR="$root/target/xtensa"
cargo +esp build --manifest-path firmware/rust/Cargo.toml --locked --release --target "$target" -Zbuild-std=core,alloc
mkdir -p "$root/build/rust"
cp "$CARGO_TARGET_DIR/$target/release/libognivo_device.a" "$root/build/rust/"
idf.py -C firmware -B "$root/build" -D IDF_TARGET=esp32s3 build
mkdir -p dist
name="ognivo-puls-g1-$(cat VERSION)"
(cd build && python -m esptool --chip esp32s3 merge_bin -o "../dist/$name-usb.bin" @flash_args)
cp "build/ognivo-puls-g1.bin" "dist/$name-app.bin"
(cd dist && shasum -a 256 "$name-usb.bin" "$name-app.bin" > "$name.sha256")
