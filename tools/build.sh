#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
export IDF_PATH="${IDF_PATH:-$root/.local/esp-idf}"
export IDF_TOOLS_PATH="${IDF_TOOLS_PATH:-$root/.local/idf-tools}"
if [[ $(git -C "$IDF_PATH" rev-parse HEAD) != 5e2c8faca4791cfcd64457a26109ab64b2c7dfc4 ]]; then
    echo "Use the ESP-IDF revision installed by tools/setup.sh." >&2
    exit 1
fi
if [[ -f "$root/.local/esp-env.sh" ]]; then source "$root/.local/esp-env.sh"; fi
source "$IDF_PATH/export.sh" >/dev/null
target=xtensa-esp32s3-none-elf
export CARGO_TARGET_DIR="$root/target/xtensa"
if [[ -z "${RUSTFLAGS:-}" && -z "${CARGO_ENCODED_RUSTFLAGS:-}" ]]; then
    separator=$'\x1f'
    export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=/build-user${separator}--remap-path-prefix=$root=/src"
fi
cargo +esp build --manifest-path firmware/rust/Cargo.toml --locked --release --target "$target" -Zbuild-std=core
mkdir -p "$root/build/rust"
cp "$CARGO_TARGET_DIR/$target/release/libognivo_device.a" "$root/build/rust/"
idf.py -C firmware -B "$root/build" -D IDF_TARGET=esp32s3 build
mkdir -p dist
name="ognivo-puls-g1-$(cat VERSION)"
(cd build && python -m esptool --chip esp32s3 merge_bin -o "../dist/$name-usb.bin" @flash_args)
cp "build/ognivo-puls-g1.bin" "dist/$name-app.bin"
(cd dist && python - "$name-usb.bin" "$name-app.bin" > "$name.sha256" <<'PY'
import hashlib
from pathlib import Path
import sys

for filename in sys.argv[1:]:
    print(f"{hashlib.sha256(Path(filename).read_bytes()).hexdigest()}  {filename}")
PY
)
