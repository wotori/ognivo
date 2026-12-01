#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
build_dir="$root/build"
sdk_config=(-D IDF_TARGET=esp32s3)
suffix=""
secure_boot=false
export OGNIVO_WEB_ASSETS="$root/web"
case "$#:${1:-}:${2:-}" in
    0::) ;;
    1:--react-ui:)
        OGNIVO_WEB_ASSETS=$("$root/tools/build-web-assets.sh" idf)
        build_dir="$root/build/react-ui"
        sdk_config+=(-D "SDKCONFIG=$build_dir/sdkconfig")
        suffix="-react-ui"
        ;;
    1:--secure-boot:|2:--secure-boot:--react-ui)
        secure_boot=true
        build_dir="$root/build/secure-boot"
        if [[ "$#" == 2 ]]; then
            OGNIVO_WEB_ASSETS=$("$root/tools/build-web-assets.sh" idf)
            build_dir+="-react-ui"
        fi
        sdk_config+=(-D "SDKCONFIG=$build_dir/sdkconfig.secure-boot"
            -D "SDKCONFIG_DEFAULTS=$root/firmware/sdkconfig.defaults;$root/firmware/sdkconfig.secure-boot")
        ;;
    *)
        printf '%s\n' "Usage: $0 [--secure-boot] [--react-ui]" >&2
        exit 2
        ;;
esac
export IDF_PATH="${IDF_PATH:-$root/.local/esp-idf}"
export IDF_TOOLS_PATH="${IDF_TOOLS_PATH:-$root/.local/idf-tools}"
if [[ -f "$root/.local/esp-env.sh" ]]; then source "$root/.local/esp-env.sh"; fi
source "$IDF_PATH/export.sh" >/dev/null
target=xtensa-esp32s3-none-elf
export CARGO_TARGET_DIR="$root/target/xtensa"
cargo +esp build --manifest-path firmware/rust/Cargo.toml --locked --release --target "$target" -Zbuild-std=core,alloc
mkdir -p "$build_dir/rust"
cp "$CARGO_TARGET_DIR/$target/release/libognivo_device.a" "$build_dir/rust/"
if "$secure_boot"; then
    source "$root/tools/secure-boot-build.sh"
    idf.py -C firmware -B "$build_dir" "${sdk_config[@]}" reconfigure
    check_secure_boot_config "$build_dir/sdkconfig.secure-boot" partitions-secure-boot.csv
fi
idf.py -C firmware -B "$build_dir" "${sdk_config[@]}" build
if "$secure_boot"; then
    package_secure_boot "$root/dist/$(basename "$build_dir")" "$build_dir" "$build_dir/ognivo-puls-g1.bin"
    exit 0
fi
mkdir -p dist
name="ognivo-puls-g1-$(cat VERSION)$suffix"
(cd "$build_dir" && python -m esptool --chip esp32s3 merge_bin -o "$root/dist/$name-usb.bin" @flash_args)
cp "$build_dir/ognivo-puls-g1.bin" "dist/$name-app.bin"
(cd dist && shasum -a 256 "$name-usb.bin" "$name-app.bin" > "$name.sha256")
