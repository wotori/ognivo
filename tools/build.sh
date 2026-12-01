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
    idf.py -C firmware -B "$build_dir" "${sdk_config[@]}" reconfigure
    out="$root/dist/$(basename "$build_dir")"
    config="$build_dir/sdkconfig.secure-boot"
    if ! grep -qx 'CONFIG_SECURE_BOOT_V2_RSA_ENABLED=y' "$config" ||
        ! grep -qx 'CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y' "$config" ||
        ! grep -qx 'CONFIG_PARTITION_TABLE_OFFSET=0xc000' "$config" ||
        ! grep -qx 'CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="partitions-secure-boot.csv"' "$config" ||
        grep -Eq '^CONFIG_(SECURE_BOOT_BUILD_SIGNED_BINARIES|SECURE_BOOT_ENABLE_AGGRESSIVE_KEY_REVOKE|BOOTLOADER_APP_ANTI_ROLLBACK|SECURE_FLASH_ENC_ENABLED)=y$' "$config"; then
        printf '%s\n' 'Unexpected Secure Boot candidate configuration.' >&2
        exit 1
    fi
fi
idf.py -C firmware -B "$build_dir" "${sdk_config[@]}" build
if "$secure_boot"; then
    mkdir -p "$out"
    cp "$build_dir/bootloader/bootloader.bin" "$out/bootloader-unsigned.bin"
    cp "$build_dir/ognivo-puls-g1.bin" "$out/app-unsigned.bin"
    cp "$build_dir/partition_table/partition-table.bin" "$out/partition-table.bin"
    cp "$build_dir/ota_data_initial.bin" "$out/ota-data-initial.bin"
    (cd "$out" && shasum -a 256 bootloader-unsigned.bin app-unsigned.bin \
        partition-table.bin ota-data-initial.bin > SHA256SUMS)
    printf '%s\n' "$out"
    exit 0
fi
mkdir -p dist
name="ognivo-puls-g1-$(cat VERSION)$suffix"
(cd "$build_dir" && python -m esptool --chip esp32s3 merge_bin -o "$root/dist/$name-usb.bin" @flash_args)
cp "$build_dir/ognivo-puls-g1.bin" "dist/$name-app.bin"
(cd dist && shasum -a 256 "$name-usb.bin" "$name-app.bin" > "$name.sha256")
