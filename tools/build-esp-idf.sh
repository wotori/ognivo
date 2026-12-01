#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
build_options=(build --release --locked)
target_name=esp-idf
artifact_dir="$root/dist"
export OGNIVO_WEB_ASSETS="$root/web"
case "$#:${1:-}" in
    0:) ;;
    1:--bench-ota-hold)
        build_options+=(--features bench-ota-hold)
        target_name=esp-idf-bench-ota-hold
        artifact_dir="$root/.local/bench-ota-hold"
        ;;
    1:--react-ui)
        target_name=esp-idf-react-ui
        OGNIVO_WEB_ASSETS=$("$root/tools/build-web-assets.sh" cargo)
        ;;
    *)
        printf '%s\n' "Usage: $0 [--bench-ota-hold | --react-ui]" >&2
        exit 2
        ;;
esac

export IDF_PATH="${IDF_PATH:-$root/.local/esp-idf}"
export IDF_TOOLS_PATH="${IDF_TOOLS_PATH:-$root/.local/idf-tools}"
if [[ -f "$root/.local/esp-env.sh" ]]; then source "$root/.local/esp-env.sh"; fi
source "$IDF_PATH/export.sh" >/dev/null
command -v ldproxy >/dev/null || {
    printf '%s\n' 'Install the pinned linker proxy with cargo +stable install ldproxy --version 0.3.5 --locked.' >&2
    exit 1
}

export ESP_IDF_TOOLS_INSTALL_DIR=fromenv
export CARGO_WORKSPACE_DIR="$root/firmware/esp-idf" ESP_IDF_SYS_ROOT_CRATE=ognivo-puls-g1
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target/$target_name}"
mkdir -p "$CARGO_TARGET_DIR"
CARGO_TARGET_DIR=$(cd "$CARGO_TARGET_DIR" && pwd)
defaults="$CARGO_TARGET_DIR/ognivo-sdkconfig.defaults"
python - "$root" "$defaults" "$OGNIVO_WEB_ASSETS" <<'PY'
import hashlib
import sys
from pathlib import Path

root, defaults, web_assets = map(Path, sys.argv[1:])
config = (root / "firmware/sdkconfig.defaults").read_text().replace(
    'CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="partitions.csv"',
    f'CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="{root / "firmware/partitions.csv"}"',
)
# esp-idf-sys watches the defaults file and needs to revisit CMake when the
# shared C adapters or embedded assets change outside its generated project.
inputs = list((root / "firmware/main").glob("*")) + list((root / "firmware/sdk_bridge").glob("*"))
inputs.extend(web_assets / name for name in ("index.html", "app.js", "style.css"))
inputs.append(root / "firmware/partitions.csv")
digest = hashlib.sha256()
for path in sorted(inputs):
    if path.is_file():
        digest.update(str(path.relative_to(root)).encode())
        digest.update(hashlib.sha256(path.read_bytes()).digest())
config += f"\n# Ognivo SDK inputs {digest.hexdigest()}\n"
if not defaults.exists() or defaults.read_text() != config:
    defaults.write_text(config)
PY
export ESP_IDF_SDKCONFIG_DEFAULTS="$defaults"

cd "$root/firmware/esp-idf"
messages=$(mktemp)
trap 'rm -f "$messages"' EXIT
cargo +esp "${build_options[@]}" --message-format=json-render-diagnostics > "$messages"
sdk_build=$(python - "$messages" <<'PY'
import json
import sys
from pathlib import Path

with open(sys.argv[1]) as file:
    for line in file:
        message = json.loads(line)
        if message["reason"] == "build-script-executed" and "#esp-idf-sys@" in message["package_id"]:
            print(Path(message["out_dir"]) / "build")
            break
    else:
        raise SystemExit("ESP-IDF build directory missing from Cargo output")
PY
)
elf="$CARGO_TARGET_DIR/xtensa-esp32s3-espidf/release/ognivo-puls-g1"
name="ognivo-puls-g1-$(cat "$root/VERSION")-esp-idf"
if [[ "$target_name" == esp-idf-bench-ota-hold ]]; then
    name="$name-bench-ota-hold"
elif [[ "$target_name" == esp-idf-react-ui ]]; then
    name="$name-react-ui"
fi
mkdir -p "$artifact_dir"
python -m esptool --chip esp32s3 elf2image --flash_mode dio --flash_freq 80m --flash_size 16MB \
    -o "$artifact_dir/$name-app.bin" "$elf"
python "$IDF_PATH/components/partition_table/check_sizes.py" --offset 0x8000 partition --type app \
    "$sdk_build/partition_table/partition-table.bin" "$artifact_dir/$name-app.bin"
if [[ "$target_name" == esp-idf-bench-ota-hold ]]; then
    (cd "$artifact_dir" && shasum -a 256 "$name-app.bin" > "$name.sha256")
    printf '%s\n' "$artifact_dir/$name-app.bin"
    exit 0
fi
python -m esptool --chip esp32s3 merge_bin --flash_mode dio --flash_freq 80m --flash_size 16MB \
    -o "$artifact_dir/$name-usb.bin" 0x0 "$sdk_build/bootloader/bootloader.bin" \
    0x8000 "$sdk_build/partition_table/partition-table.bin" \
    0xe000 "$sdk_build/ota_data_initial.bin" 0x10000 "$artifact_dir/$name-app.bin"
(cd "$artifact_dir" && shasum -a 256 "$name-usb.bin" "$name-app.bin" > "$name.sha256")
