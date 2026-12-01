#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
build_options=(build --release --locked)
target_name=esp-idf
artifact_dir="$root/dist"
secure_boot=false
ppp=false
usb_lte=false
react_ui=false
bench_ota_hold=false
export OGNIVO_WEB_ASSETS="$root/web"

usage() {
    printf '%s\n' "Usage: $0 [--bench-ota-hold | [--secure-boot] [--ppp | --usb-lte] [--react-ui]]" >&2
    exit 2
}

for option in "$@"; do
    case "$option" in
        --secure-boot) "$secure_boot" && usage; secure_boot=true ;;
        --ppp) "$ppp" && usage; ppp=true ;;
        --usb-lte) "$usb_lte" && usage; usb_lte=true ;;
        --react-ui) "$react_ui" && usage; react_ui=true ;;
        --bench-ota-hold) "$bench_ota_hold" && usage; bench_ota_hold=true ;;
        *) usage ;;
    esac
done
if "$usb_lte"; then
    "$ppp" && usage
    ppp=true
    build_options+=(--features usb-lte)
fi

if "$bench_ota_hold"; then
    if "$secure_boot" || "$ppp" || "$react_ui"; then usage; fi
    build_options+=(--features bench-ota-hold)
    target_name+="-bench-ota-hold"
    artifact_dir="$root/.local/bench-ota-hold"
fi
if "$secure_boot"; then target_name+="-secure-boot"; fi
if "$usb_lte"; then
    target_name+="-usb-lte"
elif "$ppp"; then
    target_name+="-ppp"
fi
if "$react_ui"; then
    target_name+="-react-ui"
    OGNIVO_WEB_ASSETS=$("$root/tools/build-web-assets.sh" cargo "$root/target/$target_name/web-assets")
fi
if "$secure_boot"; then artifact_dir="$root/dist/$target_name"; fi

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
if { "$secure_boot" || "$ppp"; } && [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    CARGO_TARGET_DIR="$CARGO_TARGET_DIR/$target_name"
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target/$target_name}"
mkdir -p "$CARGO_TARGET_DIR"
CARGO_TARGET_DIR=$(cd "$CARGO_TARGET_DIR" && pwd)
defaults="$CARGO_TARGET_DIR/ognivo-sdkconfig.defaults"
python - "$root" "$defaults" "$OGNIVO_WEB_ASSETS" "$secure_boot" "$ppp" "$usb_lte" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

root, defaults, web_assets = map(Path, sys.argv[1:4])
config = (root / "firmware/sdkconfig.defaults").read_text()
partition_file = root / "firmware/partitions.csv"
if sys.argv[4] == "true":
    overlay = (root / "firmware/sdkconfig.secure-boot").read_text()
    # Keep one filename assignment, using the absolute path needed by the
    # generated esp-idf-sys project.
    config = "\n".join(line for line in config.splitlines()
                       if not line.startswith("CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="))
    config += "\n" + overlay
    partition_file = root / "firmware/partitions-secure-boot.csv"
if sys.argv[5] == "true":
    config += "\n" + (root / "firmware/sdkconfig.ppp").read_text()
config = config.replace(f'CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="{partition_file.name}"',
                        f'CONFIG_PARTITION_TABLE_CUSTOM_FILENAME="{partition_file}"')
# esp-idf-sys watches the defaults file and needs to revisit CMake when the
# shared C adapters or embedded assets change outside its generated project.
inputs = list((root / "firmware/main").glob("*")) + list((root / "firmware/sdk_bridge").glob("*"))
if sys.argv[6] == "true":
    config += "\n" + (root / "firmware/sdkconfig.usb-lte").read_text()
    components = [str(root / "firmware" / name) for name in ("sdk_bridge", "usb_lte")]
    manifest = root / "firmware/esp-idf/usb-lte-components.toml"
    text = "[[extra_components]]\ncomponent_dirs = " + json.dumps(components) + "\n\n"
    text += manifest.read_text()
    extra_components = defaults.with_name("ognivo-usb-lte-components.toml")
    if not extra_components.exists() or extra_components.read_text() != text:
        extra_components.write_text(text)
    inputs.extend((root / "firmware/usb_lte").glob("*"))
    inputs.append(manifest)
    inputs.append(root / "firmware/esp-idf/components_esp32s3.lock")

inputs.extend(web_assets / name for name in ("index.html", "app.js", "style.css"))
inputs.append(partition_file)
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
if "$usb_lte"; then
    export ESP_IDF_COMPONENT_MANAGER=true
    export ESP_IDF_SYS_EXTRA_COMPONENTS_FILE="$CARGO_TARGET_DIR/ognivo-usb-lte-components.toml"
fi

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
if "$ppp"; then
    for option in CONFIG_LWIP_PPP_SUPPORT=y CONFIG_ESP_NETIF_SET_DNS_PER_DEFAULT_NETIF=y \
                  CONFIG_LWIP_HOOK_NETCONN_EXT_RESOLVE_CUSTOM=y CONFIG_LWIP_DNS_MAX_HOST_IP=1; do
        if ! grep -Fxq "$option" "$sdk_build/../sdkconfig"; then
            printf 'The requested PPP profile lacks %s in the SDK configuration.\n' "$option" >&2
            exit 1
        fi
    done
fi
if "$usb_lte" && ! grep -Fxq 'CONFIG_ESP_CONSOLE_UART_DEFAULT=y' "$sdk_build/../sdkconfig"; then
    printf '%s\n' 'The USB LTE profile requires a UART0 console.' >&2
    exit 1
fi
if "$secure_boot"; then
    source "$root/tools/secure-boot-build.sh"
    check_secure_boot_config "$sdk_build/../sdkconfig" "$root/firmware/partitions-secure-boot.csv"
    unsigned_app=$(mktemp)
    trap 'rm -f "$messages" "$unsigned_app"' EXIT
    python -m esptool --chip esp32s3 elf2image --flash_mode dio --flash_freq 80m --flash_size 16MB \
        --secure-pad-v2 -o "$unsigned_app" "$elf"
    package_secure_boot "$artifact_dir" "$sdk_build" "$unsigned_app"
    exit 0
fi
name="ognivo-puls-g1-$(cat "$root/VERSION")-$target_name"
mkdir -p "$artifact_dir"
python -m esptool --chip esp32s3 elf2image --flash_mode dio --flash_freq 80m --flash_size 16MB \
    -o "$artifact_dir/$name-app.bin" "$elf"
python "$IDF_PATH/components/partition_table/check_sizes.py" --offset 0x8000 partition --type app \
    "$sdk_build/partition_table/partition-table.bin" "$artifact_dir/$name-app.bin"
if "$bench_ota_hold"; then
    (cd "$artifact_dir" && shasum -a 256 "$name-app.bin" > "$name.sha256")
    printf '%s\n' "$artifact_dir/$name-app.bin"
    exit 0
fi
python -m esptool --chip esp32s3 merge_bin --flash_mode dio --flash_freq 80m --flash_size 16MB \
    -o "$artifact_dir/$name-usb.bin" 0x0 "$sdk_build/bootloader/bootloader.bin" \
    0x8000 "$sdk_build/partition_table/partition-table.bin" \
    0xe000 "$sdk_build/ota_data_initial.bin" 0x10000 "$artifact_dir/$name-app.bin"
(cd "$artifact_dir" && shasum -a 256 "$name-usb.bin" "$name-app.bin" > "$name.sha256")
