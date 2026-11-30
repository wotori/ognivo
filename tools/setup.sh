#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
mkdir -p .local
export IDF_TOOLS_PATH="${IDF_TOOLS_PATH:-$root/.local/idf-tools}"
export IDF_PATH="${IDF_PATH:-$root/.local/esp-idf}"
if [[ ! -d "$IDF_PATH/.git" ]]; then
    git clone --depth 1 --branch v5.4.5 --shallow-submodules --recursive -j 8 https://github.com/espressif/esp-idf.git "$IDF_PATH"
fi
[[ $(git -C "$IDF_PATH" rev-parse HEAD) == 5e2c8faca4791cfcd64457a26109ab64b2c7dfc4 ]]
if ! rustc +esp --version | grep -q '(1.97.0.0)'; then
    espup install --toolchain-version 1.97.0.0 --targets esp32s3 --export-file "$root/.local/esp-env.sh"
fi
"$IDF_PATH/install.sh" esp32s3
if ! command -v ninja >/dev/null; then
    source "$IDF_PATH/export.sh" >/dev/null
    python -m pip install 'ninja==1.11.1.4'
fi
