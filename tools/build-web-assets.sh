#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
case "$#:${1:-}" in
    1:idf) assets="$root/build/react-ui/web-assets" ;;
    1:cargo) assets="$root/target/esp-idf-react-ui/web-assets" ;;
    2:cargo) assets="$2" ;;
    *)
        printf '%s\n' "Usage: $0 idf | cargo [output-directory]" >&2
        exit 2
        ;;
esac

if [[ ! -d "$root/web/node_modules" ]]; then
    printf '%s\n' 'Install the locked web dependencies with npm --prefix web ci before building with --react-ui.' >&2
    exit 1
fi

npm --prefix "$root/web" run --silent build:local -- --outDir "$assets" >&2
shopt -s nullglob dotglob
entries=("$assets"/*)
if [[ ${#entries[@]} -ne 3 || ! -s "$assets/index.html" || ! -s "$assets/app.js" || ! -s "$assets/style.css" ]]; then
    printf '%s\n' 'Expected exactly index.html, app.js and style.css in the local web bundle.' >&2
    exit 1
fi

printf '%s\n' "$assets"
