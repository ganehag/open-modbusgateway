#!/usr/bin/env bash
set -euo pipefail

FUZZ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FUZZ_SECONDS="${FUZZ_SECONDS:-10}"
FUZZ_MAX_LEN="${FUZZ_MAX_LEN:-4096}"
TMP_DIR="$(mktemp -d -t openmmg-fuzz-XXXXXX)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

for target in fuzz_iprange fuzz_config fuzz_mqtt; do
    case "$target" in
        fuzz_iprange) corpus_name=iprange ;;
        fuzz_config) corpus_name=config ;;
        fuzz_mqtt) corpus_name=mqtt ;;
    esac
    corpus="$TMP_DIR/$corpus_name"
    mkdir -p "$corpus"
    if [[ -d "$FUZZ_DIR/corpus/$corpus_name" ]]; then
        cp -a "$FUZZ_DIR/corpus/$corpus_name/." "$corpus/"
    fi
    echo "[fuzz] $target for ${FUZZ_SECONDS}s"
    "$FUZZ_DIR/$target" "$corpus" \
        -max_total_time="$FUZZ_SECONDS" \
        -max_len="$FUZZ_MAX_LEN" \
        -verbosity="${FUZZ_VERBOSITY:-0}" \
        -print_final_stats=1
done
