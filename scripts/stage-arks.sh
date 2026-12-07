#!/bin/bash
#
# Build the arks release binary and stage it, with everything it needs to
# start, in an output directory. --output is required: staging into a live
# directory is a deliberate choice, never a default.
#
# This script is the only place the post-build steps live. A binary that has
# not been through them does not start on macOS (the AWS-LC FIPS library is a
# shared library found through an rpath). Validate and hash the staged file,
# never target/release/arks. See docs/deploy.md.
#
# With http3 (the default) it also stages arks-probe, the HTTP/3 health check,
# which loads the same FIPS library. --env FILE copies a settings file in as
# arks.env after checking its form (KEY=value lines, no quotes or export).
#
# Usage: scripts/stage-arks.sh --output DIR [--env FILE] [--no-fairplay] [--no-c2pa] [--no-http3] [--skip-build]

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT=""
FAIRPLAY=true
C2PA=true
HTTP3=true
BUILD=true
ENV_FILE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output) OUTPUT="${2:?--output needs a directory}"; shift 2 ;;
        --output=*) OUTPUT="${1#--output=}"; shift ;;
        --no-fairplay) FAIRPLAY=false; shift ;;
        --no-c2pa) C2PA=false; shift ;;
        --no-http3) HTTP3=false; shift ;;
        --skip-build) BUILD=false; shift ;;
        --env) ENV_FILE="${2:?--env needs a file}"; shift 2 ;;
        --env=*) ENV_FILE="${1#--env=}"; shift ;;
        -h|--help) sed -n 2,16p "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

[[ -n "$OUTPUT" ]] || { echo "--output DIR is required" >&2; exit 2; }
mkdir -p "$OUTPUT"
OUTPUT="$(cd "$OUTPUT" && pwd)"
OS="$(uname -s)"

FEATURES=()
if [[ "$FAIRPLAY" == "true" ]]; then
    FEATURES+=(fairplay)
    FPSSDK_PREBUILT="$PROJECT_DIR/vendor/FairPlay_Streaming_Server_SDK_26/Development/Key_Server_Module/Rust/prebuilt"
    case "$OS/$(uname -m)" in
        Darwin/*) export LIBRARY_PATH="$FPSSDK_PREBUILT/macos" ;;
        Linux/x86_64) export LIBRARY_PATH="$FPSSDK_PREBUILT/x86_64-unknown-linux-gnu" ;;
        Linux/aarch64) export LIBRARY_PATH="$FPSSDK_PREBUILT/aarch64-unknown-linux-gnu" ;;
    esac
fi
[[ "$C2PA" == "true" ]] && FEATURES+=(c2pa_signing)
[[ "$HTTP3" == "true" ]] && FEATURES+=(http3)
FEATURE_LIST="$(IFS=,; echo "${FEATURES[*]:-}")"

BINS=(arks)
[[ "$HTTP3" == "true" ]] && BINS+=(arks-probe)

if [[ "$BUILD" == "true" ]]; then
    # Optimise for the host CPU: the binary runs on the machine that builds it.
    export RUSTFLAGS="-C target-cpu=native"
    echo "Building ${BINS[*]} (features: ${FEATURE_LIST:-none})..."
    BIN_ARGS=()
    for b in "${BINS[@]}"; do BIN_ARGS+=(--bin "$b"); done
    if [[ -n "$FEATURE_LIST" ]]; then
        (cd "$PROJECT_DIR" && cargo build --release "${BIN_ARGS[@]}" --features "$FEATURE_LIST")
    else
        (cd "$PROJECT_DIR" && cargo build --release "${BIN_ARGS[@]}")
    fi
fi

if [[ -n "$ENV_FILE" ]]; then
    # The launcher's wrapper reads arks.env as data: KEY=value, the value literal
    # to the end of the line, # comments. Refuse anything shell-shaped.
    [[ -f "$ENV_FILE" ]] || { echo "no env file at $ENV_FILE" >&2; exit 2; }
    # grep -v exits 1 when every line matches; 2 is an error and must not pass.
    rc=0
    BAD="$(grep -nvE '^(#.*|[A-Z][A-Z0-9_]*=[^"'"'"'`$]*)?$' "$ENV_FILE")" || rc=$?
    [[ $rc -le 1 ]] || { echo "$ENV_FILE: could not check the form (grep exit $rc)" >&2; exit 2; }
    [[ -z "$BAD" ]] || { echo "$ENV_FILE: lines not KEY=value (no quotes, \$ or backticks): $(echo "$BAD" | cut -d: -f1 | tr '\n' ' ')" >&2; exit 2; }
    DUP="$(grep -oE '^[A-Z][A-Z0-9_]*=' "$ENV_FILE" | sort | uniq -d | tr '\n' ' ' || true)"
    [[ -z "$DUP" ]] || { echo "$ENV_FILE: set more than once: $DUP" >&2; exit 2; }
fi

# Stage under temporary names, fix them up, then rename into place. A running
# arks keeps its old files until it restarts; nothing is overwritten in place.
TEMPS=()
# On any failure, remove the temporary files; the live ones are untouched.
trap 'rm -f ${TEMPS[@]+"${TEMPS[@]}"}' EXIT
FIPS_LIB=""
STAGED_LIB=""

# stage_bin NAME: copy target/release/NAME to $OUTPUT/.NAME.new and make it load
# the FIPS library from its own folder.
stage_bin() {
    local name="$1" built="$PROJECT_DIR/target/release/$1" staged="$OUTPUT/.$1.new" lib
    [[ -f "$built" ]] || { echo "no build at $built" >&2; exit 1; }
    TEMPS+=("$staged")
    cp "$built" "$staged"
    [[ "$OS" == "Darwin" ]] || return 0
    # The binary's own folder is searched first, so the FIPS library staged and
    # approved with it is the one that loads; /usr/local/lib (FairPlay's
    # libfpscrypto, not staged) comes after.
    install_name_tool -add_rpath @executable_path "$staged"
    if [[ "$FAIRPLAY" == "true" && "$name" == "arks" ]]; then
        install_name_tool -add_rpath /usr/local/lib "$staged"
    fi
    lib="$(otool -L "$staged" | grep -o 'libaws_lc_fips_[0-9_]*_crypto\.dylib' | head -1 || true)"
    if [[ -n "$lib" ]]; then
        if [[ -z "$FIPS_LIB" ]]; then
            FIPS_LIB="$lib"
            # Newest copy from this target, under either cargo build-dir layout
            # (build/aws-lc-fips-sys-<hash>/ or build/aws-lc-fips-sys/<hash>/).
            local src="" candidate
            while IFS= read -r -d '' candidate; do
                if [[ -z "$src" || "$candidate" -nt "$src" ]]; then
                    src="$candidate"
                fi
            done < <(find "$PROJECT_DIR/target/release/build" -path '*aws-lc-fips-sys*/out/build/artifacts/*' \
                -name "$FIPS_LIB" -print0 2>/dev/null)
            [[ -n "$src" ]] || { echo "no $FIPS_LIB under target/release/build" >&2; exit 1; }
            STAGED_LIB="$OUTPUT/.$FIPS_LIB.new"
            TEMPS+=("$STAGED_LIB")
            cp "$src" "$STAGED_LIB"
            [[ "$(otool -D "$STAGED_LIB" | tail -1)" == "@rpath/$FIPS_LIB" ]] \
                || { echo "$FIPS_LIB has an unexpected install name" >&2; exit 1; }
        elif [[ "$lib" != "$FIPS_LIB" ]]; then
            echo "$name loads $lib, arks loads $FIPS_LIB" >&2; exit 1
        fi

        # Check that the staged binary will load: the
        # library beside it exports every aws-lc symbol the binary imports.
        # Static only: the binary is not started.
        local missing
        missing="$(comm -23 \
            <(nm -u "$staged" | grep -i aws_lc | sort -u) \
            <(nm -gU "$STAGED_LIB" | awk '{print $3}' | sort -u) | wc -l | tr -d ' ')"
        [[ "$missing" == "0" ]] \
            || { echo "$missing aws-lc symbols used by $name are not exported by $FIPS_LIB" >&2; exit 1; }
    fi
    local first
    first="$(otool -l "$staged" | awk '/LC_RPATH/{r=1} r&&$1=="path"{print $2; exit}')"
    [[ "$first" == "@executable_path" ]] \
        || { echo "staged $name's first search path is ${first:-none}, not @executable_path" >&2; exit 1; }
    codesign -v "$staged" || { echo "staged $name fails signature verification" >&2; exit 1; }
}

for b in "${BINS[@]}"; do stage_bin "$b"; done
if [[ -n "$ENV_FILE" ]]; then
    TEMPS+=("$OUTPUT/.arks.env.new")
    cp "$ENV_FILE" "$OUTPUT/.arks.env.new"
fi

# Every check passed: rename the library first, then what needs it.
if [[ -n "$STAGED_LIB" ]]; then
    mv -f "$STAGED_LIB" "$OUTPUT/$FIPS_LIB"
fi
for b in "${BINS[@]}"; do
    [[ "$b" == "arks" ]] || mv -f "$OUTPUT/.$b.new" "$OUTPUT/$b"
done
[[ -z "$ENV_FILE" ]] || mv -f "$OUTPUT/.arks.env.new" "$OUTPUT/arks.env"
mv -f "$OUTPUT/.arks.new" "$OUTPUT/arks"

echo ""
echo "Staged: $OUTPUT/arks ($(grep -m1 '^version' "$PROJECT_DIR/Cargo.toml" | cut -d'"' -f2), features: ${FEATURE_LIST:-none})"
STAGED_FILES=()
for b in "${BINS[@]}"; do STAGED_FILES+=("$OUTPUT/$b"); done
[[ -n "$FIPS_LIB" ]] && STAGED_FILES+=("$OUTPUT/$FIPS_LIB")
[[ -n "$ENV_FILE" ]] && STAGED_FILES+=("$OUTPUT/arks.env")
if command -v shasum >/dev/null; then
    shasum -a 256 "${STAGED_FILES[@]}"
else
    sha256sum "${STAGED_FILES[@]}"
fi
