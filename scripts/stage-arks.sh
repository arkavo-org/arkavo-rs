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
# Usage: scripts/stage-arks.sh --output DIR [--no-fairplay] [--no-c2pa] [--no-http3] [--skip-build]

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT=""
FAIRPLAY=true
C2PA=true
HTTP3=true
BUILD=true

while [[ $# -gt 0 ]]; do
    case "$1" in
        --output) OUTPUT="${2:?--output needs a directory}"; shift 2 ;;
        --output=*) OUTPUT="${1#--output=}"; shift ;;
        --no-fairplay) FAIRPLAY=false; shift ;;
        --no-c2pa) C2PA=false; shift ;;
        --no-http3) HTTP3=false; shift ;;
        --skip-build) BUILD=false; shift ;;
        -h|--help) sed -n 2,12p "$0"; exit 0 ;;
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

if [[ "$BUILD" == "true" ]]; then
    # Optimise for the host CPU: the binary runs on the machine that builds it.
    export RUSTFLAGS="-C target-cpu=native"
    echo "Building arks (features: ${FEATURE_LIST:-none})..."
    if [[ -n "$FEATURE_LIST" ]]; then
        (cd "$PROJECT_DIR" && cargo build --release --bin arks --features "$FEATURE_LIST")
    else
        (cd "$PROJECT_DIR" && cargo build --release --bin arks)
    fi
fi

BUILT="$PROJECT_DIR/target/release/arks"
[[ -f "$BUILT" ]] || { echo "no build at $BUILT" >&2; exit 1; }

# Stage under a temporary name, fix it up, then rename into place. A running
# arks keeps its old file until it restarts; nothing is overwritten in place.
STAGED="$OUTPUT/.arks.new"
STAGED_LIB=""
# On any failure, remove the temporary files; the live ones are untouched.
trap 'rm -f "$STAGED" ${STAGED_LIB:+"$STAGED_LIB"}' EXIT
cp "$BUILT" "$STAGED"

if [[ "$OS" == "Darwin" ]]; then
    if [[ "$FAIRPLAY" == "true" ]]; then
        install_name_tool -add_rpath /usr/local/lib "$STAGED" 2>/dev/null || true
    fi
    FIPS_LIB="$(otool -L "$STAGED" | grep -o 'libaws_lc_fips_[0-9_]*_crypto\.dylib' | head -1 || true)"
    if [[ -n "$FIPS_LIB" ]]; then
        # Newest copy from this target, under either cargo build-dir layout
        # (build/aws-lc-fips-sys-<hash>/ or build/aws-lc-fips-sys/<hash>/).
        FIPS_SRC=""
        while IFS= read -r -d '' candidate; do
            if [[ -z "$FIPS_SRC" || "$candidate" -nt "$FIPS_SRC" ]]; then
                FIPS_SRC="$candidate"
            fi
        done < <(find "$PROJECT_DIR/target/release/build" -path '*aws-lc-fips-sys*/out/build/artifacts/*' \
            -name "$FIPS_LIB" -print0 2>/dev/null)
        [[ -n "$FIPS_SRC" ]] || { echo "no $FIPS_LIB under target/release/build" >&2; exit 1; }
        # Staged beside the binary under a temporary name; both are renamed
        # into place only after every check passes.
        STAGED_LIB="$OUTPUT/.$FIPS_LIB.new"
        cp "$FIPS_SRC" "$STAGED_LIB"
        install_name_tool -add_rpath @executable_path "$STAGED"

        # Check that the staged binary will load: the rpath is there, the
        # library beside it carries the name the binary asks for, and it
        # exports every aws-lc symbol the binary imports. Static only: the
        # binary is not started.
        otool -l "$STAGED" | grep -A2 LC_RPATH | grep -q "path @executable_path " \
            || { echo "staged arks lacks the @executable_path rpath" >&2; exit 1; }
        [[ "$(otool -D "$STAGED_LIB" | tail -1)" == "@rpath/$FIPS_LIB" ]] \
            || { echo "$FIPS_LIB has an unexpected install name" >&2; exit 1; }
        MISSING="$(comm -23 \
            <(nm -u "$STAGED" | grep -i aws_lc | sort -u) \
            <(nm -gU "$STAGED_LIB" | awk '{print $3}' | sort -u) | wc -l | tr -d ' ')"
        [[ "$MISSING" == "0" ]] \
            || { echo "$MISSING aws-lc symbols are not exported by $FIPS_LIB" >&2; exit 1; }
    fi
    codesign -v "$STAGED" || { echo "staged arks fails signature verification" >&2; exit 1; }
fi

# Every check passed: rename the library first, then the binary that needs it.
if [[ -n "${STAGED_LIB:-}" ]]; then
    mv -f "$STAGED_LIB" "$OUTPUT/$FIPS_LIB"
fi
mv -f "$STAGED" "$OUTPUT/arks"

echo ""
echo "Staged: $OUTPUT/arks ($(grep -m1 '^version' "$PROJECT_DIR/Cargo.toml" | cut -d'"' -f2), features: ${FEATURE_LIST:-none})"
if command -v shasum >/dev/null; then
    shasum -a 256 "$OUTPUT/arks" ${FIPS_LIB:+"$OUTPUT/$FIPS_LIB"}
else
    sha256sum "$OUTPUT/arks"
fi
