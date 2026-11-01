#!/usr/bin/env bash
set -e

# Checks if jq is installed
if ! command -v jq &> /dev/null; then
    echo "jq could not be found. Please install it to verify T0.json."
    exit 1
fi

echo "Verifying T0.json file hashes..."

cd "$(dirname "$0")"

if [ ! -f "T0.json" ]; then
    echo "T0.json not found."
    exit 1
fi

# Read artifacts from T0.json and check hashes
FAILED=0
while read -r path expected_sha256; do
    # Skip if file does not exist (this is an error)
    if [ ! -f "$path" ]; then
        echo "❌ File missing: $path"
        FAILED=1
        continue
    fi

    # Calculate actual hash (lowercase hex)
    ACTUAL_HASH=$(sha256sum "$path" | awk '{print $1}')

    if [ "$ACTUAL_HASH" = "$expected_sha256" ]; then
        echo "✅ OK: $path"
    else
        echo "❌ Hash mismatch for $path"
        echo "   Expected: $expected_sha256"
        echo "   Actual:   $ACTUAL_HASH"
        FAILED=1
    fi
done < <(jq -r '.artifacts[] | "\(.path) \(.sha256)"' T0.json)

if [ $FAILED -ne 0 ]; then
    echo "Verification FAILED."
    exit 1
else
    echo "All file hashes verify successfully."
fi

# Optional: Output instructions for cosign and git verification
echo ""
echo "To complete verification, you must also run:"
echo "  cosign verify-blob --bundle T0.json.bundle T0.json"
echo "  git verify-commit HEAD (or the specific T0 tag)"