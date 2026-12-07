#!/bin/bash
# GhostLock-umi: 推送到设备
#
# 用法: ./scripts/push.sh [serial]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

SERIAL="${1:-}"
ADB="adb"
if [ -n "$SERIAL" ]; then
    ADB="adb -s $SERIAL"
fi

BINARY="$PROJECT_DIR/build/gl12-umi"
REMOTE="/data/local/tmp/gl12-umi"

if [ ! -f "$BINARY" ]; then
    echo "ERROR: Binary not found: $BINARY"
    echo "Run scripts/build.sh first."
    exit 1
fi

echo "=== Push to device ==="
echo "Device: $SERIAL"
echo "Binary: $BINARY"

$ADB push "$BINARY" "$REMOTE"
$ADB shell "chmod 755 $REMOTE"

echo ""
echo "Pushed to $REMOTE"
echo ""
echo "Run:"
echo "  $ADB shell $REMOTE rootd3"