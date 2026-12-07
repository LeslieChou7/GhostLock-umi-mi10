#!/bin/bash
# GhostLock-umi: 运行 exploit
#
# 用法: ./scripts/run.sh [serial] [mode]
#
# mode: leak (default, leak test) | rootd3 (full root)
#
# 注意: 每次开机只运行一次 rootd3! 失败后需重启再试。

set -euo pipefail

SERIAL="${1:-}"
shift || true

ADB="adb"
if [ -n "$SERIAL" ]; then
    ADB="adb -s $SERIAL"
fi

REMOTE="/data/local/tmp/gl12-umi"
MODE="${1:-leak}"

# 检查设备
if ! $ADB get-state >/dev/null 2>&1; then
    echo "ERROR: Device not connected"
    exit 1
fi

# 检查二进制
if ! $ADB shell "test -f $REMOTE" 2>/dev/null; then
    echo "ERROR: $REMOTE not found on device"
    echo "Run scripts/push.sh first."
    exit 1
fi

BOOT_ID=$($ADB shell cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '\r')

echo "=== Running GhostLock-umi (mode=$MODE) ==="
echo "Boot ID: $BOOT_ID"
echo ""

$ADB shell "$REMOTE $MODE"

echo ""
echo "=== Done ==="
echo "Check /data/local/tmp/gl12.log for verified marks."