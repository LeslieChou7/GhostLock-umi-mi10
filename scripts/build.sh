#!/bin/bash
# GhostLock-umi: 构建脚本 (Linux / WSL)
#
# 用法:
#   export NDK_ROOT=/path/to/android-ndk-r27c
#   ./scripts/build.sh
#
# 或直接:
#   ./scripts/build.sh /path/to/android-ndk-r27c

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# NDK 路径
NDK_ROOT="${1:-${NDK_ROOT:-${ANDROID_NDK_HOME:-}}}"

if [ -z "$NDK_ROOT" ]; then
    echo "ERROR: NDK_ROOT not set. Usage: $0 /path/to/ndk"
    echo "  Or: export NDK_ROOT=/path/to/ndk && $0"
    exit 1
fi

# 检测 host 平台
case "$(uname -s)" in
    Linux*)  HOST=linux-x86_64 ;;
    Darwin*) HOST=darwin-x86_64 ;;
    *)       echo "ERROR: Unsupported host: $(uname -s)"; exit 1 ;;
esac

# NDK clang
NDK_CC="$NDK_ROOT/toolchains/llvm/prebuilt/$HOST/bin/aarch64-linux-android29-clang"

if [ ! -x "$NDK_CC" ]; then
    echo "ERROR: NDK clang not found: $NDK_CC"
    exit 1
fi

echo "=== GhostLock-umi Build ==="
echo "NDK:     $NDK_ROOT"
echo "Clang:   $NDK_CC"
echo "Project: $PROJECT_DIR"
echo ""

cd "$PROJECT_DIR"

# 构建
make clean
make NDK_ROOT="$NDK_ROOT" API=29 PROJECT=umi

echo ""
echo "=== Build complete ==="
ls -la build/gl12-umi