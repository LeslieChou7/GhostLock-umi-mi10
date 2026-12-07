# 04 — 操作手册

## 前置要求

- Android NDK r27c+（支持 arm64）
- adb（Android Platform Tools）
- 小米10 设备（开启 USB 调试）
- `perf_event_paranoid` 设为 -1（需 root 或已临时 root）

## 编译

### Windows PowerShell

```powershell
.\scripts\build.ps1 -Clang "C:\Android\Sdk\ndk\<version>\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android29-clang.cmd"
```

### Linux / WSL

```bash
export NDK_ROOT=/path/to/android-ndk-r27c
chmod +x scripts/build.sh
./scripts/build.sh
```

### 直接 make

```bash
make NDK_ROOT=/path/to/ndk API=29 PROJECT=umi
```

## 推送到设备

```bash
# 单设备
./scripts/push.sh

# 多设备指定序列号
./scripts/push.sh <serial>

# 或手动
adb push build/gl12-umi /data/local/tmp/gl12-umi
adb shell chmod 755 /data/local/tmp/gl12-umi
```

## 运行

### 设置 perf_event_paranoid

```bash
# 需要 root（或已临时 root）
adb shell "echo -1 > /proc/sys/kernel/perf_event_paranoid"
```

### Leak 测试（安全，无内核写入）

```bash
adb shell /data/local/tmp/gl12-umi leak
# 检查输出: slide, current, stack 泄漏是否成功
```

### 完整 Root

```bash
# 每次开机只运行一次 rootd3! 失败需重启再试。
adb shell /data/local/tmp/gl12-umi rootd3

# 检查结果
adb shell cat /data/local/tmp/gl12.log
# 期望看到: r1-verified, r2-verified, r3-verified
```

### 模式说明

| 模式 | 写入 | 验证 |
|------|------|------|
| `leak` | 无 | slide/current/stack 泄漏 |
| `root` | r1 only | SELinux permissive |
| `rootd` | r1 + r2 | SELinux + euid=0 |
| `rootd3` | r1 + r2 + r3 | 完整 root (uid=0) |

## 验证 Root

```bash
# 检查 log 中的 verified 标记
adb shell cat /data/local/tmp/gl12.log | grep verified
# 期望: r1-verified, r2-verified, r3-verified

# 检查 boot_id 未变（没 panic）
adb shell cat /proc/sys/kernel/random/boot_id
```

## 故障处理

### Exploit 失败（无 root / panic）

1. 检查 `/data/local/tmp/gl12.log` 看哪一步失败
2. 检查 `perf_event_paranoid` 是否为 -1
3. **重启设备后重试**（每次开机只有一次机会）

### 设备重启/卡死

1. 等待设备自动重启
2. 若卡死，长按电源键强制重启
3. 重启后重新运行

### 多次失败

1. 确认固件版本与 target.h 一致（`OS1.0.7.0.TJBCNXM`）
2. 检查 `/proc/version` 是否包含 `4.19.157`
3. 确认安全补丁级别（2024-03-01 或更早）

## 安全提示

- **每次开机只运行一次 rootd3**
- 失败后必须重启再试
- SELinux 被置为 Permissive（重启恢复）
- 先备份数据

## 诊断

```bash
# fsync'd log（panic 后存活）
adb shell cat /data/local/tmp/gl12.log

# stdout（page-cache only，panic 后丢失）
adb shell cat /data/local/tmp/gl12.out

# pstore（panic 日志，重启后可读）
adb shell cat /sys/fs/pstore/console-ramoops-0
```