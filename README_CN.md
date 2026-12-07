# GhostLock-umi — 小米10 临时 Root

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Kernel](https://img.shields.io/badge/Kernel-4.19.157-orange.svg)]()
[![Device](https://img.shields.io/badge/Device-Xiaomi%2010%20(umi)-red.svg)]()

基于 **CVE-2026-43499**（GhostLock）的免解 BL 临时 Root，适用于小米10（SM8250 / 4.19 内核）。

## ✨ 特性

- 🔓 **免解 Bootloader** — 不修改 boot 镜像，不熔断
- ⏱️ **临时 Root** — 重启即失效，不留持久痕迹
- 🛡️ **SELinux Permissive** — 绕过 SELinux 限制
- 📦 **纯 C + NDK** — 静态编译，无依赖

## 📱 支持设备

| 设备 | SoC | 内核 | 状态 |
|------|-----|------|------|
| 小米10（umi） | SM8250 | 4.19.157 | ✅ **已验证** (r1/r2/r3-verified) |
| 小米10 Pro（cmi） | SM8250 | 4.19.157 | 📋 待验证 |
| 小米10S（thyme） | SM8250 | 4.19.157 | ✅ [Repobor 项目](https://github.com/Repobor/ghostlock-cve-2026-43499-4.19-thyme) |

## 🔬 技术路线

基于 [Repobor/ghostlock-cve-2026-43499-4.19-thyme](https://github.com/Repobor/ghostlock-cve-2026-43499-4.19-thyme) 的 setsockopt 栈写入路线：

1. **KASLR 泄漏** — perf_event `el0_svc_common+0x48` 锚点投票
2. **current 泄漏** — perf_event SW_CONTEXT_SWITCHES → `__schedule` x25 投票
3. **栈泄漏** — per-thread perf_event → min SP（过滤 IRQ 栈）→ vmap 栈基址
4. **悬垂 waiter** — futex CMP_REQUEUE_PI 链遍历 → `remove_waiter()` 留下悬垂 `pi_blocked_on`
5. **栈写入** — `setsockopt(MCAST_BLOCK_SOURCE)` → `copy_from_user` 覆盖悬垂 waiter
6. **受控写** — `rb_erase_cached` → `*(right) = pc`（8 字节内核写）
7. **Root** — r1: `selinux_state=init_stack` → r2: `cred=init_cred` → r3: `real_cred=init_cred`

## 🚀 快速开始

```bash
# 1. 编译 (需要 NDK r27c+)
.\scripts\build.ps1 -Clang "C:\Android\Sdk\ndk\<version>\...\aarch64-linux-android29-clang.cmd"

# 2. 推送
adb push build/gl12-umi /data/local/tmp/gl12-umi
adb shell chmod 755 /data/local/tmp/gl12-umi

# 3. 设置 perf_event_paranoid (需要 root 或已临时 root)
adb shell "echo -1 > /proc/sys/kernel/perf_event_paranoid"

# 4. 运行 (每次开机只运行一次 rootd3!)
adb shell /data/local/tmp/gl12-umi rootd3

# 5. 验证
adb shell cat /data/local/tmp/gl12.log
# 期望: r1-verified, r2-verified, r3-verified
```

## ⚠️ 风险声明

- 仅用于自有设备或授权研究
- 可能导致 kernel panic / 重启
- 每次开机只能运行一次 rootd3
- SELinux 被置为 Permissive（重启恢复）
- **先备份数据**

## 📖 文档

- [提权链原理](docs/01-exploit-chain.md)
- [内核基线事实](docs/02-kernel-facts.md)
- [偏移提取指南](docs/03-offset-extraction.md)
- [操作手册](docs/04-runbook.md)

## 🙏 致谢

- [Repobor/ghostlock-cve-2026-43499-4.19-thyme](https://github.com/Repobor/ghostlock-cve-2026-43499-4.19-thyme) — 小米10S 4.19 移植（最直接参考）
- [yijiacloud/ghostlock-cve-2026-43499-4.19-k40](https://github.com/yijiacloud/ghostlock-cve-2026-43499-4.19-k40) — Redmi K40 4.19 适配
- [JoinChang/ghostlock-oneplus](https://github.com/JoinChang/ghostlock-oneplus) — 主线 GhostLock
- [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia) — 原始 PoC

## 📄 许可证

[Apache-2.0](LICENSE)