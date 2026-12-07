# GhostLock-umi-mi10

> CVE-2026-43499 (GhostLock) temporary root for Xiaomi 10 (umi / SM8250), kernel 4.19.157

## Overview

Temporary root for Xiaomi 10 via [CVE-2026-43499](https://nvd.nist.gov/vuln/detail/CVE-2026-43499) (Linux kernel rtmutex `remove_waiter()` use-after-free). No bootloader unlock, no boot image modification. Root is lost on reboot — re-run after each boot.

## Target Device

| Item | Value |
|------|-------|
| Device | Xiaomi 10 (umi) |
| SoC | Snapdragon 865 (SM8250) |
| Kernel | `4.19.157-perf-g8e1dce01cadc` |
| Firmware | HyperOS `OS1.0.7.0.TJBCNXM` (fingerprint `V816.0.7.0.TJBCNXM`) |
| Android | 13 |
| Security patch | 2024-03-01 |
| SELinux | Enforcing (set to Permissive by exploit) |

## Verification Status

- [x] KASLR slide leak (perf_event `el0_svc_common+0x48` anchor) — verified on device
- [x] `current` leak (context-switch `__schedule` x25 voting, v3→v2→v1 fallback) — verified
- [x] W's vmap stack leak (per-thread perf event + `KIMAGE_TEXT_BASE` filter) — verified
- [x] Stack stamp via `setsockopt(MCAST_BLOCK_SOURCE)` — verified (`stamp_ret=-99` harmless)
- [x] `rb_erase_cached` controlled write — verified
- [x] **r1: SELinux permissive** (`*(selinux_state) = &init_stack`) — `r1-verified` ✓
- [x] **r2: euid=0** (`*(cur->cred) = &init_cred`) — `r2-verified` ✓
- [x] **r3: uid=0** (`*(cur->real_cred) = &init_cred`) — `r3-verified` ✓

Verified on 2026-12-06, boot `7e9f7065`, device `1de8e5b0`.

## Verified Kernel Symbols (OS1.0.7.0)

```
_text (KIMAGE_TEXT_BASE):  0xffffff8008080000
__schedule:                0xffffff80095f1af0
__sched_setscheduler:      0xffffff8008101b30
rb_erase_cached:           0xffffff80095e66a0
init_cred:                 0xffffff800b22bca8
init_task:                 0xffffff800b21bf40
init_stack:                0xffffff800b200000
selinux_state:             0xffffff800bfbd000
commit_creds:              0xffffff80080ee288
```

## Directory Structure

```
├── src/
│   ├── core/
│   │   └── gl12.c              # Self-contained exploit (leak + stamp + trigger + root)
│   ├── targets/
│   │   └── umi/
│   │       └── target.h        # umi kernel offsets, struct layout, stack geometry
│   ├── common.h                # Shared definitions
│   └── target.h                # Default fallbacks, includes targets/umi/target.h
├── scripts/
│   ├── build.ps1               # Windows build (NDK clang)
│   ├── build.sh                # Linux/WSL build
│   ├── push.sh                 # Push binary to device
│   └── run.sh                  # Run exploit on device
├── docs/
│   ├── 00-INDEX.md             # Document index
│   ├── 01-exploit-chain.md     # Exploit chain principles
│   ├── 02-kernel-facts.md      # Kernel baseline facts
│   ├── 03-offset-extraction.md # Offset extraction guide
│   └── 04-runbook.md           # Operation runbook
├── tools/
│   └── extract_target.py       # Extract offsets from boot.img kallsyms
├── Makefile
├── LICENSE                     # Apache-2.0
├── NOTICE                      # Upstream attributions
└── README.md
```

## Quick Start

### Prerequisites

- Android NDK r27c+ (arm64)
- adb (Android Platform Tools)
- Xiaomi 10 with USB debugging enabled
- `perf_event_paranoid` set to -1 (or root): `echo -1 > /proc/sys/kernel/perf_event_paranoid`

### Build

```powershell
# Windows PowerShell
.\scripts\build.ps1 -Clang "C:\Android\Sdk\ndk\<version>\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android29-clang.cmd"
```

```bash
# Linux / WSL
export NDK_ROOT=/path/to/android-ndk-r27c
./scripts/build.sh
```

### Run

```bash
# Push to device
adb push build/gl12-umi /data/local/tmp/gl12-umi
adb shell chmod 755 /data/local/tmp/gl12-umi

# Leak test (safe, no writes)
adb shell /data/local/tmp/gl12-umi leak

# Full root (one attempt per boot — panic = reboot)
adb shell /data/local/tmp/gl12-umi rootd3

# Check results
adb shell cat /data/local/tmp/gl12.log
# Look for: r1-verified, r2-verified, r3-verified
```

### Modes

| Mode | Description |
|------|-------------|
| `leak` | KASLR/current/stack leak test (no kernel writes) |
| `root` | r1 only (SELinux permissive) |
| `rootd` | r1 + r2 (SELinux + euid=0) |
| `rootd3` | r1 + r2 + r3 (full root: uid=0) |

## Exploit Chain

```
1. KASLR leak     perf_event_open CPU_CLOCK → el0_svc_common+0x48 anchor → slide
2. current leak   perf_event SW_CONTEXT_SWITCHES → __schedule x25 voting
3. stack leak     perf_event per-thread → min SP above KIMAGE_TEXT_BASE → vmap stack
4. dangling waiter futex CMP_REQUEUE_PI chain → remove_waiter() leaves pi_blocked_on dangling
5. stack stamp    setsockopt(MCAST_BLOCK_SOURCE) → copy_from_user overwrites waiter
6. controlled write rb_erase_cached → *(right) = pc (8-byte kernel write)
7. root           r1: selinux_state=init_stack → r2: cred=init_cred → r3: real_cred=init_cred
```

## Upstream References

| Project | Description |
|---------|-------------|
| [NebuSec/CyberMeowfia](https://github.com/NebuSec/CyberMeowfia) | Original CVE-2026-43499 PoC |
| [Repobor/ghostlock-cve-2026-43499-4.19-thyme](https://github.com/Repobor/ghostlock-cve-2026-43499-4.19-thyme) | Xiaomi 10S (thyme) 4.19 port — primary reference |
| [yijiacloud/ghostlock-cve-2026-43499-4.19-k40](https://github.com/yijiacloud/ghostlock-cve-2026-43499-4.19-k40) | Redmi K40 4.19 adaptation |
| [JoinChang/ghostlock-oneplus](https://github.com/JoinChang/ghostlock-oneplus) | Main GhostLock implementation (5.10/6.x) |

## Risk Disclaimer

- **For authorized security research on your own device only**
- Exploit modifies kernel memory — may cause panic/reboot
- SELinux is set to Permissive (security reduced until reboot)
- One attempt per boot; failure requires reboot
- **Back up your data first**

## License

[Apache-2.0](LICENSE)

## Acknowledgments

- [Repobor](https://github.com/Repobor) — thyme project: complete 4.19 port reference
- [yijiacloud](https://github.com/yijiacloud) — K40 4.19 adaptation patches
- [NebuSec](https://github.com/NebuSec) — CyberMeowfia original PoC
- [JoinChang](https://github.com/JoinChang) — ghostlock-oneplus mainline