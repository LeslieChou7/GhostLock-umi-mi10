# 02 — 内核基线事实

## 设备信息（umi 实测）

| 项 | 值 | 来源 |
|---|---|---|
| 机型 | 小米10（umi），SM8250 / 骁龙 865 | 设备 |
| OS | Android 13，HyperOS V816 | 设备 |
| 固件 | `OS1.0.7.0.TJBCNXM` (fingerprint `V816.0.7.0.TJBCNXM`) | 设备 |
| 内核版本 | `4.19.157-perf-g8e1dce01cadc` | `/proc/version` |
| 内核编译 | clang 10.0.7, SMP PREEMPT | 设备 |
| 安全补丁 | 2024-03-01 | 设备 |
| SELinux | Enforcing（exploit 设为 Permissive） | 设备 |
| perf_event_paranoid | -1（需 root 设置） | 设备 |

## 关键内核配置

来源：设备 `/proc/config.gz`

| 配置 | 值 | 影响 |
|------|-----|------|
| `CONFIG_FUTEX_PI` | y | GhostLock 前提 |
| `CONFIG_RT_MUTEXES` | y | GhostLock 前提 |
| `CONFIG_SECCOMP` | y | 普通 app 受限 |
| `CONFIG_SECCOMP_FILTER` | y | seccomp 过滤 |
| `CONFIG_ASHMEM` | y | `/dev/ashmem` 存在 |
| `CONFIG_STATIC_USERMODEHELPER` | y | modprobe-path 技巧无效 |
| `CONFIG_STATIC_USERMODEHELPER_PATH` | `/system/bin/micd` | UMH 路径受限 |

## 结构偏移（umi 验证）

### task_struct

| 字段 | 偏移 | 验证方式 |
|------|------|---------|
| `cred` | 0x7e8 | r2 写入验证 |
| `real_cred` | 0x7e0 | r3 写入验证 |
| `pi_waiters.rb_root.rb_node` | 0x8c0 | 链遍历 |
| `pi_blocked_on` | 0x8d8 | 悬垂指针 |
| `prio` | 0x6c | __schedule 采样 |

### struct cred (sizeof=168, CONFIG_DEBUG_CREDENTIALS=n)

| 字段 | 偏移 |
|------|------|
| `uid` | 0x04 |
| `gid` | 0x08 |
| `euid` | 0x14 |
| `egid` | 0x18 |
| `security` | 0x78 |

### rt_mutex_waiter (compact, 4.19)

| 字段 | 偏移 |
|------|------|
| `tree_entry.__rb_parent_color` | 0x00 |
| `tree_entry.rb_right` | 0x08 |
| `tree_entry.rb_left` | 0x10 |
| `task` | 0x30 |
| `lock` | 0x38 |
| `prio` | 0x40 |
| `deadline` | 0x48 |

## 栈几何（umi 实测）

| 路径 | 深度 | 说明 |
|------|------|------|
| futex waiter | 0x328 | `rt_waiter = x29 - 0xc8`，`do_futex` 帧 0x60 |
| setsockopt stamp | 0x3a0 | `STAMP_DEPTH`，`do_ip_setsockopt` 帧 0x190，copy dst `sp+0x20` |
| `STAMP_OFF(f)` | `0x78 + f` | `STAMP_DEPTH - WAITER_DEPTH + f` |

## 4.19 vs 5.x/6.x 差异

| 主题 | 4.19 | 5.x/6.x |
|------|------|---------|
| ashmem | C 实现, `/dev/ashmem` | Rust 或 C, 可能不同 |
| `selinux_blob_sizes` | 不存在 | 存在 |
| `cred->security` | 直接写入 | 通过 blob |
| configfs fops | 老签名 | iterator-based |
| pipe buffer | 16-slot legacy | 可变 |
| kmalloc cache | 3 种 | per-memcg |
| `DEBUG_CREDENTIALS` | n | 可能 y |

## 关键符号（OS1.0.7.0 验证）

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
sysctl_perf_event_paranoid:0xffffff800b20e22c
```

来源：`E:\Projects\Mi10Root\work\rom_os107\symbols.txt`（OS1.0.7.0 boot.img kallsyms，139785 符号）。