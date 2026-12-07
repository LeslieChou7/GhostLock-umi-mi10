# 03 — 偏移提取指南

## 前置条件

1. 小米10 设备（已开启 USB 调试）
2. Python 3
3. 对应版本的 boot.img（从固件包提取）

## 步骤

### 1. 获取 boot.img

**方法 A：从固件包提取**

```bash
# 下载小米10 对应版本固件
# https://xiaomirom.com/rom/mi-10-umi/

# 解压固件包，找到 images/boot.img
# 或用 payload-dumper 提取
```

**方法 B：从已 root 设备提取**

```bash
# 需要已 root（dd 读取 boot 分区）
adb shell "dd if=/dev/block/by-name/boot of=/sdcard/boot.img"
adb pull /sdcard/boot.img
```

### 2. 提取 kallsyms

**方法 A：从内核镜像**

```bash
# 安装 kallsyms 工具
pip install kallsyms  # 或用 vmlsym

# 从 boot.img 提取 kernel
# boot.img 格式: header + kernel + ramdisk
python tools/extract_kernel.py boot.img kernel

# 提取 kallsyms
python -m kallsyms kernel > kallsyms.txt
```

**方法 B：从设备（需 root）**

```bash
adb shell "cat /proc/kallsyms" > kallsyms.txt
```

**方法 C：从 /proc/config.gz 确认配置**

```bash
adb shell "zcat /proc/config.gz" > kconfig.txt
```

### 3. 提取偏移

```bash
python tools/extract_target.py boot.img \
  --kallsyms kallsyms.txt \
  --format c \
  --out src/targets/umi/target.h
```

### 4. 验证偏移

从已 root 设备（或临时 root）验证：

```bash
# 确认符号地址
adb shell "cat /proc/kallsyms | grep -E 'init_cred|selinux_state|rb_erase'"

# 确认结构偏移
# 方法: 反汇编 __arm64_sys_getuid 确认 task->cred 偏移
# 方法: 对比 /proc/<pid>/status 的 Uid 行
```

### 5. 确认栈布局可行性

```bash
# 检查 do_futex 是否被 PGO 内联
# 反汇编内核，搜索 futex_wait_requeue_pi 的调用者
# 若 __arm64_sys_futex 直接调用 fwrpi (跳过 do_futex)
# 则 waiter 位置更靠后，可能 infeasible

llvm-objdump -d kernel | grep -A5 "futex_wait_requeue_pi"
```

## 关键偏移计算

```
vaddr - KIMAGE_TEXT_BASE = 文件偏移

例: _stext = 0xffffffc008080800
    KIMAGE_TEXT_BASE = 0xffffffc008080000
    文件偏移 = 0x800
```

## 常见问题

### Q: kallsyms 被截断？
A: 4.19 通常 `CONFIG_KALLSYMS_ALL=y`，符号表完整。若截断，用 `kallsyms-finder` 从二进制恢复。

### Q: 偏移与 thyme 不同？
A: 正常。不同固件版本、不同编译选项会导致偏移差异。必须从 umi 自己的内核提取。

### Q: 如何确认 CONFIG_DEBUG_CREDENTIALS？
A: 检查 kconfig：`grep DEBUG_CREDENTIALS kconfig.txt`。若为 n，cred 无额外字段。