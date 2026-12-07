/* GhostLock-umi: 结构体默认值 (target.h 可覆盖)
 */

#ifndef TARGET_H
#define TARGET_H

#include "common.h"

/* 加载设备 target */
#include "targets/umi/target.h"

/* ============================================================
 * 默认值 (若 target.h 未定义则使用)
 * ============================================================ */

#ifndef KIMAGE_TEXT_BASE
#define KIMAGE_TEXT_BASE  0xffffff8008080000ULL
#endif

#ifndef KERNEL_PHYS_LOAD
#define KERNEL_PHYS_LOAD  0x80000000ULL
#endif

#ifndef PSELECT_WAITER_SHIFT
#define PSELECT_WAITER_SHIFT  0
#endif

#ifndef USE_UMH_PATH
#define USE_UMH_PATH  0
#endif

#ifndef TASK_CRED
#define TASK_CRED  0x7e8
#endif

#ifndef CRED_EUID
#define CRED_EUID  0x14
#endif

#ifndef CRED_SECURITY
#define CRED_SECURITY  0x78
#endif

/* 日志路径 */
#ifndef LOG_PATH
#define LOG_PATH "/data/local/tmp/gl12.log"
#endif

#ifndef OUT_PATH
#define OUT_PATH "/data/local/tmp/gl12.out"
#endif

#endif /* TARGET_H */