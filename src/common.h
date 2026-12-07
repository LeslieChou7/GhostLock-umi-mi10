/* GhostLock-umi: 通用定义
 */

#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <pthread.h>

/* futex.h 已在 gl12.c 中包含，这里不重复定义 */

/* ============================================================
 * 内核地址工具
 * ============================================================ */

#define PAGE_SIZE       4096
#define PAGE_MASK       (~(PAGE_SIZE - 1))
#define ALIGNED(x, a)   (((x) + (a) - 1) & ~((a) - 1))

/* 从 vaddr 提取 KASLR slide
 * slide = leaked_addr - static_addr */
static inline uint64_t kaslr_slide(uint64_t leaked, uint64_t static_addr) {
    return leaked - static_addr;
}

/* 应用 slide 到静态地址 */
static inline uint64_t apply_slide(uint64_t static_addr, uint64_t slide) {
    return static_addr + slide;
}

/* ============================================================
 * 日志
 * ============================================================ */

#ifdef DEBUG
#define LOG(fmt, ...) fprintf(stderr, "[*] " fmt "\n", ##__VA_ARGS__)
#define LOG_ERR(fmt, ...) fprintf(stderr, "[-] " fmt "\n", ##__VA_ARGS__)
#else
#define LOG(fmt, ...) ((void)0)
#define LOG_ERR(fmt, ...) ((void)0)
#endif

#define LOG_ALWAYS(fmt, ...) fprintf(stderr, "[*] " fmt "\n", ##__VA_ARGS__)
#define LOG_ERR_ALWAYS(fmt, ...) fprintf(stderr, "[-] " fmt "\n", ##__VA_ARGS__)

#endif /* COMMON_H */