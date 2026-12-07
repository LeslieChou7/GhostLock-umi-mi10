/* GhostLock-umi: 设备偏移表索引
 *
 * 在 offsets.h 中 include 各设备的 target.h，
 * 运行时通过 ro.product.device 匹配。
 */

#ifndef DEVICES_OFFSETS_H
#define DEVICES_OFFSETS_H

/* 包含所有设备 target */
#include "umi/target.h"

/* 后续可扩展:
 * #include "cmi/target.h"    // 小米10 Pro
 * #include "thyme/target.h"  // 小米10S (参考)
 */

#endif /* DEVICES_OFFSETS_H */