# GhostLock-umi: 文档索引

目标设备：小米10（umi / SM8250），Android 13 / HyperOS，内核 `4.19.157-perf`

| 文件 | 内容 |
|------|------|
| [01-exploit-chain.md](01-exploit-chain.md) | 提权链原理：KASLR 泄漏 → 悬垂 waiter → 栈写入 → 受控写 → root |
| [02-kernel-facts.md](02-kernel-facts.md) | 设备基线、内核配置、结构偏移（umi 验证） |
| [03-offset-extraction.md](03-offset-extraction.md) | 偏移提取指南：从 boot.img 到 target.h |
| [04-runbook.md](04-runbook.md) | 操作手册：编译、推送、运行、故障处理 |

## 阅读顺序

1. **理解原理**：`01-exploit-chain.md` → `02-kernel-facts.md`
2. **提取偏移**：`03-offset-extraction.md` → 填充 `src/targets/umi/target.h`
3. **编译运行**：`04-runbook.md`

## 参考仓库

- [Repobor/ghostlock-cve-2026-43499-4.19-thyme](https://github.com/Repobor/ghostlock-cve-2026-43499-4.19-thyme) — 小米10S 4.19 移植（最直接参考）
- [yijiacloud/ghostlock-cve-2026-43499-4.19-k40](https://github.com/yijiacloud/ghostlock-cve-2026-43499-4.19-k40) — Redmi K40 4.19 适配
- [JoinChang/ghostlock-oneplus](https://github.com/JoinChang/ghostlock-oneplus) — 主线 GhostLock（5.10/6.x）