# 文档索引

本目录是 `seal-zig` 的设计与开发文档。**当前处于分阶段实现阶段**：P1（BFV 垂直切片）与 P2（BGV + BatchEncoder + Galois/旋转）已完成；下一阶段为 P3（CKKS）。

## 阅读顺序

1. [设计总纲](superpowers/specs/2026-12-06-seal-zig-design.md) —— 先读这个。它定义意图、边界、方案选择、架构、阶段与验收。
2. [环境与工具链](01-environment.md) —— 复现 Zig 0.17.1 / ZLS / LSP / 文档 / SEAL 参考源。
3. [SEAL 参考架构映射](02-seal-reference-map.md) —— 理解 4.7.3 的模块与数据格式。
4. [Zig 0.17 约定](03-zig-0.17-guidelines.md) —— 写代码前必须遵守的 0.17 规则。
5. [逐模块移植计划](04-module-port-plan.md) —— 实际实施顺序与每个模块的验收标准。
6. [自举设计](05-bootstrapping.md) —— CKKS 与 BFV/BGV 的路线、依赖、风险。
7. [测试与基准](06-testing-and-benchmarks.md) —— 正确性 oracle、差分测试、性能门禁。
8. [风险登记册](07-risks.md) 与 [术语表](08-glossary.md) —— 查阅用。

## 当前状态

- Phase 0（环境与设计）：**已完成，设计已批准（2026-12-06）**。
- P1（M0–M14 的 BFV 垂直切片 + M19 密文 valcheck 子集）：**已完成并验证**（2026-12-06，分支 `p1-foundation-bfv`）。
  - 已实现：limb/模算术/数论/NTT/RNS/RNSTool、模数与参数、`SealContext`、明文/密文、BFV 密钥生成、加解密与噪声预算、BFV `add`/`sub`/`negate`/`addMany`/`multiply`/`square`/`relinearize`、`addPlain`/`subPlain`/`multiplyPlain`、NTT 形态转换、`modSwitchToNext`、`none` 序列化、密文 valcheck。
  - 验证：`zig build test` **106/106**（88 单元 + 18 集成），Debug / ReleaseSafe / ReleaseFast 全部通过；与 C++ SEAL 4.7.3 KAT 字节级对齐（参数、明文、密文、密钥、`sum`/`product`/`product_relin`、noise budget）；BFV 明文运算、NTT 转换与模切换另有差分字节对齐。
  - P1 明确未做（后续阶段）：BGV/CKKS、BatchEncoder、Galois/旋转、bitpack/压缩、C ABI、自举、in-place 变体、`multiply_many`、`mod_switch_to`。
- P1 实施计划：[2026-12-06 P1 基础层 + BFV 垂直切片](superpowers/plans/2026-12-06-p1-foundation-bfv-vertical-slice.md)。**状态：已完成并合并**。
- P2 实施计划：[2026-12-06 P2 BGV + BatchEncoder + Galois/旋转](superpowers/plans/2026-12-06-p2-bgv-batching-rotation.md)。**状态：已完成（2026-12-10，分支 `p2-bgv-batching-rotation`）**：
  - 已实现：`GaloisTool`/`reverseBits`/`naf` 与 `bfvDefault` 参数表、BGV 上下文与 `plain_ntt_tables`、RNSTool 的 BGV 模切换与 `modTAndDivideQLastNtt`/`decryptModt`、BGV t·e 加解密与噪声预算、correction factor 平衡的 BGV 加减法、`addPlain`/`subPlain`/`multiplyPlain`、BGV 乘法/平方/重线性化与多 limb key switch、`modSwitchToNext` 与 cf 传播、`BatchEncoder`（BFV/BGV 无符号/有符号）、`GaloisKeys`（生成/序列化/`createGaloisKeysAll`）、`applyGalois`/`rotateRows`/`rotateColumns`（NAF 组合）、valcheck 的 BGV 规则。
  - 验证：`zig build test` **216/216**（149 单元 + 67 集成），Debug / ReleaseSafe / ReleaseFast 全部通过；四个 P2 KAT 文件（`p2_bgv_basic`、`p2_bgv_modswitch`、`p2_batch_bfv`、`p2_galois_bfv`）与 C++ SEAL 4.7.3 字节级对齐（密文、密钥、解码槽位、噪声预算）；SEAL examples 1/2/3/4/6 数学行为一致。
  - P2 已知限制：CKKS、自举、`rotate_vector`/`complex_conjugate`（CKKS-only）、hoisted Galois、key switch 仅首层、in-place 变体、`modSwitchTo`、`multiplyMany` 未做；`GaloisTool` 每次操作分配置换表（P4 可加缓存）。
- 下一步：P3（CKKS 编码器与运算）计划。

## 文档维护规则

- 任何与 Microsoft SEAL 4.7.3 的有意差异，必须写入设计总纲的“已定决策”或对应模块文档，并说明原因。
- 任何序列化格式变更，必须同时更新 `02-seal-reference-map.md` 与 golden test 计划。
- 自举相关的参数、容差、性能目标，统一记录在 `05-bootstrapping.md`。
- 文档中的 Zig API 片段以 **0.17.1 实测**为准；不确定的写法先标注“待验证”，不要写成事实。
