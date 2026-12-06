# 文档索引

本目录是 `seal-zig` 的设计与开发文档。**当前处于设计阶段**：没有产品代码；实现从设计批准后开始。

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
- P1 实施计划已生成：[2026-12-06 P1 基础层 + BFV 垂直切片](superpowers/plans/2026-12-06-p1-foundation-bfv-vertical-slice.md)。
- 尚未创建 `build.zig`、`src/`、测试或示例；等待执行方式确认。
- 下一步：选择 subagent-driven 或 native 执行 P1 计划。

## 文档维护规则

- 任何与 Microsoft SEAL 4.7.3 的有意差异，必须写入设计总纲的“已定决策”或对应模块文档，并说明原因。
- 任何序列化格式变更，必须同时更新 `02-seal-reference-map.md` 与 golden test 计划。
- 自举相关的参数、容差、性能目标，统一记录在 `05-bootstrapping.md`。
- 文档中的 Zig API 片段以 **0.17.1 实测**为准；不确定的写法先标注“待验证”，不要写成事实。
