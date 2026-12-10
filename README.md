# seal-zig：Microsoft SEAL 的 Zig 0.17 重构

用 **Zig 0.17.1** 重新实现 Microsoft SEAL 4.7.3 的核心同态加密能力，并在其上增加 SEAL 本身不提供的 **CKKS / BFV / BGV 自举（bootstrapping）**。

> 状态：**P1（BFV 垂直切片）已完成并合并（2026-12-06）；P2（BGV + BatchEncoder + Galois/旋转）已完成（2026-12-10，分支 `p2-bgv-batching-rotation`）**。
> `zig build test` 216/216（149 单元 + 67 集成），Debug / ReleaseSafe / ReleaseFast 全绿；P1/P2 KAT 与 C++ SEAL 4.7.3 字节级对齐。
> CKKS（P3）与自举尚未开始；已知限制见 [`docs/README.md`](docs/README.md)。

## 目标

- 功能对齐 SEAL 4.7.3：BFV / BGV / CKKS 的参数、上下文、密钥、加解密、Evaluator、编码器、序列化。
- 与 C++ SEAL **字节级序列化互操作**，并用 C++ SEAL 作为差分测试 oracle。
- ReleaseFast 下性能与 C++ SEAL 同量级（v1 ≤3×，优化后 ≤1.5×；任何操作不得 >10×）。
- 纯 Zig 核心，无 C/C++ 运行时依赖；后期提供 C ABI。
- CKKS bootstrapping 可用；BFV/BGV bootstrapping 完成研究性原型。

## 文档

| 文档 | 内容 |
|---|---|
| [设计总纲](docs/superpowers/specs/2026-12-06-seal-zig-design.md) | 意图、目标/非目标、方案对比、架构、阶段、验收 |
| [环境与工具链](docs/01-environment.md) | Zig 0.17.1、ZLS、LSP MCP、文档、SEAL 参考源 |
| [SEAL 参考架构映射](docs/02-seal-reference-map.md) | 4.7.3 的模块、LOC、依赖、数据格式、算法热点 |
| [Zig 0.17 约定](docs/03-zig-0.17-guidelines.md) | 构建、分配器、错误、C ABI、I/O、RNG、SIMD |
| [逐模块移植计划](docs/04-module-port-plan.md) | 模块顺序、验收标准、差分测试接入点 |
| [自举设计](docs/05-bootstrapping.md) | CKKS 自举流水线；BFV/BGV 研究路线与门禁 |
| [测试与基准](docs/06-testing-and-benchmarks.md) | 测试金字塔、差分 oracle、模糊测试、性能基准 |
| [风险登记册](docs/07-risks.md) | 风险、触发条件、缓解与 go/no-go |
| [术语表](docs/08-glossary.md) | BFV/BGV/CKKS、RNS、NTT、parms_id、自举等 |

## 参考材料

- Microsoft SEAL 4.7.3：<https://github.com/microsoft/SEAL>，commit `61cc4c779e4fac2ef13f8d3daab716298d345e2e`
- Zig 0.17.1 语言参考：`zig-docs-0.17/langref.html`（本地）
- Zig 标准库文档：`zig std`（本地服务）
- ZLS 0.17.0：`C:/Users/Jerry/zig-tools/zls-0.17.0/zls.exe`

## 许可证与归属

本仓库代码采用 MIT（见 [LICENSE](LICENSE)）。实现参考 Microsoft SEAL（MIT）；移植其算法、常量与格式时保留 Microsoft 版权声明。第三方归属见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

> 本项目不是 Microsoft 官方项目，也不附带任何生产级安全保证。同态加密的安全参数选择与侧信道风险请参考 Microsoft SEAL 的 `SECURITY.md`。
