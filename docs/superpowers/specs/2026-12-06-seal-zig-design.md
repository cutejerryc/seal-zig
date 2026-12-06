# Microsoft SEAL 4.7.3 → Zig 0.17 重构设计

- 状态：**已批准（2026-12-06）**；进入实施计划阶段
- 日期：2026-12-06
- 参考基线：Microsoft SEAL **v4.7.3**，commit `61cc4c779e4fac2ef13f8d3daab716298d345e2e`
- 目标工具链：**Zig 0.17.1** + ZLS 0.17.0
- 主仓库：<https://github.com/cutejerryc/seal-zig>

本文件是总体设计，回答“做什么、为什么、边界在哪、按什么顺序做”。逐模块的源码映射、Zig 0.17 API 细节、测试方案和自举方案分别见：

- [环境与工具链](../../01-environment.md)
- [SEAL 4.7.3 参考架构映射](../../02-seal-reference-map.md)
- [Zig 0.17 编码与 API 约定](../../03-zig-0.17-guidelines.md)
- [逐模块移植计划](../../04-module-port-plan.md)
- [自举（Bootstrapping）设计](../../05-bootstrapping.md)
- [测试与基准](../../06-testing-and-benchmarks.md)
- [风险登记册](../../07-risks.md)
- [术语表](../../08-glossary.md)
- [P1 实施计划](../plans/2026-12-06-p1-foundation-bfv-vertical-slice.md)

---

## 1. 背景与意图

Microsoft SEAL 是成熟的 C++ 同态加密库，覆盖 BFV、BGV、CKKS 三种方案，提供密钥生成、加解密、密文运算、批处理编码、序列化和 C API。它的公开 API 稳定、测试充分，是学习与工程实现的良好参照。

本项目要做的是：

1. 用 **Zig 0.17.1** 重新实现一个可维护、内存安全、分配器显式的 SEAL 语义等价库；
2. 保持与 C++ SEAL 的**字节级序列化互操作**，用 C++ SEAL 作为正确性 oracle；
3. 在核心库稳定后，补上 SEAL 本身没有的**同态加密自举**：
   - 先做 **CKKS bootstrapping**；
   - 再做 **BFV/BGV bootstrapping** 的研究性实现；
4. 以这个项目验证 Zig 在系统级密码学库上的表达力、性能与可维护性；
5. 后期提供 C ABI，但不让 C ABI 反向绑架核心设计。

选择 Zig 的动机不是“换语言重写一遍”，而是希望获得：

- 显式分配器与可审计的失败路径（`error.OutOfMemory`，而不是异常）；
- 切片边界、整数溢出、未定义行为在安全模式下可被捕获；
- 更小的运行时与更直接的内存布局；
- `comptime` 与 `@Vector` 带来的零成本特化能力；
- 不依赖 C++ 运行时和异常机制。

---

## 2. 目标、非目标与反目标

### 2.1 目标（必须达成）

| 编号 | 目标 | 可验证标准 |
|---|---|---|
| G1 | **功能对齐 SEAL 4.7.3** | BFV/BGV/CKKS 的 `EncryptionParameters`、`SEALContext`、密钥、加解密、`Evaluator`、`BatchEncoder`、`CKKSEncoder`、`valcheck`、序列化均有对应实现 |
| G2 | **序列化互操作** | 对确定性对象（参数、密钥、BFV/BGV 密文/明文）与确定性操作序列，`compr_mode=none` 与 `bitpack` 的输出与 C++ SEAL 逐字节一致；CKKS 密文优先逐字节，若浮点/FFT 路径导致差异则以解码容差为准。可读取 C++ SEAL 的 `none/zlib/zstd/bitpack`；可读取 3.4–4.7 的旧头部 |
| G3 | **正确性可证明** | 整数方案（BFV/BGV）差分测试零不一致；CKKS 解码误差在约定容差内；所有失败路径可复现 |
| G4 | **性能同量级** | ReleaseFast 下，N=4096/8192 的核心操作不出现超过 **10×** 的 C++ SEAL 退化；v1 目标 ≤3×，优化后目标 ≤1.5× |
| G5 | **Zig 可行性** | 核心无 C/C++ 依赖；Windows 与 Linux 可构建；Debug 下无泄漏；无 panic 处理不可信输入 |
| G6 | **自举** | CKKS bootstrapping 可正确刷新密文并通过容差测试；BFV/BGV bootstrapping 完成可行性原型与明确 go/no-go 结论 |

### 2.2 非目标（当前阶段不做）

- .NET / Java / Python 绑定；`SEALNet` 兼容层。
- Intel HEXL、GPU、专用硬件加速。
- C++ 源码级 API 兼容（不追求同名类、同名重载、C++ 异常语义）。
- 生产级侧信道安全认证；不宣称常数时间或抗物理攻击。
- 多密钥、阈值同态、代理重加密。
- 完整 zstd 压缩**写出**；首版只保证读取，写出使用 `none`/`bitpack`/zlib。
- 在核心库完成前实现自举。

### 2.3 反目标（即使“能跑”也算失败）

- 速度快但结果错误，或序列化与 SEAL 悄悄分叉。
- 把 C++ 的全局内存池、异常、`shared_ptr` 机械翻译成 Zig 的全局状态/panic。
- 用 `unreachable` 处理不可信输入。
- 在 BFV/BGV/CKKS 尚未对齐时承诺可用的自举。
- 为了“API 看起来像 SEAL”而牺牲 Zig 的显式所有权与错误处理。

---

## 3. 约束

1. **工具链固定为 Zig 0.17.1**。ZLS 使用 0.17.0（与 0.17.1 实测兼容）。不引入 0.13/0.14 旧写法。
2. **核心库不依赖 C/C++ 运行时**。C ABI 层只依赖 Zig 标准库与 libc（仅在该层可选）。
3. **参考实现固定为 SEAL 4.7.3**。任何与上游的差异写入决策记录，不静默修改。
4. **许可证**：SEAL 为 MIT。移植/改写其算法与常量时保留 Microsoft 版权声明与许可文本；仓库增加 `THIRD_PARTY_NOTICES.md`。
5. **开发环境**：Windows x86_64（i5-1235U，12 逻辑核）为主，Linux CI 为辅。
6. **分配器显式**：所有可能分配的对象都接收 `std.mem.Allocator`；核心不提供隐式全局分配。
7. **错误显式**：公开 API 返回错误联合；只有内部不变量被破坏才允许 `unreachable`。
8. **测试确定性**：所有 KAT/差分测试使用固定种子；随机测试记录种子。
9. **本轮只写文档**，不创建 `build.zig`、`src/` 或任何产品代码。

---

## 4. 方案对比与选择

### 方案 A：Zig 原生核心 + 字节级序列化 + 后期 C ABI（选中）

- 核心按 Zig 习惯设计：切片、显式 allocator、错误联合、值类型 + `deinit`。
- 保留 SEAL 的算法语义、参数校验、序列化格式、`parms_id` 计算。
- 用 C++ SEAL C API 作为差分测试 oracle。
- 第三阶段再加 C ABI（可以是干净的 Zig C ABI，也可以是 `seal_c` 兼容层）。

**优点**：Zig 表达力最好；测试 oracle 明确；互操作可验证；迭代速度最快。
**缺点**：早期不能直接替换 `libseal`；C ABI 需要单独设计生命周期。

### 方案 B：C ABI 优先 / 字面移植

- 先冻结 C ABI，再按 C++ 类结构逐一对齐。
- **优点**：最早获得 drop-in 互操作；对 .NET/PInvoke 友好。
- **缺点**：C 接口的所有权与错误模型会渗透到核心；Zig 代码被迫模仿 C++；差分测试反而更晚可用。

### 方案 C：按论文 clean-room 实现

- 不参照 SEAL 代码，只按 BFV/BGV/CKKS 论文实现，自定义 API 与序列化。
- **优点**：设计最自由；没有历史包袱。
- **缺点**：无法做字节级差分；参数校验、编码细节、序列化兼容要重新踩坑；正确性风险最高。

**选择 A**。理由：本项目同时要求“功能对齐、序列化互操作、性能同量级、Zig 可行性”，只有 A 能同时满足。B 会把 Zig 优势让位给 C 兼容性；C 失去最有力的正确性 oracle。

---

## 5. 已定决策

| 编号 | 决策 | 说明 |
|---|---|---|
| D1 | **Zig 原生 API** | 类型与函数用 Zig 命名（`snake_case`），不模仿 C++ 重载；C ABI 后置 |
| D2 | **序列化字节兼容** | `parms_id`、头部、载荷、`bitpack` 与 SEAL 4.7.3 一致；参数/密钥/BFV/BGV 对象要求逐字节，CKKS 数值路径允许容差；压缩读取优先 |
| D3 | **分配器显式** | 不移植 `MemoryPoolHandle`；`SealContext` 用 arena 持有派生表，运算用调用方 allocator |
| D4 | **上下文不可变** | `SealContext` 初始化后只读；核心不加内部锁；跨线程共享 `*const SealContext` |
| D5 | **错误联合** | SEAL 异常映射为 `error`；不可信输入必须返回错误，不得 panic |
| D6 | **RNG 显式** | 使用 `std.Random`/显式种子；实现 Blake2xb 与 SHAKE256；不使用全局随机源 |
| D7 | **数值内核** | `u64` limb + `u128` 乘积；NTT 用 Harvey 蝶形；SIMD 后置 |
| D8 | **自举顺序** | CKKS 先行；BFV/BGV 作为研究阶段，设 go/no-go 门禁 |
| D9 | **文档语言** | 文档中文；代码标识符、类型名、错误名用英文 |
| D10 | **仓库布局** | `src/` 核心、`src/c_api/` C ABI、`tests/` 分层、`bench/`、`examples/`、`docs/` |
| D11 | **不移植的 SEAL 基础设施** | `util/pointer.h`、`util/mempool.*`、`util/locks.h`、`util/iterator.h` 的字面实现不逐行移植，用 Zig 切片/allocator/轻量视图替代 |
| D12 | **C ABI 形态** | 优先干净 C ABI（不透明句柄 + `seal_error`）；`seal_c`/HRESULT 兼容作为可选 stretch |

---

## 6. 总体架构

```text
┌──────────────────────────────────────────────────────────────┐
│ 公共 API                                                     │
│ EncryptionParameters / SealContext / KeyGenerator            │
│ Encryptor / Decryptor / Evaluator                            │
│ BatchEncoder / CkksEncoder / Plaintext / Ciphertext          │
│ Keys / Serialization / ValCheck                              │
├──────────────────────────────────────────────────────────────┤
│ 方案层                                                       │
│ bfv.zig        bgv.zig        ckks.zig                       │
│ （缩放、纠偏因子、NTT 形态、重缩放、编码语义）               │
├──────────────────────────────────────────────────────────────┤
│ 核心运算                                                     │
│ rlwe.zig（加解密/密钥切换）  galois.zig（自同构/旋转）       │
│ scaling_variant.zig（BFV/BGV/CKKS 缩放）                     │
├──────────────────────────────────────────────────────────────┤
│ 算术层                                                       │
│ ntt.zig  rns.zig  poly.zig  uint.zig  numth.zig              │
├──────────────────────────────────────────────────────────────┤
│ 基础层                                                       │
│ memory.zig  hash.zig  random.zig  bitpack.zig  serialization │
│ errors.zig  common.zig  defines.zig                          │
└──────────────────────────────────────────────────────────────┘
```

### 6.1 数据模型

- `ParmsId = [4]u64`（32 字节），由 `Blake2b-256` 对 `[scheme, poly_modulus_degree, coeff_moduli..., plain_modulus]` 的 `u64` 小端序列计算；零值保留给“明文未 NTT”语义。
- `SealContext` 持有 `ContextData` 链：`key_parms_id` → `first_parms_id` → … → `last_parms_id`；每个 `ContextData` 只读，包含参数、`parms_id`、NTT 表、RNS 工具、Galois 工具、qualifiers。
- `Plaintext`：`parms_id`、`is_ntt_form` 隐含在 `parms_id == 0`、`scale`、`coeff_count`、`[]u64` 数据。
- `Ciphertext`：`parms_id`、`is_ntt_form`、`size`、`poly_modulus_degree`、`coeff_modulus_size`、`scale`、`correction_factor`、`[]u64` 数据。
- 密钥：`SecretKey`（`Plaintext` 语义）、`PublicKey`/`RelinKeys`/`GaloisKeys`（`Ciphertext`/`KSwitchKeys` 语义）。
- `SealContext` 生命周期必须覆盖所有由它派生的对象；v1 不做引用计数。

### 6.2 所有权与分配

- 每个拥有资源的类型提供 `init(allocator, ...)`、`deinit(self)`；复制必须显式 `clone(allocator)`。
- 运算 API 默认返回新对象；`*_inplace` 变体在容量足够时复用缓冲区。
- `SealContext` 内部使用 `ArenaAllocator` 存放派生表，`deinit` 一次性释放。
- 运算的临时缓冲区由 `Evaluator`/调用方 allocator 提供；允许调用方传入 arena 做批处理。
- 不移植 `MemoryPoolHandle`；如后续需要池化，在 allocator 之上实现，不进入核心语义。

### 6.3 错误模型

建议的公共错误集（按模块可扩展）：

```zig
pub const Error = error{
    OutOfMemory,
    InvalidArgument,
    InvalidParameters,
    InvalidCiphertext,
    InvalidKey,
    InvalidIndex,
    InvalidState,
    Unsupported,
    Io,
    Compression,
};
```

映射关系：

| SEAL 异常 | Zig 错误 |
|---|---|
| `std::bad_alloc` | `error.OutOfMemory` |
| `std::invalid_argument` | `error.InvalidArgument` |
| `std::out_of_range` | `error.InvalidIndex` |
| `std::logic_error` | `error.InvalidState` / `error.InvalidParameters` |
| `std::runtime_error`（I/O/压缩） | `error.Io` / `error.Compression` |
| 不支持的压缩/格式 | `error.Unsupported` |

### 6.4 并发模型

- `SealContext` 初始化后不可变；可跨线程共享。
- `Evaluator`、`Encryptor`、`Decryptor` 本身不持有可变共享状态；可并发使用（allocator 必须线程安全）。
- `KeyGenerator` 不是线程安全的（SEAL 用读写锁保护惰性扩展的秘密密钥幂）；约定每个线程使用独立实例，或调用方自行加锁。
- 核心不使用 `std.Io` 锁；如未来需要缓存，使用调用方传入的 `Io` 或外部同步。
- 不使用全局内存池/全局 RNG。

### 6.5 I/O 与序列化

- 核心序列化 API 面向 `[]const u8` / `[]u8`，不强制 `std.Io`。
- 可选提供 `std.Io.Writer` / `std.Io.Reader` 适配器。
- 线格式手工写入小端字段，不依赖 `extern struct` 布局；避免 padding 与端序差异。
- 对象头、嵌套对象头、种子密文、`bitpack` 块格式必须逐字节对齐 SEAL。
- zlib：Zig 标准库 `std.compress.flate` 可解压/压缩；zstd：`std.compress.zstd` 当前以解压为主，写出后置。

### 6.6 数值与性能

- 模数 ≤ 60 位；乘积用 `u128`；逐 limb 运算用 `@addWithOverflow`/`@mulWithOverflow`。
- NTT 采用 Harvey 延迟归约；模乘使用 precomputed operand（Barrett/Montgomery）。
- 热路径先用普通循环，ReleaseFast 下依赖 LLVM 自动向量化；稳定后再用 `@Vector` 手工特化。
- 多项式/RNS 数据保持 64 字节对齐，便于后续 SIMD。

---

## 7. 阶段与里程碑

### P0：环境与设计（本轮，已完成）

- Zig 0.17.1、ZLS 0.17.0、LSP MCP 配置、langref/std 文档。
- SEAL 4.7.3 参考源固定。
- 本设计文档与配套文档。
- **出口**：文档评审通过；LSP 可用；参考源可构建（差分 oracle 方案确定）。

### P1：基础层 + BFV 垂直切片

范围：

- `uint`（limb 算术）、`numth`（素数/原根）、`ntt`、`rns`、`poly`。
- `Modulus`、`EncryptionParameters`、`SealContext`（含 `parms_id`、链、qualifiers）。
- `Plaintext`/`Ciphertext`/`SecretKey`/`PublicKey`/`RelinKeys`。
- `KeyGenerator`、`Encryptor`、`Decryptor`。
- BFV：`add`、`sub`、`negate`、`multiply`、`relinearize`、`multiply_plain`、`add_plain`、`sub_plain`。
- `none` 压缩序列化。

**出口**：

- NTT/RNS/`parms_id` 与 C++ SEAL 的 KAT 一致。
- BFV 参数 `{N=4096, t=...}` 下，密钥/密文 `none` 序列化逐字节一致；解密结果一致。
- `add`/`multiply`/`relinearize` 差分测试通过。
- Debug allocator 零泄漏。

### P2：BGV + 批处理 + 旋转

范围：

- BGV 纠偏因子、NTT 形态、模切换语义。
- `BatchEncoder`、Galois 密钥、`apply_galois`、`rotate_rows/columns`、`rotate_vector`。
- `invariant_noise_budget`。
- 更多参数集与边界校验。

**出口**：

- BFV 与 BGV 的 examples 1/2/3/6 行为一致。
- 旋转/自同构差分测试通过。
- 噪声预算在容差内一致（允许最后几位差异需记录原因）。

### P3：CKKS

范围：

- `CKKSEncoder`（复数 FFT、`scale`、`slot_count`）。
- CKKS 加/乘/平方/重缩放/模切换/旋转/共轭。
- `rescale_to_next`、`mod_switch`、`transform_to_ntt`。
- CKKS 序列化与解码容差测试。

**出口**：

- example 5/6 行为一致。
- 解码误差满足约定阈值（例如相对误差 ≤ `2^-25`，按参数集记录）。
- 序列化互操作通过。

### P4：序列化全量、C ABI、示例与基准

范围：

- `bitpack`、zlib、zstd 读取、3.4–4.7 旧头部。
- 种子密文（`contains_seed`）保存/加载。
- `valcheck` 全量规则。
- C ABI（干净句柄式；`seal_c` 兼容作为 stretch）。
- 8 个示例、benchmark harness、CI 矩阵。

**出口**：

- 与 C++ SEAL 的交叉读取矩阵全部通过。
- C ABI smoke test（C 程序）通过。
- 性能报告与阈值门禁。

### P5：CKKS bootstrapping

范围：

- ModRaise、CoeffToSlot、EvalMod、SlotToCoeff、ModDrop。
- 特殊素数、参数预设、Galois 密钥、旋转批处理。
- 精度/性能测试。

**出口**：

- 对 N=2^16 的参数集，刷新后解码误差满足阈值。
- 记录 bootstrap 时间、层数消耗、密钥大小。
- 与 OpenFHE/HEAAN 的公开结果做 sanity check（不要求逐字节）。

### P6：BFV/BGV bootstrapping（研究）

范围：

- BGV thin bootstrapping / 同态解密电路 / 密钥切换 / 数字分解。
- BFV 的对应路线调研与原型。
- 与 HElib 等实现的结果对照。

**出口**：

- 可运行的原型 + 明确的 go/no-go 报告。
- 不承诺生产可用；若不可行，记录阻塞点与替代路线。

---

## 8. 验收标准

### 8.1 功能矩阵

| 能力 | BFV | BGV | CKKS |
|---|---|---|---|
| 参数/上下文/qualifiers | 必须 | 必须 | 必须 |
| 密钥生成（secret/public/relin/galois） | 必须 | 必须 | 必须 |
| 对称/非对称加密、解密 | 必须 | 必须 | 必须 |
| 加/减/取负/明文运算 | 必须 | 必须 | 必须 |
| 乘/平方/重线性化 | 必须 | 必须 | 必须 |
| 模切换/重缩放 | 必须 | 必须 | 必须 |
| 批处理编码 | 必须 | 必须 | 不适用 |
| 旋转/自同构 | 必须 | 必须 | 必须 |
| 噪声预算 | 必须 | 必须 | 可选 |
| 序列化（none/bitpack/zlib/zstd 读） | 必须 | 必须 | 必须 |
| C ABI | P4 | P4 | P4 |
| 自举 | P6 | P6 | P5 |

### 8.2 质量门禁

- `zig build test` 在 Debug 与 ReleaseSafe 下通过。
- `std.testing.allocator` 无泄漏；错误路径也覆盖。
- 差分测试：固定种子、固定参数、固定操作序列。
- 序列化：`none`/`bitpack` 逐字节；压缩格式语义等价（解压后逐字节）。
- 模糊测试：`load` 任意字节不崩溃、不越界、不无界分配。
- 性能：基准报告入库；超过阈值即失败。

---

## 9. 风险摘要

| 风险 | 影响 | 缓解 |
|---|---|---|
| RNS/密钥切换实现错误 | 高：结果错但可能“看起来能跑” | 以 SEAL KAT + 差分测试为门禁；先做小参数 |
| CKKS 浮点/FFT 精度 | 中：解码误差超限 | 固定参数集与容差；与 SEAL 对照；逐步提高精度 |
| 序列化分叉 | 高：互操作失败 | 字节级 golden tests；头部/种子/bitpack 单独测试 |
| Zig 0.17 API 仍在演进 | 中：编译破坏 | 固定 0.17.1；封装易变 API；CI 锁定版本 |
| 性能不达标 | 中：项目价值下降 | 先正确后优化；NTT/RNS 优先；SIMD 后置 |
| 自举研究失败 | 高：G6 不达成 | CKKS 先行的务实路线；BFV/BGV 设 go/no-go；不阻塞主线 |
| 许可证/归属 | 中：合规风险 | 保留 MIT 声明；增加 NOTICE；不复制未授权代码 |
| 侧信道 | 中：安全误用 | 明确非生产安全声明；避免明显数据依赖分支；后续专项 |

详细风险与触发条件见 [07-risks.md](../../07-risks.md)。

---

## 10. 留给实现者的决定

以下不阻塞设计批准，由实现者在对应阶段决定并记录：

- 具体公共 API 命名与参数顺序（保持 Zig 风格）。
- `Evaluator` 是否持有 allocator，还是每个方法显式传入。
- C ABI 是“干净句柄式”还是“`seal_c` 兼容”；两者可否共存。
- zstd 写出的依赖策略（外部库 vs 不写）。
- SIMD 特化范围与目标 CPU 特性。
- CKKS bootstrapping 的参数预设与精度目标。
- BFV/BGV bootstrapping 的具体论文路线。

---

## 11. 批准

- [x] 同意方案 A（Zig 原生核心 + 字节级序列化 + 后期 C ABI）
- [x] 同意阶段顺序（P1 BFV → P2 BGV → P3 CKKS → P4 序列化/C ABI → P5 CKKS 自举 → P6 BFV/BGV 自举研究）
- [x] 同意非目标与“非生产安全”声明
- [x] 同意进入下一阶段：`superpowers:writing-plans` 生成实施计划
