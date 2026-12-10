# 逐模块移植计划

本文把 SEAL 4.7.3 拆成可独立验收的模块，给出顺序、依赖、测试与“完成”的定义。原则是：**底层先正确，尽早打通垂直切片，再用差分测试锁住语义**。

> 本文件是 P1 之前的原始规划，保留作为路线图。P1 的实际完成情况见 §3.0；文中规划的 Zig 路径均已落地（除明确标为后续阶段的项）。

---

## 1. 总体策略

1. **底层 KAT 先行**：limb、模运算、NTT、RNS 必须先与数学参考/SEAL 对齐，否则上层错误难以定位。
2. **BFV 垂直切片最早打通**：参数 → 上下文 → 密钥 → 加密 → 加法/乘法 → 解密。它能尽早暴露跨模块问题。
3. **差分 oracle 全程在线**：从第一个模块开始就用 C++ SEAL 生成 golden 数据；不要等“全做完再对比”。
4. **序列化尽早介入**：`none` 格式在 P1 就要能保存/加载；`bitpack`/压缩放到 P4，但格式设计不能留坑。
5. **优化后置**：先写清晰、可验证的实现；SIMD/hoisted/批量优化在语义稳定后进行。
6. **不移植 C++ 基础设施**：`Pointer`、`MemoryPool`、`ReaderWriterLocker`、`iterator` 用 Zig 等价物替代（见 §10）。

---

## 2. 依赖顺序（简化）

```text
errors/limits/common
        │
        ▼
uint (limb) ──► mod_arith ──► numth ──► ntt ──► rns ──► poly/views
        │                                              │
        ▼                                              ▼
hash/random ─────────────────────────────────────► modulus/params
                                                       │
                                                       ▼
                                                   context
                                                       │
                        ┌──────────────────────────────┤
                        ▼                              ▼
                 plaintext/ciphertext              keys/keygen
                        │                              │
                        └──────────► encryptor/decryptor
                                              │
                                              ▼
                                       evaluator (BFV)
                                              │
                                   ┌──────────┴──────────┐
                                   ▼                     ▼
                            batch_encoder           evaluator (BGV)
                                                         │
                                                         ▼
                                                  ckks_encoder/evaluator
                                                         │
                                                         ▼
                                              serialization/bitpack/valcheck
                                                         │
                                                         ▼
                                                   c_api/examples/bench
```

---

## 3. 模块清单与验收

### 3.0 P1 实施状态（2026-12-06）

分支 `p1-foundation-bfv`。`zig build test` **106/106**（88 单元 + 18 集成），Debug / ReleaseSafe / ReleaseFast 全部通过，`zig fmt --check` 干净。KAT 来自 C++ SEAL 4.7.3（commit `61cc4c7`）。

| 模块 | P1 状态 | 实际交付 |
| --- | --- | --- |
| M0 仓库骨架与 oracle | **已完成** | `build.zig`、单元/集成测试步骤、C++ oracle、`tests/kat/bfv_p1.json` |
| M1 `common`/`limits`/`errors` | **已完成** | 公共错误集、SEAL 上限常量、字节序工具 |
| M2 limb 算术 | **已完成** | 加减乘、长除法、位长、模幂 |
| M3 小模算术 | **已完成** | Barrett/Montgomery 操作数、`multiplyMod`、模逆 |
| M4 数论 | **已完成** | Miller–Rabin、最小原根、确定性 `getPrimes` |
| M5 NTT | **已完成** | Harvey 正/逆变换、scaled 逆变换、KAT 逐系数一致 |
| M6 RNS 与基转换 | **已完成** | `RnsBase`、快速/精确基转换、`RNSTool` 的 BEHZ 子集 |
| M7 多项式与视图 | **已完成** | 系数运算、`PolyView`/`RnsView` |
| M8 哈希与随机 | **已完成** | BLAKE2xb PRNG、`parms_id` 哈希 |
| M9 模数与参数 | **已完成** | `Modulus`、`EncryptionParameters`、`CoeffModulus`/`PlainModulus`、`none` 序列化 |
| M10 `SealContext` | **已完成** | key/first/last 链、qualifiers、BFV 缩放字段、每层 NTT/RNS 工具 |
| M11 明文与密文 | **已完成**（BFV 范围） | `Plaintext`、`Ciphertext`、`none` 序列化；bitpack/压缩未做 |
| M12 密钥与密钥生成 | **已完成**（BFV 范围） | `SecretKey`/`PublicKey`/`RelinKeys`/`KSwitchKeys`、seed 驱动 `KeyGenerator`；Galois keys 未做 |
| M13 加密与解密 | **已完成**（BFV 范围） | 对称/公钥加密、BFV 解密、`invariantNoiseBudget` |
| M14 Evaluator | **已完成**（P1 BFV 子集；P2 起按 scheme 分派 BFV/BGV，CKKS/none 拒绝） | `add`/`sub`/`negate`/`addMany`、`addPlain`/`subPlain`/`multiplyPlain`、`multiply`/`square`/`relinearize`、`modSwitchToNext`、`transformToNtt`/`transformFromNtt`、`applyGalois`/`rotateRows`/`rotateColumns`；未做 `multiplyMany`、`modSwitchTo`、in-place、透明密文、hoisted Galois |
| M15 BatchEncoder/Galois | **已完成**（P2，2026-12-10） | `BatchEncoder`（`encodeUnsigned`/`encodeSigned`/`decodeUnsigned`/`decodeSigned`，BFV/BGV）、`GaloisTool`（无状态）、`GaloisKeys` 生成/序列化、`applyGalois`、`rotateRows`（NAF 组合）、`rotateColumns` |
| M16 BGV | **已完成**（P2，2026-12-10） | BGV 上下文/加解密/噪声预算、cf 平衡加减法、明文运算、乘法/平方/重线性化、`modSwitchToNext` 与 cf 传播、valcheck BGV 规则 |
| M17–M18 | 未开始 | CKKS、全量序列化 |
| M19 `valcheck` | **已完成**（P1 子集） | 密文 metadata/buffer/data；明文/密钥校验器未移植 |
| M20 C ABI/示例/基准 | 未开始 | — |

**P1 验收要点**

- 固定参数与种子下，KAT 的 `params_bytes`、`parms_id`、明文、密文、密钥、`sum`、`product`、`product_relin` 与 SEAL 逐字节一致；解密系数与 noise budget 一致。
- BFV 明文运算、NTT 形态转换、三模数 context 的模切换另用本地 C++ 探针做过逐字节差分验证（探针与样例不进入仓库）。
- 随机密钥生成只做功能验证：SEAL 的三元采样使用 C++ 分布，字节不可跨编译器复现。
- 畸形序列化输入（截断、错误 magic/版本、超大 header size、错误 `parms_id`、错误 NTT 字节、损坏嵌套头/计数）全部返回错误且无泄漏。

### M0：仓库骨架与 oracle（下一轮第一件事）

**范围**

- `build.zig`、`build.zig.zon`、`src/root.zig`（仅导出空模块）、`tests/`、`bench/` 目录。
- CI：Windows + Ubuntu，`zig build test`、`zig fmt --check`。
- 构建 C++ SEAL oracle（`sealc` 共享库）与一个最小 C++ 程序，导出一组 golden 数据。
- 定义 `errors.zig`、`limits.zig`、`common.zig` 的公共类型。

**验收**

- `zig build` 与 `zig build test` 在 0.17.1 通过。
- C++ oracle 可被 Zig 测试通过 C ABI 调用（`seal_version_major` 等）。
- golden 数据生成脚本/命令记录在 `tests/differential/README.md`。

**风险**：Windows 下 C++ SEAL 构建。备选：VS 2022 generator、`zig c++`、Linux CI。

---

### M1：`common` / `limits` / `errors`

**对应 SEAL**：`util/common.h/.cpp`、`util/defines.h`、`util/globals.h/.cpp`、`util/hestdparms.h`。

**Zig 文件**：`src/common.zig`、`src/limits.zig`、`src/security.zig`、`src/errors.zig`。

**内容**

- 安全整数转换（`add_safe`/`mul_safe` 的 Zig 等价：检查溢出）。
- 位操作、`is_power_of_two`、`divide_and_round`、`ceil` 除法。
- 上限常量：`max_poly_modulus_degree = 131072`、`max_coeff_mod_count = 256`、`max_user_mod_bits = 60`。
- 安全表：128/192/256-bit ternary secret 的最大 coeff modulus 位数。
- 公共错误集。

**验收**

- 边界值单元测试（0、1、最大值、溢出）。
- 安全表与 `hestdparms.h` 逐项一致。

**规模**：S。

---

### M2：limb 算术（`uint`）

**对应 SEAL**：`util/uintcore.h/.cpp`、`util/uintarith.h/.cpp`、`util/uintarithmod.h/.cpp`。

**Zig 文件**：`src/core/uint.zig`。

**内容**

- `u64` limb 数组：赋值、比较、位长、前导零。
- 加/减/乘（`u128` 中间值）、进位/借位。
- 除/模（长除法或 Knuth D；先做正确版本）。
- 模加/模减/模乘/模逆（任意宽度）。
- `u128` 辅助：`mul_wide`、`add_wide`。

**验收**

- 与 `u128`/`std.math.big.int` 参考实现对拍（小宽度穷举 + 随机大宽度）。
- 边界：0、1、`2^64-1`、跨 limb 进位。
- 不依赖未定义行为；ReleaseFast 与 Debug 结果一致。

**规模**：M。

---

### M3：小模算术（Barrett / Montgomery）

**对应 SEAL**：`util/uintarithsmallmod.h/.cpp`。

**Zig 文件**：`src/core/mod_arith.zig`。

**内容**

- `MultiplyUIntModOperand` 的 Zig 版：`operand`、`quotient`、`correction`。
- Barrett 约简、Montgomery 乘、`mod_inverse`、`try_minimal_primitive_root`。
- `dyadic` 乘法（SEAL 的 `DyadicMontgomeryReducer`）如果需要。
- 模数 ≤60 位；支持 `u64` 单 limb。

**验收**

- 对每个小模数（例如 3..1000 的素数）穷举 `a,b` 对比 `(a*b)%q`。
- 与 SEAL 的 `multiply_uint_mod`/`barrett_reduce` 输出一致（固定输入）。
- 性能基线：单次模乘耗时不高于 C++ 的 3×（ReleaseFast，首版）。

**规模**：M。

---

### M4：数论（素数、原根、CRT）

**对应 SEAL**：`util/numth.h/.cpp`、`util/crt.h`。

**Zig 文件**：`src/core/numth.zig`、`src/core/crt.zig`。

**内容**

- Miller-Rabin 素性测试（确定性基组覆盖 64 位）。
- `CoeffModulus::Create(N, bit_sizes)` 的等价：按 SEAL `get_primes` 的确定性递减搜索生成 ≡1 mod 2N 的 NTT 友好素数，并保持 `bit_sizes` 的输入顺序与 `.back()` 取用顺序。
- `PlainModulus::Batching(N, bit_size)`：等价于 `CoeffModulus::Create(N, {bit_size})[0]`。
- 原根/单位根、CRT 组合/分解。
- `try_invert_uint_mod`。

**验收**

- 生成的素数通过独立素性测试，且满足 `p ≡ 1 mod 2N`。
- 与 SEAL `CoeffModulus::Create` 在相同参数下的**元素与顺序都一致**。例如 `Create(2048, {27,27}) == [134111233, 134176769]`。顺序会影响 `parms_id` 与序列化互操作，不能只比较集合。
- 原根验证：`g^((p-1)/2) != 1` 等。

**规模**：M。

---

### M5：NTT

**对应 SEAL**：`util/ntt.h/.cpp`、`util/dwthandler.h`（复数 FFT 另见 M17）。

**Zig 文件**：`src/core/ntt.zig`。

**内容**

- `NttTables`：模数、N、根表、逆根表、惰性约简表。
- 正变换/逆变换的 Harvey 蝶形（延迟归约）。
- `ntt_negacyclic_harvey` / `inverse_ntt_negacyclic_harvey`。
- 逐系数/逐多项式/RNS 批量的接口。
- 可选：`ntt_negacyclic_harvey_lazy`。

**验收**

- NTT → INTT 恒等（随机多项式，N=1024..32768）。
- 与 naive negacyclic 卷积（O(N²)）在 NTT 域乘法的结果一致。
- 与 C++ SEAL 的 NTT 输出逐元素一致（相同模数、相同根）。
- 根表与 SEAL 的 `NTTTables` 一致（如果 SEAL 的根选择是确定的）。

**风险**：Harvey 蝶形的延迟归约边界；根的顺序。**这是最高优先级 KAT。**

**规模**：L。

---

### M6：RNS 与基转换

**对应 SEAL**：`util/rns.h/.cpp`（2,090 行，最高风险）。

**Zig 文件**：`src/core/rns.zig`。

**内容**

- `RNSBase`：模数集合、乘积、punctured product、逆元表。
- `BaseConverter`：`fast_convert`、分块、`ibase_scale`/`obase_scale`。
- `RNSTool`：
  - `fastbconv_sk`、`sm_mrq`、`fast_floor`、`fastbconv_m_tilde`；
  - `divide_and_round_q_last`（普通/NTT）；
  - `decrypt_scale_and_round`；
  - `mod_t_and_divide_q_last_ntt`；
  - 预计算基 `B`、`Bsk`、`m_tilde`、`t`、`gamma`。
- key switching 所需的混合基运算。

**验收**

- 小基（2–3 个素数）下与 big-int 参考逐系数一致。
- 与 C++ SEAL 的 `RNSTool` 输出逐元素一致（固定输入）。
- 覆盖：输入未约简/已约简、不同块大小、N=1024/4096。
- 不出现越界/别名错误（Debug + `std.testing.allocator`）。

**规模**：XL。**这是 P1 的关键路径。**

---

### M7：多项式与视图

**对应 SEAL**：`util/polycore.h/.cpp`、`util/polyarithsmallmod.h/.cpp`、`util/iterator.h`（仅必要视图）。

**Zig 文件**：`src/core/poly.zig`、`src/core/views.zig`。

**内容**

- 多项式赋值/清零/NTT 形态转换。
- 逐系数模加/减/乘/标量乘、NTT 域点乘。
- `PolyView`/`RnsView`：`[]u64` + `poly_modulus_degree` + `coeff_modulus_size` + stride。
- 避免 2.3k 行通用迭代器；只实现库内用到的视图操作。

**验收**

- 与 naive 多项式运算对拍。
- 与 SEAL 的 `polyarithsmallmod` 输出一致。
- 别名安全：输入/输出重叠时行为明确（默认禁止，或文档化）。

**规模**：M。

---

### M8：哈希与随机

**对应 SEAL**：`util/hash.h/.cpp`、`util/blake2*`、`randomgen.h/.cpp`。

**Zig 文件**：`src/core/hash.zig`、`src/core/random.zig`。

**内容**

- `Blake2b-256`：用于 `parms_id`（Zig 标准库可直接用）。
- `Blake2xb`：XOF，按参考实现移植；用于 `Blake2xbPRNG`。
- `SHAKE256`：Zig 标准库可用；用于 `Shake256PRNG`。
- `UniformRandomGenerator` 接口：`generate`、`generate_poly`、`seed`、`type`。
- 三元/高斯/均匀采样（`sample_poly_ternary`、`sample_poly_uniform`、`sample_poly_normal`）。
- 固定种子 KAT。

**验收**

- Blake2b-256 通过 RFC 7693 测试向量。
- Blake2xb 与 C++ SEAL 的 PRNG 输出逐字节一致（相同 seed、相同长度）。
- SHAKE256 通过 NIST 向量。
- 均匀采样无模偏置（使用拒绝采样）。

**规模**：M。

---

### M9：模数与参数

**对应 SEAL**：`modulus.h/.cpp`、`encryptionparams.h/.cpp`。

**Zig 文件**：`src/modulus.zig`、`src/params.zig`。

**内容**

- `Modulus`：值、bit count、Barrett 常量、素性标志。
- `CoeffModulus::Create`、`PlainModulus::Batching`。
- `EncryptionParameters`：scheme、N、coeff moduli、plain modulus、随机源工厂。
- `parms_id`：Blake2b-256 的 `u64` 序列；零值语义。
- 校验：N 上限/2 的幂、模数位数、NTT 条件、plain modulus 与 batching 条件。

**验收**

- `parms_id` 与 C++ SEAL 32 字节完全一致（多组参数：BFV/BGV/CKKS）。
- 非法参数返回明确错误（不是 panic）。
- `EncryptionParameters` 的 `none` 序列化与 SEAL 逐字节一致（含嵌套 Modulus 头）。

**规模**：M。

---

### M10：`SealContext` 与 `ContextData`

**对应 SEAL**：`context.h/.cpp`。

**Zig 文件**：`src/context.zig`。

**内容**

- 参数校验 → `EncryptionParameterQualifiers`（`parameters_set`、`using_fft`、`using_ntt`、`using_batching`、`using_fast_plain_lift`、`using_descending_modulus_chain`、`sec_level`）。
- 模数链：`key_parms_id` → 逐层丢弃最后一个 coeff modulus → `first/last`；`chain_index`。
- 每层 `ContextData`：`parms`、`parms_id`、NTT 表、RNS 工具、Galois 工具、总模数/位数。
- 安全级别检查（128/192/256）。
- 不可变上下文；arena 所有权。

**验收**

- 与 SEAL 的 `context_data_map` 层数、`parms_id`、qualifiers 一致。
- `using_keyswitching` 判定一致。
- 无效参数不崩溃，qualifiers 给出错误类型。

**规模**：L。

---

### M11：明文与密文

**对应 SEAL**：`plaintext.h/.cpp`、`ciphertext.h/.cpp`、`dynarray.h`（仅数据容器）。

**Zig 文件**：`src/plaintext.zig`、`src/ciphertext.zig`、`src/serialization.zig`（最小 none 支持）。

**内容**

- `Plaintext`：`parms_id`、`coeff_count`、`scale`、`[]u64`；NTT 形态判定。
- `Ciphertext`：`parms_id`、`is_ntt_form`、`size`、`poly_modulus_degree`、`coeff_modulus_size`、`scale`、`correction_factor`、`[]u64`。
- `reserve`/`resize`/`release` 语义；容量与 size 分离。
- `save_size`、`save`、`load`（`none`）；元数据校验。
- 种子密文标记（`contains_seed`）。

**验收**

- `none` 序列化与 C++ SEAL 逐字节一致（普通/种子/不同 size）。
- `load` 拒绝截断、超大 size、错误 `parms_id`、错误 `is_ntt_form`。
- `std.testing.allocator` 无泄漏，错误路径也覆盖。

**规模**：M。

---

### M12：密钥与密钥生成

**对应 SEAL**：`secretkey.h`、`publickey.h`、`kswitchkeys.h`、`relinkeys.h`、`galoiskeys.h`、`keygenerator.h/.cpp`、`util/rlwe.*`、`util/galois.*`。

**Zig 文件**：`src/keys.zig`、`src/key_generator.zig`、`src/core/rlwe.zig`、`src/core/galois.zig`。

**内容**

- 秘密密钥：三元分布，`parms_id`。
- 公钥：`(-a*s + e, a)` 语义（具体符号按 SEAL）。
- Relin keys：秘密密钥幂的加密；`KSwitchKeys` 二维结构。
- Galois keys：按 Galois 元素生成；默认 steps/elts 规则。
- 密钥生成使用固定种子可复现。
- 秘密密钥幂的惰性扩展：Zig 版可预计算或单线程惰性；不移植读写锁。

**验收**

- 固定种子下，secret/public/relin/galois 的 `none` 序列化与 C++ SEAL 逐字节一致。
- 公钥加密 → 私钥解密往返。
- Relin/Galois 密钥的 `parms_id`、维度、嵌套头正确。
- 跨库加载：Zig 生成的密钥可被 C++ SEAL 加载，反之亦然。

**规模**：L。

---

### M13：加密与解密

**对应 SEAL**：`encryptor.h/.cpp`、`decryptor.h/.cpp`、`util/rlwe.*`、`util/scalingvariant.*`。

**Zig 文件**：`src/encryptor.zig`、`src/decryptor.zig`、`src/core/scaling.zig`。

**内容**

- 非对称/对称加密；`encrypt_zero`；种子密文（`save_seed`）。
- BFV/BGV/CKKS 的解密路径：
  - BFV：`decrypt_scale_and_round`；
  - BGV：模 t + correction factor；
  - CKKS：scale + round。
- `invariant_noise_budget`。
- 透明密文（`is_transparent`）语义。
- 元数据/密钥校验。

**验收**

- 三种方案加解密往返（N=4096/8192）。
- 种子密文的序列化/加载与 C++ 一致。
- 噪声预算与 C++ 的差异在允许范围内（记录原因）。
- 错误密钥/错误层返回错误。

**规模**：M。

---

### M14：Evaluator（BFV 基础）

**对应 SEAL**：`evaluator.h/.cpp` 的 BFV 路径、`util/rlwe.*`、`util/scalingvariant.*`。

**Zig 文件**：`src/evaluator.zig`、`src/schemes/bfv.zig`。

**内容**

- `add`/`sub`/`negate`/`add_many`。
- `add_plain`/`sub_plain`/`multiply_plain`（普通与 NTT）。
- `multiply`/`square`/`multiply_many`。
- `relinearize`（含 key switching）。
- `mod_switch_to_next`/`mod_switch_to`。
- `transform_to_ntt`/`from_ntt`。
- 参数/层级/形态校验。
- 透明密文处理。

**验收**

- 固定参数+固定种子下，与 C++ SEAL 的密文 `none` 序列化逐字节一致（操作序列相同）。
- 解密后的明文/批处理矩阵一致。
- 噪声预算在容差内。
- 错误路径：层不匹配、缺 relin keys、NTT 形态错误。

**规模**：XL。**P1 的核心。**

---

### M15：BatchEncoder、Galois 与旋转（已完成，P2）

**与 SEAL 的差异**：`GaloisTool` 无状态化（置换表按需生成、不缓存）；编码 API 命名为 `encodeUnsigned`/`encodeSigned`（SEAL 重载 `encode`）；key switch 仅支持首层；hoisted Galois 与 `rotate_vector` 未做（P3/P4）。

### M15：BatchEncoder、Galois 与旋转（原计划）

**对应 SEAL**：`batchencoder.h/.cpp`、`evaluator.cpp` 的 `apply_galois`/`rotate_*`、`util/galois.*`、`keygenerator` 的 Galois keys。

**Zig 文件**：`src/batch_encoder.zig`、`src/core/galois.zig`、`src/evaluator.zig`（扩展）。

**内容**

- 批处理矩阵布局（2 × N/2）。
- 编码/解码（BFV/BGV）。
- Galois 元素、`apply_galois`、hoisted 版本。
- `rotate_rows`/`rotate_columns`/`rotate_vector`。
- `complex_conjugate`（CKKS，后续）。

**验收**

- 与 SEAL 的 `BatchEncoder` 编解码逐元素一致。
- 旋转/自同构后的密文解密结果一致。
- Galois keys 的生成与加载一致。

**规模**：L。

---

### M16：BGV（已完成，P2）

**与 SEAL 的差异**：BGV 业务入口严格校验 NTT 形态（非 NTT 一律拒绝）；`decryptModt` 返回中心化代表；不同 cf 的加法按 4.7.3 修复用 `-k` 平衡；key switch 仅首层。

### M16：BGV（原计划）

**对应 SEAL**：`evaluator.cpp` 的 BGV 路径、`encryptionparams`/`context` 的 BGV 分支、`util/scalingvariant`。

**Zig 文件**：`src/schemes/bgv.zig`、`src/evaluator.zig`（分派）。

**内容**

- NTT 形态要求。
- `correction_factor` 语义：加法/减法/模切换/乘法。
- 4.7.3 的修复：不同 correction factor 的加法用 `-k` 而不是 `t-k`；`is_valid_for` 拒绝不可逆 correction factor。
- BGV 批量编码与旋转。
- 模切换与层级。

**验收**

- BGV examples 4/6 行为一致。
- 不同 correction factor 的加法/减法回归测试（对应 4.7.3 修复）。
- 序列化互操作。

**规模**：L。

---

### M17：CKKS

**对应 SEAL**：`ckks.h/.cpp`、`util/dwthandler.h`、`util/croots.*`、`evaluator.cpp` 的 CKKS 路径。

**Zig 文件**：`src/ckks_encoder.zig`、`src/core/ckks_fft.zig`、`src/schemes/ckks.zig`。

**内容**

- 复数 FFT（`DWTHandler` 等价）：正/逆变换、根表。
- `CKKSEncoder::encode/decode`：标量/向量/复数/实数、`scale`、`slot_count = N/2`。
- CKKS 乘法/平方/重缩放/模切换/旋转/共轭。
- 精度控制：`scale`、`rescale`、操作顺序。
- 序列化（`scale` 为 f64）。

**验收**

- 与 SEAL 的编码/解码在容差内一致（例如相对误差 ≤ `2^-25`，按参数集记录）。
- example 5/6 行为一致。
- 重缩放后层/scale 正确；错误 scale 返回错误。
- 跨库序列化互操作。

**规模**：XL。

---

### M18：序列化全量（bitpack / zlib / zstd / 旧版本）

**对应 SEAL**：`serialization.h/.cpp`、`util/bitpack.*`、`util/streambuf.*`、`util/ztools.*`。

**Zig 文件**：`src/serialization.zig`、`src/core/bitpack.zig`、`src/core/compress.zig`。

**内容**

- 16 字节头、嵌套对象头、`size` 校验。
- `none`、`bitpack` 写出；zlib 写出（可选）。
- zlib/zstd 读取；解压后逐字节等价。
- 3.4–3.7 旧头部升级。
- 种子密文。
- 压缩大小估算 `save_size`。
- 安全限制：最大对象尺寸、解压炸弹防护。

**验收**

- `none`/`bitpack` golden bytes 与 C++ 逐字节一致。
- C++ 写、Zig 读；Zig 写、C++ 读（所有支持的压缩模式）。
- 旧版本样本可读。
- 模糊测试：随机字节不崩溃、不越界、不无界分配。

**规模**：L。

---

### M19：`valcheck`

**对应 SEAL**：`valcheck.h/.cpp`。

**Zig 文件**：`src/valcheck.zig`。

**内容**

- `is_valid_for`、`is_metadata_valid_for`、`is_buffer_valid`、`is_data_valid_for`。
- 密钥/密文/明文的层、形态、尺寸、correction factor 校验。
- 透明密文判定。

**验收**

- 与 SEAL 的接受/拒绝矩阵一致（构造畸形对象）。
- 不可信输入不 panic。

**规模**：M。

---

### M20：C ABI、示例、基准

**范围**

- `src/c_api/seal_c.zig`：不透明句柄、`seal_error`、create/destroy、save/load、evaluator 操作。
- 8 个 examples 的 Zig 版本。
- `bench/`：keygen、encrypt、decrypt、add、mul、relin、rotate、NTT、CKKS encode/decode。
- CI 性能门禁（相对 C++ 基线或绝对阈值）。

**验收**

- C 程序可创建上下文、生成密钥、加解密、序列化。
- examples 1–8 输出/行为与 C++ 对齐。
- 基准报告入库，超过阈值失败。

**规模**：L。

---

## 4. 建议的参数集（测试基线）

具体数值以 C++ SEAL oracle 生成为准；文档只固定“生成方式”，避免手写错误。

| 用途 | 方案 | N | coeff modulus | plain modulus / scale |
|---|---|---:|---|---|
| NTT KAT | — | 1024/4096/8192 | 单个 NTT 素数 | — |
| BFV 基础 | BFV | 4096 | `CoeffModulus::Create(4096, {30,30,30})` | `PlainModulus::Batching(4096, 20)` |
| BFV 多层 | BFV | 8192 | `{30,30,30,30}` | 同上 |
| BGV 基础 | BGV | 4096 | `{30,30,30}` | `65537`（batching 兼容） |
| CKKS 基础 | CKKS | 8192 | `{40,40,40,40,40}` | `scale = 2^40` |
| CKKS 自举 | CKKS | 65536 | 特殊素数链（P5 定义） | `q0` / `scale` 待定 |

> 注意：`PlainModulus::Batching` 生成的素数依赖实现细节；Zig 侧若要求逐字节一致，必须复现 SEAL 的素数选择算法，而不是“任意找一个”。

---

## 5. 差分测试接线点

每个模块的测试分三层：

1. **数学参考**：naive 实现 / `u128` / big-int。
2. **SEAL KAT**：固定输入的 golden 输出（由 C++ oracle 生成）。
3. **跨库互操作**：Zig 写 → C++ 读，C++ 写 → Zig 读。

接线点：

| 模块 | 数学参考 | SEAL KAT | 跨库 |
|---|---|---|---|
| uint/mod_arith | `u128` | `multiply_uint_mod` 等 | 不适用 |
| numth | Miller-Rabin | `CoeffModulus::Create` | 参数序列化 |
| ntt | naive 卷积 | NTT 输出 | 不适用 |
| rns | big-int | `RNSTool` 输出 | 不适用 |
| poly | naive | `polyarithsmallmod` | 不适用 |
| hash/random | RFC/NIST | PRNG 字节流 | 种子密文 |
| modulus/params | 手算 | `parms_id` | 参数序列化 |
| context | 链规则 | qualifiers/链 | 不适用 |
| plaintext/ciphertext | 字段检查 | `none` bytes | 互相加载 |
| keys | 往返 | `none` bytes | 互相加载 |
| encrypt/decrypt | 往返 | 解密值/噪声 | 种子密文 |
| evaluator BFV/BGV | 同态恒等式 | 密文 bytes/解密值 | 互相加载 |
| evaluator CKKS | 容差 | 解码值 | 互相加载 |
| serialization | 格式解析 | bytes | 全矩阵 |

详细方案见 [06-testing-and-benchmarks.md](06-testing-and-benchmarks.md)。

---

## 6. 每个模块的“完成”定义（DoD）

一个模块只有同时满足以下条件才算完成：

- [ ] `zig build test` 在 Debug / ReleaseSafe / ReleaseFast 通过。
- [ ] 单元测试覆盖正常、边界、错误路径。
- [ ] 与数学参考/SEAL KAT 对齐；差异有记录。
- [ ] 不 panic 处理不可信输入；错误可复现。
- [ ] `std.testing.allocator` 无泄漏；错误路径也清理。
- [ ] 公开 API 有文档注释；线程/allocator 归属写清楚。
- [ ] 如属热路径，记录基准数据。
- [ ] 文档更新：模块映射、已知差异、后续 TODO。

---

## 7. 规模与关键路径

| 模块 | 规模 | 关键路径 | 备注 |
|---|---|---|---|
| M0 骨架/oracle | M | 是 | 先打通 C++ oracle |
| M1 common | S | 否 | |
| M2 uint | M | 是 | |
| M3 mod_arith | M | 是 | |
| M4 numth | M | 是 | |
| M5 ntt | L | **是** | 最高风险之一 |
| M6 rns | XL | **是** | 最高风险 |
| M7 poly/views | M | 是 | |
| M8 hash/random | M | 是 | |
| M9 modulus/params | M | 是 | |
| M10 context | L | 是 | |
| M11 plaintext/ciphertext | M | 是 | |
| M12 keys/keygen | L | 是 | |
| M13 encrypt/decrypt | M | 是 | |
| M14 evaluator BFV | XL | **是** | P1 核心 |
| M15 batch/galois | L | 否 | P2 |
| M16 BGV | L | 否 | P2 |
| M17 CKKS | XL | 否 | P3 |
| M18 serialization | L | 否 | P4 |
| M19 valcheck | M | 否 | P4 |
| M20 C ABI/examples | L | 否 | P4 |

**建议节奏**：M0–M14 是 P1 的关键路径；M5/M6/M14 应分配最充分的验证时间。M15–M20 可以并行拆分。

---

## 8. 不移植清单

| SEAL 组件 | 原因 | Zig 替代 |
|---|---|---|
| `util/pointer.h`（1,251 行） | 自定义池化 `Pointer<T>` | `Allocator` + 切片 |
| `util/mempool.*`（783 行） | 内存池 | `Allocator` / arena |
| `util/locks.h`（303 行） | 读写锁 | 不可变上下文；外部同步 |
| `util/iterator.h`（2,299 行） | 通用视图框架 | 轻量 `PolyView`/`RnsView` |
| `memorymanager.*`（835 行） | 全局/线程局部池 | `Allocator` |
| `randomtostd.h` | C++ 标准分布适配 | 不需要 |
| .NET/C API 的 P/Invoke 细节 | 非目标 | 干净 C ABI |

这些组件的语义（所有权、生命周期、线程安全）必须由 Zig 设计重新表达，不能简单删除后留下悬空引用。
