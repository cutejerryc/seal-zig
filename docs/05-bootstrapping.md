# 自举（Bootstrapping）设计

本文假设“自举”指**同态加密的 bootstrapping**，而不是构建系统自举/项目脚手架。用户已明确要 **CKKS 与 BFV/BGV 两条路线都要**；本文给出顺序、数学流程、工程依赖与门禁。

> 重要：Microsoft SEAL 4.7.3 **不包含任何 bootstrapping 实现**。本项目的自举是新增能力，不是“移植 SEAL 的某个模块”。它与核心库的成熟度强绑定：**P1–P4 未完成前不启动 P5/P6**。

---

## 1. 为什么 SEAL 没有自举

SEAL 是 leveled HE 库：参数决定一条模数链，密文每做一次乘法/重缩放就消耗一层；层用完后不能再乘。Bootstrapping 的目标是：

- 把低层密文的噪声“刷新”，使其重新获得乘法深度；
- 或在 CKKS 中把模数从较小的 `q0` 提升回较大的 `Q`，再执行 `EvalMod` 去掉溢出部分。

SEAL 的 `Evaluator` 提供了乘法、旋转、模切换、重缩放等原语，但没有：

- `ModRaise`/`ModDrop` 的公开 API；
- CKKS 的 `EvalMod`（正弦/模约简）与 `CoeffToSlot`/`SlotToCoeff` 的批量线性变换；
- BFV/BGV 的同态解密电路与 bootstrapping keys；
- 自举参数预设与精度控制。

因此这部分需要在本项目内从论文/公开实现出发重新设计。

---

## 2. 共同前提

无论 CKKS 还是 BFV/BGV，自举都依赖以下能力：

1. **更长的模数链/特殊素数**：`SealContext` 要能表达 bootstrapping 参数集，且不破坏普通参数的语义。
2. **Galois 密钥与旋转**：CoeffToSlot/SlotToCoeff、同态解密电路都需要大量旋转。
3. **多项式求值**：Chebyshev/Paterson-Stockmeyer 或幂次累加；需要控制深度与精度。
4. **密钥切换**：尤其是 BFV/BGV 的同态解密，需要扩展的 key switching。
5. **精度/噪声模型**：能预测并测量 bootstrap 后的误差。
6. **参数安全评估**：SEAL 的 `hestdparms.h` 只覆盖到 N=32768；更大的 N 需要外部安全估计。

### 2.1 安全参数的现实约束

SEAL 的 `CoeffModulus::MaxBitCount(N, tc128)` 在 `N > 32768` 时返回 0（表中无条目），因此：

- `N = 65536/131072` 在 `sec_level = tc128` 下会被判为 `invalid_parameters_insecure`；
- 只能使用 `sec_level = none`，或引入 HomomorphicEncryption.org 之外的安全估计。

CKKS 自举常用 `N = 2^16`、`Q` 约 1000–2000 位。**这意味着自举参数很可能超出 SEAL 自带安全表的覆盖范围**。本项目必须：

- 在 `security.zig` 中显式记录“超出 SEAL 表”的参数；
- 默认使用 Bossuat et al. (2020/1203) 等公开的 128-bit 安全参数集，而不是随手拼模数；
- 在文档和 API 中标注“非 SEAL 安全表覆盖”，避免误用。

---

## 3. CKKS bootstrapping

### 3.1 数学流程

设低层密文 `ct` 在模数 `q0` 下解密为多项式 `m(X)`（系数较小）。Bootstrapping 的目标是得到一个在模数 `q0` 下、噪声更小的新密文，且解密结果仍为 `m`。

标准流程（Cheon et al. 2018；Bossuat et al. 2021）：

```text
ct (mod q0, m + noise)
  │
  ├─ 1. ModRaise: 把模数从 q0 提升到 Q
  │     解密得到 m + q0 * I(X)（I 为整数多项式）
  │
  ├─ 2. CoeffToSlot: 同态计算编码 FFT
  │     得到 m + q0 * I 的槽表示
  │
  ├─ 3. EvalMod: 近似计算 f(x) = (q0 / 2π) * sin(2π x / q0)
  │     由于 sin 的周期性，f(m + q0*I) = m（在 |m| < q0/2 时）
  │     需要多项式近似 + 范围缩减/倍角迭代
  │
  ├─ 4. SlotToCoeff: 逆 FFT，回到系数表示
  │
  └─ 5. ModDrop: 把模数/scale 降回 q0，得到刷新后的密文
```

关键点：

- **ModRaise** 不改变底层整数多项式，只改变模数；它把“模 q0 的溢出”显式暴露为 `q0*I`。
- **EvalMod** 是精度瓶颈：正弦近似、范围缩减、倍角次数、`scale` 选择共同决定误差。
- **CoeffToSlot/SlotToCoeff** 是大型线性变换，通常用 BSGS + 旋转实现；稀疏槽编码可降低复杂度，但会牺牲灵活性。
- **ModDrop** 把结果压回目标层；如果目标不是 `q0`，需要调整。

### 3.2 EvalMod 的实现选项

| 方案 | 思路 | 优点 | 缺点 |
|---|---|---|---|
| 直接 Chebyshev 近似 | 在 `[-K/2, K/2]` 上逼近 `sin` | 实现直接 | 次数高、深度大 |
| 倍角迭代 | 先在小范围近似，再用 `sin(2x)=2 sin(x) cos(x)` 扩展 | 深度可控 | 需要 `cos`/平方根或额外近似 |
| Paterson-Stockmeyer | 降低乘法深度 | 适合高次数多项式 | 实现复杂、参数多 |
| 最优 minimax + inverse sine | Lee et al. 2020/552 | 高精度 | 需要离线优化/系数生成 |

首版建议：**Chebyshev/Paterson-Stockmeyer + 固定倍角次数**，先把正确性跑通；精度优化后置。

### 3.3 参数预设（草案）

| 参数 | 原型（保守） | 目标 |
|---|---|---|
| N | 32768（在 SEAL 安全表内） | 65536 |
| q0 | ~2^50–2^55 | ~2^55–2^60 |
| Q | ~600–1000 位 | ~1000–1500 位 |
| scale | 2^40–2^50 | 2^50 |
| 层数 | 10–15 | 15–20 |
| 目标精度 | 2^-20 | 2^-25 ~ 2^-30 |
| 安全级别 | tc128（N=32768） | 外部 128-bit 估计（N=65536） |

原型阶段优先用 N=32768，避免一上来就落入 SEAL 安全表之外的参数；这也便于用 SEAL 的 `SealContext` 做对照。N=65536 作为第二阶段目标。

### 3.4 实现阶段

| 阶段 | 内容 | 出口 |
|---|---|---|
| B1 | Bootstrapping 参数构造：特殊素数、扩展链、`SealContext` 支持 | 能创建 bootstrap 参数上下文；普通参数不受影响 |
| B2 | `ModRaise`/`ModDrop` | 与手工计算的 `m + q0*I` 一致；层/scale 正确 |
| B3 | `CoeffToSlot`/`SlotToCoeff`（先稠密，后稀疏/BSGS） | 与普通 `CKKSEncoder` 的 FFT 在容差内一致 |
| B4 | `EvalMod`（正弦近似 + 倍角） | 对已知 `m + q0*I` 输入，输出 `m` 的误差达标 |
| B5 | 全流程 | 对真实密文 bootstrap 后，解码误差达标；多次 bootstrap 稳定 |
| B6 | 性能与参数优化 | 记录时间/层数/密钥大小；达到预设阈值 |
| B7 | API/序列化/C ABI | 公开 `CkksBootstrapper`；密钥可保存/加载 |

### 3.5 API 草案

```zig
pub const CkksBootstrapParams = struct {
    q0_bits: u8,
    total_bits: u16,
    scale_bits: u8,
    level_budget: u8,
    // 其他：特殊素数、倍角次数、近似多项式次数
};

pub const CkksBootstrapper = struct {
    pub fn init(
        allocator: std.mem.Allocator,
        context: *const SealContext,
        params: CkksBootstrapParams,
    ) !CkksBootstrapper;

    pub fn deinit(self: *CkksBootstrapper) void;

    /// 输入必须是 level 0（或约定层）的 CKKS 密文。
    pub fn bootstrap(self: *const CkksBootstrapper, ct: *const Ciphertext) !Ciphertext;
};
```

密钥：

- 需要 relin keys（乘法后重线性化）；
- 需要 Galois keys（旋转/自同构，用于 FFT 线性变换）；
- 不需要新的“bootstrap key”类型（CKKS 标准流程）。

### 3.6 测试与验收

- **正确性**：对随机槽值，bootstrap 前后解码值的最大/相对误差 ≤ 预设阈值。
- **层/scale**：输出层与 `scale` 符合预设；重复 bootstrap 不漂移。
- **稳定性**：100 次随机测试无失败；记录最坏误差。
- **对照**：与 OpenFHE/HEAAN 的公开参数/结果做 sanity check（不要求逐字节）。
- **性能**：记录 N=32768/65536 的单次时间、峰值内存、密钥大小；首版只要求“可运行”，优化目标另立。
- **安全**：参数来源、估计方法、是否超出 SEAL 表，写入报告。

### 3.7 风险

| 风险 | 影响 | 缓解 |
|---|---|---|
| EvalMod 精度不足 | 高：解密结果错 | 先用小 N/低精度验证；逐步增加倍角/多项式次数 |
| CoeffToSlot 旋转开销大 | 中：慢 | 稀疏编码、BSGS、hoisted rotation |
| N=65536 超出 SEAL 安全表 | 高：安全声明无效 | 使用外部 128-bit 估计；明确标注；原型用 N=32768 |
| 参数空间爆炸 | 中：调参困难 | 固定 2–3 个预设；先复现公开参数 |
| 与 SEAL 的 CKKS 语义差异 | 中：互操作/精度 | 用 SEAL 做编码/解码对照；记录 scale 约定 |

---

## 4. BFV/BGV bootstrapping

### 4.1 基本思路

BFV/BGV 是精确整数方案。自举的核心是**同态地计算解密电路**，把密文噪声刷新：

1. 用加密的密钥/密钥数字，同态计算 `[<ct, sk>]_q`（解密的内积）。
2. 对结果做舍入/模切换，去掉噪声。
3. 重新加密/密钥切换，得到刷新后的密文。

BGV 的“thin bootstrapping”（Halevi-Shoup/HElib 路线）是最成熟的工程路线；BFV 需要处理 scale/correction factor，通常更棘手。

### 4.2 BGV thin bootstrapping 的依赖

- **Bootstrapping keys**：加密的 secret key（或其数字分解），用于同态解密。
- **Digit decomposition**：把密文/密钥分解为数字，控制噪声。
- **Key switching**：在扩展基上做密钥切换；需要 `RNSTool` 的完整能力。
- **Modulus switching**：刷新后把模数降回目标层。
- **更大的环维度**：解密电路的深度可能需要比普通密文更大的 N。
- **参数预设**：`q`、`t`、数字基、层数、bootstrapping 频率。

### 4.3 BFV 的额外问题

- BFV 的明文带有 scale，乘法/解密路径与 BGV 不同；
- correction factor 在模切换/自举中如何保持，需要专门推导；
- 公开的 BFV bootstrapping 实现少于 BGV；
- 可能需要把 BFV 密文转换为 BGV 形式再自举，或实现 BFV 专用的同态解密。

### 4.4 研究阶段与门禁

| 阶段 | 内容 | 门禁 |
|---|---|---|
| R1 | 文献与实现调研（HElib、Geelen-Vercauteren 2022/1363、HElib 的 thin bootstrapping） | 选定路线；列出所需原语 |
| R2 | 小参数原型：同态解密一个密文 | 解密结果正确；噪声可测 |
| R3 | 完整 BGV bootstrap | 刷新后密文可继续乘法；误差/噪声达标 |
| R4 | BFV 路线原型 | 明确可行/不可行；记录阻塞点 |
| R5 | 性能与参数优化 | 与 HElib 同量级或给出差距原因 |

**Go/No-Go**：

- R2 失败 → 停止 BFV/BGV 自举，保留 CKKS 自举；论文/实现差距写入风险报告。
- R3 成功但性能极差 → 保留“研究原型”状态，不进入生产 API。
- R4 失败 → 明确 BFV 自举不在范围内，BGV 自举作为可选。

### 4.5 API 草案

```zig
pub const BgvBootstrapParams = struct {
    // 数字分解基、层数、目标模数、bootstrapping 频率
};

pub const BgvBootstrapper = struct {
    pub fn init(allocator, context, params) !BgvBootstrapper;
    pub fn deinit(self: *BgvBootstrapper) void;
    pub fn bootstrap(self: *const BgvBootstrapper, ct: *const Ciphertext) !Ciphertext;
};
```

BFV 版本在 R4 之后再决定是否提供同名 API；不要提前承诺。

### 4.6 序列化与 C ABI

- CKKS 自举不需要新密钥类型；现有 relin/Galois keys 可复用。
- BGV/BFV 自举需要 **bootstrapping keys**，SEAL 没有对应格式。Zig 侧需要定义新的序列化对象与版本号；**不与 SEAL 兼容**，必须在文档中明确。
- C ABI：在核心 API 稳定后增加 `seal_ckks_bootstrapper_*`、`seal_bgv_bootstrapper_*`；不要污染现有 `seal_c` 兼容层。

---

## 5. 与主线的集成顺序

```text
P1 BFV 垂直切片
  └─► P2 BGV
        └─► P3 CKKS
              └─► P4 序列化/C ABI/基准
                    └─► P5 CKKS bootstrapping
                          └─► P6 BFV/BGV bootstrapping（研究）
```

理由：

- CKKS 自举依赖稳定的 CKKS 编码器、旋转、rescale、序列化；
- BFV/BGV 自举依赖完整的 RNS/key switching/同态解密，核心库必须先稳定；
- 自举的参数/密钥会扩大序列化与 C ABI 面，必须在 P4 之后单独设计。

---

## 6. 验收清单

### CKKS

- [ ] 参数预设可复现，来源/安全估计写入文档。
- [ ] `ModRaise`/`ModDrop` 正确。
- [ ] `CoeffToSlot`/`SlotToCoeff` 与编码器一致（容差内）。
- [ ] `EvalMod` 对已知输入误差达标。
- [ ] 全流程对随机密文 bootstrap 成功。
- [ ] 重复 bootstrap 稳定。
- [ ] 性能/内存/密钥大小有报告。
- [ ] 明确标注“超出 SEAL 安全表”的参数。

### BFV/BGV

- [ ] 路线调研报告与选定方案。
- [ ] 同态解密原型正确。
- [ ] BGV 完整自举原型可继续乘法。
- [ ] BFV 可行性结论（可行/不可行/需要转 BGV）。
- [ ] 性能/噪声报告。
- [ ] 新密钥类型的序列化与 C ABI 设计（如进入产品化）。

---

## 7. 参考文献

1. J. H. Cheon, K. Han, A. Kim, M. Kim, Y. Song. **Bootstrapping for Approximate Homomorphic Encryption.** EUROCRYPT 2018. ePrint [2018/153](https://eprint.iacr.org/2018/153).
2. J.-P. Bossuat, C. Mouchet, J. Troncoso-Pastoriza, J.-P. Hubaux. **Efficient Bootstrapping for Approximate Homomorphic Encryption with Non-Sparse Keys.** EUROCRYPT 2021. ePrint [2020/1203](https://eprint.iacr.org/2020/1203).
3. K. Han, D. Ki. **Better Bootstrapping for Approximate Homomorphic Encryption.** CT-RSA 2020. ePrint [2019/688](https://eprint.iacr.org/2019/688).
4. J.-W. Lee et al. **High-Precision Bootstrapping of RNS-CKKS Homomorphic Encryption Using Optimal Minimax Polynomial Approximation and Inverse Sine Function.** EUROCRYPT 2021. ePrint [2020/552](https://eprint.iacr.org/2020/552).
5. R. Geelen, F. Vercauteren. **Bootstrapping for BGV and BFV Revisited.** 2022. ePrint [2022/1363](https://eprint.iacr.org/2022/1363).
6. S. Halevi, V. Shoup. **Algorithms in HElib.** CRYPTO 2014. （thin bootstrapping 的工程基础）
7. C. Gentry. **Fully Homomorphic Encryption Using Ideal Lattices.** STOC 2009.
8. Z. Brakerski, C. Gentry, V. Vaikuntanathan. **Fully Homomorphic Encryption without Bootstrapping.** ITCS 2012.
9. HomomorphicEncryption.org. **Homomorphic Encryption Security Standard.** 2018.
