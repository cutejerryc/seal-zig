# 术语表

按主题分组。中文解释，英文术语保留原文，便于对照 SEAL 源码与论文。

## 同态加密方案

- **HE（Homomorphic Encryption）**：同态加密。允许在密文上直接计算，结果解密后等于对明文做同样计算。
- **Leveled HE**：分级同态加密。参数决定一条模数链，只能支持有限深度的乘法；层用完后需要自举或重新加密。
- **FHE（Fully Homomorphic Encryption）**：全同态加密。理论上支持任意深度计算；工程上通常靠 bootstrapping 刷新密文。
- **RLWE（Ring Learning With Errors）**：环上带误差学习问题。BFV/BGV/CKKS 的安全性基础。
- **BFV**：Brakerski/Fan-Vercauteren 方案。整数模 `t` 的精确运算，支持 batching。
- **BGV**：Brakerski-Gentry-Vaikuntanathan 方案。整数模 `t` 的精确运算，使用纠偏因子（correction factor），通常在 NTT 形态下运算。
- **CKKS**：Cheon-Kim-Kim-Song 方案。近似实数/复数运算，使用 `scale` 与重缩放（rescale），适合机器学习/统计。
- **Plaintext modulus (`t`)**：BFV/BGV 的明文模数。
- **Coefficient modulus (`q`)**：密文的系数模数，通常由多个 NTT 素数组成。
- **Modulus chain / level**：模数链。每层丢弃一个素数，层数越低声噪预算越小。
- **Noise budget**：噪声预算。还能承受多少次乘法/运算的估计。
- **Transparent ciphertext**：透明密文。加密结果与明文/零的某种形式相同，不依赖密钥；SEAL 有专门判定。

## 数学与实现

- **NTT（Number Theoretic Transform）**：数论变换。有限域上的 FFT，用于多项式乘法加速。
- **Negacyclic NTT**：负循环 NTT。对应环 `Z_q[X]/(X^N+1)`。
- **Harvey butterfly**：一种延迟归约的 NTT 蝶形实现，减少模约简次数。
- **RNS（Residue Number System）**：剩余类数系。把大模数 `Q` 拆成多个小素数，逐分量运算。
- **CRT（Chinese Remainder Theorem）**：中国剩余定理。RNS 合成/分解的基础。
- **Base conversion**：RNS 基转换。把一个 RNS 基下的表示转到另一个基，密钥切换/模切换的核心。
- **Barrett reduction**：巴雷特约简。预计算常数做快速模约简。
- **Montgomery multiplication**：蒙哥马利乘法。另一种快速模乘表示。
- **Limb**：大整数的机器字（这里通常是 `u64`）。
- **Galois automorphism**：伽罗瓦自同构。`X -> X^k`，用于旋转/槽置换。
- **Galois keys**：自同构/旋转密钥。
- **Relin keys（relinearization keys）**：重线性化密钥。乘法后把密文 size 从 3 降回 2。
- **KSwitchKeys**：密钥切换密钥的通用二维容器；RelinKeys/GaloisKeys 是它的特化。
- **Key switching**：密钥切换。把用旧密钥/旧基加密的密文转换为新密钥/新基。
- **Modulus switching**：模切换。丢弃一个模数并缩放，降低噪声/层数。
- **Rescale（CKKS）**：重缩放。把 `scale` 除以被丢弃的模数，控制精度与层数。
- **Correction factor（BGV）**：BGV 中用于保持明文比例的因子；模切换/加法时需要维护。
- **Scale（CKKS）**：CKKS 中编码/运算的缩放因子（`f64`），影响精度与模数使用。
- **Batching / SIMD**：把多个明文槽打包进一个多项式，一次运算处理多个值。
- **Slot**：CKKS 的复数槽；`slot_count = N/2`。
- **FFT（CKKS）**：复数快速傅里叶变换，用于编码/解码与 CoeffToSlot/SlotToCoeff。
- **Paterson-Stockmeyer**：一种降低多项式求值乘法深度的方法。
- **Chebyshev approximation**：切比雪夫多项式近似，用于 CKKS 的 `EvalMod`/激活函数等。

## 自举

- **Bootstrapping（自举）**：刷新密文噪声/模数，使其恢复计算能力。
- **ModRaise**：CKKS 自举第一步，把模数从 `q0` 提升到 `Q`，暴露 `q0*I` 溢出。
- **ModDrop**：把模数/scale 降回目标层。
- **EvalMod**：同态计算模约简。CKKS 中用 `(q0/2π) sin(2πx/q0)` 近似。
- **CoeffToSlot / SlotToCoeff**：系数表示与槽表示之间的同态线性变换（FFT）。
- **Double-angle iteration**：倍角迭代。用 `sin(2x)=2sin(x)cos(x)` 扩展正弦近似范围。
- **Thin bootstrapping**：BGV/BFV 的一类自举路线，同态计算解密电路；HElib 的工程基础。
- **Bootstrapping keys**：BFV/BGV 自举所需的加密密钥/密钥数字。
- **Digit decomposition**：数字分解。把密文/密钥拆成小数字，控制噪声。
- **Sparse key**：稀疏密钥。CKKS 自举中曾用于降低复杂度；新版方案（如 AP）支持非稀疏密钥。
- **AP bootstrapping**：Bossuat et al. 2021 的高效 CKKS 自举方案（非稀疏密钥）。
- **Failure probability**：自举失败概率。与噪声/精度/参数有关，需要评估。

## 序列化

- **`parms_id`**：参数集的 32 字节哈希（Blake2b-256，4 个 `u64`），用于绑定密文/密钥与参数。零值表示“明文未 NTT”。
- **SEALHeader**：16 字节对象头（magic、header_size、版本、压缩模式、总大小）。
- **Nested header**：嵌套对象头。`DynArray`/`Modulus`/`PublicKey` 等各自带 16 字节头。
- **compr_mode**：压缩模式。`none=0`、`zlib=1`、`zstd=2`、`bitpack=3`。
- **bitpack**：SEAL 4.6+ 的确定性位打包压缩；1024 字节块，按系数位宽打包。
- **Seeded ciphertext**：种子密文。只保存一半数据和 PRNG 信息，加载时重新生成随机部分。
- **`UniformRandomGeneratorInfo`**：PRNG 类型 + 64 字节种子。

## Zig / 工程

- **Allocator**：Zig 的显式内存分配接口；所有分配失败用错误联合传播。
- **Arena**：一次性释放的分配器；适合 context 的派生表。
- **Error union**：`E!T`，Zig 的错误处理方式。
- **`comptime`**：编译期求值；用于泛型/常量。
- **`@Vector`**：SIMD 向量类型。
- **LSP / ZLS**：语言服务器协议 / Zig 语言服务器。
- **KAT**：Known-Answer Test，已知答案测试。
- **Differential testing**：差分测试。用另一个实现（C++ SEAL）作为 oracle 比较输出。
- **Oracle**：正确性参照实现。
- **Golden bytes**：固定输入的期望序列化字节。
- **Fuzzing**：模糊测试。随机/变异输入找崩溃/越界。
