# SEAL 4.7.3 参考架构映射

本文把 Microsoft SEAL 4.7.3 的源码结构映射为 `seal-zig` 的实现边界。它不是 API 手册，而是“哪些文件负责什么、哪些地方最容易出错、Zig 侧对应什么”。

基线：

```text
repo:   https://github.com/microsoft/SEAL
tag:    v4.7.3
commit: 61cc4c779e4fac2ef13f8d3daab716298d345e2e
root:   native/src/seal
```

规模统计（含 `.h`）：

| 目录 | 文件数 | 行数 | 说明 |
|---|---:|---:|---|
| `native/src/seal/` | 41 | 19,947 | 公共 API + 核心实现 |
| `native/src/seal/c/` | 52 | 6,450 | C API（P/Invoke 风格） |
| `native/src/seal/util/` | 54 | 21,229 | 算术、NTT、RNS、序列化、内存 |
| 合计 | 147 | 57,626 | 不含 tests/examples |

测试：`native/tests/seal/` 下 40 个 `.cpp`；示例：`native/examples/` 下 8 个。

---

## 1. 公共 API 层

| SEAL 类型/文件 | 职责 | Zig 侧建议 | 移植难度 |
|---|---|---|---|
| `EncryptionParameters` (`encryptionparams.h/.cpp`) | 方案、poly degree、coeff/plain modulus、`parms_id` | `params.zig` | 中 |
| `Modulus` / `CoeffModulus` / `PlainModulus` (`modulus.h/.cpp`) | 模数、NTT 友好素数生成、Barrett 常量 | `modulus.zig` | 中 |
| `SEALContext` / `ContextData` / `EncryptionParameterQualifiers` (`context.h/.cpp`) | 参数校验、模数链、NTT/RNS/Galois 预计算、qualifiers | `context.zig` | 高 |
| `Plaintext` (`plaintext.h/.cpp`) | 明文多项式、`parms_id`、`scale`、序列化 | `plaintext.zig` | 低 |
| `Ciphertext` (`ciphertext.h/.cpp`) | 密文多项式、size、`is_ntt_form`、`scale`、`correction_factor` | `ciphertext.zig` | 中 |
| `SecretKey` / `PublicKey` | 密钥数据（分别复用 Plaintext/Ciphertext 语义） | `keys.zig` | 低 |
| `KSwitchKeys` / `RelinKeys` / `GaloisKeys` | 密钥切换密钥、重线性化密钥、Galois 密钥 | `keys.zig` | 中 |
| `KeyGenerator` (`keygenerator.h/.cpp`) | 秘密密钥、公钥、relin/Galois 密钥、秘密密钥幂 | `key_generator.zig` | 高 |
| `Encryptor` (`encryptor.h/.cpp`) | 对称/非对称加密、零加密、种子密文 | `encryptor.zig` | 中 |
| `Decryptor` (`decryptor.h/.cpp`) | 解密、噪声预算、点积 | `decryptor.zig` | 中 |
| `Evaluator` (`evaluator.h/.cpp`) | 所有同态运算 | `evaluator.zig` | 很高 |
| `BatchEncoder` (`batchencoder.h/.cpp`) | BFV/BGV SIMD 批处理 | `batch_encoder.zig` | 中 |
| `CKKSEncoder` (`ckks.h`, `ckks.cpp`) | CKKS 编码/解码、复数 FFT | `ckks_encoder.zig` | 高 |
| `Serialization` / `SEALHeader` (`serialization.h/.cpp`) | 头部、压缩、版本、嵌套对象 | `serialization.zig` | 高 |
| `Serializable<T>` (`serializable.h`) | 流式读写模板 | `serializable.zig` | 低 |
| `valcheck` (`valcheck.h/.cpp`) | 对象元数据/上下文校验 | `valcheck.zig` | 中 |
| `MemoryManager` / `MemoryPoolHandle` (`memorymanager.h/.cpp`) | 全局/线程局部内存池 | 不移植；用 allocator | — |
| `UniformRandomGenerator*` (`randomgen.h/.cpp`) | Blake2xb / SHAKE256 PRNG | `random.zig` | 中 |
| `RandomToStandardAdapter` (`randomtostd.h`) | 适配 C++ 标准分布 | 不需要 | — |
| `SEALVersion` (`version.h`) | 版本信息 | `version.zig` | 低 |

### 1.1 Evaluator 的公开操作

从 `evaluator.h` 提取的方法名（去重）：

```text
add add_inplace add_many add_plain add_plain_inplace
apply_galois apply_galois_hoisted apply_galois_inplace
bfv_multiply bfv_square bgv_multiply bgv_square ckks_multiply ckks_square
complex_conjugate complex_conjugate_inplace
exponentiate exponentiate_inplace
mod_reduce_to mod_reduce_to_inplace mod_reduce_to_next mod_reduce_to_next_inplace
mod_switch_drop_to_next mod_switch_scale_to_next
mod_switch_to mod_switch_to_inplace mod_switch_to_next mod_switch_to_next_inplace
multiply multiply_inplace multiply_many
multiply_plain multiply_plain_inplace multiply_plain_normal multiply_plain_ntt
negate negate_inplace
relinearize relinearize_inplace
rescale_to rescale_to_inplace rescale_to_next rescale_to_next_inplace
rotate_columns rotate_columns_inplace rotate_rows rotate_rows_inplace
rotate_vector rotate_vector_inplace
square square_inplace sub sub_inplace sub_plain sub_plain_inplace
switch_key transform_from_ntt transform_from_ntt_inplace
transform_to_ntt transform_to_ntt_inplace
```

Zig 侧不需要保留所有 `*_internal`/hoisted 变体作为公开 API，但内部实现必须覆盖：

- BFV/BGV/CKKS 三种乘法的不同缩放语义；
- 重线性化（relin keys 的第 0 个 key）；
- 模切换（逐层）与 CKKS rescale；
- Galois 自同构与旋转（含 hoisted 优化）；
- NTT 形态转换；
- 明文乘/加/减；
- 多密文乘/加；
- 幂运算（平方-乘）。

---

## 2. 核心算术层（util）

| 模块 | 文件 | 行数（约） | 职责 | Zig 侧 | 难度 |
|---|---|---:|---|---|---|
| limb 核心 | `uintcore.h/.cpp` | 614 | `u64` limb 数组的赋值、比较、位操作 | `uint.zig` | 低 |
| 大整数算术 | `uintarith.h/.cpp` | 1,659 | 加/减/乘/除、进位、比较 | `uint.zig` | 中 |
| 一般模运算 | `uintarithmod.h/.cpp` | 499 | 任意宽度模加减乘、模逆 | `uint.zig` / `numth.zig` | 中 |
| 小模运算 | `uintarithsmallmod.h/.cpp` | 830 | 单/双 limb 模乘、Barrett、Montgomery | `mod_arith.zig` | 高 |
| 数论 | `numth.h/.cpp` | 580 | 素数生成、原根、CRT、Euler phi | `numth.zig` | 中 |
| NTT | `ntt.h/.cpp` | 1,561 | NTT 表、正/逆变换、Harvey 蝶形 | `ntt.zig` | 很高 |
| RNS | `rns.h/.cpp` | 2,647 | 基、基转换、`RNSTool`、key switching 辅助 | `rns.zig` | 很高 |
| 多项式核心 | `polycore.h/.cpp` | 322 | 多项式赋值、NTT 形态转换 | `poly.zig` | 低 |
| 小模多项式 | `polyarithsmallmod.h/.cpp` | 1,624 | 逐系数模加减乘、NTT 域乘 | `poly.zig` | 中 |
| RLWE | `rlwe.h/.cpp` | 542 | 采样、加密、解密、密钥切换 | `rlwe.zig` | 高 |
| Galois | `galois.h/.cpp` | 421 | 自同构元素、映射、密钥生成 | `galois.zig` | 高 |
| 缩放变体 | `scalingvariant.h/.cpp` | 191 | BFV/BGV/CKKS 的 scale/round | `scaling.zig` | 中 |
| CRT/复数根 | `crt.h` / `croots.h/.cpp` | ~110 | CRT 分解、复数单位根 | `crt.zig` / `ckks_fft.zig` | 中 |
| DWT/FFT | `dwthandler.h` | 363 | CKKS 编码用的复数 FFT 模板 | `ckks_fft.zig` | 高 |
| 迭代器 | `iterator.h/.cpp` | 2,322 | RNS/Poly 视图与迭代 | `views.zig`（轻量） | 中 |
| 指针/内存池 | `pointer.h`, `mempool.h/.cpp` | 2,034 | 池化 `Pointer<T>` | **不移植** | — |
| 锁 | `locks.h` | 303 | 读写锁 | **不移植**（见并发模型） | — |
| 哈希 | `hash.h/.cpp`, `blake2*` | 423 | Blake2b-256 用于 `parms_id` | `hash.zig` | 低 |
| PRNG | `randomgen.h/.cpp` | 872 | Blake2xb / SHAKE256 | `random.zig` | 中 |
| bitpack | `bitpack.h/.cpp` | 786 | 确定性位打包压缩 | `bitpack.zig` | 高 |
| 流缓冲 | `streambuf.h/.cpp` | 547 | 内存流、压缩流 | 用 `[]u8` / `std.Io` | 低 |
| zlib/zstd | `ztools.h/.cpp` | 1,122 | 压缩/解压适配 | `std.compress` + 适配 | 中 |
| 公共工具 | `common.h/.cpp` | 655 | 安全整数转换、位操作 | `common.zig` | 低 |
| 全局参数 | `globals.h/.cpp` | 254 | 最大尺寸、默认参数 | `limits.zig` | 低 |
| 安全参数 | `hestdparms.h` | 148 | HomomorphicEncryption.org 安全表 | `security.zig` | 低 |
| defines/编译器头 | `defines.h`, `gcc.h`, `clang.h`, `msvc.h`, `config.h.in` | ~800 | 平台宏、intrinsics 开关 | `builtin` | 低 |
| 高斯采样 | `clipnormal.h/.cpp` | 121 | 可选高斯噪声 | `random.zig`（可选） | 低 |

### 2.1 不能逐行移植的部分

SEAL 的 `Pointer<T>` + `MemoryPool` + `ReaderWriterLocker` + `iterator.h` 是一套 C++ 特有的资源管理与视图框架，约 4.7k 行。Zig 侧应使用：

- `std.mem.Allocator` + 切片替代 `Pointer<T>`/`MemoryPool`；
- `[]u64` + 显式 stride 替代 `RNSIter/PolyIter`；
- 不可变 `SealContext` 替代读写锁保护的惰性缓存；
- 如确需视图，写轻量 `PolyView`/`RnsView`，不复制 2.3k 行迭代器。

这不是“偷懒”，而是避免把 C++ 的所有权模型翻译成更复杂的 Zig 代码。

---

## 3. 公共头文件依赖（简化）

```text
seal.h
├── encryptionparams.h ── modulus.h ── serialization.h ── version.h
├── context.h ── encryptionparams.h, modulus.h, util/{galois,ntt,rns,pointer}.h
├── plaintext.h ── context.h, dynarray.h, util/polycore.h
├── ciphertext.h ── context.h, dynarray.h, randomgen.h, valcheck.h
├── keys.h（secret/public/kswitch/relin/galois）
├── keygenerator.h ── context.h, keys
├── encryptor.h ── ciphertext.h, plaintext.h, keys, serializable.h
├── decryptor.h ── ciphertext.h, plaintext.h, keys, util/{iterator,locks,ntt}.h
├── evaluator.h ── ciphertext.h, plaintext.h, keys, valcheck.h, util/iterator.h
├── batchencoder.h ── context.h, plaintext.h
└── ckks.h ── context.h, plaintext.h, util/{croots,dwthandler,uintarithsmallmod}.h
```

实现顺序应遵循“依赖从下到上”，但验证顺序可以采用垂直切片（见 [04-module-port-plan.md](04-module-port-plan.md)）。

---

## 4. 关键数据格式

### 4.1 `parms_id`

`EncryptionParameters::compute_parms_id()`：

1. 构造 `u64` 序列：
   - `scheme`（`u64`）；
   - `poly_modulus_degree`（`u64`）；
   - 每个 `coeff_modulus` 的值（`u64`）；
   - `plain_modulus`（按其 `uint64_count`，通常 1 个 `u64`）。
2. 对该序列做 **Blake2b-256**（32 字节输出）。
3. 结果作为 `std::array<u64,4>`（小端内存布局）。
4. 若结果为全零则报错；全零保留给“明文未 NTT”的 `parms_id_zero`。

注意：`parms_id` 不是 `std::hash`，也不是 SHA-256；必须逐字节一致。

### 4.2 `SEALHeader`（16 字节）

| 偏移 | 字段 | 类型 | 说明 |
|---:|---|---|---|
| 0 | `magic` | `u16` LE | `0xA15E` |
| 2 | `header_size` | `u8` | `0x10` |
| 3 | `version_major` | `u8` | 格式主版本，当前 `4` |
| 4 | `version_minor` | `u8` | 默认 `0`；NTT 密文 `1`；bitpack `6` |
| 5 | `compr_mode` | `u8` | `none=0`、`zlib=1`、`zstd=2`、`bitpack=3` |
| 6 | `reserved` | `u16` | 0 |
| 8 | `size` | `u64` LE | 整个序列化对象的字节数（含头部） |

所有整数字段小端；`double` 用 IEEE-754 位模式（`@bitCast`），不保证跨端序的“数值转换”。

### 4.3 嵌套对象头

SEAL 的 `Serializable` 对象在保存时会各自带一个 16 字节头。重要后果：

- `EncryptionParameters` 保存时，`scheme/u64` 后，每个 `Modulus` 通过 `Modulus::save()` 写入**自己的头部 + u64 值**；`plain_modulus` 同理。
- `Plaintext` 的 `data_` 是 `DynArray<u64>`，通过 `DynArray::save()` 写入**自己的头部 + u64 size + 原始数据**。
- `Ciphertext` 的 `data_` 同样是嵌套 `DynArray` 头 + size + 数据。
- `KSwitchKeys` 的每个 key 是 `PublicKey`（继承 `Ciphertext`），各自带 16 字节头。
- 种子密文：第二个多项式位置写入 `0xFFFF...` 标记；`save_members` 只保存一半数据，再保存 `UniformRandomGeneratorInfo`（自己的头部 + `prng_type` + 64 字节种子）。

因此 Zig 的序列化器必须支持“嵌套 Serializable”，不能假设整个对象只有一层头。

### 4.4 各对象载荷

**EncryptionParameters**：

```text
scheme: u8
poly_modulus_degree: u64
coeff_modulus_size: u64
for each coeff modulus: Modulus.serialized   // header(16) + value(u64)
plain_modulus: Modulus.serialized
```

**Modulus**：`value: u64`（外层 header + 8 字节）。

**Plaintext**：

```text
parms_id: 32 bytes
coeff_count: u64
scale: f64
DynArray<u64>: header(16) + size(u64) + size*8 bytes
```

**Ciphertext**：

```text
parms_id: 32 bytes
is_ntt_form: u8
size: u64
poly_modulus_degree: u64
coeff_modulus_size: u64
scale: f64
correction_factor: u64
DynArray<u64>: header(16) + size(u64) + size*8 bytes
// 种子密文：只写一半数据 + UniformRandomGeneratorInfo（header + type + seed[8]）
```

**KSwitchKeys**：

```text
parms_id: 32 bytes
keys_dim1: u64
for each i:
  keys_dim2: u64
  for each j: PublicKey.serialized   // 每个 key 自带 header
```

**SecretKey**：`Plaintext` 语义（header + Plaintext 载荷）。
**PublicKey**：`Ciphertext` 语义（header + Ciphertext 载荷）。

> 以上是“逻辑布局”。压缩模式下，头部后的载荷会被整体压缩；`header.size` 记录压缩后的总大小。`bitpack` 另有一套块格式。

### 4.5 bitpack 格式

- 外层：9 字节头 = `original_size: u64 LE` + `block_log2: u8`（当前固定 10，即 1024 字节块）。
- 每个块独立压缩：
  - 选择 prefix（0–255 字节），把块视为小端 `u64` 序列；
  - 计算所有字的 OR，得到最高有效位与低零位数；
  - 输出 `width`（1 字节，bit7 表示有 shift）、`prefix`（1 字节）、可选 `shift`（1 字节）、prefix 原文、按 `width` 位打包的字、尾部原文。
- 解码必须拒绝非法 width/prefix/shift 与越界长度。

### 4.6 安全参数

`hestdparms.h` 给出 ternary secret 下 128/192/256-bit 经典安全的最大 coeff modulus 总位数。常用 128-bit 值：

| N | 1024 | 2048 | 4096 | 8192 | 16384 | 32768 |
|---|---:|---:|---:|---:|---:|---:|
| max bits | 27 | 54 | 109 | 218 | 438 | 881 |

`SEALContext` 用该表 + `sec_level_type`（`none/tc128/tc192/tc256`）判断参数是否可用。Zig 侧把表放在 `security.zig`，作为 `SealContext` 校验的一部分。

### 4.7 PRNG

- `prng_seed_type = [8]u64`（64 字节）。
- `prng_type`: `unknown=0`, `blake2xb=1`, `shake256=2`。
- `Blake2xbPRNG`：每 64 字节块用 `blake2xb(counter, seed)` 填充，`counter` 从 0 递增。
- `Shake256PRNG`：`seed_ext = seed[8] + counter`，SHAKE256 输出。
- `UniformRandomGeneratorInfo`：`type: u8` + 64 字节 seed；序列化时自带 16 字节头。

Zig 需要实现 Blake2xb（标准库只有固定长度 Blake2b），以及 SHAKE256（`std.crypto.hash.sha3.Shake256` 可用）。采样接口应接受 `std.Random` 或显式 PRNG，不能用全局随机。

---

## 5. 三种方案的差异

| 维度 | BFV | BGV | CKKS |
|---|---|---|---|
| 明文模数 | 必须，`plain_modulus` | 必须 | 不使用（`t=0`） |
| 明文形态 | 系数或批处理矩阵 | 系数或批处理矩阵 | 复数槽 |
| 密文 NTT 形态 | 可选；乘法时转 NTT | 运算前必须 NTT | 必须 NTT |
| 缩放 | `scale`/`correction_factor` | `correction_factor` 随模切换变化 | `scale` 为 `f64`，乘法后 rescale |
| 乘法后处理 | relinearize；scale 调整 | relinearize；correction factor | relinearize；rescale |
| 模切换 | `mod_switch_to_next` | `mod_switch_to_next` | `rescale_to_next` |
| 编码器 | `BatchEncoder` | `BatchEncoder` | `CKKSEncoder` |
| 误差 | 精确（模 t） | 精确（模 t） | 近似（浮点） |

关键实现点：

- BFV/BGV 的 `Evaluator::multiply` 在 `evaluator.cpp` 中按 scheme 分支；Zig 侧建议把三种乘法拆成 `bfv.zig`/`bgv.zig`/`ckks.zig` 的内部函数，`Evaluator` 只做分派。
- BGV 的 `correction_factor` 在密文加法/模切换时需要特殊处理（4.7.3 修复了不同 correction factor 的加法问题）；必须按 4.7.3 语义实现。
- CKKS 的 `scale` 是 `f64`，乘法后 `scale *= scale`，`rescale` 时除以被丢弃模数；精度与操作顺序强相关。

---

## 6. 测试与示例

### 6.1 单元测试（`native/tests/seal/`，40 个）

| 类别 | 代表文件 | Zig 侧对应 |
|---|---|---|
| 算术 | `util/uintarith.cpp`, `uintarithmod.cpp`, `uintarithsmallmod.cpp` | `tests/unit/uint_test.zig` |
| NTT | `util/ntt.cpp` | `tests/unit/ntt_test.zig` |
| RNS | `util/rns.cpp` | `tests/unit/rns_test.zig` |
| 多项式 | `util/polyarithsmallmod.cpp`, `polycore.cpp` | `tests/unit/poly_test.zig` |
| RLWE | `util/rlwe.cpp` | `tests/unit/rlwe_test.zig` |
| 参数/上下文 | `encryptionparams.cpp`, `context.cpp` | `tests/unit/context_test.zig` |
| 密钥 | `keygenerator.cpp`, `secretkey.cpp`, `publickey.cpp`, `relinkeys.cpp`, `galoiskeys.cpp` | `tests/unit/keys_test.zig` |
| 加解密 | `encryptor.cpp`, `decryptor.cpp` | `tests/unit/crypt_test.zig` |
| Evaluator | `evaluator.cpp`, `batchencoder.cpp`, `ckks.cpp` | `tests/unit/eval_*_test.zig` |
| 序列化 | `serialization.cpp`, `ciphertext.cpp`, `plaintext.cpp` | `tests/unit/ser_test.zig` |
| 校验 | `valcheck.cpp` | `tests/unit/valcheck_test.zig` |
| 内存/迭代器 | `memorymanager.cpp`, `util/iterator.cpp`, `mempool.cpp` | 大部分不移植；只保留必要视图测试 |

### 6.2 示例（8 个）

1. `1_bfv_basics.cpp` —— BFV 基础。
2. `2_encoders.cpp` —— BatchEncoder。
3. `3_levels.cpp` —— 模数链与层级。
4. `4_bgv_basics.cpp` —— BGV 基础。
5. `5_ckks_basics.cpp` —— CKKS 基础。
6. `6_rotation.cpp` —— 旋转。
7. `7_serialization.cpp` —— 序列化。
8. `8_performance.cpp` —— 性能基准。

Zig 侧把这 8 个示例作为集成测试逐一对齐；它们比单元测试更能暴露“跨模块语义错误”。

---

## 7. 移植热点（按风险排序）

| 热点 | 原因 | 先手措施 |
|---|---|---|
| `util/rns.cpp` (2,090 行) | 基转换、key switching、`RNSTool` 公式密集；错误会“数值接近但不对” | 先做小参数 KAT；逐函数对照；差分测试覆盖 relin/Galois |
| `util/ntt.cpp` (1,152 行) | Harvey 蝶形、延迟归约、根表；位级错误难定位 | 与 SEAL 的 NTT 输出逐元素比较；覆盖 N=1024..32768 |
| `evaluator.cpp` (3,380 行) | 三种方案 + 优化路径 + 层链 | 按 scheme 拆分；先无优化路径，后 hoisted/multiply_many |
| `ckks.h/.cpp` | 复数 FFT、scale、精度 | 先固定参数集；与 SEAL 解码结果按容差比较 |
| `serialization.cpp` + `bitpack.cpp` | 嵌套头、压缩、版本兼容、种子密文 | golden bytes；单独测试头/嵌套/压缩 |
| `keygenerator.cpp` | 秘密密钥幂、NTT 缓存、锁 | 预计算或单线程；不复制锁模型 |
| `util/iterator.h` (2,299 行) | C++ 视图魔法 | 用切片/stride 重写，不逐行翻译 |
| `util/pointer.h` + `mempool` | 自定义池化指针 | 直接删除，用 allocator |
| `util/ztools.cpp` | zlib/zstd 适配 | 首版只读；zstd 写出后置 |

---

## 8. Zig 映射建议（模块级）

```text
src/
  root.zig                 // 公开导出
  errors.zig
  limits.zig
  security.zig
  common.zig
  modulus.zig
  params.zig
  context.zig
  plaintext.zig
  ciphertext.zig
  keys.zig
  key_generator.zig
  encryptor.zig
  decryptor.zig
  evaluator.zig
  batch_encoder.zig
  ckks_encoder.zig
  serialization.zig
  valcheck.zig
  random.zig
  hash.zig
  schemes/
    bfv.zig
    bgv.zig
    ckks.zig
  core/
    uint.zig
    mod_arith.zig
    numth.zig
    ntt.zig
    rns.zig
    poly.zig
    rlwe.zig
    galois.zig
    scaling.zig
    views.zig
    bitpack.zig
    ckks_fft.zig
  c_api/
    seal_c.zig
```

该布局在 [04-module-port-plan.md](04-module-port-plan.md) 中按阶段展开。
