# 测试与基准

本文定义“如何证明这个库是对的、快的、不会被恶意输入打崩”。核心原则：**C++ SEAL 是 oracle，不是参考文本**；任何“看起来对”的实现都必须通过差分测试。

---

## 1. 测试金字塔

```text
                 ┌──────────────────────────┐
                 │ 集成/示例/跨库互操作      │  少量、慢、覆盖真实流程
                 ├──────────────────────────┤
                 │ 差分测试 vs C++ SEAL      │  每模块 + 端到端
                 ├──────────────────────────┤
                 │ KAT / golden bytes        │  固定输入、固定种子
                 ├──────────────────────────┤
                 │ 单元测试（含错误路径）    │  大量、快
                 └──────────────────────────┘
```

- **单元测试**：每个模块的数学/边界/错误路径，默认 `zig build test` 运行。
- **KAT**：固定种子、固定参数、固定操作序列，比较字节或值。
- **差分测试**：调用 C++ SEAL，比较密文/密钥字节、解密值、元数据。
- **集成测试**：8 个 SEAL 示例、跨库加载、C ABI。
- **模糊/负向测试**：畸形输入、超大尺寸、压缩炸弹。

---

## 2. 差分 oracle

### 2.1 为什么需要自定义 oracle

SEAL 的 C API（`seal/c`）面向 P/Invoke，覆盖公共对象，但**不暴露** NTT、RNS、`parms_id` 计算等内部函数。因此需要两层 oracle：

1. **`sealc` 共享库**：测试公共 API 的互操作与端到端行为。
2. **`seal_oracle` 测试库**：链接 SEAL 静态库，写一层 `extern "C"` 导出内部函数（NTT、RNS、`parms_id`、PRNG 字节流等），仅供测试。

`seal_oracle` 是测试工件，不进入 `seal-zig` 的产品代码；可以放在 `tests/oracle/`，用 CMake 构建。

### 2.2 构建

```bash
# 公共 C API
cmake -S seal-ref -B build/seal-cpp \
  -G "Visual Studio 17 2022" -A x64 \
  -DCMAKE_BUILD_TYPE=Release \
  -DSEAL_BUILD_EXAMPLES=OFF -DSEAL_BUILD_TESTS=OFF \
  -DSEAL_BUILD_DEPS=OFF -DSEAL_USE_MSGSL=OFF \
  -DSEAL_USE_ZLIB=OFF -DSEAL_USE_ZSTD=OFF
cmake --build build/seal-cpp --config Release

# 内部 oracle（示例）
cmake -S tests/oracle -B build/seal-oracle \
  -DSEAL_ROOT=seal-ref -DCMAKE_BUILD_TYPE=Release
cmake --build build/seal-oracle --config Release
```

### 2.3 从 Zig 调用

两条路线：

- **`@cImport`**：把 oracle 的 C 头文件导入，类型安全但依赖 clang 翻译；
- **手写 `extern`**：在 `tests/differential/oracle.zig` 中声明函数，避免头文件依赖。

建议手写 `extern`，只暴露测试需要的函数，减少 C 头文件的平台差异。

示例：

```zig
const c = struct {
    extern fn seal_oracle_ntt(
        out: [*]u64,
        in: [*]const u64,
        n: usize,
        modulus: u64,
    ) callconv(.c) c_int;
};
```

### 2.4 比较策略

| 对象 | 比较方式 |
|---|---|
| `parms_id` | 32 字节完全一致 |
| 参数/密钥/BFV/BGV 密文（`none`） | 逐字节一致（固定种子、固定操作序列） |
| 参数/密钥/BFV/BGV 密文（`bitpack`） | 逐字节一致 |
| CKKS 密文（`none`/`bitpack`） | 优先逐字节；若浮点/FFT 路径差异导致不同，则以解码容差为准并记录 |
| zlib/zstd | 解压后逐字节一致 |
| BFV/BGV 解密 | 明文/批处理矩阵逐元素一致 |
| CKKS 解密 | 槽值在容差内（见 §4） |
| NTT/RNS | 固定输入逐元素一致 |
| 噪声预算 | 允许小差异，记录原因 |

> 如果某个操作在相同输入/种子下不能逐字节一致，先判断是“算法差异”还是“实现 bug”。CKKS 的浮点/FFT 路径允许容差；整数方案的确定性运算没有借口。
>
> **P1 的随机生成边界**：密钥/密文的随机生成经过 C++ `std::uniform_int_distribution` 等标准库设施，跨 MSVC/libstdc++ 不是稳定字节流。P1 的 KAT 以“C++ 生成对象 → Zig load/save 逐字节一致 → 确定性运算逐字节一致”为准；不把 Zig 从同一 seed 重新生成密钥/密文的字节一致性作为门禁。若后续要做跨语言随机流对齐，必须固定 oracle 平台与 C++ 标准库，并单独立项。

---

## 3. KAT 与 golden 数据

### 3.1 KAT 来源

- **RFC/NIST 向量**：Blake2b、SHAKE256。
- **数学参考**：`u128`、big-int、naive 卷积。
- **SEAL 生成**：固定种子、固定参数、固定操作序列，输出 hex/二进制。
- **旧版本样本**：SEAL 3.4–3.7 的序列化样本（用于兼容读取）。

### 3.2 存放

```text
tests/
  kat/
    uint/
    ntt/
    rns/
    hash/
    params/
    serialization/
    bfv/
    bgv/
    ckks/
  differential/
    oracle.zig
    README.md
  fuzz/
    load_fuzz.zig
```

小向量（≤几 KB）用 `.hex` 文本提交；大向量由脚本按需生成，不提交二进制大文件。每个 KAT 文件带一个 `README` 说明：参数、种子、SEAL commit、生成命令。

### 3.3 生成脚本

- 用 C++ oracle 生成，输出 JSON/hex。
- 生成命令与 hash 记录在 `tests/kat/README.md`。
- CI 不重新生成（除非显式 `-Dregen`），避免“用被测实现生成期望值”的循环。

---

## 4. CKKS 容差

CKKS 是近似方案，不能要求逐位一致。建议指标：

- **绝对误差**：`max |decoded_i - expected_i|`；
- **相对误差**：`max |decoded_i - expected_i| / max(1, |expected_i|)`；
- **L2 相对误差**：`||diff||_2 / ||expected||_2`。

约定：

- 编码/解码：相对误差 ≤ `2^-25`（N=8192、scale=2^40 的基线；按参数集记录）。
- 同态加法：不放大误差（或放大在常数因子内）。
- 同态乘法：误差随深度增长；测试固定深度（例如 3 层）。
- 自举：单独阈值（见 [05-bootstrapping.md](05-bootstrapping.md)）。

测试必须记录：参数、scale、操作序列、期望值、实际误差、阈值。不要只写“通过”。

---

## 5. 序列化测试矩阵

| 写入方 \ 读取方 | Zig | C++ SEAL |
|---|---|---|
| Zig (`none`) | ✅ | ✅ |
| Zig (`bitpack`) | ✅ | ✅ |
| Zig (`zlib`) | ✅ | ✅（若 C++ 开启 zlib） |
| Zig (`zstd`) | 读取 ✅ / 写出后置 | 读取 ✅ |
| C++ (`none`) | ✅ | — |
| C++ (`bitpack`) | ✅ | — |
| C++ (`zlib`) | ✅ | — |
| C++ (`zstd`) | ✅ | — |

对象覆盖：

- `EncryptionParameters`（含嵌套 Modulus 头）；
- `Plaintext`；
- `Ciphertext`（普通/种子/不同 size）；
- `SecretKey`；
- `PublicKey`；
- `RelinKeys`；
- `GaloisKeys`；
- `UniformRandomGeneratorInfo`。

负向用例：

- 截断头部/载荷；
- `magic` 错误、`header_size` 错误；
- `size` 大于实际数据/小于头部；
- `compr_mode` 不支持；
- 嵌套对象头不匹配；
- `parms_id` 不在上下文中；
- `is_ntt_form` 与方案不符；
- `correction_factor` 为 0 或不可逆；
- 解压后尺寸爆炸。

每个负向用例必须返回错误，不得 panic、越界、无界分配。

---

## 6. 模糊测试

首版不依赖特定 fuzzing 框架；用一个可重复的随机/变异循环：

```text
for i in 0..N:
  data = random_bytes(len in [0, max])
  // 或对合法样本做位翻转/截断/拼接
  _ = Ciphertext.load(allocator, context, data) catch continue
  // 成功加载后做基本校验与解密
```

要求：

- 使用 **有界 allocator**（例如最多 64 MiB），捕获无界分配；
- 单次超时（例如 5 秒）；
- 记录失败输入（hex + 种子）；
- CI 跑固定轮数（例如 10k），本地可跑更长。

重点目标：

- `load` 路径；
- 压缩解压；
- `parms_id`/元数据校验；
- 密钥维度/嵌套头；
- 尺寸计算（`save_size`/`load`）。

---

## 7. 并发测试

- 共享 `*const SealContext`，多线程并发加密/解密/求值；
- 每个线程独立 `Encryptor`/`Evaluator`（或无状态调用）与独立 PRNG；
- allocator 使用线程安全实现（`std.heap.smp_allocator` 或 `std.heap.DebugAllocator` 的线程安全模式）；
- 对比单线程结果，确保确定性操作一致；
- 不使用内部锁；如果未来引入缓存，必须补并发测试。

> Zig 的安全模式不能替代数据竞争检测；并发测试是“行为正确性”验证，不是形式化证明。

---

## 8. 性能基准

### 8.1 原则

- 与 C++ SEAL **同机、同参数、同优化等级**比较。
- 预热 + 多次运行取中位数；记录最小值/最大值/标准差。
- 区分 Debug / ReleaseSafe / ReleaseFast；性能门禁用 ReleaseFast。
- 不拿“未优化版本”对比“SEAL + HEXL”得出错误结论；HEXL 不是本项目目标。

### 8.2 操作清单

| 类别 | 操作 |
|---|---|
| 密钥 | keygen（secret/public/relin/galois） |
| 加密 | 对称/非对称、种子/非种子 |
| 解密 | BFV/BGV/CKKS |
| 算术 | add、mul、square、relin、rescale、mod switch |
| 旋转 | rotate_rows、rotate_columns |
| 编码 | BatchEncoder、CKKSEncoder encode/decode |
| 序列化 | save/load（none/bitpack） |
| 自举 | CKKS bootstrap（P5） |

### 8.3 参数集

- BFV：N=4096/8192，`{30,30,30}` / `{30,30,30,30}`，batching plain modulus。
- BGV：N=4096/8192，类似。
- CKKS：N=8192，`{40,40,40,40,40}`，scale=2^40。
- NTT/RNS：N=1024..32768，单模数/多模数。

### 8.4 计时

0.17 的时钟在 `std.Io.Clock` 下，需要 `Io` 实例；也可以用平台计时器。示意：

```zig
var threaded: std.Io.Threaded = .init(gpa, .{});
defer threaded.deinit();
const io = threaded.io();

const t0 = std.Io.Timestamp.now(io, .awake); // .awake 是单调时钟
// ... 被测操作 ...
const t1 = std.Io.Timestamp.now(io, .awake);
const ns = t0.durationTo(t1).toNanoseconds();
```

> 0.17.1 的时钟枚举是 `.real/.awake/.boot/.cpu_process/.cpu_thread`，没有 `.monotonic`；需要“单调时间”时用 `.awake`。若后续 API 变动，封装在 `bench/timer.zig` 中，不让基准代码散落版本细节。

### 8.5 门禁

- 任何核心操作不得超过 C++ SEAL 的 **10×**（硬失败）。
- v1 目标 ≤3×；优化后目标 ≤1.5×。
- 基准结果写入 `bench/results/YYYY-MM-DD-<machine>.md`，包含：
  - CPU、OS、Zig/C++ 编译器版本；
  - 编译参数；
  - 参数集；
  - 中位数/最小值/最大值；
  - 与 C++ 的比值。
- CI 只跑“快速基准”并做粗门禁；完整基准本地/定期跑。

---

## 9. CI 矩阵

| 平台 | 构建 | 测试 | 基准 |
|---|---|---|---|
| Windows x86_64 | Debug / ReleaseSafe / ReleaseFast | `zig build test` | 快速 |
| Ubuntu x86_64 | Debug / ReleaseSafe / ReleaseFast | `zig build test` | 快速 |
| Ubuntu + C++ oracle | Release | 差分测试（可选 job） | — |

步骤：

```bash
zig fmt --check src tests bench examples
zig build test
zig build -Doptimize=ReleaseFast test
zig build -Doptimize=ReleaseFast bench -- --quick
```

注意：

- `zig fmt --check` 对目录/文件参数以 0.17 实际行为为准；如果只接受文件，使用 `find` 列表。
- 差分 job 需要 CMake + C++ 编译器；Linux 上用系统 clang/g++，Windows 上用 VS 或 `zig c++`。
- 缓存 Zig 安装与 `~/.cache/zig`；固定 0.17.1 下载 URL 与哈希。

---

## 10. 测试数据与隐私

- 测试只用合成数据；不使用真实用户数据。
- 固定种子/向量可公开；生产种子不得进入仓库。
- 错误日志不要打印密钥/明文；只打印 `parms_id`、长度、错误码。

---

## 11. 完成定义（测试视角）

一个阶段只有满足以下条件才算完成：

- [ ] 单元测试 + KAT + 差分测试全部通过。
- [ ] 负向/模糊测试无崩溃、无越界、无无界分配。
- [ ] 序列化矩阵覆盖本阶段对象。
- [ ] CKKS 容差报告完整。
- [ ] 性能基准记录，未超过硬阈值。
- [ ] CI 在 Windows/Linux 通过。
- [ ] 已知差异（若有）写入文档并附原因。
