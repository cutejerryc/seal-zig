# seal-zig P1 基础层 + BFV 垂直切片 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在 Zig 0.17.1 上实现 SEAL 兼容的基础算术、参数/上下文、`none` 序列化、密钥与 BFV 加解密/基础求值，并用 C++ SEAL 4.7.3 生成的 KAT 验证。

**Architecture:** 自底向上实现 `uint → mod_arith → numth → NTT → RNS → poly → modulus/params → context → serialization/plaintext/ciphertext → keys/rlwe → encryptor/decryptor → evaluator(BFV)`；每层用单元测试 + C++ SEAL oracle 的 golden bytes 锁定语义。所有资源显式 `Allocator`，所有失败返回错误联合。

**Tech Stack:** Zig 0.17.1（无 C/C++ 核心依赖）；C++ SEAL 4.7.3 仅作为测试 oracle；Windows x86_64 为主，Linux CI 为辅。

**Spec:** `docs/superpowers/specs/2026-12-06-seal-zig-design.md`

## Global Constraints

- Zig **0.17.1**，ZLS 0.17.0；不得使用 0.13/0.14 的旧 std API。
- 参考基线：Microsoft SEAL **v4.7.3**，commit `61cc4c779e4fac2ef13f8d3daab716298d345e2e`。
- 核心库不依赖 C/C++ 运行时；C++ 只出现在 `tests/oracle/`。
- 所有可能分配的对象接收 `std.mem.Allocator`；所有公开失败返回错误联合，不用异常/panic 处理不可信输入。
- `SealContext` 初始化后不可变；核心不加内部锁；`KeyGenerator` 文档化“非线程安全”。
- 线格式小端；`SEALHeader` 16 字节；嵌套 `DynArray`/`Modulus`/`PublicKey` 各自带 16 字节头。
- P1 **只做 BFV**；不做 BGV、CKKS、BatchEncoder、Galois/旋转、bitpack/zlib/zstd、C ABI、自举、in-place 变体。
- 命名：类型 `CamelCase`，函数/字段 `snake_case`；公开 API 从 `src/root.zig` 导出。
- 每个任务结束必须：`zig build test` 通过（Debug）；提交一次。
- 测试用 `std.testing.allocator`；错误路径也必须无泄漏。
- 不能修改 `seal-ref/`；它只读。

## Review Focus

1. **畸形序列化输入**（截断、超大 `size`、错误 magic/嵌套头）→ 返回 `error.InvalidArgument`/`error.InvalidCiphertext`，不得 panic 或无界分配。归属：Task 11/13/14/21。
2. **非法参数**（N 非 2 的幂、模数 >60 位、素数不满足 `p ≡ 1 mod 2N`、超出安全级别）→ 返回 `error.InvalidParameters`。归属：Task 11/12。
3. **层/`parms_id`/NTT 形态不匹配**（Evaluator 输入层不同、BFV 密文形态错误、密钥层错误）→ 返回 `error.InvalidArgument`，不得静默计算。归属：Task 18/19/20。
4. **NTT/RNS 边界溢出**（延迟归约、`u128` 进位、RNS 基转换的负数/舍入）→ 与数学参考/SEAL 输出一致。归属：Task 4–9。
5. **所有权与别名**（context 生命周期、`clone`/`deinit`、in-place 输出重叠）→ 无 double-free/泄漏；P1 禁止输入输出别名。归属：Task 1/12/13/14/20。

---

## File Structure

```text
build.zig
build.zig.zon
.github/workflows/ci.yml
src/
  root.zig
  errors.zig
  limits.zig
  security.zig
  common.zig
  hash.zig
  random.zig
  modulus.zig
  params.zig
  context.zig
  serialization.zig
  plaintext.zig
  ciphertext.zig
  keys.zig
  key_generator.zig
  encryptor.zig
  decryptor.zig
  evaluator.zig
  valcheck.zig
  core/
    uint.zig
    mod_arith.zig
    numth.zig
    ntt.zig
    rns.zig
    rnstool.zig
    views.zig
    poly.zig
    rlwe.zig
  schemes/
    bfv.zig
tests/
  integration.zig
  kat/
    loader.zig
    bfv_p1.json          # generated + committed
  oracle/
    CMakeLists.txt
    oracle.cpp
    README.md
```

`src/root.zig` 只重新导出公开类型/函数；内部模块不导出。

---

### Task 1: 仓库骨架、错误/限制/公共工具、CI

**Files:**
- Create: `build.zig`, `build.zig.zon`, `.gitignore`, `.github/workflows/ci.yml`
- Create: `src/root.zig`, `src/errors.zig`, `src/limits.zig`, `src/common.zig`, `src/security.zig`
- Test: `src/common.zig`（`test` 块）+ `tests/integration.zig`（空壳）

**Interfaces:**
- Produces:
  - `errors.Error`（错误集）
  - `limits.*`（常量）
  - `common.addSafe/mulSafe/isPowerOfTwo/getPowerOfTwo/divideAndRound`
  - `security.SecLevel`、`security.maxBitCount`
  - `seal` 模块（`@import("seal")`）

- [ ] **Step 1: 写失败测试**

`src/common.zig`：

```zig
const std = @import("std");
const Error = @import("errors.zig").Error;

test "addSafe rejects overflow" {
    try std.testing.expectError(error.InvalidArgument, addSafe(std.math.maxInt(usize), 1));
    try std.testing.expectEqual(@as(usize, 7), try addSafe(3, 4));
}

test "getPowerOfTwo" {
    try std.testing.expectEqual(@as(?u6, 12), getPowerOfTwo(4096));
    try std.testing.expectEqual(@as(?u6, null), getPowerOfTwo(4097));
}

test "divideAndRound rounds half up" {
    try std.testing.expectEqual(@as(u64, 2), divideAndRound(5, 3));
    try std.testing.expectEqual(@as(u64, 0), divideAndRound(1, 3)); // 0.333... -> 0
    try std.testing.expectEqual(@as(u64, 1), divideAndRound(2, 3)); // 0.666... -> 1
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: 失败，提示 `build.zig` 不存在。

**Step 3: 实现骨架**

`build.zig`：

```zig
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("seal", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const lib = b.addLibrary(.{
        .name = "seal",
        .linkage = .static,
        .root_module = mod,
    });
    b.installArtifact(lib);

    const unit_tests = b.addTest(.{ .root_module = mod });
    const run_unit = b.addRunArtifact(unit_tests);

    const integration_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/integration.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "seal", .module = mod }},
        }),
    });
    const run_integration = b.addRunArtifact(integration_tests);

    const test_step = b.step("test", "Run unit and integration tests");
    test_step.dependOn(&run_unit.step);
    test_step.dependOn(&run_integration.step);
}
```

`build.zig.zon`：

```zig
.{
    .name = .seal_zig,
    .version = "0.0.0",
    .fingerprint = 0x0, // 运行一次 zig build，按提示替换为真实指纹
    .minimum_zig_version = "0.17.1",
    .paths = .{ "build.zig", "build.zig.zon", "src", "tests", "LICENSE", "README.md" },
}
```

`src/errors.zig`：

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

`src/limits.zig`：

```zig
pub const min_poly_modulus_degree: usize = 2;
pub const max_poly_modulus_degree: usize = 131072;
pub const max_coeff_mod_count: usize = 256;
pub const max_mod_bits: u8 = 61;
pub const max_user_mod_bits: u8 = 60;
pub const prng_seed_uint64_count: usize = 8;
pub const prng_seed_byte_count: usize = 64;
pub const seal_magic: u16 = 0xA15E;
pub const seal_header_size: u8 = 16;
```

`src/common.zig`：实现上述函数；`addSafe`/`mulSafe` 用 `std.math.add`/`std.math.mul` 捕获 `error.Overflow` 并映射为 `Error.InvalidArgument`；`getPowerOfTwo` 仅接受 2 的幂，返回 `?u6`；`divideAndRound` 返回 `(numerator + denominator/2) / denominator`（注意先检查加法溢出，溢出时用 `u128`）。

`src/security.zig`：

```zig
pub const SecLevel = enum { none, tc128, tc192, tc256 };

pub fn maxBitCount(poly_modulus_degree: usize, level: SecLevel) usize { ... }
```

实现 4.7.3 `hestdparms.h` 的 128/192/256 表；`none` 返回 `std.math.maxInt(usize)`；未知 N 返回 0。

`src/root.zig`：

```zig
pub const errors = @import("errors.zig");
pub const limits = @import("limits.zig");
pub const common = @import("common.zig");
pub const security = @import("security.zig");
```

`.gitignore`：

```text
zig-out/
.zig-cache/
build/
tests/oracle/build/
```

`.github/workflows/ci.yml`：matrix `windows-latest`/`ubuntu-latest`；用 `mlugg/setup-zig@v2` 安装 `0.17.1`；运行：

```bash
zig fmt --check build.zig src tests
zig build test
zig build test -Doptimize=ReleaseSafe
```

`tests/integration.zig` 先只放一个占位测试：

```zig
const std = @import("std");
test "integration harness is wired" {
    try std.testing.expect(true);
}
```

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: 所有测试 PASS。

**Step 5: 更新指纹并提交**

运行 `zig build`，把 `build.zig.zon` 的 `fingerprint` 替换为编译器给出的真实值，再运行 `zig build test`。

```bash
git add build.zig build.zig.zon .gitignore .github src tests
git commit -m "build: add zig skeleton, error model, limits and CI"
```

---

### Task 2: C++ SEAL oracle 与 P1 KAT

**Files:**
- Create: `tests/oracle/CMakeLists.txt`, `tests/oracle/oracle.cpp`, `tests/oracle/README.md`
- Create: `tests/kat/loader.zig`, `tests/kat/bfv_p1.json`（生成后提交）
- Modify: `tests/integration.zig`
- Test: `tests/integration.zig`

**Interfaces:**
- Produces:
  - `tests/kat/loader.zig` 的 `RawScenario`、`load(allocator, json_bytes) !RawScenario`、`deinit`
  - KAT JSON 字段（见下）
  - `tests/oracle/seal_oracle bfv-scenario <out.json>`

**KAT JSON 结构（所有整数用十六进制字符串，字节 blob 用 hex）：**

```json
{
  "seal_commit": "61cc4c779e4fac2ef13f8d3daab716298d345e2e",
  "poly_modulus_degree": 2048,
  "scheme": "1",
  "coeff_modulus": ["0x...", "0x..."],
  "plain_modulus": "0x10001",
  "seed": ["0x...", "..."],
  "params_bytes": "hex",
  "parms_id": "hex32",
  "secret_key": "hex",
  "public_key": "hex",
  "relin_keys": "hex",
  "plaintext": "hex",
  "ciphertext": "hex",
  "sum": "hex",
  "product": "hex",
  "product_relin": "hex",
  "decrypted_sum": ["0x...", "..."],
  "decrypted_product_relin": ["0x...", "..."],
  "noise_budget": "0x...",
  "ntt_modulus": "0x...",
  "ntt_input": ["0x...", "..."],
  "ntt_output": ["0x...", "..."],
  "prng_prefix": "hex"
}
```

固定场景：BFV，N=2048，`CoeffModulus::Create(2048, {27,27})`（结果为 `[134111233, 134176769]`），plain modulus `65537`，sec_level `tc128`；seed 固定为 `{0x0123456789abcdef, 0xfedcba9876543210, 0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444, 0x5555555555555555, 0x6666666666666666}`；明文系数 `i % 1024`。

**KAT 的验收边界（重要）：**

- KAT 里的 `secret_key`/`public_key`/`relin_keys`/`ciphertext` 由 **C++ SEAL 生成**；Zig 侧负责 `load → save` 逐字节一致，以及用这些对象做确定性运算。
- **不要求 Zig 从 seed 重新生成这些随机对象并与 C++ 逐字节一致**。原因：SEAL 的三元采样经过 `std::uniform_int_distribution`，其输出依赖 C++ 标准库实现；跨 MSVC/libstdc++ 不是稳定 ABI，把它作为门禁会产生平台相关的假失败。
- `seed` 仍写入 KAT，用于 `prng_prefix` 的 Blake2xb 逐字节测试，以及 Zig 自己生成密钥/加密时的可复现语义测试；这些测试只比较“可解密/可重线性化/参数一致”，不做跨语言字节比较。
- `sum`/`product`/`product_relin` 是 C++ 对同一份 KAT `ciphertext` 做确定性算术得到的；Zig 用 load 后的对象复算，必须逐字节一致。

- [ ] **Step 1: 写 KAT 解析失败测试**

`tests/integration.zig`：

```zig
const std = @import("std");
const kat = @import("kat/loader.zig");

test "P1 KAT parses" {
    const raw = try kat.load(std.testing.allocator, @embedFile("kat/bfv_p1.json"));
    defer raw.deinit();
    try std.testing.expectEqualStrings("61cc4c779e4fac2ef13f8d3daab716298d345e2e", raw.seal_commit);
    try std.testing.expectEqual(@as(usize, 2048), raw.poly_modulus_degree);
    try std.testing.expectEqual(@as(usize, 2), raw.coeff_modulus.len);
    try std.testing.expectEqual(@as(usize, 4), raw.parms_id.len);
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: 失败，`bfv_p1.json` 或 `loader.zig` 不存在。

**Step 3: 实现 oracle 与 loader**

`tests/oracle/CMakeLists.txt`：

```cmake
cmake_minimum_required(VERSION 3.22)
project(seal_oracle CXX)
set(CMAKE_CXX_STANDARD 17)
set(SEAL_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(SEAL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SEAL_BUILD_DEPS OFF CACHE BOOL "" FORCE)
set(SEAL_USE_MSGSL OFF CACHE BOOL "" FORCE)
set(SEAL_USE_ZLIB OFF CACHE BOOL "" FORCE)
set(SEAL_USE_ZSTD OFF CACHE BOOL "" FORCE)
set(SEAL_USE_INTEL_HEXL OFF CACHE BOOL "" FORCE)
add_subdirectory(${SEAL_ROOT} seal_build)
add_executable(seal_oracle oracle.cpp)
target_include_directories(seal_oracle PRIVATE ${SEAL_ROOT}/native/src)
target_link_libraries(seal_oracle PRIVATE seal)
```

`tests/oracle/oracle.cpp`：使用 `seal/seal.h` 构造上述场景，写 JSON。必须：

- 用 `seal::Serialization::compr_mode_type::none` 保存所有对象；
- 用 `std::hex` 输出每个 `uint64_t` 为 `0x...`；
- 用 `parms.set_random_generator(std::make_shared<seal::Blake2xbPRNGFactory>(seed))` 驱动 `KeyGenerator`（`Blake2xbPRNGFactory` 的带 seed 构造函数是 SEAL 提供的调试接口）；
- 生成密钥时必须用**非 seeded 的输出参数重载**：`keygen.create_public_key(public_key)`、`keygen.create_relin_keys(relin_keys)`；不要用返回 `Serializable<...>` 的无参重载（它默认 `save_seed=true`，会产生 P1 不支持/不需要的 seed marker）；
- `CoeffModulus::Create(2048, {27,27})` 是**确定性**的（`get_primes` 从 `(2^27-1)/4096*4096+1` 递减筛素数），应得到 `[134111233, 134176769]`；KAT 仍把这些值写死，CI 不重新生成；
- 输出 `prng_prefix`：对同一 seed 的 `Blake2xbPRNG` 取 128 字节（4096 字节 buffer 的前 128 字节）；
- 输出 `ntt_input`：`[1..N]`（mod `ntt_modulus`），`ntt_output` 为 SEAL `NTT` 正变换结果；
- `ciphertext` 用 `Encryptor::encrypt_symmetric` 生成（避免把非对称加密的公钥层 modulus switch 混进 KAT）；同时记录 `decrypted` 系数；
- `sum`/`product` 使用 `ciphertext` 的**两个独立拷贝**，不要用 `multiply(ct, ct)` 的平方特化；这样 `product` 锁定通用乘法路径，`square` 由单元测试单独覆盖；
- 输出 `params_bytes`：`EncryptionParameters::save` 的字节。

`tests/kat/loader.zig`：先用 `std.json.parseFromSlice` 解析到一个中间结构 `RawJson`（所有十六进制字段声明为 `[]const u8` 或 `[]const []const u8`），再调用 `parseHexU64`/`parseHexBytes` 分配并填充下面的 `RawScenario`；不要把十六进制字符串直接声明成 `u64`/`[]u64`，`std.json` 不会自动做这种转换。

```zig
pub const RawScenario = struct {
    allocator: std.mem.Allocator,
    seal_commit: []u8,
    poly_modulus_degree: usize,
    scheme: u8,
    coeff_modulus: []u64,
    plain_modulus: u64,
    seed: [8]u64,
    params_bytes: []u8,
    parms_id: [4]u64,
    secret_key: []u8,
    public_key: []u8,
    relin_keys: []u8,
    plaintext: []u8,
    ciphertext: []u8,
    sum: []u8,
    product: []u8,
    product_relin: []u8,
    decrypted_sum: []u64,
    decrypted_product_relin: []u64,
    noise_budget: u32,
    ntt_modulus: u64,
    ntt_input: []u64,
    ntt_output: []u64,
    prng_prefix: []u8,
    pub fn deinit(self: *RawScenario) void { ... }
};
```

实现 `parseHexU64`/`parseHexBytes`，所有分配用传入 allocator。

**Step 4: 构建 oracle、生成 KAT、运行测试**

```bash
# SEAL_ROOT 必须是 SEAL 4.7.3 源码目录的绝对路径；相对路径会被 CMake
# 按 tests/oracle/ 解析，容易指错。
export SEAL_REF="E:/Desktop/创作/ziglang/seal-ref"
cmake -S tests/oracle -B tests/oracle/build \
  -DSEAL_ROOT="$SEAL_REF" -DCMAKE_BUILD_TYPE=Release
cmake --build tests/oracle/build --config Release
./tests/oracle/build/seal_oracle bfv-scenario tests/kat/bfv_p1.json
zig build test
```

Expected: PASS；`bfv_p1.json` 已生成。oracle 必须按固定顺序生成：secret → public → relin → `encrypt_symmetric` ciphertext → add/product/product_relin，并把这些字节原样写入 JSON。

**Step 5: 提交**

```bash
git add tests/oracle tests/kat tests/integration.zig
git commit -m "test: add SEAL 4.7.3 oracle and P1 KAT"
```

---

### Task 3: 哈希与 PRNG

**Files:**
- Create: `src/hash.zig`, `src/random.zig`
- Modify: `src/root.zig`
- Test: `src/hash.zig`、`src/random.zig`

**Interfaces:**
- Produces:
  - `hash.ParmsId = [4]u64`
  - `hash.parmsId(words: []const u64) ParmsId`
  - `hash.blake2b256(data: []const u8) [32]u8`
  - `random.Seed = [8]u64`
  - `random.PrngType = enum(u8) { unknown = 0, blake2xb = 1, shake256 = 2 }`
  - `random.Blake2xbPrng.init(seed: Seed) Blake2xbPrng`
  - `random.Blake2xbPrng.fill(self, out: []u8) void`
  - `random.Blake2xbPrng.nextU64(self) u64`

- [ ] **Step 1: 写失败测试**

`src/hash.zig`：

```zig
test "Blake2b-256 test vector" {
    const d = blake2b256("abc");
    try std.testing.expectEqualSlices(u8, &.{
        0xbd, 0xdd, 0x81, 0x3c, 0x63, 0x42, 0x39, 0x72,
        0x31, 0x71, 0xef, 0x3f, 0xee, 0x98, 0x57, 0x9b,
        0x94, 0x96, 0x4e, 0x3b, 0xb1, 0xcb, 0x3e, 0x42,
        0x72, 0x62, 0xc8, 0xc0, 0x68, 0xd5, 0x23, 0x19,
    }, &d);
}

test "parmsId hashes little-endian u64 words" {
    // BFV(1), N=2048, plain=65537 的输入；digest 再按小端读成 4 个 u64。
    const id = parmsId(&.{ 1, 2048, 65537 });
    try std.testing.expectEqualSlices(u64, &.{
        0xa718067b41859489,
        0xff8d37e28e9ed6ba,
        0xd882d65ef2566b54,
        0xc8a3e7b6012a427b,
    }, &id);
}
```

`src/random.zig`：

```zig
test "Blake2xb is deterministic and seed-sensitive" {
    const seed: Seed = .{ 0x0123456789abcdef, 0xfedcba9876543210, 0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444, 0x5555555555555555, 0x6666666666666666 };
    var a = Blake2xbPrng.init(seed);
    var b = Blake2xbPrng.init(seed);
    var out_a: [32]u8 = undefined;
    var out_b: [32]u8 = undefined;
    a.fill(&out_a);
    b.fill(&out_b);
    try std.testing.expectEqualSlices(u8, &out_a, &out_b);

    var c = Blake2xbPrng.init(.{0} ** 8);
    var out_c: [32]u8 = undefined;
    c.fill(&out_c);
    try std.testing.expect(!std.mem.eql(u8, &out_a, &out_c));
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: 编译失败，`hash`/`random` 未实现。

**Step 3: 实现**

- `blake2b256` 用 `std.crypto.hash.blake2.Blake2b256`。
- `parmsId`：把 `words` 按小端 `u64` 序列做 Blake2b-256，再把 32 字节按 8 字节小端读成 `[4]u64`；SEAL 把全零块保留给“非 NTT 明文”，因此实现里用 `std.debug.assert(id != .{0,0,0,0})`（概率可忽略，不把它做成公开错误路径）。
- `Blake2xbPrng`：按 SEAL `util/blake2xb.c` 与 `Blake2xbPRNG` 的语义实现：
  - seed 为 **64 字节**（8 个 `u64`，按小端序列化）；
  - 内部 buffer 为 **4096 字节**（不是 64 字节），`counter` 为 `u64`；
  - 每次 refill 调用 keyed BLAKE2xb：输出 4096 字节，输入为 8 字节小端 `counter`，key 为 64 字节 seed，`counter += 1`；
  - `fill` 保留 buffer 偏移，跨调用连续取字节；`nextU64` 从 `fill` 取 8 字节小端，**不能**每次重新生成 block。
  - 这些细节直接决定 `prng_prefix` KAT；buffer 大小或 counter 语义错了，前 128 字节就会不同。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS；随后在 Task 2 的 KAT 测试中把 `prng_prefix` 前 16 字节加入断言。

**Step 5: 提交**

```bash
git add src/hash.zig src/random.zig src/root.zig
git commit -m "feat: add parms_id hash and Blake2xb PRNG"
```

---

### Task 4: u64/limb 基础算术

**Files:**
- Create: `src/core/uint.zig`
- Test: `src/core/uint.zig`

**Interfaces:**
- Produces:
  - `uint.mulWide(a: u64, b: u64) u128`
  - `uint.addCarry(a: u64, b: u64, carry: *u1) u64`
  - `uint.subBorrow(a: u64, b: u64, borrow: *u1) u64`
  - `uint.bitLength(x: u64) u7`
  - `uint.powMod(base: u64, exp: u64, modulus: u64) u64`
  - `uint.addLimbs(out: []u64, a: []const u64, b: []const u64) u1`
  - `uint.subLimbs(out: []u64, a: []const u64, b: []const u64) u1`
  - `uint.mulLimbs(out: []u64, a: []const u64, b: []const u64) void`
  - `uint.divModLimbs(q: []u64, r: []u64, a: []const u64, b: []const u64) Error!void`

- [ ] **Step 1: 写失败测试**

```zig
test "wide multiply" {
    try std.testing.expectEqual(@as(u128, 0x1fffffffffffffffe), mulWide(std.math.maxInt(u64), 2));
}

test "carry and borrow" {
    var c: u1 = 0;
    try std.testing.expectEqual(@as(u64, 0), addCarry(std.math.maxInt(u64), 1, &c));
    try std.testing.expectEqual(@as(u1, 1), c);

    var b: u1 = 0;
    try std.testing.expectEqual(std.math.maxInt(u64), subBorrow(0, 1, &b));
    try std.testing.expectEqual(@as(u1, 1), b);
}

test "powMod" {
    try std.testing.expectEqual(@as(u64, 24), powMod(2, 10, 1000));
    try std.testing.expectEqual(@as(u64, 1), powMod(3, 0, 7));
    try std.testing.expectEqual(@as(u64, 0), powMod(0, 2, 7));
}

test "limb add carry propagates" {
    var out: [2]u64 = undefined;
    const carry = addLimbs(&out, &.{ std.math.maxInt(u64), std.math.maxInt(u64) }, &.{ 1, 0 });
    try std.testing.expectEqual(@as(u1, 1), carry);
    try std.testing.expectEqualSlices(u64, &.{ 0, 0 }, &out);
}

test "limb divide 2^64 by 3" {
    var q: [2]u64 = undefined;
    var r: [2]u64 = undefined;
    try divModLimbs(&q, &r, &.{ 0, 1 }, &.{ 3, 0 });
    // q = floor(2^64 / 3) = 0x5555555555555555, r = 1
    try std.testing.expectEqualSlices(u64, &.{ 0x5555555555555555, 0 }, &q);
    try std.testing.expectEqualSlices(u64, &.{ 1, 0 }, &r);
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `uint` 未定义。

**Step 3: 实现**

- `mulWide` 用 `@as(u128, a) * b`。
- `addCarry`/`subBorrow` 用 `@addWithOverflow`/`@subWithOverflow`。
- `mulLimbs` 用学校乘法，`out` 长度至少 `a.len + b.len`；输出前清零。
- `divModLimbs` 用二进制长除法或 Knuth D；P1 正确优先，允许慢。
- 所有函数对 `out.len`/`a.len` 关系做 `std.debug.assert`；公开边界不接收不可信长度。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS。

**Step 5: 提交**

```bash
git add src/core/uint.zig
git commit -m "feat: add limb arithmetic primitives"
```

---

### Task 5: 小模算术（Barrett / Montgomery 等价）

**Files:**
- Create: `src/core/mod_arith.zig`
- Test: `src/core/mod_arith.zig`

**Interfaces:**
- Produces:
  - `mod_arith.Operand = struct { operand: u64, quotient: u64 }`（对应 SEAL `MultiplyUIntModOperand`；没有 `correction` 字段）
  - `mod_arith.precomputeOperand(value: u64, modulus: u64) Operand`
  - `mod_arith.multiplyMod(a: u64, b: u64, modulus: u64) u64`
  - `mod_arith.multiplyOperand(a: u64, op: Operand, modulus: u64) u64`
  - `mod_arith.addMod(a: u64, b: u64, modulus: u64) u64`
  - `mod_arith.subMod(a: u64, b: u64, modulus: u64) u64`
  - `mod_arith.negateMod(a: u64, modulus: u64) u64`
  - `mod_arith.tryInvert(a: u64, modulus: u64) ?u64`

- [ ] **Step 1: 写失败测试**

```zig
test "multiplyMod matches u128 reference (exhaustive for small primes)" {
    const primes = [_]u64{ 3, 5, 7, 17, 97 };
    for (primes) |q| {
        var a: u64 = 0;
        while (a < q) : (a += 1) {
            var b: u64 = 0;
            while (b < q) : (b += 1) {
                const expected: u64 = @intCast((@as(u128, a) * b) % q);
                try std.testing.expectEqual(expected, multiplyMod(a, b, q));
                try std.testing.expectEqual(expected, multiplyOperand(a, precomputeOperand(b, q), q));
            }
        }
    }
}

test "multiplyMod matches u128 reference (sampled for 65537)" {
    var x: u64 = 0x12345678;
    for (0..2048) |_| {
        x = x *% 6364136223846793005 +% 1;
        const a = x % 65537;
        x = x *% 6364136223846793005 +% 1;
        const b = x % 65537;
        const expected: u64 = @intCast((@as(u128, a) * b) % 65537);
        try std.testing.expectEqual(expected, multiplyMod(a, b, 65537));
        try std.testing.expectEqual(expected, multiplyOperand(a, precomputeOperand(b, 65537), 65537));
    }
}

test "mod inverse" {
    try std.testing.expectEqual(@as(?u64, 5), tryInvert(3, 7));
    try std.testing.expectEqual(@as(?u64, null), tryInvert(2, 4));
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `mod_arith` 未定义。

**Step 3: 实现**

- `multiplyMod` 先实现为 `@intCast((@as(u128, a) * b) % modulus)`，作为正确性基线。
- `Operand` 的预计算按 SEAL `uintarithsmallmod.h` 的 `MultiplyUIntModOperand` 语义移植：`quotient = floor(operand * 2^64 / modulus)`，只有 `operand`/`quotient` 两个字段；`multiplyOperand` 必须与 `multiplyMod` 对所有测试值一致。
- `addMod`/`subMod` 用 `if (a >= modulus - b)` 等条件，避免 `a+b` 溢出。
- `tryInvert` 用扩展欧几里得；`a == 0` 或 `gcd != 1` 返回 null。
- 模数必须 >1；若 `modulus <= 1`，测试/调用方负责，函数内部 `std.debug.assert`。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS。

**Step 5: 提交**

```bash
git add src/core/mod_arith.zig
git commit -m "feat: add modular arithmetic with precomputed operands"
```

---

### Task 6: 数论（素性、原根、NTT 素数生成）

**Files:**
- Create: `src/core/numth.zig`
- Test: `src/core/numth.zig`

**Interfaces:**
- Produces:
  - `numth.isPrime(n: u64) bool`
  - `numth.tryMinimalPrimitiveRoot(prime: u64, power: u64) ?u64`
  - `numth.getPrimes(allocator, factor: u64, bit_size: u8, count: usize) Error![]u64`（确定性；对应 SEAL `util::get_primes`）

- [ ] **Step 1: 写失败测试**

```zig
test "primality basics" {
    try std.testing.expect(!isPrime(0));
    try std.testing.expect(!isPrime(1));
    try std.testing.expect(isPrime(2));
    try std.testing.expect(isPrime(65537));
    try std.testing.expect(!isPrime(65536));
    try std.testing.expect(!isPrime(561)); // Carmichael
}

test "minimal primitive root" {
    const p: u64 = 65537;
    const g = tryMinimalPrimitiveRoot(2 * 8, p).?;
    try std.testing.expectEqual(@as(u64, 1), powMod(g, 2 * 8, p));
    try std.testing.expect(g != 1);
    try std.testing.expect(powMod(g, 8, p) != 1); // 阶必须正好是 2N
}

test "getPrimes is deterministic and matches SEAL order" {
    const allocator = std.testing.allocator;
    const ps = try getPrimes(allocator, 2 * 2048, 27, 2);
    defer allocator.free(ps);
    // getPrimes 自身按降序返回；CoeffModulus::Create 再从尾部取，所以最终顺序见 Task 11。
    try std.testing.expectEqualSlices(u64, &.{ 134176769, 134111233 }, ps);
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `numth` 未定义。

**Step 3: 实现**

- Miller-Rabin：对 `<2^64` 使用确定性基组 `{2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37}`。
- `tryMinimalPrimitiveRoot(prime, power)`：按 SEAL `numth.cpp` 的 `try_minimal_primitive_root` 实现，`power` 必须是 `prime-1` 的因子。
- `getPrimes`：**不是随机生成**。按 SEAL `util/numth.cpp::get_primes` 精确实现：
  - `value = ((1 << bit_size) - 1) / factor * factor + 1`；
  - 从 `value` 开始每次减 `factor`，只收集 `isPrime(value)` 的值；
  - 下界是 `1 << (bit_size - 1)`，且 `value > lower_bound`；
  - 返回顺序是**从大到小**。
- 这个顺序会决定 `CoeffModulus::Create` 的返回顺序，进而决定 `parms_id` 与 KAT 字节；不能改成“随机素数”或升序。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS。

**Step 5: 提交**

```bash
git add src/core/numth.zig
git commit -m "feat: add primality, primitive roots and NTT prime generation"
```

---

### Task 7: NTT

**Files:**
- Create: `src/core/ntt.zig`
- Test: `src/core/ntt.zig`

**Interfaces:**
- Produces:
  - `ntt.NttTables.init(allocator, modulus: u64, degree: usize) Error!NttTables`
  - `ntt.NttTables.deinit(self: *NttTables) void`
  - `ntt.forward(tables: *const NttTables, poly: []u64) void`
  - `ntt.inverse(tables: *const NttTables, poly: []u64) void`

- [ ] **Step 1: 写失败测试**

```zig
fn naiveNegacyclicMul(allocator, a, b, modulus) ![]u64 { ... } // O(N^2)

test "NTT roundtrip" {
    const allocator = std.testing.allocator;
    var tables = try NttTables.init(allocator, 65537, 8);
    defer tables.deinit();

    const poly = try allocator.dupe(u64, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    defer allocator.free(poly);

    forward(&tables, poly);
    inverse(&tables, poly);
    try std.testing.expectEqualSlices(u64, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, poly);
}

test "NTT multiplication equals naive negacyclic convolution" {
    // 对 N=8、modulus=65537 的随机 a/b：
    // forward(a); forward(b); pointwise multiply; inverse; compare naive.
}

test "NTT matches SEAL KAT" {
    // 用 tests/kat/bfv_p1.json 的 ntt_modulus/ntt_input/ntt_output 对照。
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `NttTables` 未定义。

**Step 3: 实现**

- `NttTables.init`：用 `numth.tryMinimalPrimitiveRoot(2*degree, modulus)` 得到本原根，预计算 `roots`/`inv_roots`（长度 `degree`）。
- `forward`/`inverse`：按 SEAL `ntt.cpp` 的 Harvey 蝶形实现；先写正确版本，`std.debug.assert(poly.len == tables.degree)`。
- 逆变换包含 `n^{-1} mod q` 缩放。
- 与 KAT 对照时必须逐元素一致。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS。

**Step 5: 提交**

```bash
git add src/core/ntt.zig
git commit -m "feat: add negacyclic NTT with Harvey butterflies"
```

---

### Task 8: RNS 基与基转换

**Files:**
- Create: `src/core/views.zig`, `src/core/rns.zig`
- Test: `src/core/views.zig`、`src/core/rns.zig`

**Interfaces:**
- Produces:
  - `views.PolyView = struct { data: []u64, degree: usize, init(...) Error!PolyView }`
  - `views.RnsView = struct { data: []u64, degree: usize, base_size: usize, init(...) Error!RnsView, poly(i) []u64, constPoly(i) []const u64 }`
  - `rns.RnsBase.init(allocator, moduli: []const u64) Error!RnsBase`
  - `rns.RnsBase.deinit`
  - `rns.RnsBase.size() usize`
  - `rns.BaseConverter.init(allocator, ibase: RnsBase, obase: RnsBase) Error!BaseConverter`
  - `rns.BaseConverter.deinit`
  - `rns.BaseConverter.fastConvert(self, input: RnsView, output: RnsView) void`

- [ ] **Step 1: 写失败测试**

```zig
test "RnsView slices" {
    var data: [6]u64 = .{ 1, 2, 3, 4, 5, 6 };
    const v = try RnsView.init(&data, 3);
    try std.testing.expectEqualSlices(u64, &.{ 1, 2, 3 }, v.poly(0));
    try std.testing.expectEqualSlices(u64, &.{ 4, 5, 6 }, v.poly(1));
}

test "base conversion matches the SEAL fast-convert formula" {
    const allocator = std.testing.allocator;
    var ibase = try RnsBase.init(allocator, &.{ 3, 5 });
    defer ibase.deinit();
    var obase = try RnsBase.init(allocator, &.{ 7, 11 });
    defer obase.deinit();
    var conv = try BaseConverter.init(allocator, ibase, obase);
    defer conv.deinit();

    // 输入 x ≡ 1 mod 3, x ≡ 2 mod 5。SEAL fast_convert 的中间值为
    // 22 = 7 + 15；它保留 q 的倍数，交给 RNSTool 的 fastFloor 修正。
    var in_data: [2 * 4]u64 = undefined;
    var out_data: [2 * 4]u64 = undefined;
    for (0..4) |i| {
        in_data[i] = 1;
        in_data[4 + i] = 2;
    }
    const in = try RnsView.init(&in_data, 4);
    const out = try RnsView.init(&out_data, 4);
    conv.fastConvert(in, out);
    // 22 mod 7 = 1; 22 mod 11 = 0
    for (0..4) |i| {
        try std.testing.expectEqual(@as(u64, 1), out_data[i]);
        try std.testing.expectEqual(@as(u64, 0), out_data[4 + i]);
    }
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `views`/`rns` 未定义。

**Step 3: 实现**

- `RnsBase`：保存 `moduli`、`base_prod`（limb 数组）、每个 punctured product（limb 数组）、逆元（u64）；用 `core.uint` 做大整数乘/模。
- `BaseConverter`：按 SEAL `BaseConverter::initialize/fast_convert_block` 实现；输入/输出布局为 modulus-major。
- 输入系数必须已按输入基约简；先写慢速逐系数版本，正确优先。
- `fastConvert` 允许 `input.degree == output.degree`，base 大小可不同。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS；再加一个 N=2048 的随机对照测试（与 big-int 参考）。

**Step 5: 提交**

```bash
git add src/core/views.zig src/core/rns.zig
git commit -m "feat: add RNS bases and base conversion"
```

---

### Task 9: RNSTool（BFV key switching / 解密辅助）

**Files:**
- Create: `src/core/rnstool.zig`
- Test: `src/core/rnstool.zig`

**Interfaces:**
- Produces:
  - `rnstool.RnsTool.init(allocator, poly_degree: usize, coeff_modulus: []const u64, plain_modulus: u64) Error!RnsTool`
  - `rnstool.RnsTool.deinit`
  - `rnstool.RnsTool.baseQ/baseB/baseBsk/baseBskMTilde/baseTGamma`（只读访问器，测试与 Evaluator/解密需要）
  - `rnstool.RnsTool.baseBskNttTables`（`[]NttTables`）
  - `rnstool.RnsTool.fastbconvSk(self, input: RnsView, output: RnsView) void`
  - `rnstool.RnsTool.smMrq(self, input: RnsView, output: RnsView, lazy_output: bool) void`
  - `rnstool.RnsTool.fastFloor(self, input: RnsView, output: RnsView) void`
  - `rnstool.RnsTool.fastbconvMTilde(self, input: RnsView, output: RnsView) void`
  - `rnstool.RnsTool.fastbconvMTildeSmMrq(self, input: RnsView, output: RnsView, lazy_output: bool) void`
  - `rnstool.RnsTool.inverseNttMultiplyTFastFloorFastbconvSk(self, input_q: RnsView, input_Bsk: RnsView, base_q_ntt_tables: []const NttTables, input_montgomery_form: bool, output: RnsView) void`
  - `rnstool.RnsTool.divideAndRoundQLast(self, input: RnsView, output: RnsView) void`（output 基大小为 q.size()-1）
  - `rnstool.RnsTool.decryptScaleAndRound(self, phase: RnsView, output: PolyView) void`

- [ ] **Step 1: 写失败测试**

```zig
test "RNSTool constructs bases for BFV" {
    const allocator = std.testing.allocator;
    // 12289 与 40961 都是素数，且 ≡1 mod 4096（N=2048 的 NTT 条件）。
    var tool = try RnsTool.init(allocator, 2048, &.{ 12289, 40961 }, 65537);
    defer tool.deinit();
    try std.testing.expectEqual(@as(usize, 2), tool.base_q.size());
    try std.testing.expect(tool.base_bsk.size() >= tool.base_b.size());
}

test "divideAndRoundQLast matches big-int reference" {
    // 用 1 个 coeff modulus、小 N、手工输入，按 SEAL 公式计算期望值。
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `rnstool` 未定义。

**Step 3: 实现**

- 按 SEAL 4.7.3 `RNSTool::initialize` 精确构造：
  - `base_q = RNSBase(coeff_modulus)`；
  - `m_tilde = 2^32`；
  - `total_coeff_bit_count = bitLength(prod(q_i))`（SEAL 的 `get_significant_bit_count_uint(q.base_prod())`）；
  - `base_B_size = q.size()`，当 `32 + t.bit_count + total_coeff_bit_count >= 61 * q.size() + 61` 时加 1；
  - `base_Bsk_m_tilde_size = base_B_size + 2`；
  - `baseconv_primes = getPrimes(2 * N, 61, base_Bsk_m_tilde_size)`；
  - `m_sk = baseconv_primes[0]`，`gamma = baseconv_primes[1]`；
  - `base_B` 取后续 `base_B_size` 个素数（按 `getPrimes` 返回顺序），`base_Bsk = base_B ∪ {m_sk}`，`base_Bsk_m_tilde = base_Bsk ∪ {m_tilde}`；
  - `base_t_gamma = {t, gamma}`（BFV 解密/缩放使用）；
  - 用同样的 4.7.3 逻辑（`required = 5 + t.bit_count + log2(N) + total_coeff_bit_count`；逐次乘入 `base_B` 素数并比较 `bitLength(prod(B)*m_sk)`）收紧 `base_B_size`。
- `fastbconvSk`、`smMrq`、`fastFloor`、`fastbconvMTilde`、`fastbconvMTildeSmMrq`、`inverseNttMultiplyTFastFloorFastbconvSk` 按 `rns.cpp` 逐函数移植；输入/输出为 `RnsView`。
- `fastbconvMTildeSmMrq` 的 `lazy_output` 必须保留，因为 BFV 乘法依赖 `[0, 3m)` 的惰性范围；提前完全归约会改变结果字节。
- `divideAndRoundQLast` 按 `divide_and_round_q_last` 实现（普通版本；NTT 版本 P1 可不做）。
- `decryptScaleAndRound` 按 `decrypt_scale_and_round` 实现。
- 所有函数先写逐系数版本，性能后置。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS；用 Task 2 KAT 的 BFV 端到端结果最终验证。

**Step 5: 提交**

```bash
git add src/core/rnstool.zig
git commit -m "feat: add RNSTool operations for BFV key switching"
```

---

### Task 10: 多项式运算

**Files:**
- Create: `src/core/poly.zig`
- Test: `src/core/poly.zig`

**Interfaces:**
- Produces:
  - `poly.addMod(a: PolyView, b: PolyView, out: PolyView, q: u64) void`
  - `poly.subMod(...) void`
  - `poly.negateMod(a, out, q) void`
  - `poly.multiplyScalarMod(a, scalar, out, q) void`
  - `poly.nttMultiply(a, b, out, tables) void`（输入/输出同一 NTT 域）

- [ ] **Step 1: 写失败测试**

```zig
test "poly add/sub/negate" {
    var a: [4]u64 = .{ 1, 2, 3, 4 };
    var b: [4]u64 = .{ 4, 3, 2, 1 };
    var out: [4]u64 = undefined;
    const va = try PolyView.init(&a, 4);
    const vb = try PolyView.init(&b, 4);
    const vo = try PolyView.init(&out, 4);
    addMod(va, vb, vo, 5);
    try std.testing.expectEqualSlices(u64, &.{ 0, 0, 0, 0 }, &out);
    subMod(va, vb, vo, 5);
    try std.testing.expectEqualSlices(u64, &.{ 2, 4, 1, 3 }, &out);
}

test "NTT-domain pointwise multiply equals inverse of forward product" {
    // forward(a), forward(b), nttMultiply, inverse, 与 naive negacyclic 对照。
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `poly` 未定义。

**Step 3: 实现**

- 所有函数要求 `a.degree == b.degree == out.degree`；否则 `std.debug.assert`。
- `addMod`/`subMod` 用 `mod_arith`，逐系数。
- `nttMultiply` 逐系数 `multiplyMod(a[i], b[i], tables.modulus)`。
- 不做别名处理；P1 文档化“输入输出不得重叠”。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS。

**Step 5: 提交**

```bash
git add src/core/poly.zig
git commit -m "feat: add small-modulus polynomial operations"
```

---

### Task 11: 序列化基础、模数与加密参数

**Files:**
- Create: `src/serialization.zig`, `src/modulus.zig`, `src/params.zig`
- Modify: `src/root.zig`
- Test: `src/serialization.zig`、`src/modulus.zig`、`src/params.zig`

**Interfaces:**
- Produces:
  - `serialization.ComprMode = enum(u8) { none = 0 }`
  - `serialization.Header`
  - `serialization.Writer` / `serialization.Reader`
  - `serialization.writeHeader/readHeader/writeDynArrayU64/readDynArrayU64`
  - `modulus.Modulus = struct { value: u64, bit_count: u8, init(value) Error!Modulus, isPrime(self) bool, saveSize/save/load }`
  - `modulus.CoeffModulus.create(allocator, degree, bit_sizes: []const u8) Error![]Modulus`（确定性，无 rng）
  - `modulus.PlainModulus.batching(allocator, degree, bit_size: u8) Error!Modulus`（确定性，无 rng）
  - `params.Scheme = enum(u8) { none = 0, bfv = 1, ckks = 2, bgv = 3 }`
  - `params.EncryptionParameters.init(allocator, scheme) Error!EncryptionParameters`
  - `EncryptionParameters.deinit/setPolyModulusDegree/setCoeffModulus/setPlainModulus/parmsId/saveSize/save/load`

- [ ] **Step 1: 写失败测试**

```zig
test "header roundtrip" {
    var buf: [16]u8 = undefined;
    var w = Writer{ .buf = &buf };
    try writeHeader(&w, .{ .size = 16 + 8 });
    try std.testing.expectEqual(@as(usize, 16), w.pos);
    var r = Reader{ .buf = &buf };
    const h = try readHeader(&r);
    try std.testing.expectEqual(@as(u16, 0xA15E), h.magic);
    try std.testing.expectEqual(@as(u64, 24), h.size);
}

test "Modulus accepts zero and internal 61-bit values, rejects >61 bits and 1" {
    const zero = try Modulus.init(0);
    try std.testing.expect(zero.isZero());
    try std.testing.expectError(error.InvalidArgument, Modulus.init(1));
    try std.testing.expectError(error.InvalidArgument, Modulus.init(@as(u64, 1) << 62));
    // 61-bit 是 SEAL 内部模数上限；用户 coeff modulus 的 60 位限制在 EncryptionParameters 里。
    const internal = try Modulus.init(@as(u64, 1) << 60);
    try std.testing.expectEqual(@as(u8, 61), internal.bit_count);
    const m = try Modulus.init(65537);
    try std.testing.expectEqual(@as(u8, 17), m.bit_count);
    try std.testing.expect(m.isPrime());
}

test "CoeffModulus.create matches SEAL order" {
    const allocator = std.testing.allocator;
    const mods = try CoeffModulus.create(allocator, 2048, &.{ 27, 27 });
    defer allocator.free(mods); // Modulus 只有 u64 字段，不需要逐个 deinit
    try std.testing.expectEqual(@as(usize, 2), mods.len);
    try std.testing.expectEqual(@as(u64, 134111233), mods[0].value);
    try std.testing.expectEqual(@as(u64, 134176769), mods[1].value);
}

test "parmsId is Blake2b-256 of the LE word sequence" {
    // 手写 [1, 2048, 65537] 的 24 字节小端序列，调用 hash.blake2b256；
    // 断言 parmsId(&.{1, 2048, 65537}) 的 32 字节与 digest 逐字节一致。
    // 与 SEAL KAT 的 parms_id 对照放在 Task 21 的集成测试。
}

test "Modulus and EncryptionParameters serialize with nested headers" {
    // Modulus.saveSize == 16 + 8；save/load 值不变。
    // EncryptionParameters.save 的字节长度 == 16 + 1 + 8 + 8
    //   + (16+8)*coeff_count + (16+8)；与 KAT params_bytes 的对照放在 Task 21。
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `serialization`/`modulus`/`params` 未定义。

**Step 3: 实现**

- `serialization.Writer`/`Reader`：字段 `buf`、`pos`；写越界/读越界返回 `error.InvalidArgument`；整数小端；`f64` 用 `@bitCast` 到 `u64`。
- `serialization.Header`：`magic`、`header_size`、`version_major=4`、`version_minor=0`、`compr_mode=.none`、`reserved=0`、`size`。`writeHeader` 写 16 字节；`readHeader` 校验 magic/header_size/compr_mode/size。
- `writeDynArrayU64`：嵌套头 `size = 16 + 8 + data.len*8` + `u64 size` + 每个 `u64`；`readDynArrayU64` 反向并受 `bound` 限制。
- `Modulus.init`：1 或 >**61** 位返回 `error.InvalidArgument`；**0 是合法的 SEAL “zero settings”**，用于未设置的 plain modulus，`bit_count = 0`。`bit_count` 用 `bitLength`。61 位是 SEAL 内部模数上限（RNSTool 的 `m_sk`/`gamma`/`B` 基）；用户 coeff/plain modulus 的 60 位限制在 `EncryptionParameters.set*` 中检查。
- `Modulus.save`：`writeHeader(.size=24)` + `u64 value`；`load` 反向。`saveSize = 16 + 8`。
- `CoeffModulus.create`：按 SEAL `CoeffModulus::Create` 精确移植：
  - 按 bit size 计数；对每个 size 调用 `numth.getPrimes(2*N, size, count)`；
  - 输出按输入 `bit_sizes` 顺序，每个 size 从该表**尾部**取（`pop`），因此 `{27,27}` 的实际顺序是 `[134111233, 134176769]`；
  - 不随机、不排序、不去重（SEAL 允许相同 bit size 的重复素数，但 `getPrimes` 本身返回不同素数）。
- `PlainModulus.batching`：等价于 `CoeffModulus.create(degree, &.{bit_size})[0]`。
- `EncryptionParameters`：持有 `coeff_modulus: []Modulus`，`deinit` 释放；setter 复制/分配；`parmsId` 构造 `[scheme, N, moduli..., plain]` 的 u64 序列并调用 `hash.parmsId`。
- `EncryptionParameters.save`：外层头 + `scheme u8` + `N u64` + `coeff_count u64` + 每个 `Modulus.save` + `plain_modulus.save`；`saveSize` 按嵌套头累加。`load` 反向并校验 count/位数。
- `setCoeffModulus` 校验 count ≤256、每个 ≤60 位；`setPolyModulusDegree` 校验 2 的幂与范围（NTT 条件留给 context）。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS。

**Step 5: 提交**

```bash
git add src/serialization.zig src/modulus.zig src/params.zig src/root.zig
git commit -m "feat: add SEAL header serialization, modulus and encryption parameters"
```

---

### Task 12: SealContext 与 ContextData

**Files:**
- Create: `src/context.zig`
- Modify: `src/root.zig`
- Test: `src/context.zig`

**Interfaces:**
- Produces:
  - `context.ParmsId = [4]u64`
  - `context.ParmsId.zero`
  - `context.Qualifiers = struct { parameters_set, using_fft, using_ntt, using_batching, using_fast_plain_lift, using_descending_modulus_chain, sec_level, error: ?ParamError }`
  - `context.ContextData = struct { params: EncryptionParameters, parms_id: ParmsId, qualifiers: Qualifiers, ntt_tables: []NttTables, rns_tool: RnsTool, coeff_div_plain_modulus: []u64, upper_half_increment: []u64, plain_upper_half_increment: []u64, plain_upper_half_threshold: u64, coeff_modulus_mod_plain_modulus: u64 }`
  - `context.SealContext.init(allocator, params: *const EncryptionParameters, expand_chain: bool, sec_level: SecLevel) Error!SealContext`（克隆参数，调用方保留 `params` 所有权）
  - `SealContext.deinit`
  - `SealContext.firstContextData/lastContextData/getContextData/keyParmsId/firstParmsId/lastParmsId/parametersSet`

- [ ] **Step 1: 写失败测试**

```zig
test "context builds chain for two moduli" {
    const allocator = std.testing.allocator;
    var params = try EncryptionParameters.init(allocator, .bfv);
    defer params.deinit();
    try params.setPolyModulusDegree(2048);
    // 0x7ffe0001 与 12289 都是素数，且 ≡1 mod 4096。
    try params.setCoeffModulus(&.{ try Modulus.init(0x7ffe0001), try Modulus.init(12289) });
    try params.setPlainModulus(try Modulus.init(65537));

    var ctx = try SealContext.init(allocator, &params, true, .tc128);
    defer ctx.deinit();

    try std.testing.expect(ctx.parametersSet());
    const first = ctx.firstParmsId();
    const key = ctx.keyParmsId();
    const last = ctx.lastParmsId();
    try std.testing.expect(!std.mem.eql(u64, &first, &key));
    try std.testing.expect(std.mem.eql(u64, &last, &first));
    try std.testing.expect(ctx.getContextData(key) != null);
}

test "context rejects invalid parameters" {
    // N=4097 -> error.InvalidParameters
    // coeff modulus 61 bits -> error.InvalidParameters
    // coeff modulus not ≡1 mod 2N -> error.InvalidParameters
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `context` 未定义。

**Step 3: 实现**

- `SealContext` 用堆分配的 `ArenaAllocator` 持有 `ContextData` 链、NTT 表、`RnsTool`；`deinit` 先逐个释放/由 arena 一次性释放，再销毁 arena。
- 每个数据层的 `RnsTool` 必须用 Task 9 的确定性 `getPrimes(2*N, 61, ...)` 构造；它决定 BFV 乘法的 `B`/`Bsk` 基，进而决定 KAT 的 `product` 字节。不要用随机素数或不同的 base 大小。
- 同时按 SEAL `ContextData` 计算 BFV 明文缩放所需的字段：
  - `Delta = prod(q_i) / t`（大整数），`coeff_div_plain_modulus[i] = Delta mod q_i`（**不是** `q_i / t`）；
  - `coeff_modulus_mod_plain_modulus = prod(q_i) mod t`；
  - `upper_half_increment[i] = (prod(q_i) mod t) mod q_i`；
  - `plain_upper_half_threshold = (t + 1) / 2`；
  - `plain_upper_half_increment`：若所有 `q_i > t` 则为每个 `q_i - t`，否则为 `prod(q) - t` 的 limb 数组；
  - 这些字段被 `multiply_add_plain_with_scaling_variant` / `multiply_plain` 使用，缺失会导致加密和明文运算结果错误。
- 校验：scheme 必须是 BFV（P1）；N 范围/2 的幂；coeff modulus 数量/位数/`p ≡ 1 mod 2N`；plain modulus 合法；安全级别（`security.maxBitCount`）。
- 链：从 key params 开始，逐层 pop 最后一个 coeff modulus，直到只剩 1 个或参数无效；`chain_index` 记录。
- qualifiers：`using_fft`/`using_ntt` 按 NTT 条件；`using_batching` 按 plain modulus ≡1 mod 2N；`using_fast_plain_lift` P1 设为 false（文档化）。
- `getContextData` 按 `ParmsId` 线性查找；P1 链短，无需哈希表。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS；加一个 `std.testing.allocator` 泄漏检查（`ctx.deinit` 后无泄漏）。

**Step 5: 提交**

```bash
git add src/context.zig src/root.zig
git commit -m "feat: add SealContext with modulus chain and qualifiers"
```

---

### Task 13: Plaintext

**Files:**
- Create: `src/plaintext.zig`
- Modify: `src/root.zig`
- Test: `src/plaintext.zig`

**Interfaces:**
- Produces:
  - `plaintext.Plaintext = struct { allocator, parms_id: ParmsId, coeff_count: usize, scale: f64, data: []u64, init/deinit/resize/isNttForm/saveSize/save/load }`

- [ ] **Step 1: 写失败测试**

```zig
test "Plaintext save/load matches KAT bytes" {
    // 用 KAT 的 plaintext 字节：Plaintext.load -> save -> 与原字节逐字节一致。
}

test "Plaintext load rejects truncation" {
    try std.testing.expectError(error.InvalidArgument, Plaintext.load(allocator, context, &.{0}));
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `plaintext` 未定义。

**Step 3: 实现**

- 复用 Task 11 的 `serialization.Writer/Reader/writeHeader/readHeader/writeDynArrayU64/readDynArrayU64`，不要重复实现。
- `Plaintext.saveSize` = `16 + 32 + 8 + 8 + 16 + 8 + coeff_count*8`；`save` 分配并写。
- `Plaintext.load` 的元数据校验必须与 SEAL `Plaintext::load_members` 一致，并允许 pure key level（SecretKey 复用同一条 load 路径）：
  - `parms_id == zero`（非 NTT）：`coeff_count <= N`；
  - `parms_id != zero`（NTT）：`parms_id` 必须在 context 中，且 `coeff_count == N * coeff_modulus_size(parms_id)`；
  - pure key level（`chain_index > first_context_data.chain_index`）允许 load，但后续作为普通 Plaintext 参与运算时必须由 valcheck 拒绝。
- `Plaintext` 的 `parms_id` 全零表示非 NTT。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS；KAT 字节逐字节一致。

**Step 5: 提交**

```bash
git add src/plaintext.zig src/root.zig
git commit -m "feat: add Plaintext with SEAL-compatible serialization"
```

---

### Task 14: Ciphertext

**Files:**
- Create: `src/ciphertext.zig`
- Modify: `src/root.zig`
- Test: `src/ciphertext.zig`

**Interfaces:**
- Produces:
  - `ciphertext.Ciphertext = struct { allocator, parms_id, is_ntt_form: bool, scale: f64, correction_factor: u64, size: usize, poly_modulus_degree: usize, coeff_modulus_size: usize, data: []u64, init/deinit/clone/reserve/resize/release/saveSize/save/load }`
  - `Ciphertext.totalCoeffCount(self) usize`
  - `Ciphertext.poly(self, index) []u64`

- [ ] **Step 1: 写失败测试**

```zig
test "Ciphertext save/load matches KAT bytes" {
    // KAT ciphertext bytes -> load -> save -> 逐字节一致。
}

test "Ciphertext rejects mismatched metadata" {
    // 构造 N 不匹配/coeff_modulus_size 不匹配/truncated 的字节，期望错误。
}

test "Ciphertext poly view" {
    // size=2, N=4, coeff_modulus_size=1 -> totalCoeffCount=8; poly(1) 指向后 4 个。
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `ciphertext` 未定义。

**Step 3: 实现**

- 字段顺序与 SEAL 一致；`data.len == size * poly_modulus_degree * coeff_modulus_size`。
- `saveSize` = `16 + 32 + 1 + 8 + 8 + 8 + 8 + 8 + (16 + 8 + data.len*8)`。
- `save` 写外层头 + 字段 + 嵌套 DynArray 头 + size + 数据；`load` 反向并校验：
  - `is_ntt_form` 只接受 0/1；
  - `size`/N/coeff size 非零且乘法不溢出；
  - `data` 长度与字段一致；
  - `correction_factor != 0`。
- P1 不支持种子密文；`load` 遇到 `0xFFFF...` 标记返回 `error.Unsupported`（P2 实现）。
- `clone` 深拷贝；P1 禁止输入输出别名。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS。

**Step 5: 提交**

```bash
git add src/ciphertext.zig src/root.zig
git commit -m "feat: add Ciphertext with SEAL-compatible serialization"
```

---

### Task 15: 密钥类型

**Files:**
- Create: `src/keys.zig`
- Modify: `src/root.zig`
- Test: `src/keys.zig`

**Interfaces:**
- Produces:
  - `keys.SecretKey = struct { allocator, data: []u64, parms_id: ParmsId, coeff_modulus_size: usize, init/deinit/saveSize/save/load }`
  - `keys.PublicKey = struct { allocator, ct: Ciphertext, init/deinit/saveSize/save/load }`
  - `keys.KSwitchKeys = struct { allocator, parms_id: ParmsId, keys: [][]PublicKey, init/deinit/saveSize/save/load }`
  - `keys.RelinKeys = struct { allocator, inner: KSwitchKeys, init/deinit/saveSize/save/load }`

- [ ] **Step 1: 写失败测试**

```zig
test "SecretKey load/save matches KAT" {
    // KAT secret_key bytes -> SecretKey.load -> save -> 逐字节一致。
}

test "RelinKeys dimensions and nested headers" {
    // load KAT relin_keys; expect keys.len >= 1; save 回原字节。
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `keys` 未定义。

**Step 3: 实现**

- `SecretKey` 是 `Plaintext` 语义：数据布局是 modulus-major 的 `N * coeff_modulus_size` 个系数；`save` 写 header + `parms_id` + `coeff_count`（等于 `N * coeff_modulus_size`）+ `scale` + DynArray；`load` 校验 `coeff_count % N == 0`，且 `coeff_count / N` 等于 context key 层的 coeff modulus 数量。
- `PublicKey` 是 `Ciphertext` 语义：直接复用 `Ciphertext.save/load`。
- `KSwitchKeys.save`：外层头 + `parms_id`(32) + `keys_dim1`(u64)，然后每个 key 的 `keys_dim2`(u64) + 每个 `PublicKey.save`（每个自带 header）。
- `load` 校验维度上限：`keys_dim1 <= N`，且每个 `keys_dim2 <= first_context_data` 的 `coeff_modulus_size`（对应 SEAL 的 `max_keys_dim2`）；两者都在 `reserve`/分配前检查，防止恶意流触发大分配。
- 分配/释放所有嵌套 slice；错误路径 `errdefer`。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS；KAT 字节逐字节一致。

**Step 5: 提交**

```bash
git add src/keys.zig src/root.zig
git commit -m "feat: add secret/public/relin key serialization"
```

---

### Task 16: RLWE 采样、加密/解密原语与密钥切换

**Files:**
- Create: `src/core/rlwe.zig`
- Test: `src/core/rlwe.zig`

**Interfaces:**
- Produces:
  - `rlwe.samplePolyTernary(allocator, rng, moduli: []const u64, degree: usize) Error![]u64`（返回 `moduli.len * degree` 个系数，modulus-major；每个值 ∈ {0, 1, q-1}）
  - `rlwe.samplePolyUniform(allocator, rng, moduli: []const u64, degree: usize) Error![]u64`（同样布局；每个分量 < 对应 q；按 SEAL 的预填充 + 拒绝采样顺序）
  - `rlwe.samplePolyCbd(allocator, rng, moduli: []const u64, degree: usize) Error![]u64`（SEAL 默认噪声分布：CBD，每系数 6 字节，掩码 `0x1F`）
  - `rlwe.encryptZeroSymmetric(allocator, context, parms_id, is_ntt_form: bool, secret_key, seed: random.Seed) Error!Ciphertext`
  - `rlwe.encryptZeroAsymmetric(allocator, context, parms_id, is_ntt_form: bool, public_key, seed: random.Seed) Error!Ciphertext`
  - `rlwe.decryptBfv(allocator, context, ct: *const Ciphertext, secret_key: *const SecretKey) Error!Plaintext`
  - `rlwe.keySwitch(allocator, context, ct: *const Ciphertext, keys: *const KSwitchKeys, key_index: usize) Error!Ciphertext`

- [ ] **Step 1: 写失败测试**

```zig
test "ternary sampling is per-modulus {0,1,q-1}" {
    var rng = random.Blake2xbPrng.init(.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const moduli = [_]u64{ 12289, 40961 };
    const poly = try samplePolyTernary(std.testing.allocator, &rng, &moduli, 64);
    defer std.testing.allocator.free(poly);
    for (moduli, 0..) |q, j| {
        for (poly[j * 64 ..][0..64]) |c| {
            try std.testing.expect(c == 0 or c == 1 or c == q - 1);
        }
    }
}

test "uniform sampling is per-modulus reduced" {
    var rng = random.Blake2xbPrng.init(.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const moduli = [_]u64{ 12289, 40961 };
    const poly = try samplePolyUniform(std.testing.allocator, &rng, &moduli, 64);
    defer std.testing.allocator.free(poly);
    for (moduli, 0..) |q, j| {
        for (poly[j * 64 ..][0..64]) |c| try std.testing.expect(c < q);
    }
}

test "CBD sampling is small and per-modulus signed" {
    var rng = random.Blake2xbPrng.init(.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    const moduli = [_]u64{ 12289, 40961 };
    const poly = try samplePolyCbd(std.testing.allocator, &rng, &moduli, 64);
    defer std.testing.allocator.free(poly);
    for (moduli, 0..) |q, j| {
        for (poly[j * 64 ..][0..64]) |c| {
            // CBD 的取值在 [-21, 21]，负数用 q 表示。
            try std.testing.expect(c <= 21 or c >= q - 21);
        }
    }
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `rlwe` 未定义。

**Step 3: 实现**

- 三元/均匀/CBD 采样按 SEAL `util/rlwe.cpp` 的 `sample_poly_ternary`/`sample_poly_uniform`/`sample_poly_cbd` 移植：
  - 三元值按每个模数存成 `{0, 1, q-1}`（不是全局 `u64` 的 -1）：`rand ∈ {0,1,2}`，系数为 `rand + (rand==0 ? q : 0) - 1`；
  - 均匀采样先一次性填充 `coeff_modulus_size * N * 8` 字节，再对每个系数做拒绝采样（`rand >= max_multiple` 时重新取 8 字节）；不要逐系数从头取随机数；
  - CBD 每系数取 6 字节，`x[2] &= 0x1F`、`x[5] &= 0x1F`，按 `hamming_weight(x0..x2) - hamming_weight(x3..x5)` 得到 `[-21,21]`，负数加 `q`。
- `encryptZeroSymmetric`：按 SEAL `util/rlwe.cpp` 的语义，在指定 `parms_id`/`is_ntt_form` 下采样 `a`、`u`、`e`，计算 `(-a*s + e, a)`；`public key` 生成调用 `is_ntt_form=true`，普通 BFV 对称加密调用 `false`。P1 不支持 seeded marker。
- `encryptZeroAsymmetric`：按 SEAL `encrypt_zero_asymmetric`：采样三元 `u` 和每个分量的噪声，计算 `pk[j] * u + e[j]`；`is_ntt_form` 决定是否在 NTT 域直接计算。
- 随机流不要求跨 C++ 标准库逐字节一致（见 Task 2）；函数只要求分布正确、同 seed 可复现、密文可解密。
- `decryptBfv`：用 `RnsTool.decryptScaleAndRound`。
- `keySwitch`：按 SEAL `rlwe.cpp` 的 key switching 实现（`keys` 的二维结构、`RnsTool.fastbconvSk/smMrq`）。
- 所有输入/输出 `parms_id` 必须匹配；否则 `error.InvalidArgument`。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS；随后在 Task 17 用 KAT 密文验证。

**Step 5: 提交**

```bash
git add src/core/rlwe.zig
git commit -m "feat: add RLWE sampling, encryption and key switching"
```

---

### Task 17: KeyGenerator

**Files:**
- Create: `src/key_generator.zig`
- Modify: `src/root.zig`
- Test: `src/key_generator.zig`

**Interfaces:**
- Produces:
  - `key_generator.KeyGenerator.init(allocator, context: *const SealContext, seed: [8]u64) Error!KeyGenerator`
  - `KeyGenerator.deinit`
  - `KeyGenerator.secretKey(self) *const SecretKey`
  - `KeyGenerator.createPublicKey(self) Error!PublicKey`
  - `KeyGenerator.createRelinKeys(self) Error!RelinKeys`

- [ ] **Step 1: 写失败测试**

```zig
test "keygen produces usable BFV keys" {
    // 用 KAT params + 固定 seed 构造 context/keygen；
    // 生成 secret/public/relin；断言：
    // - secret 的 coeff_count == N * coeff_modulus_size，且已在 NTT 域；
    // - public key size == 2、is_ntt_form == true、parms_id == key_parms_id；
    // - 用 public key 加密、secret key 解密能还原明文；
    // - 用生成的 relin keys 做 multiply+relinearize，解密结果正确。
    // 不比较生成密钥的字节（随机流跨 C++ 标准库不稳定；见 Task 2 的验收边界）。
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `key_generator` 未定义。

**Step 3: 实现**

- `init`：从 seed 构造 `Blake2xbPrng`，`samplePolyTernary` 生成 secret key；随后**逐 coeff modulus 做 NTT 变换**（`ntt.forward`），最后把 `parms_id` 设为 key context 的 `parms_id`。secret key 的 `coeff_count` 是 `N * coeff_modulus_size`，不是 N。
- `createPublicKey`：按 SEAL `KeyGenerator::create_public_key` 实现：在 key level 调用 `encryptZeroSymmetric(..., is_ntt_form=true, seed)`，输出 size=2 的 NTT 密文；P1 不保存 seed。
- `createRelinKeys`：实现 `compute_secret_key_array` 的前 2 次幂（s^2，NTT 域），对每个 RNS 分量调用 `encryptZeroSymmetric(..., is_ntt_form=true)` 后把 `s^2 * (q_last mod q_i)` 项加到 c0；输出 `KSwitchKeys` 维度 1。
- 随机采样只需分布正确且同 seed 可复现，不要求与 C++ SEAL 的 `std::uniform_int_distribution` 输出逐字节一致；因此不要用 KAT secret key 字节反推采样顺序。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS；生成的密钥可加密/解密/重线性化；KAT 密钥文件可 load/save 但不由 Zig 重新生成。

**Step 5: 提交**

```bash
git add src/key_generator.zig src/root.zig
git commit -m "feat: add BFV key generation"
```

---

### Task 18: Encryptor / Decryptor

**Files:**
- Create: `src/encryptor.zig`, `src/decryptor.zig`
- Modify: `src/root.zig`
- Test: `src/encryptor.zig`、`src/decryptor.zig`

**Interfaces:**
- Produces:
  - `encryptor.Encryptor.init(allocator, context, seed: random.Seed) Encryptor`
  - `Encryptor.setPublicKey(self, key: *const PublicKey) void`
  - `Encryptor.setSecretKey(self, key: *const SecretKey) void`
  - `Encryptor.encrypt(self, plaintext: *const Plaintext) Error!Ciphertext`
  - `Encryptor.encryptSymmetric(self, plaintext: *const Plaintext) Error!Ciphertext`
  - `decryptor.Decryptor.init(allocator, context, secret_key: *const SecretKey) Decryptor`
  - `Decryptor.decrypt(self, ct: *const Ciphertext) Error!Plaintext`
  - `Decryptor.invariantNoiseBudget(self, ct: *const Ciphertext) Error!u32`

- [ ] **Step 1: 写失败测试**

```zig
test "BFV encrypt/decrypt roundtrip" {
    // 用 KAT params + keygen + plaintext：public key 加密，secret key 解密；
    // 解密后的系数与 plaintext 的系数模 t 一致。
    // 另测对称加密；不要求生成密文的字节与 C++ 一致。
}

test "encryptor requires a key" {
    // 未 setPublicKey/setSecretKey 时调用 encrypt -> error.InvalidState
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `encryptor`/`decryptor` 未定义。

**Step 3: 实现**

- `Encryptor` 非拥有 key 指针；`deinit` 不释放 key。
- `encrypt`：按 SEAL `Encryptor::encrypt_internal` 的 BFV 路径：
  - 若 context 有 key level，先在 key level 用 `encryptZeroAsymmetric(..., is_ntt_form=false)` 加密零，再逐项 `RnsTool.divideAndRoundQLast` 到 first data level；
  - 否则直接在 first data level 加密零；
  - 最后调用 BFV 的 `multiply_add_plain_with_scaling_variant` 把 plaintext 加到 c0；不得直接 `c0 += plaintext`。
- `encryptSymmetric`：同路径但调用 `encryptZeroSymmetric`。
- `decrypt`：调用 `rlwe.decryptBfv`；校验密文层/形态。
- `invariantNoiseBudget`：按 SEAL `invariant_noise_budget` 的 BFV 公式实现；对 **load 自 KAT 的密文**，KAT 值容差 0（确定性路径）。
- 错误：plaintext/ciphertext 的 `parms_id` 不在 context 中、层不匹配、缺少 key。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS；KAT `ciphertext` 用 KAT `secret_key` 解密得到 `plaintext` 系数；Zig 生成的密文只做 roundtrip 校验。

**Step 5: 提交**

```bash
git add src/encryptor.zig src/decryptor.zig src/root.zig
git commit -m "feat: add BFV encryptor and decryptor"
```

---

### Task 19: Evaluator（BFV 算术：加/减/乘/平方/重线性化）

**Files:**
- Create: `src/schemes/bfv.zig`, `src/evaluator.zig`
- Modify: `src/root.zig`
- Test: `src/schemes/bfv.zig`、`src/evaluator.zig`

**Interfaces:**
- Produces:
  - `bfv.add(allocator, context, a, b) Error!Ciphertext`
  - `bfv.sub(...)`
  - `bfv.negate(...)`
  - `bfv.addMany(allocator, context, cts: []const *const Ciphertext) Error!Ciphertext`
  - `bfv.multiply(allocator, context, a, b) Error!Ciphertext`
  - `bfv.square(allocator, context, a) Error!Ciphertext`
  - `bfv.relinearize(allocator, context, ct, keys: *const RelinKeys) Error!Ciphertext`
  - `evaluator.Evaluator.init(allocator, context) Evaluator`
  - `Evaluator.add/sub/negate/addMany/multiply/square/relinearize`

- [ ] **Step 1: 写失败测试**

```zig
test "BFV add matches KAT bytes" {
    // 用 KAT ciphertext 两次相加；sum 字节与 KAT 逐字节一致。
}

test "BFV multiply + relinearize matches KAT" {
    // product/product_relin 字节与 KAT 逐字节一致；
    // 解密后的系数与 KAT decrypted_product_relin 一致。
}

test "Evaluator rejects mismatched layers" {
    // ct 在 first level，另一个在 last level -> error.InvalidArgument。
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: `bfv`/`evaluator` 未定义。

**Step 3: 实现**

- `add`/`sub`/`negate`：逐 RNS 分量/系数，模 `q`；BFV 的 `scale` 语义按 SEAL。
- `multiply`：按 SEAL `Evaluator::bfv_multiply` 的 BEHZ 8 步实现；需要的 `fastbconvMTildeSmMrq`、`inverseNttMultiplyTFastFloorFastbconvSk`、`baseBsk`/`baseBskMTilde`/`baseBskNttTables` 必须已在 Task 9 提供；不要用“普通 NTT 点乘 + 近似缩放”替代，否则 KAT 字节不一致。
- `square`：按 `bfv_square`。
- `relinearize`：取 `RelinKeys.inner.keys[0][0]`，调用 `rlwe.keySwitch`，结果 size 2。
- `addMany`：从第一个开始累加。
- 校验：`parms_id`、N、coeff size、size、NTT 形态；输出分配用 `self.allocator`。
- 不做 in-place 变体；P2 再加。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS；KAT 字节/解密值一致。

**Step 5: 提交**

```bash
git add src/schemes/bfv.zig src/evaluator.zig src/root.zig
git commit -m "feat: add BFV evaluator arithmetic and relinearization"
```

---

### Task 20: Evaluator（明文运算、模切换、NTT 形态）

**Files:**
- Modify: `src/schemes/bfv.zig`, `src/evaluator.zig`
- Test: `src/schemes/bfv.zig`、`src/evaluator.zig`

**Interfaces:**
- Produces:
  - `bfv.addPlain/subPlain/multiplyPlain(...) Error!Ciphertext`
  - `bfv.transformToNtt/transformFromNtt(...) Error!Ciphertext`
  - `bfv.modSwitchToNext(...) Error!Ciphertext`
  - `Evaluator.addPlain/subPlain/multiplyPlain/transformToNtt/transformFromNtt/modSwitchToNext`

- [ ] **Step 1: 写失败测试**

```zig
test "addPlain/subPlain/multiplyPlain roundtrip" {
    // 加密 plaintext; addPlain 同一 plaintext; 解密后系数 = 2*pt mod t。
    // multiplyPlain: 解密后系数 = pt^2 mod t。
}

test "transformToNtt/fromNtt roundtrip" {
    // ct -> toNtt -> fromNtt; 解密结果与原始一致。
}

test "modSwitchToNext drops one level" {
    // 2 个 coeff modulus 的 context；modSwitch 后 parms_id == first_parms_id，
    // coeff_modulus_size 减 1；解密结果仍正确（BFV）。
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: 函数未定义。

**Step 3: 实现**

- `multiplyPlain`：普通路径先转 NTT；NTT 路径直接点乘；按 SEAL `multiply_plain_normal`/`multiply_plain_ntt`。
- `addPlain`/`subPlain`：按 SEAL `add_plain`/`sub_plain`，注意 BFV 的 scale/模 t 提升。
- `transformToNtt`/`FromNtt`：逐 coeff modulus 调用 `ntt.forward`/`ntt.inverse`（Task 7；没有 `poly.ntt` 这一层）；更新 `is_ntt_form`。
- `modSwitchToNext`：按 SEAL `mod_switch_to_next` 的 BFV 路径；用 `RnsTool.divideAndRoundQLast`/`decryptScaleAndRound` 的对应函数；更新 `parms_id`、coeff size、数据。
- 错误：plaintext 的 `parms_id`/NTT 形态不匹配；已在最后一层时返回 `error.InvalidArgument`。

**Step 4: 运行并确认通过**

Run: `zig build test`
Expected: PASS。

**Step 5: 提交**

```bash
git add src/schemes/bfv.zig src/evaluator.zig
git commit -m "feat: add BFV plain operations, NTT transforms and modulus switching"
```

---

### Task 21: 集成、负向测试与 P1 验收

**Files:**
- Create: `src/valcheck.zig`
- Modify: `tests/integration.zig`, `src/root.zig`
- Test: `src/valcheck.zig`、`tests/integration.zig`

**Interfaces:**
- Produces:
  - `valcheck.isMetadataValidForCiphertext(ct, context) bool`
  - `valcheck.isBufferValid(ct) bool`
  - `valcheck.isDataValidFor(ct, context) bool`
  - `tests/integration.zig` 的端到端 BFV 测试与负向矩阵

- [ ] **Step 1: 写失败测试**

`tests/integration.zig`：

```zig
test "P1 BFV end-to-end" {
    // 1. 用 KAT params 构造 EncryptionParameters/SealContext。
    // 2. load KAT secret/public/relin/ciphertext；save 回字节逐字节一致。
    // 3. 用 KAT secret key 解密 KAT ciphertext；用 KAT relin keys 做确定性运算。
    // 4. KeyGenerator(seed) 另生成一套 key，做 public-key / symmetric roundtrip。
    // 5. 断言 KAT sum/product/product_relin 字节、解密系数、noise budget 一致；
    //    生成密钥只做功能断言，不做字节比较。
}

test "P1 rejects malformed serialized ciphertext" {
    // 截断、超大 size、错误 magic、错误 parms_id、错误 is_ntt_form。
}
```

**Step 2: 运行并确认失败**

Run: `zig build test`
Expected: 失败（端到端未接通或 valcheck 未定义）。

**Step 3: 实现 valcheck 与集成测试**

- `valcheck`：按 SEAL `valcheck.cpp` 的 P1 子集实现（层、N、coeff size、size、`parms_id`、`is_ntt_form`、`correction_factor`、buffer 长度）。
- `tests/integration.zig`：用 `@embedFile("kat/bfv_p1.json")` 的 KAT 构造完整流程；每个断言用 KAT 的字节/系数。
- 额外断言：`EncryptionParameters.save` 与 KAT `params_bytes` 逐字节一致；`parmsId` 与 KAT `parms_id` 一致；`Blake2xbPrng` 的前 128 字节与 KAT `prng_prefix` 一致。
- 负向矩阵：
  - `Ciphertext.load` 截断/超大 size/错误 magic/错误嵌套头 → 错误；
  - `SealContext.init` 非法 N/模数/安全级别 → 错误；
  - Evaluator 层不匹配/缺 relin keys/错误 NTT 形态 → 错误；
  - 所有错误路径在 `std.testing.allocator` 下无泄漏。

**Step 4: 全量验证**

```bash
zig fmt --check build.zig src tests
zig build test
zig build test -Doptimize=ReleaseSafe
zig build test -Doptimize=ReleaseFast
```

Expected: 全部 PASS；无泄漏；无 panic。

**Step 5: 更新文档并提交**

- 在 `docs/04-module-port-plan.md` 把 M0–M14 的 P1 范围标记为“已完成/已验证”（仅限实际完成项）。
- 在 `docs/README.md` 更新“当前状态”。
- 提交：

```bash
git add src tests docs
git commit -m "feat: complete P1 BFV vertical slice with KAT and negative tests"
```

---

## Self-Review Notes

- **Spec coverage（P1）**：M0（Task 1–2）、M1（Task 1）、M2（Task 4）、M3（Task 5）、M4（Task 6）、M5（Task 7）、M6（Task 8–9）、M7（Task 10）、M8（Task 3）、M9（Task 11）、M10（Task 12）、M11（Task 13–14）、M12（Task 15–17）、M13（Task 18）、M14（Task 19–20）、M19（Task 21 的 valcheck 子集）。P1 不覆盖 M15–M18/M20，符合设计阶段划分。
- **接口一致性**：`ParmsId` 在 `context`/`serialization`/`keys` 共用；`PolyView`/`RnsView` 在 RNS/poly/evaluator 共用；`Evaluator` 统一用 `self.allocator`，不额外传入 allocator。
- **Review Focus 测试落点**：畸形序列化（Task 11/13/14/21）、非法参数（Task 11/12）、层/形态不匹配（Task 19/20/21）、算术边界（Task 4–9）、所有权（Task 1/12/13/14/21）。
- **P1 明确不做**：BGV/CKKS、BatchEncoder、Galois/旋转、bitpack/压缩、C ABI、自举、in-place 变体；这些属于后续阶段。
- **随机生成边界**：KAT 只锁定 C++ 生成对象的 load/save 与确定性算术；不锁定 Zig 从 seed 重造密钥/密文的字节。`Blake2xbPrng` 的 4096 字节 buffer 与 `getPrimes` 的确定性顺序仍必须精确，因为它们分别决定 `prng_prefix` 和 BFV 乘法/KAT 字节。
