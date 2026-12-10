# seal-zig P2 BGV + BatchEncoder + Galois/旋转 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在 P1 的 BFV 垂直切片之上，实现 SEAL 4.7.3 兼容的 BGV 方案、`BatchEncoder`、Galois 密钥、`apply_galois` 与 `rotate_rows`/`rotate_columns`，并用 C++ SEAL 生成的 KAT 锁定字节级与语义级一致性。

**Architecture:** 保持“自底向上、每层 KAT”的 P1 结构。新增 `src/schemes/bgv.zig` 承载 BGV 语义（密文始终 NTT、correction factor、BGV 模切换、BGV key switch），复用并扩展 `core/rnstool.zig`、`core/rlwe.zig`；新增 `src/galois.zig`（无状态 `GaloisTool`）与 `src/batchencoder.zig`；`ContextData` 增加 `plain_ntt_tables`、`galois_tool`，并允许 `.bgv`。Evaluator/Encryptor/Decryptor/KeyGenerator 按 scheme 分派，BFV 路径保持字节不变。

**Tech Stack:** Zig 0.17.1（核心库无 C/C++ 依赖）；C++ SEAL 4.7.3 仅用于 `tests/oracle/` 生成 KAT；Windows x86_64 主开发，Linux CI 兼容。

**Spec:** `docs/superpowers/specs/2026-12-06-seal-zig-design.md`（§7 P2：BGV + 批处理 + 旋转）

## Global Constraints

- Zig **0.17.1**；不得使用旧版 std API。所有公开失败返回 `errors.Error`，不 panic 处理不可信输入。
- 参考基线：Microsoft SEAL **v4.7.3**，commit `61cc4c779e4fac2ef13f8d3daab716298d345e2e`；只读参考位于 `C:/Users/Jerry/seal-ref-4.7.3`。
- 核心库不依赖 C/C++ 运行时；C++ 只出现在 `tests/oracle/`。
- 所有分配走显式 `std.mem.Allocator`；`std.testing.allocator` 下错误路径也不得泄漏。
- P2 **只做 BGV、BatchEncoder、Galois/旋转**；不做 CKKS、自举、bitpack/zlib/zstd、C ABI、in-place 变体、`rotate_vector`（CKKS-only，P3）。
- BGV 密文必须始终 `is_ntt_form == true`；BFV 密文必须始终 `is_ntt_form == false`（`transform_to_ntt` 显式构造的临时 BFV 形态除外）。Evaluator 的 BGV 入口一律拒绝非 NTT 形态。
- KAT 规则沿用 P1：C++ SEAL 生成随机密钥/密文并提交字节；Zig 只负责加载、保存和一目了然的确定性运算字节一致，**不要求**用相同 seed 重新生成 C++ 随机密文。
- 序列化线格式小端；`SEALHeader` 16 字节；NTT 形态密文顶层头 `version_minor = 1`；嵌套 `PublicKey`/`KSwitchKeys` 头 `version_minor = 0`。
- 每个任务结束必须：`zig build test` 通过（Debug），`zig fmt --check src tests build.zig` 通过，提交一次。
- 不得修改 `seal-ref/`；不得删除或改写 P1 KAT；新增 KAT 文件只增不改。
- 每个任务遵循 TDD：先写失败测试，再实现，再跑全量测试。

## Review Focus

1. **BGV NTT 形态不变量**：加密/解密/加减/明文运算/乘法/重线性化/模切换/key switch 都必须保持 NTT；非 NTT BGV 密文必须返回 `error.InvalidArgument`，不得静默走 BFV 路径。归属：Task 3/5/6/7/8/9/13。
2. **correction factor 精确性**：`e1*cf1 ≡ e2*cf2 ≡ f (mod t)`、平衡标量取 `(-t/2,t/2]`、模切换 `cf *= q_last^{-1} mod t`、乘法 `cf = cf1*cf2 mod t`。任何一处错误都会让 BGV 解密结果整体偏移。归属：Task 6/7/8/9。
3. **BGV key switch 的模下降公式**：special prime `qk`、`corr = -t_last*qk^{-1} mod t`、`out = addend + qk^{-1}(prod - NTT(t_last + corr*qk))`。归属：Task 8/11/12。
4. **BatchEncoder 索引映射与根顺序**：`reverse_bits`、生成元 3、`index1/index2`、先写位反转位置再 inverse NTT。错误会产生“能解但槽位错位”的静默 bug。归属：Task 10。
5. **Galois 映射**：`get_elt_from_step` 正负步、`get_index=(elt-1)>>1`、系数形态 `index_raw` 符号位、NTT 序置换表、NAF 返回真实有符号幂（`naf(3) = [-1, 4]`）。归属：Task 2/11/12。
6. **序列化兼容**：BGV `correction_factor != 1` 的密文必须能 load/save；GaloisKeys 是 `dim1 = N` 的稀疏 KSwitchKeys；畸形输入（截断、超大 dim、错误 magic、cf 越界）返回 `InvalidArgument`。归属：Task 1/5/11/13。
7. **参数/批处理资格**：BGV 允许 `.bgv`，`using_batching` 仅在 plain NTT 表创建成功时为真；`using_fast_plain_lift` 在全部 `q_i > t` 时为真；安全级别校验沿用同一张表。归属：Task 3/13。

---

## KAT 参数集（本轮固定）

| 文件 | Scheme | N | coeff_modulus bits | t | sec | 覆盖 |
|---|---|---|---|---|---|---|
| `tests/kat/p2_bgv_basic.json` | BGV | 4096 | `{50,50}` | 65537 | tc128 | sk/pk 加密、解密、噪声预算、add、明文加减乘、multiply、square、relinearize、BatchEncoder、rotate rows/columns |
| `tests/kat/p2_bgv_modswitch.json` | BGV | 4096 | `{60,30,19}` | 65537 | tc128 | first-level 密文、BGV mod switch、cf 更新、cf 平衡加法 |
| `tests/kat/p2_batch_bfv.json` | BFV | 2048 | `{27,27}` | 65537 | tc128 | 无符号/有符号 batch encode/decode |
| `tests/kat/p2_galois_bfv.json` | BFV | 2048 | `{27,27}` | 65537 | tc128 | GaloisKeys、apply_galois、rotate_rows(1)、rotate_columns |

选择依据（已用 SEAL 4.7.3 探针验证）：
- BGV `N=4096, {50,50}, t=65537`：fresh budget 29，square/relinearize budget 5，rotation budget 24，batching 可用，安全级别 tc128 合法（总 100 bits）。
- BGV `N=4096, {60,30,19}, t=65537`：总 108 bits，q1=536977409 使 `q1^{-1} mod t = -2`；mod switch 后 budget 36，product/sum 可精确解密，支持 cf 平衡。早期 `{36,36,36}` 探针虽能切换，但 product budget 为 0，已弃用。
- BGV `N=4096, {36,36,36}, t=65537`：仅用于 context/qualifier 测试（batching、plain NTT 表），不作为 mod-switch KAT。
- BFV `N=2048, {27,27}, t=65537`：rotation budget 2，解密/decode 正确，KAT 体积小。
- BFV `N=4096, {50,50}, t=65537`：用于 NAF 旋转的功能测试（Zig 自生成密钥），budget 充足。

---

## File Structure

```text
src/
  galois.zig                 # 新增：GaloisTool（step/elt、系数与 NTT 置换、getEltsAll）
  batchencoder.zig           # 新增：BatchEncoder（BFV/BGV）
  context.zig                # 修改：允许 BGV、plain_ntt_tables、galois_tool、qualifiers
  modulus.zig                # 修改：CoeffModulus.bfvDefault
  ciphertext.zig             # 修改：load 接受 BGV correction_factor
  encryptor.zig              # 修改：BGV 加密分支
  decryptor.zig              # 修改：BGV 解密/噪声预算分支
  evaluator.zig              # 修改：scheme 分派、applyGalois、rotateRows/Columns
  key_generator.zig          # 修改：createGaloisKeys/All
  keys.zig                   # 修改：GaloisKeys 包装
  valcheck.zig               # 修改：BGV 规则
  common.zig                 # 修改：reverseBits/naf 等纯函数
  root.zig                   # 修改：导出 batchencoder/galois/keys.GaloisKeys
  core/
    rnstool.zig              # 修改：modTAndDivideQLastNtt、decryptModt、预计算
    rlwe.zig                 # 修改：BGV keySwitch、computePhaseBgv、decryptBgv
  schemes/
    bgv.zig                  # 新增：BGV arithmetic
    ntt_form.zig             # 新增：BFV/BGV 通用系数↔NTT 变换
tests/
  kat/
    p2_loader.zig            # 新增：四个 P2 KAT 的 loader
    p2_bgv_basic.json        # 新增（oracle 生成）
    p2_bgv_modswitch.json    # 新增（oracle 生成）
    p2_batch_bfv.json        # 新增（oracle 生成）
    p2_galois_bfv.json       # 新增（oracle 生成）
  oracle/
    p2_oracle.cpp            # 新增
    CMakeLists.txt           # 修改：增加 p2_oracle
    README.md                # 修改：生成命令
  p2_integration.zig         # 新增：P2 KAT/负向测试
  examples.zig               # 新增：SEAL examples 1/2/3/4/6 行为对齐
  integration.zig            # 修改：import p2_integration/examples
docs/
  README.md                  # 修改：P2 状态
 04-module-port-plan.md     # 修改：M15/M16 状态、M14 分派说明
```

---

## Execution Setup

- 从 `main`（P1 完成点 `f07f9c9`）创建分支 `p2-bgv-batching-rotation`；不要复用 P1 的 worktree 分支。
- 开工前运行 `zig build test` 确认 P1 基线 106/106 全绿；记录 `git status` 干净。
- 每个 Task 独立提交；KAT 文件与生成它们的 oracle 代码在同一提交。
- 若使用 subagent-driven-development：每个 Task 一个 implementer + 一次 code review；KAT 字节不一致时不得改 KAT。

---

### Task 1: P2 oracle、四个 KAT 文件与 loader

**Files:**
- Create: `tests/oracle/p2_oracle.cpp`
- Modify: `tests/oracle/CMakeLists.txt`, `tests/oracle/README.md`
- Create: `tests/kat/p2_bgv_basic.json`, `tests/kat/p2_bgv_modswitch.json`, `tests/kat/p2_batch_bfv.json`, `tests/kat/p2_galois_bfv.json`
- Create: `tests/kat/p2_loader.zig`
- Create: `tests/p2_integration.zig`（本任务先放 loader 解析测试，后续任务追加）
- Modify: `tests/integration.zig`（加 `test { _ = @import("p2_integration.zig"); }`）

**Interfaces:**
- Produces: `p2_loader.RawBgvBasic`、`RawBgvModswitch`、`RawBatchBfv`、`RawGaloisBfv`，每个含 `allocator` 与 `deinit()`；字段见下。
- Produces: 四个 JSON 文件，全部整数用 `0x...` 字符串，字节用 lower-case hex；顶层含 `seal_commit`。

**JSON 字段（必须与 oracle 完全一致）：**

`p2_bgv_basic.json`
```text
seal_commit, poly_modulus_degree, scheme, coeff_modulus[], plain_modulus, seed[8]
params_bytes, parms_id
secret_key, public_key, relin_keys, galois_keys        # galois steps [1, 0]
slots[]                                                 # N 个 uint64，slots[i]=i%17
plaintext, ciphertext
decrypted_plaintext, decrypted_slots[], noise_budget
add, decrypted_add_plaintext
add_plain, sub_plain, multiply_plain
product, square, relin
decrypted_product_plaintext, decrypted_product_slots[], noise_budget_product_relin
rotate_rows_1, rotate_columns
decrypted_rotate_rows_slots[], decrypted_rotate_columns_slots[]
noise_budget_rotate_rows, noise_budget_rotate_columns
```

`p2_bgv_modswitch.json`
```text
seal_commit, poly_modulus_degree, scheme, coeff_modulus[], plain_modulus, seed[8]
params_bytes, parms_id, first_parms_id
secret_key
ciphertext                      # first level（cms=2），NTT，cf=1
switched                        # cms=1，cf=q_last^{-1} mod t
decrypted_switched_plaintext, noise_budget_switched, correction_factor_switched
product                         # switched * switched，size 3，cms=1
sum_balanced                    # switched + product（cf 不同，触发 balance）
decrypted_sum_plaintext, noise_budget_sum, correction_factor_sum
```

`p2_batch_bfv.json`
```text
seal_commit, poly_modulus_degree, scheme, coeff_modulus[], plain_modulus, seed[8]
slots[], encoded, decoded[]
signed_values[], signed_encoded, signed_decoded[]
```

`p2_galois_bfv.json`
```text
seal_commit, poly_modulus_degree, scheme, coeff_modulus[], plain_modulus, seed[8]
params_bytes, parms_id
secret_key
galois_keys                     # steps [1, 0]
slots[], plaintext, ciphertext
rotate_rows_1, rotate_columns
decrypted_rotate_rows_slots[], decrypted_rotate_columns_slots[]
noise_budget_rotate_rows, noise_budget_rotate_columns
```

- [x] **Step 1: 写 `p2_oracle.cpp` 的公共工具**

复用 `tests/oracle/oracle.cpp` 的 seed、`save_to_hex`、`parms_id_to_hex`、JSON 输出风格。所有场景使用：
```cpp
seed = {0x0123456789abcdefULL, 0xfedcba9876543210ULL, 0x1111111111111111ULL,
        0x2222222222222222ULL, 0x3333333333333333ULL, 0x4444444444444444ULL,
        0x5555555555555555ULL, 0x6666666666666666ULL};
parms.set_random_generator(make_shared<Blake2xbPRNGFactory>(seed));
SEALContext ctx(parms, true, sec_level_type::tc128);
```
每个场景末尾做 C++ 自检（解密后 slot/系数相等、budget 非负、序列化可 `load` 回来），失败直接 `throw`。

- [x] **Step 2: 实现 `write_bgv_basic`**

BGV `N=4096`、`CoeffModulus::Create(4096, {50,50})`、明文模数**显式设为 65537**（SEAL 4.7.3 的 `PlainModulus::Batching(4096,17)` 返回 114689；65537 仍满足 `65537 ≡ 1 mod 8192`，batching 可用）。步骤：
1. `KeyGenerator kg(ctx); auto sk = kg.secret_key();` 生成 pk、relin keys、`kg.create_galois_keys(vector<int>{1, 0}, gk)`。
2. `BatchEncoder be(ctx);` `slots[i] = i % 17`；`be.encode(slots, plain)`；`enc.encrypt_symmetric(plain, ct)`。
3. 记录 `decrypted_plaintext`（`dec.decrypt(ct, p)` 的 `save` 字节）和 `decrypted_slots`（`be.decode(p, out)`）。
4. `ev.add(ct, ct, add)`；`ev.add_plain(ct, plain, add_plain)`；`ev.sub_plain(ct, plain, sub_plain)`；`ev.multiply_plain(ct, plain, multiply_plain)`。
5. `ev.multiply(ct, ct, product)`；`ev.square(ct, square)`；`ev.relinearize(product, rk, relin)`；记录 relin 解密字节/slots/budget。
6. `ev.rotate_rows(ct, 1, gk, rotate_rows_1)`；`ev.rotate_columns(ct, gk, rotate_columns)`；记录解密 slots 和 budget。
7. 自检：`decrypt(ct)` 的 slots 等于 `slots`；`decrypt(relin)` 的 slots 等于 `slots[i]^2 mod t`；rotation slots 等于手算轮转。

- [x] **Step 3: 实现 `write_bgv_modswitch`**

BGV `N=4096`、bits `{60,30,19}`、`t=65537`。生成 sk；构造 plaintext 系数 `p[i] = (7*i + 3) % 65537`（长度 N）；`encrypt_symmetric(plain, ct)` 得到 first level（cms=2，NTT，cf=1）。
1. `ev.mod_switch_to_next(ct, switched)`；记录字节、解密明文、budget、`switched.correction_factor()`。
2. `ev.multiply(switched, switched, product)`；记录字节。
3. `ev.add(switched, product, sum_balanced)`；记录字节、解密明文、budget、cf。
4. 自检：`switched.correction_factor() == inv(q_last mod t)`；断言 `switched.correction_factor() != 1` 且 `product.correction_factor() != switched.correction_factor()`（否则 cf 平衡未被触发，需调整 bits/t）；`sum_balanced.correction_factor()` 与两者关系一致；两两解密系数等于预期。

- [x] **Step 4: 实现 `write_batch_bfv` 与 `write_galois_bfv`**

`p2_batch_bfv`：BFV `N=2048`、`{27,27}`、`t=65537`；`slots[i]=i%17`；无符号 encode/decode；`signed_values` 长度 N，包含 `0, 1, -1, 32768, -32768, 12345, -12345` 以及 `(i%2? -1:1)*(i%1000)`；encode/decode signed。无需密钥。

`p2_galois_bfv`：BFV `N=2048`、`{27,27}`、`t=65537`；`slots[i]=i%17`；`gk` 只包含 steps `{1, 0}`；`encrypt_symmetric(plain, ct)`；`rotate_rows(ct, 1, gk)`、`rotate_columns(ct, gk)`；记录字节、decoded slots、budget。

- [x] **Step 5: 修改 CMake/README 并生成 KAT**

`tests/oracle/CMakeLists.txt` 增加（与现有 target 相同的 include/link/bcrypt 规则）：
```cmake
add_executable(p2_oracle p2_oracle.cpp)
target_include_directories(p2_oracle PRIVATE ${SEAL_ROOT}/native/src)
target_link_libraries(p2_oracle PRIVATE seal)
if(WIN32)
    target_link_libraries(p2_oracle PRIVATE bcrypt)
endif()
```
按 P1 README 的构建方式编译，运行：
```bash
cmake -S tests/oracle -B tests/oracle/build -G "MinGW Makefiles" \
  -DSEAL_ROOT=C:/Users/Jerry/seal-ref-4.7.3 -DCMAKE_BUILD_TYPE=Release
cmake --build tests/oracle/build
./tests/oracle/build/p2_oracle.exe tests/kat
```
生成四个文件到 `tests/kat/`。检查 JSON 可被 `python -m json.tool` 解析，且每个 blob 长度为偶数。

- [x] **Step 6: 写 `p2_loader.zig` 与解析测试**

按 `tests/kat/loader.zig` 的模式实现四个 struct 和 `loadX(allocator, bytes)`。要求：
- `hexBytesField` 严格检查偶数长度、非法字符返回 `error.InvalidArgument`。
- `hexU64ArrayField` 支持任意长度；`hexParmsIdField` 必须 4 个 u64。
- `deinit()` 释放全部字段；重复 `deinit` 不做假设。
- 在 `tests/p2_integration.zig` 中写解析测试：加载 `@embedFile`、检查 `seal_commit`、N、字段长度（slots 长度 = N、ciphertext 非空、parms_id 非零）；再补一个截断 JSON 返回错误的测试。
- `tests/integration.zig` 末尾加：
  ```zig
  test {
      _ = @import("p2_integration.zig");
  }
  ```

- [x] **Step 7: 运行测试并提交**

Run: `zig build test`
Expected: P1 106 个测试 + 新 loader 测试全部通过。

```bash
git add tests/oracle tests/kat
git commit -m "test: add P2 BGV, batching and Galois KAT fixtures"
```

---

### Task 2: GaloisTool、reverseBits/naf 与 BFVDefault 参数表

**Files:**
- Create: `src/galois.zig`
- Modify: `src/common.zig`, `src/modulus.zig`, `src/root.zig`
- Test: 各文件内 `test` 块

**Interfaces:**
- Produces: `galois.GaloisTool`
```zig
pub const GaloisTool = struct {
    allocator: std.mem.Allocator,
    coeff_count_power: u6,
    coeff_count: usize,
    pub const generator: u64 = 3;

    pub fn init(allocator: std.mem.Allocator, coeff_count: usize) errors.Error!GaloisTool;
    pub fn deinit(self: *GaloisTool) void;                       // 无缓存，no-op
    pub fn getEltFromStep(self: *const GaloisTool, step: i32) errors.Error!u32;
    pub fn getIndexFromElt(elt: u32) u32;                        // (elt-1)>>1
    pub fn applyGalois(self: *const GaloisTool, operand: []const u64, elt: u32, modulus: u64, result: []u64) errors.Error!void;
    pub fn applyGaloisNtt(self: *const GaloisTool, operand: []const u64, elt: u32, result: []u64) errors.Error!void;
    pub fn getEltsAll(self: *const GaloisTool, allocator: std.mem.Allocator) errors.Error![]u32;
};
```
- Produces: `common.reverseBits(value: u64, bits: u6) u64`、`common.naf(allocator, value: i32) errors.Error![]i64`（返回真实有符号幂，`naf(3)=[-1,4]`、`naf(-3)=[1,-4]`、`naf(0)=[]`）。
- Produces: `modulus.CoeffModulus.bfvDefault(allocator, poly_modulus_degree: usize, sec_level: security.SecLevel) errors.Error![]Modulus`。
- `PlainModulus.batching` 已存在；本任务加测试确认 SEAL 4.7.3 行为：`(4096,17) == 114689`（不是 65537；SEAL 从 17-bit 上界向下找素数）。

**实现要点（SEAL 参考）：**
- `init`：`coeff_count` 必须是 2 的幂且在 `[limits.min_poly_modulus_degree, limits.max_poly_modulus_degree]`（即 `[2, 131072]`）内，否则 `InvalidArgument`；这与 SEAL `GaloisTool::initialize` 使用的 `SEAL_POLY_MOD_DEGREE_MIN/MAX` 一致。
- `GaloisTool::generate_table_ntt`（`util/galois.cpp:18`）：`for i in [N,2N)`，`reversed = reverse_bits(i, logN+1)`，`index_raw = (elt*reversed)>>1 & (N-1)`，`table[i-N] = reverse_bits(index_raw, logN)`；`applyGaloisNtt` 按 `result[i] = operand[table[i]]` 应用（注意方向）。
- `apply_galois`：`index_raw` 从 0 开始，每次 `+= elt`；`index = index_raw & (N-1)`；若 `(index_raw >> logN) & 1` 非零则 `result[index] = -operand[i] mod q`，否则 `operand[i]`；调用方保证 `result` 与 `operand` 不重叠。
- `get_elt_from_step`：step 0 → `2N-1`；否则 `|step| >= N/2` 返回 `InvalidArgument`；正 step → `3^step mod 2N`；负 step → `3^(N/2-|step|) mod 2N`。`step` 为 `i32` 最小值时用无符号幅值，避免溢出。
- `getEltsAll`：先 `2N-1`，再对 `i in 0..logN-1` 追加 `3^(2^i)` 与其模 `2N` 逆元，共 `2*logN-1` 个。
- `bfvDefault`：从 `seal-ref-4.7.3/native/src/seal/util/globals.cpp` 的 `default_coeff_modulus_128/192/256` 逐项抄录，映射 `degree → []u64`；`.none` 返回 `InvalidArgument`；未知 degree 返回 `InvalidArgument`。测试至少覆盖：
  - tc128 N=2048 → `{0x3fffffff000001}`；
  - tc128 N=4096 → `{0xffffee001, 0xffffc4001, 0x1ffffe0001}`；
  - tc192 N=4096 → `{0x1ffc001, 0x1fce001, 0x1fc0001}`；
  - tc256 N=4096 → `{0x3ffffffff040001}`（单个模数）。

- [x] **Step 1: 写失败测试**

测试至少：
```zig
test "Galois step and elt mapping" {
    var tool = try GaloisTool.init(std.testing.allocator, 1024);
    defer tool.deinit();
    try expectEqual(@as(u32, 2047), try tool.getEltFromStep(0));
    try expectEqual(@as(u32, 3), try tool.getEltFromStep(1));
    try expectEqual(@as(u32, 683), try tool.getEltFromStep(-1)); // 3*683 ≡ 1 mod 2048
    try expectEqual(@as(u32, 81), try tool.getEltFromStep(4));
    try expectError(error.InvalidArgument, tool.getEltFromStep(512));
}
```
再加 `applyGalois` 与 `applyGaloisNtt` 的互证：`applyGaloisNtt(operand) == NTT(applyGalois(operand))`（在模 65537、N=1024 下）。

- [x] **Step 2: 实现 `common.reverseBits`/`naf`，再实现 `GaloisTool`**

`reverseBits` 按位循环；`naf` 用 SEAL `util/numth.h:22` 的算法，注意 `i32` 最小值先转 `u32` 再取负。

- [x] **Step 3: 实现 `bfvDefault` 并测试**

测试直接比对表中的 u64；不要用 `CoeffModulus.create` 动态生成（顺序/取值可能不同）。

- [x] **Step 4: 运行测试并提交**

Run: `zig build test`
Expected: 新测试通过；P1 全绿。

```bash
git commit -am "feat: add GaloisTool, NAF and BFVDefault tables"
```

---

### Task 3: Context 允许 BGV、plain NTT 表与 galois_tool

**Files:**
- Modify: `src/context.zig`, `tests/p2_integration.zig`
- Test: 1–3、5、6 在 `src/context.zig` 内；4 在 `tests/p2_integration.zig`（复用 `p2_loader`）

**Interfaces:**
- `ContextData` 新字段：
```zig
plain_ntt_tables: ?ntt.NttTables,
galois_tool: galois.GaloisTool,
```
- `ContextData.build` 接受 `.bfv` 与 `.bgv`；CKKS/none 仍返回 `InvalidParameters`。
- `qualifiers.using_batching = plain_ntt_tables != null`；`using_fast_plain_lift = all(q_i > t)`（BFV/BGV 相同）；`using_fft/using_ntt = true`。
- `plain_ntt_tables` 只在 `ntt.NttTables.init(allocator, t, N)` 成功时存在；`error.OutOfMemory` 向上传播，其他错误转为 batching=false。
- `galois_tool = try galois.GaloisTool.init(allocator, degree)`。
- `deinit` 释放 `plain_ntt_tables` 并调用 `galois_tool.deinit()`。

**测试：**
1. BGV N=4096 `{36,36,36}` t=65537：`parameters_set=true`、`using_batching=true`、`plain_ntt_tables != null`、`plain_ntt_tables.?.root` 是模 65537 的本原 8192 次根、`plain_ntt_tables.?.degree == 4096`、`galois_tool.coeff_count == 4096`、`total_coeff_modulus_bit_count == 108`。
2. BGV N=4096 `{36,36,36}` t=12289：`using_batching=false`、`plain_ntt_tables == null`（12288 不被 8192 整除）。
3. BFV N=2048 `{27,27}` t=65537：batching=true（P1 回归）。
4. `parms_id` 与 Task 1 的 `p2_bgv_basic.parms_id`/`p2_bgv_modswitch.first_parms_id` 一致；`params.save` 字节等于 KAT `params_bytes`。
5. 非 BFV/BGV scheme 仍 `parameters_set=false`。
6. `using_fast_plain_lift`：全 q>t 为 true；构造 BGV `N=2048, q={12289, 40961}, t=65537`（两个 q 都小于 t，但 Q>t 且互素）验证 false。

- [x] **Step 1: 写失败测试**（上述 1–3）
- [x] **Step 2: 修改 `build`/`deinit`，跑测试**
- [x] **Step 3: 补 fast-lift/parms_id 测试**（4 加到 `tests/p2_integration.zig`，用 KAT loader）
- [x] **Step 4: 提交**

```bash
git commit -am "feat: enable BGV contexts with plain NTT and Galois tables"
```

---

### Task 4: RNSTool 的 BGV 模切换与 exact q→t 转换

**Files:**
- Modify: `src/core/rnstool.zig`, `src/ciphertext.zig`, `tests/p2_integration.zig`
- Test: 1–3、5 在 `src/core/rnstool.zig` / `src/ciphertext.zig`；4 在 `tests/p2_integration.zig`（复用 KAT loader）

**Interfaces:**
```zig
pub fn modTAndDivideQLastNtt(
    self: *const RnsTool,
    input: views.RnsView,
    ntt_tables: []const ntt.NttTables,
    output: views.RnsView,
) errors.Error!void;

pub fn decryptModt(
    self: *const RnsTool,
    phase: views.RnsView,      // coefficient form, base_size = cms
    output: views.PolyView,    // N coefficients
) errors.Error!void;
```
新增预计算字段（init 中分配，deinit 释放）：
```zig
q_to_t_prod_mod_t: []u64,   // (Q/q_i) mod t
q_mod_t: u64,               // Q mod t
```
`y_i` 所需的 `inv(Q/q_i mod q_i)` 直接复用 `base_q.invPuncturedProdMod(i)`；`Q/q_i` 用 `base_q.puncturedProd(i)`。

**算法（SEAL `util/rns.cpp:1767` / `1862`、`BaseConverter::exact_convert_array`）：**
`modTAndDivideQLastNtt`：
1. `c_last = inverse_ntt(input[cms-1])`，长度 N。
2. 对每个 j：`neg = -c_last[j] mod t`；`neg = neg * inv_q_last_mod_t mod t`。
3. 对每个 `i < cms-1`：`delta[j] = neg[j]*(q_last mod q_i) + c_last[j]`；将 delta 归约到 `[0,q_i)` 后做正向 NTT；`out_i[j] = (in_i[j] + 4*q_i - delta_ntt[j]) * inv_q_last_mod_q[i] mod q_i`。
   - `in_i[j] + 4q_i - delta` 用 u128 计算后 `multiplyMod` 已自动归约；不得溢出 u64。
4. 输出 base_size 必须等于 `cms-1`；输入/输出/表尺寸不匹配返回 `InvalidArgument`。

`decryptModt`（SEAL exact base conversion，必须按 SEAL 的浮点修正算法实现，不能只用 CRT 和式取模）：
```text
for each coefficient c:
    y_i = (phase_i[c] * inv(Q/q_i mod q_i)) mod q_i          // base_convert_first_step
    v   = floor( Σ_i y_i / q_i + 0.5 )                       // f64，SEAL 使用 double
    dst = Σ_i y_i * ((Q/q_i) mod t) mod t                    // base_convert_row，u128 累加
    dst = dst - v * (Q mod t) mod t                          // 等价于 (x - v_x*Q) mod t
```
- `Σ y_i/q_i` 用 `f64` 计算；对 P2 参数范围（cms ≤ 16，q_i < 2^61）与 SEAL 一致。若担心边界，测试中必须覆盖 `v` 接近整数的情况（构造 phase 使 CRT 值接近 Q 的一半）。
- `phase` 是 inverse NTT 后的系数形态；`x` 是 `[0,Q)` 中的精确 CRT 值。设 `v_x = floor(x/Q + 0.5)`，则 `dst = (x - v_x*Q) mod t`：`x < Q/2` 时返回 `x mod t`，`x >= Q/2` 时返回 `(x-Q) mod t`（边界 `x == Q/2` 归入后者）。这正是 BGV 解密需要的 centered 代表，**不是**任意 `x mod t`。

**测试：**
1. **序列化前置**：`Ciphertext.loadFromReader` 的 `correction_factor` 规则改为
   - `0` → `InvalidArgument`；
   - scheme `.bfv`：必须 `==1`；
   - scheme `.bgv`：必须 `< t`，且 `t` 为素数或 `gcd(cf,t)==1`。
   先写失败测试：BGV cf=2 的 ct 可 load/save；cf=0、cf>=t、合数 t 下非互素拒绝；BFV cf=2 仍拒绝。
2. 小参数（N=1024，q=`{40961, 65537}` 且都 ≡1 mod 2048；t=12289）验证 exact conversion：手动构造 `phase_i = lift(p)_i`，其中 `p[j]` 取 `0,1,t/2,t-1`，`lift` 规则为 `p >= (t+1)/2 ? p-t mod q_i : p`；`decryptModt` 必须返回原 `p`。
3. 大 CRT 参考：用 `uint` 大整数在测试中重建 `[0,Q)` 的 CRT 代表 `x = Σ phase_i*M_i*inv_i mod Q`，再按 centered 规则取 `r = (x < Q/2) ? x : x - Q`，用 `uint.divModLimbs` 对 `r` 取余（负值先加 t），与 `decryptModt` 对随机 limbs（确定性 LCG）一致。覆盖 cms=2 和 3，并包含 `x` 略小于/等于/略大于 `Q/2` 的用例。
4. `modTAndDivideQLastNtt` 与 KAT：加载 `p2_bgv_modswitch.json` 的 `ciphertext`（first level，cms=2，NTT）和 `switched`；构造 **first level** 的 `RnsTool`（只用 `{q0,q1}` 两个模数，t=65537）；逐 poly 调用，比较结果与 `switched` 的每个 limb（`Ciphertext.load` + `polyConst`）。
5. 负向：input.base_size != cms、output.base_size != cms-1、ntt_tables.len != cms → `InvalidArgument`。

- [x] **Step 1: 写 cf load 失败测试并修改 `ciphertext.zig`**
- [x] **Step 2: 写 exact conversion 失败测试，实现预计算与 `decryptModt`**
- [x] **Step 3: 实现 `modTAndDivideQLastNtt`，接 KAT**
- [x] **Step 4: 跑全量测试并提交**

```bash
git commit -am "feat: add BGV modulus switching and exact q-to-t conversion"
```

---

### Task 5: BGV 加密、解密与噪声预算

**Files:**
- Modify: `src/core/rlwe.zig`, `src/encryptor.zig`, `src/decryptor.zig`, `src/key_generator.zig`, `src/evaluator.zig`, `src/root.zig`
- Create: `src/schemes/bgv.zig`（本任务只放 `liftPlaintext` 与 `encryptPlaintextAdd` 辅助，后续任务扩展）
- Create: `src/schemes/ntt_form.zig`（把 BFV 的通用 NTT/系数变换移到这里，scheme 允许 BFV/BGV；`bfv.transformToNtt/FromNtt` 改为薄包装，保持 P1 API/字节）
- Test: 上述文件 + `tests/p2_integration.zig`（修改，追加 BGV 测试）；`src/root.zig` 导出 `bgv`，并把 `schemes/bgv.zig`、`schemes/ntt_form.zig` 加入测试导入块

**Interfaces:**
- `KeyGenerator.init` 接受 `.bfv`/`.bgv`；`createPublicKey`/`createRelinKeys` 对 BGV 复用现有逻辑（均基于 `encryptZeroSymmetric(..., true)`）。
- `rlwe.encryptZeroSymmetric`/`encryptZeroAsymmetric` 允许 `.bgv`；BGV 必须 `is_ntt_form == true`，否则 `InvalidArgument`。
- `encryptor.Encryptor.encrypt`/`encryptSymmetric` 按 scheme 分派：BFV 走原 `addPlaintext`；BGV 走 `bgv.addPlaintext`。
- `decryptor.Decryptor.decrypt` 按 scheme 分派：BFV `rlwe.decryptBfv`；BGV `rlwe.decryptBgv`。
- `decryptor.invariantNoiseBudget` BGV 分支：不乘 t。
- `rlwe.computePhaseBgv(allocator, ctx, ct, sk) ![]u64`：NTT 形态 phase，长度 `N*cms`。
- `rlwe.decryptBgv(allocator, ctx, ct, sk) errors.Error!Plaintext`。
- `schemes/ntt_form.zig`：`transformToNtt`/`transformFromNtt` 接受 BFV/BGV 密文，逐 limb 变换；Evaluator 的对应方法分派到该模块。
- `Ciphertext.loadFromReader` 的 cf 规则已在 Task 4 完成；本任务只做回归。

**BGV 加密（SEAL `encryptor.cpp:176` BGV 分支、`util/rlwe.cpp:294`）：**
1. `zero = encryptZeroSymmetric`（对称）或 `encryptZeroAsymmetric`（公钥），`is_ntt_form=true`；对称加密直接在 first level；非对称在 key level 生成后，对每个 poly 用 `modTAndDivideQLastNtt` 降到 first level，`parms_id = first`，`cf = 1`。
2. **BGV 噪声必须乘 t**：`encryptZeroSymmetric/Asymmetric` 在 BGV 下把采样噪声 `e`（若 NTT 形态先做 NTT）逐 coeff 乘 `t mod q_i` 后再加到 c0；这与 BFV 直接加 `e` 不同，KAT 字节和噪声预算都依赖此步。
3. 明文提升：`plain_copy` 长度 `N*cms`；对每个系数 `p`：
   - `p < (t+1)/2` → `p mod q_i`；
   - 否则 → `(p - t) mod q_i`（等价于 `p + (q_i - t)`，因为 `p < t`，结果 `< q_i`）。
4. 每个 limb 做正向 NTT；`c0 += plain_ntt`（模 q_i）。
5. 不乘任何 Δ，不改 cf（fresh cf=1）。
6. `plain.is_ntt_form` 为 true 时 `InvalidArgument`；`plain.coeff_count > N` 时 `InvalidArgument`。

**BGV 解密（SEAL `decryptor.cpp:126`）：**
1. 校验 ct NTT、`size>=2`、level 合法。
2. `phase = c0 + Σ_{k>=1} c_k * sk^k`，全部在 NTT 形态；sk 的 NTT 表用 level 的。
3. 每个 limb `inverse NTT`。
4. `rns_tool.decryptModt(phase, out)` → coefficient form。
5. 若 `cf != 1`：`cf_inv = inverse(cf, t)`（失败 `InvalidArgument`），每个系数乘 `cf_inv mod t`。
6. 去尾零，至少保留 1 个系数（与 P1 `decryptBfv` 一致）。
7. 非 NTT → `InvalidArgument`。

**BGV 噪声预算（SEAL `decryptor.cpp:406`）：**
- `computePhaseBgv` 后每个 limb inverse NTT；**不乘 t**；其余 CRT compose、centered infinity norm、`total_bits - bitlen(norm) - 1` 与 P1 BFV 相同。
- BFV 路径不变。

**测试：**
1. 回归 Task 4 的 cf 规则：BGV cf=2 可 load/save；cf=0、`>=t`、非互素（t 合数）拒绝；BFV cf=2 拒绝。用 `p2_bgv_modswitch.switched` 的字节验证 load/save 字节一致。
2. BGV 对称加密 roundtrip：N=4096 `{50,50}` t=65537，明文系数含 `0,1,t/2,t-1`；解密等于明文；`ct.is_ntt_form`、`cf==1`、`parms_id==first`。
3. BGV 公钥加密 roundtrip：同参数，`Encryptor.setPublicKey`；解密正确；`ct.coeff_modulus_size == first cms`（验证 mod switch 后层级）。
4. KAT：加载 `p2_bgv_basic` 的 sk/ct，解密字节等于 `decrypted_plaintext`，`invariantNoiseBudget == noise_budget`。
5. KAT：加载 `p2_bgv_modswitch` 的 sk/switched，解密字节等于 `decrypted_switched_plaintext`，budget 等于 `noise_budget_switched`。
6. 负向：BGV `transformFromNtt` 后 decrypt → `InvalidArgument`；BGV 加密 NTT 明文 → `InvalidArgument`；BFV 噪声预算对 NTT ct → `InvalidArgument`（P1 已有，回归）。
7. `computePhaseBgv` 手算小例子：ct 只有 c0=NTT(plain) 且 cf=1，phase 逆变换后应等于 lift(plain) 的系数（模 q）。
8. **噪声 t 缩放**：用 Zig 生成 fresh BGV ct，`computePhaseBgv` 逆 NTT 后调用 `decryptModt`，输出应等于明文（验证 `t*e` 项被模 t 消掉）；若实现漏乘 t，此测试和 KAT 解密都会失败。

- [x] **Step 1: 写 BGV roundtrip/KAT 解密测试（失败）**
- [x] **Step 2: 实现 `liftPlaintext`、encryptor/decryptor/rlwe 分支，跑测试**
- [x] **Step 3: 实现噪声预算分支并接 KAT**
- [x] **Step 4: 跑 Task 4 cf load 回归并提交**

```bash
git commit -am "feat: add BGV encryption, decryption and noise budget"
```

---

### Task 6: BGV 加法/减法/取反/addMany 与 correction factor 平衡

**Files:**
- Modify: `src/schemes/bgv.zig`, `src/evaluator.zig`
- Test: `src/schemes/bgv.zig`, `src/evaluator.zig`, `tests/p2_integration.zig`（修改，追加 KAT 测试；复用 Task 1 loader）

**Interfaces:**
```zig
pub fn add(allocator, ctx, a, b) errors.Error!Ciphertext;
pub fn sub(allocator, ctx, a, b) errors.Error!Ciphertext;
pub fn negate(allocator, ctx, a) errors.Error!Ciphertext;
pub fn addMany(allocator, ctx, cts: []const *const Ciphertext) errors.Error!Ciphertext;

pub const BalancedFactors = struct { f: u64, e1: u64, e2: u64 };
pub fn balanceCorrectionFactors(cf1: u64, cf2: u64, t: u64) errors.Error!BalancedFactors;
pub fn multiplyPolyScalarBalanced(allocator, level, poly: []const u64, e: u64) errors.Error![]u64;
```
- Evaluator 的 `add/sub/negate/addMany` 按 scheme 分派；BGV 分支调用上述函数。

**实现（SEAL `evaluator.cpp:58/124/301/422`）：**
- 校验：两个 ct 同 `parms_id`、都 NTT、size≥2；不同 cf 时：
  1. `(f,e1,e2) = balanceCorrectionFactors(cf1,cf2,t)`；
  2. 对 a 的每个 poly、每个 coeff 乘 `e1`（若 `e1 > t/2`，乘 `t-e1` 后取负）；b 同理用 `e2`；
  3. 结果 cf = f，再做模 q 加减。
- 相同 cf：直接逐 limb 加减；size 取 max，缺失项补零/取负。
- `negate`：逐 limb 取负，cf 不变。
- `addMany`：从左到右顺序 `add`，与 SEAL 一致；空输入返回 `InvalidArgument`（SEAL 要求至少一个）。
- `balanceCorrectionFactors` 精确复刻 SEAL：
  - `ratio = cf2 * cf1^{-1} mod t`；`e1=ratio,e2=1`；Extended Euclidean 遍历，候选 `(a_mod,b_mod)` 需 `a_mod != 0 && gcd(a_mod,t)==1`；仅当 `sum_abs` 严格更小时更新；返回 `f = e1*cf1 mod t`。
  - `sum_abs(x,y) = |bal(x)| + |bal(y)|`，其中 `bal(v) = v > t/2 ? v-t : v`（严格 `>`，`t` 为奇数时半值只有下侧）。
  - `cf1`/`cf2` 必须在 `[1,t)`；`cf1` 不可逆或任一为 0 → `InvalidArgument`。
  - 乘法路径的平衡标量判定同样是 `e > t/2`（严格）：`e > t/2` 时乘 `t-e` 再取负。

**测试：**
1. `balanceCorrectionFactors` 对 t=17 枚举 `cf1,cf2 in 1..16`：满足 `e1*cf1 ≡ e2*cf2 ≡ f`、`gcd(e1,t)=gcd(e2,t)=1`；且 `|e1_bal|+|e2_bal|` 等于暴力枚举最小值（允许并列）。
2. t=65537 抽样若干对（含 `cf1=1, cf2=2`、`cf1=2,cf2=3`、`cf1=65536,cf2=1`），验证性质。
3. `multiplyPolyScalarBalanced(e>t/2)`：`e=t-1` 时结果等于 `-poly`；`e=1` 时等于原 poly（模 q）。
4. KAT `p2_bgv_basic.add` 字节一致；解密明文等于 KAT `decrypted_add_plaintext`。
5. 同 cf 的 `a+b`、`a-b`、`-a` roundtrip；size 不同（2 和 3）时结果 size=3，缺失项正确。
6. 不同 cf 的端到端测试：把 fresh ct 的每个 poly 逐 coeff 乘 2 且 `cf=2`，`add(ct, ct2)` 结果 cf 等于平衡值（t=65537 时为 2），解密等于 `2*m mod t`；覆盖平衡缩放实际生效。
7. `addMany([a,b,c])` 字节等于 `add(add(a,b),c)`。
8. 负向：parms 不同、NTT 形态不同、非 NTT BGV → `InvalidArgument`；复合 t 且 cf1 不可逆 → `InvalidArgument`。

- [x] **Step 1: 写 balance 纯函数测试（失败）**
- [x] **Step 2: 实现 balance/scalar 平衡，跑测试**
- [x] **Step 3: 写 add/sub/negate/addMany 测试（失败）**
- [x] **Step 4: 实现并接 KAT/Evaluator 分派**
- [x] **Step 5: 提交**

```bash
git commit -am "feat: add BGV homomorphic addition with correction balancing"
```

---

### Task 7: BGV 明文运算 add_plain/sub_plain/multiply_plain

**Files:**
- Modify: `src/schemes/bgv.zig`, `src/evaluator.zig`
- Test: `src/schemes/bgv.zig`, `src/evaluator.zig`, `tests/p2_integration.zig`

**Interfaces:**
```zig
pub fn addPlain(allocator, ctx, ct, plain) errors.Error!Ciphertext;
pub fn subPlain(allocator, ctx, ct, plain) errors.Error!Ciphertext;
pub fn multiplyPlain(allocator, ctx, ct, plain) errors.Error!Ciphertext;
```

**实现（SEAL `evaluator.cpp:1876/1989`、`multiply_plain_inplace`）：**
- 校验：ct BGV NTT；`addPlain/subPlain` 要求 plain 非 NTT；非 NTT plain 需 `coeff_count <= N`；`multiplyPlain` 还接受 NTT plain（要求 `plain.parms_id == ct.parms_id` 且 `coeff_count == N*cms`）。
- `addPlain/subPlain`：
  1. `scaled[i] = plain[i] * ct.correction_factor mod t`；
  2. 按 Task 5 的 signed lift 规则提升到每个 q_i；
  3. 每个 limb NTT；
  4. 加到/减自 c0（只改 poly 0），其余 poly 不变；cf 不变。
- `multiplyPlain`：
  1. 非 NTT plain：直接 signed lift（**不乘 cf**），NTT；
  2. NTT plain：要求 `parms_id` 匹配且 `coeff_count == N*cms`，直接使用已 NTT 的数据；
  3. 对 ct 的每个 poly、每个 limb 逐点乘；cf 不变；size 不变。
- BFV 路径继续走 P1 `bfv.addPlain` 等；Evaluator 分派。

**测试：**
1. KAT `p2_bgv_basic.add_plain`、`sub_plain`、`multiply_plain` 字节一致。
2. `addPlain` 负系数：plain 含 `t-1`（表示 -1），解密结果应为密文明文 -1；`subPlain` 反之。
3. `multiplyPlain`：batch 编码的 plain 相乘后解密 slots = `slots[i]^2 mod t`（用 KAT `p2_bgv_basic` 的 ct/plain）。
4. cf 缩放单元测试：构造 `ct2 = 2*ct`（每个 limb 乘 2，cf=2）；`addPlain(ct2, plain)` 解密应等于 `2*m + 2*plain` 再乘 `cf^{-1}= (t+1)/2` → `m+plain`。验证 cf 不变。
5. NTT 明文 multiplyPlain：把同一个 coefficient plain 做 signed lift + 每 limb NTT，设 `parms_id=ct.parms_id`、`coeff_count=N*cms`；`multiplyPlain(ct, plain_ntt)` 的字节应等于 `multiplyPlain(ct, plain_coeff)`，解密结果一致。
6. 负向：`addPlain/subPlain` 传 NTT plain → `InvalidArgument`；`multiplyPlain` 传 NTT plain 但 `parms_id` 不匹配或 `coeff_count != N*cms` → `InvalidArgument`；非 NTT plain 的 `coeff_count>N`、ct 非 NTT、BFV 路径回归。

- [x] **Step 1: 写失败测试（KAT + 负系数）**
- [x] **Step 2: 实现 lift/scaling 与三个 API**
- [x] **Step 3: 接 Evaluator 分派，跑全量**
- [x] **Step 4: 提交**

```bash
git commit -am "feat: add BGV plaintext arithmetic"
```

---

### Task 8: BGV 乘法/平方/重线性化与 BGV key switch

**Files:**
- Modify: `src/schemes/bgv.zig`, `src/evaluator.zig`, `src/core/rlwe.zig`
- Test: `src/schemes/bgv.zig`, `src/core/rlwe.zig`, `tests/p2_integration.zig`

**Interfaces:**
```zig
pub fn multiply(allocator, ctx, a, b) errors.Error!Ciphertext;
pub fn square(allocator, ctx, a) errors.Error!Ciphertext;
pub fn relinearize(allocator, ctx, ct, rlk: *const keys.RelinKeys) errors.Error!Ciphertext;

// core/rlwe.zig
pub fn keySwitchPoly(
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    parms_id: context.ParmsId,
    target: []const u64,          // N*cms，BFV 系数形态 / BGV NTT 形态
    key_set: *const keys.KSwitchKeys,
    key_index: usize,
) errors.Error!ciphertext.Ciphertext; // size 2，形态随 scheme，cf=1
```
- `rlwe.keySwitch(ct)` 重构为 `keySwitchPoly(ct 的最后一个 poly)` + 复制 `ct.poly(0..size-2)` + 继承 `scale/cf`；BFV P1 字节必须不变。
- `keySwitchPoly` 的 BGV 校验：`parms_id == first`、target NTT、`key_set.parms_id == key`、key 组长度 ≥ `cms`、`key cms == cms+1`。
- P2 与 P1 保持一致：key switch 只支持 **first data level**；低层 relinearize/Galois 留待后续（SEAL 本身支持低层），在 Task 15 文档中列为已知限制。

**BGV 乘法（SEAL `evaluator.cpp:791`）：**
- 两个输入都 NTT、同层；输出 `size = a.size + b.size - 1`（2×2→3），`is_ntt_form=true`，`cf = cf1*cf2 mod t`，`scale=1.0`。
- 对每个 q_i、每个输出 poly `k`：
  `out_k = Σ_{u+v=k} a_u * b_v mod q_i`（点乘，无 NTT）。
- `square(ct) = multiply(ct, ct)`；SEAL 的优化路径结果逐系数相同，字节应一致。
- `relinearize`：要求 size≥3、NTT、rlk 层正确；对 `c2` 调用 `keySwitchPoly` 得 `(d0,d1)`；`c0+=d0`、`c1+=d1`；截断到 size 2；cf 不变。

**BGV key switch（SEAL `evaluator.cpp:2760 kswitch_mod_down_bgv` / `3044 switch_key`）：**
1. `target` 为待切换的 NTT 多项式（size N*cms，cms=first cms）。
2. `t_target`：target 每个 RNS 分量做 inverse NTT，得系数形态。
3. 对每个 key 模 `key_mod[j]`（j=0..decomp，decomp=cms，key cms=decomp+1）：
   - 对每个 digit `d=0..decomp-1`：取 `t_target[d]`，若 `d == j` 且 `j < decomp` 可直接用 `target[d]`（已是 NTT，且模数相同）；否则将 `t_target[d]` 每个系数 `mod key_mod[j]` 后做 NTT（key 表）。
   - 两个 key 分量点乘累加，得到 `prod[0], prod[1]`。
   - 在 `j == decomp`（special prime qk）时得到 `t_last`。
4. `t_last` 做 inverse NTT（系数形态）；对每个 coeff：
   `corr = -t_last * qk^{-1} mod t`（`qk^{-1} = rns_tool.inv_q_last_mod_t`）。
5. 对每个 `i < decomp`，逐 coeff：
   `delta = corr * (qk mod q_i) + t_last`（归约到 `[0,q_i)`）；
   `delta_ntt = NTT(delta)`；
   `out_i = (prod_i - delta_ntt) * inv(qk mod q_i) mod q_i`。
   - `qk^{-1} mod t` 与 `qk^{-1} mod q_i` 必须来自 **key context** 的 `rns_tool`（`key_context_data.rns_tool`），不是当前数据层的 `rns_tool`；当数据层 cms < key cms 时两者不同。
6. 输出 size 2，NTT 形态，cf 继承。
- 与 BFV 分支共用 digit 准备/点乘代码时，把 scheme 差异限制在“target 是否先逆 NTT”和“mod-down 公式”两处。

**测试：**
1. KAT `p2_bgv_basic.product`、`square`、`relin` 字节一致；`decrypt(relin)` 字节等于 `decrypted_product_plaintext`；budget 等于 KAT。slots 平方验证延后到 Task 10（BatchEncoder 尚不存在），Task 10 再用 `decrypted_product_slots`。
2. 乘法交换律字节一致：`multiply(a,b) == multiply(b,a)`（两个 fresh ct）。
3. `square(a) == multiply(a,a)` 字节一致。
4. relinearize：size 3→2，NTT、cf 不变、parms_id 不变；再解密正确。
5. BGV keySwitch 负向：非 NTT、size<3、level 非 first、key 层错误、key 组不足 → `InvalidArgument`。
6. BFV keySwitch/relinearize P1 测试全绿（回归）。
7. 多 limb 小例子：`N=2048`、`q={50,50,50}`、`t=65537`、`sec_level=.none`（first level cms=2、key cms=3）；fresh BGV 加密 → `multiply` 解密等于 negacyclic 平方 → `relinearize` size 3→2、解密相等且 budget > 0。覆盖多 limb key switch；KAT 仍覆盖 cms=1 的字节精确路径（该参数不安全，仅测试用）。

- [x] **Step 1: 写 multiply/square KAT 测试（失败）**
- [x] **Step 2: 实现 BGV 乘法/平方，跑测试**
- [x] **Step 3: 写 relin/KAT 测试（失败）**
- [x] **Step 4: 实现 `keySwitchPoly` 的 BGV 分支与 relinearize**
- [x] **Step 5: 跑 BFV 回归并提交**

```bash
git commit -am "feat: add BGV multiplication, relinearization and key switching"
```

---

### Task 9: BGV 模切换与 correction factor 集成

**Files:**
- Modify: `src/schemes/bgv.zig`, `src/evaluator.zig`
- Test: `src/schemes/bgv.zig`, `tests/p2_integration.zig`

**Interfaces:**
```zig
pub fn modSwitchToNext(allocator, ctx, ct) errors.Error!Ciphertext;
```
- Evaluator `modSwitchToNext` 按 scheme 分派；BGV 路径调用上述函数。
- BGV 模切换输出：`is_ntt_form=true`、`scale=1.0`、`cf = cf * inv_q_last_mod_t mod t`、`parms_id=next`。

**实现（SEAL `evaluator.cpp:1220` / `rns.cpp:1767`）：**
1. 校验 NTT、`parms_id != last`；取 next level。
2. 对每个 poly 调用 `rns_tool.modTAndDivideQLastNtt(input, level.ntt_tables, output)`，input cms→output cms-1。
3. 更新 cf；`cf` 必须非零且在 `[1,t)`。
4. BFV 路径继续 `divideAndRoundQLast`。

**测试：**
1. KAT `p2_bgv_modswitch.switched` 字节一致；cf 等于 `correction_factor_switched`；`decrypt` 字节等于 `decrypted_switched_plaintext`；budget 等于 KAT。
2. 连续模切换：用 `N=8192、{36,36,36,36}、t=65537`（tc128，总 144 bits）从 first level（cms=3）切到 last（cms=1），每层 cf 更新正确，最终解密正确；到 last 再切换 → `InvalidArgument`。
3. KAT `product` 与 `sum_balanced` 字节一致；`sum_balanced` cf 等于 `correction_factor_sum`；解密字节等于 `decrypted_sum_plaintext`；budget 等于 KAT。
4. 功能：`modSwitch(ct)` 后 `add` 一个不同 cf 的 ct，解密结果正确（cf 平衡端到端）。
5. `save/load` 模切换后的 ct（cf≠1）字节 roundtrip。
6. 负向：非 NTT BGV、BFV NTT、last level → `InvalidArgument`。

- [x] **Step 1: 写 KAT mod switch 测试（失败）**
- [x] **Step 2: 实现 modSwitchToNext + Evaluator 分派**
- [x] **Step 3: 接 cf 平衡 KAT，跑测试**
- [x] **Step 4: 提交**

```bash
git commit -am "feat: add BGV modulus switching and correction factor propagation"
```

---

### Task 10: BatchEncoder（BFV/BGV）

**Files:**
- Create: `src/batchencoder.zig`
- Modify: `src/root.zig`, `src/common.zig`（如 reverseBits 未在 Task 2 完成）
- Test: `src/batchencoder.zig`, `tests/p2_integration.zig`

**Interfaces:**
```zig
pub const BatchEncoder = struct {
    allocator: std.mem.Allocator,
    ctx: *const context.SealContext,
    slots: usize,
    roots: []u64,
    index_map: []usize,

    pub fn init(allocator, ctx) errors.Error!BatchEncoder;
    pub fn deinit(self: *BatchEncoder) void;
    pub fn slotCount(self: *const BatchEncoder) usize;

    pub fn encodeUnsigned(self: *const BatchEncoder, values: []const u64) errors.Error!plaintext.Plaintext;
    pub fn encodeSigned(self: *const BatchEncoder, values: []const i64) errors.Error!plaintext.Plaintext;
    pub fn decodeUnsigned(self: *const BatchEncoder, plain: *const plaintext.Plaintext) errors.Error![]u64; // caller frees
    pub fn decodeSigned(self: *const BatchEncoder, plain: *const plaintext.Plaintext) errors.Error![]i64;
};
```

**实现（SEAL `batchencoder.cpp`）：**
- `init`：要求 BFV/BGV、`using_batching`、`plain_ntt_tables != null`；`slots = N`；分配 `roots[N]`、`index_map[N]`。
- 根：`root = plain_ntt_tables.root`；`root2 = root^2 mod t`；`roots[0]=root`；`roots[i]=roots[i-1]*root2 mod t`。
- 索引映射：
```text
logN = log2(N); row_size = N/2; m = 2N; gen = 3; pos = 1
for i in 0..row_size:
    index1 = (pos - 1) >> 1
    index2 = (m - pos - 1) >> 1
    index_map[i] = reverse_bits(index1, logN)
    index_map[row_size + i] = reverse_bits(index2, logN)
    pos = (pos * gen) mod m
```
- `encodeUnsigned`：`values.len <= N`；每个 `v < t`；用 `Plaintext.init` + `resize(N)`，`dest` 先 `@memset(0)`，`dest[index_map[i]] = values[i]`；对 `dest` 用 plain NTT 表做 `ntt.inverse`；`parms_id = zero`、`scale = 1.0`。
- `encodeSigned`：每个 `|v| <= t/2`（用无符号绝对值，处理 `i64` 最小值）；`v<0` 写 `t+v`；其余同上。
- `decodeUnsigned`：要求 plain 非 NTT、`coeff_count <= N`；复制到长度 N 的 buffer（缺省零），正向 NTT；`out[i] = temp[index_map[i]]`。
- `decodeSigned`：同上，`value > t/2` 时减 `t`，返回 `i64`。
- 边界：`values.len > N`、`v >= t`、signed 幅值 `> t/2`、plain NTT 形态、parms 不匹配 → `InvalidArgument`。

**测试：**
1. KAT `p2_batch_bfv.encoded/decoded` 字节与数组一致；signed 同样。
2. BGV 参数 `N=4096 {50,50}` t=65537：encode/decode roundtrip（含负数、`t/2`、`-t/2`、0）；`decrypt(KAT ciphertext)` 后 decode 等于 KAT `decrypted_slots`；`decrypt(KAT relin)` 后 decode 等于 `decrypted_product_slots`（承接 Task 8 延后的 slots 平方验证）。
3. 部分长度向量（如 5 个值）其余槽为 0。
4. 负向：非 batching 参数、CKKS/none、plain NTT 形态、超长、越界。
5. `slotCount() == N`。

- [x] **Step 1: 写 roundtrip 测试（失败）**
- [x] **Step 2: 实现 init/roots/index_map/unsigned**
- [x] **Step 3: 实现 signed 与 KAT**
- [x] **Step 4: 接 BGV KAT decode，跑测试**
- [x] **Step 5: 提交**

```bash
git commit -am "feat: add BatchEncoder for BFV and BGV"
```

---

### Task 11: GaloisKeys 与 KeyGenerator 生成

**Files:**
- Modify: `src/keys.zig`, `src/key_generator.zig`, `src/root.zig`
- Test: `src/keys.zig`, `src/key_generator.zig`, `tests/p2_integration.zig`

**Interfaces:**
```zig
// keys.zig
pub const GaloisKeys = struct {
    allocator: std.mem.Allocator,
    inner: KSwitchKeys,

    pub fn init(allocator) errors.Error!GaloisKeys;
    pub fn deinit(self: *GaloisKeys) void;
    pub fn saveSize(self: *const GaloisKeys) usize;
    pub fn save(self: *const GaloisKeys, writer: *serialization.Writer) errors.Error!void;
    pub fn load(allocator, ctx, bytes) errors.Error!GaloisKeys;
    pub fn loadFromReader(allocator, ctx, reader) errors.Error!GaloisKeys;
    pub fn hasKey(self: *const GaloisKeys, elt: u32) bool;
    pub fn getIndex(elt: u32) u32;
    pub fn key(self: *const GaloisKeys, elt: u32) errors.Error![]const PublicKey;
};

// key_generator.zig
pub fn createGaloisKeys(self: *KeyGenerator, steps: []const i32) errors.Error!keys.GaloisKeys;
pub fn createGaloisKeysAll(self: *KeyGenerator) errors.Error!keys.GaloisKeys;
```
- `GaloisKeys` 的 `inner.keys.len` 必须等于 `N`；空组表示未生成。`hasKey(elt)` 先拒绝 `elt == 0` 或偶数，再检查 `(elt-1)>>1 < N && inner.keys[idx].len > 0`。`getIndex(elt)` 假定调用者已校验 `elt` 为奇数且 `1 <= elt < 2N`。
- `loadFromReader` 增加 `inner.keys.len == ctx.keyContextData().params.poly_modulus_degree` 校验；错误 `InvalidArgument`。
- `key(elt)` 校验存在，否则 `InvalidArgument`。

**生成（SEAL `keygenerator.cpp:167/327`）：**
1. 要求 `ctx.using_keyswitching`（first != key）；scheme BFV/BGV。
2. 分配 `N` 个组（空 slice）；对每个 step：`elt = galois.getEltFromStep(step)`；重复 elt 跳过。
3. `rotated_sk = galois.applyGaloisNtt(sk.data, elt)`（key level 全部 RNS 分量，NTT 形态）。
4. 对 `i in 0..decomp`（decomp=first cms）：`ct = rlwe.encryptZeroSymmetric(allocator, ctx, key_parms_id, true, sk, nextSeed())`；`pk = keys.PublicKey{ .allocator = allocator, .ct = ct }`；`factor = qk % q_i`；`pk.ct.poly(0)[i] += factor * rotated_sk[i]`（逐 coeff）。`group[i] = pk`。
5. `inner.parms_id = key_parms_id`。
6. `createGaloisKeysAll`：`getEltsAll` 后逐个生成（顺序与 SEAL 一致：先 `2N-1`，再正负幂对）。

**测试：**
1. KAT `p2_galois_bfv.galois_keys`：load → save 字节完全一致；`inner.keys.len == 2048`；steps 1/0 对应组非空，其余为空。
2. KAT `p2_bgv_basic.galois_keys`：同上（N=4096）。
3. 用 Zig 生成 BFV/BGV gk（steps `{1,0}`）：`hasKey`、序列化 load/save roundtrip、`rotateRows(1)`（Task 12 后）功能测试。
4. `createGaloisKeysAll`：N=2048 长度 `2*11-1=21`；首组 elt=`4095`；包含 `3` 与 `3^{-1} mod 4096=2731`。
5. 负向：非法 step（`|step| >= N/2`）、`applyGalois` 的偶数/越界 elt、单模数 context（无 keyswitching）、重复 step 去重、`key(不存在)` → `InvalidArgument`。
6. `KSwitchKeys` P1 测试回归。

- [x] **Step 1: 写 GaloisKeys 布局/序列化测试（失败）**
- [x] **Step 2: 实现 GaloisKeys 包装，接 KAT**
- [x] **Step 3: 写 keygen 测试（失败）**
- [x] **Step 4: 实现 createGaloisKeys/All**
- [x] **Step 5: 跑全量并提交**

```bash
git commit -am "feat: add Galois keys generation and serialization"
```

---

### Task 12: Evaluator applyGalois、rotateRows、rotateColumns 与 NAF

**Files:**
- Modify: `src/evaluator.zig`, `src/keys.zig`（如需）
- Test: `src/evaluator.zig`, `tests/p2_integration.zig`

**Interfaces:**
```zig
pub fn applyGalois(self: *Evaluator, ct: *const Ciphertext, elt: u32, gk: *const keys.GaloisKeys) errors.Error!Ciphertext;
pub fn rotateRows(self: *Evaluator, ct: *const Ciphertext, steps: i32, gk: *const keys.GaloisKeys) errors.Error!Ciphertext;
pub fn rotateColumns(self: *Evaluator, ct: *const Ciphertext, gk: *const keys.GaloisKeys) errors.Error!Ciphertext;
```
- `rotateRows` 要求 `using_batching`；`steps==0` 返回 clone；`|steps| >= N/2` → `InvalidArgument`。
- `rotateColumns` 要求 batching，等价于 `applyGalois(ct, 2N-1)`。
- `rotateVector` 不在 P2 API 中（CKKS-only，P3）。

**applyGalois（SEAL `evaluator.cpp:2453`）：**
1. 校验：`ctx.parameters_set`；level 存在；scheme BFV/BGV；ct size==2；BFV 非 NTT / BGV NTT；`gk.inner.parms_id == keyParmsId`；`using_keyswitching`；elt 为奇数且 `<2N`；`gk.hasKey(elt)`。
2. `temp = galois(c1)`：
   - BFV：每个 RNS limb 用 `applyGalois`（系数形态）；
   - BGV：每个 limb 用 `applyGaloisNtt`（置换表）。
3. `switched = rlwe.keySwitchPoly(allocator, ctx, ct.parms_id, temp_data, &gk.inner, keys.GaloisKeys.getIndex(elt))`；结果 size 2，`is_ntt_form = ct.is_ntt_form`，`cf = ct.cf`。
4. `switched.poly(0) += galois(c0)`（BFV 系数形态 / BGV NTT 形态）。
5. 返回 `switched`；`scale=1.0`。

**rotateRows/rotateColumns（SEAL `evaluator.cpp:2506`）：**
- `rotateRows`：`galois.getEltFromStep(steps)`；若 `gk.hasKey(elt)` 直接 `applyGalois`。
- 否则 `naf(steps)` 得到真实有符号幂；若只有一个 term → `InvalidArgument`（key 缺失）；否则对每个 term 依次 `rotateRows(term)`（递归），跳过 `|term| == N/2`（无操作）；所有 term 应用后的密文即结果。
- `rotateColumns`：`applyGalois(ct, 2N-1)`，要求 batching。
- NAF 例子：`rotateRows(3)` 的 NAF 为 `[-1, 4]`，依次应用 `rotateRows(-1)` 和 `rotateRows(4)`；`naf(-4) = [-4]`，需要 step -4 的 key（默认 all keys 包含负幂）。

**测试：**
1. KAT `p2_galois_bfv.rotate_rows_1`、`rotate_columns` 字节一致；decoded slots 等于 KAT；budget 等于 KAT。
2. KAT `p2_bgv_basic.rotate_rows_1`、`rotate_columns` 字节一致；slots 等于 KAT；budget。
3. `applyGalois(ct, 3)` 与 `rotateRows(ct, 1)` 字节一致（BFV/BGV）。
4. NAF 单测：`naf(0)=[]`、`naf(1)=[1]`、`naf(3)=[-1,4]`、`naf(-3)=[1,-4]`、`naf(7)=[-1,8]`、`naf(-4)=[-4]`。
5. 功能：N=4096 BFV `{50,50}` t=65537，Zig 生成 steps `{1,4,-1,0}` 的 gk；`rotateRows(3)` 的 decoded slots 等于手算行轮转；budget > 0。
6. 负向：非 batching、key 缺失、偶数 elt、elt 越界、gk parms 错误、ct size≠2、BFV NTT/BGV 非 NTT、`rotateRows(N/2)` → `InvalidArgument`。
7. `rotateRows(0)` 返回 clone，字节一致。

- [x] **Step 1: 写 applyGalois KAT 测试（失败）**
- [x] **Step 2: 实现 applyGalois 与 `keySwitchPoly` 调用**
- [x] **Step 3: 写 rotation/NAF 测试（失败）**
- [x] **Step 4: 实现 rotateRows/rotateColumns/NAF**
- [x] **Step 5: 跑全量并提交**

```bash
git commit -am "feat: add Galois application and slot rotations"
```

---

### Task 13: Evaluator 全量分派、valcheck BGV 与负向矩阵

**Files:**
- Modify: `src/evaluator.zig`, `src/valcheck.zig`
- Test: `src/valcheck.zig`, `tests/p2_integration.zig`

**Interfaces:**
- 不新增公开 API；Evaluator 的既有方法保持签名，内部按 scheme 分派。
- `valcheck.isMetadataValidForCiphertext` / `isDataValidFor` 保持签名，扩展 BGV 规则。

**实现：**
- Evaluator 所有算术 API（add/sub/negate/addMany/multiply/square/relinearize/addPlain/subPlain/multiplyPlain/modSwitchToNext/transformToNtt/transformFromNtt）按 `level.params.scheme` 分派；`.ckks/.none` → `InvalidArgument`。
- `transformToNtt/FromNtt` 保持通用（任何 scheme 都只做系数↔NTT 逐 limb 变换）；BGV 业务入口仍拒绝错误形态。
- `valcheck.isMetadataValidForCiphertext`：
  - 接受 `.bfv`/`.bgv`；
  - `scale == 1.0`；
  - BFV `cf == 1`；BGV `cf != 0 && cf < t`，且 `t` 为素数或 `gcd(cf,t)==1`；
  - 其余 P1 规则（parms_id、degree、cms、size、pure key level）不变。
- `isDataValidFor` 继续检查每个 limb `< q_i`。

**测试：**
1. 负向矩阵（每项断言错误类型）：
   - BGV 密文送入 BFV-only 路径（若仍有公开入口）→ 拒绝；
   - 非 NTT BGV 的 add/mul/plain/modswitch/relinearize/applyGalois；
   - BFV NTT 的 decrypt/noise/arithmetic；
   - 不同 parms_id 的 add/mul/key switch；
   - 不同 cf 的 add 正常，`cf=0` 拒绝；
   - `modSwitchToNext` 在 last level；
   - `BatchEncoder` 非 batching；
   - `applyGalois` key 缺失；
   - `GaloisKeys` parms 错误；
   - `KSwitchKeys` 截断/超大 dim1/dim2；
   - `Plaintext` NTT 形态送入 addPlain。
2. valcheck：BGV cf=1 通过；cf=2 且 t 素数通过；cf=0、cf>=t、合数 t 下非互素拒绝；BFV cf=2 拒绝；scale=2 拒绝。
3. Evaluator BFV P1 全量回归（106 个测试仍绿）。

- [x] **Step 1: 写 valcheck BGV 测试（失败）**
- [x] **Step 2: 修改 valcheck，跑测试**
- [x] **Step 3: 重构 Evaluator 分派，跑 P1+P2 测试**
- [x] **Step 4: 写负向矩阵并修正错误路径**
- [x] **Step 5: 提交**

```bash
git commit -am "refactor: dispatch evaluator by scheme and validate BGV ciphertexts"
```

---

### Task 14: SEAL examples 1/2/3/4/6 行为对齐

**Files:**
- Create: `tests/examples.zig`
- Modify: `tests/integration.zig`（`_ = @import("examples.zig");`）

**Interfaces:**
- 不新增产品 API；只用 P1/P2 已实现的公开类型与函数（`EncryptionParameters`、`SealContext`、`KeyGenerator`、`Encryptor`、`Decryptor`、`Evaluator`、`BatchEncoder`、`CoeffModulus.bfvDefault`、`PlainModulus.batching`）。
- 测试辅助：`tests/examples.zig` 内的 `expectSlots` 等本地函数。

**测试内容（全部用 Zig API + Zig KeyGenerator，不依赖 KAT 字节）：**

1. **Example 1（BFV basics）**：`N=4096`、`CoeffModulus.bfvDefault(tc128)`、`PlainModulus.batching(4096, 20)`；`x=6,y=7`；验证 `x+y=13`、`x*y=42`、`x-y=-1`、`y-x=1`、`x^2=36`；解密噪声预算 >0。
2. **Example 2（Encoders）**：BFV `N=4096`、`CoeffModulus.bfvDefault(tc128)`、`PlainModulus.batching(4096, 20)`；构造 `pod_matrix`（0..3 和 4..7）；验证 encode/decode 一致、slot 加法和乘法（每个槽位平方 `0,1,4,9,16,25,36,49`）。
3. **Example 3（Levels）**：BFV `N=8192`、`CoeffModulus.create(8192, {40,40,40})`、`PlainModulus.batching(8192, 20)`；验证 `context.firstParmsId != keyParmsId`；加密后连续 mod switch 到 last，每层解密值不变；last 再切换报错。
4. **Example 4（BGV basics）**：BGV `N=4096`、`{50,50}`、t=65537（或 SEAL example 参数）；验证 `x=3,y=4` 的加法、减法、乘法、平方/重线性化行为：`x*y=12`、`x+y=7`、`x-y=-1`、`x^2=9`；密文 NTT；噪声预算 >0。
5. **Example 6（Rotations）**：BFV `N=8192`、`bfvDefault(tc128)`、`PlainModulus.batching(8192,20)`；矩阵 2×4096（0..7 布局）；`createGaloisKeys({1,-1,4,-4,0})`（只生成测试需要的组，功能等价）；`rotateRows(3)`（NAF 使用 -1 和 4）、`rotateColumns()`、`rotateRows(-4)` 的 decoded slots 与手算一致；budget >0。

**要求：**
- 每个 example 用独立 `test` block；失败信息包含期望/实际槽位。
- 这些测试可能较慢（N=8192 全 key），放在 ReleaseFast 测试仍应可接受；Debug 下若过慢，可在 `build.zig` 中保留但记录耗时。
- 不比较屏幕输出文本，只比较数学结果。

- [x] **Step 1: 写 Example 1/2 测试（失败或直接通过 P1 API，视实现而定）**
- [x] **Step 2: 写 Example 3/4/6 测试（失败）**
- [x] **Step 3: 修正 API 缺口，跑全量**
- [x] **Step 4: 提交**

```bash
git commit -am "test: align SEAL examples 1/2/3/4/6 behavior"
```

---

### Task 15: P2 验收、文档与全量门禁

**Files:**
- Modify: `docs/README.md`, `docs/04-module-port-plan.md`
- Modify: `tests/p2_integration.zig`, `tests/integration.zig`（如需要）
- Modify: `build.zig`（如需新增测试 artifact；优先复用现有 `test` step）

**Interfaces:**
- 不新增产品 API；只更新文档、计划勾选与测试门禁。

**工作：**
1. 文档更新：
   - `docs/README.md`：P2 状态从“计划”改为“完成”；列出 BGV/BatchEncoder/Galois 能力、KAT 文件、测试数量、已知限制（CKKS/自举/`rotate_vector` 未做）。
   - `docs/04-module-port-plan.md`：M15（BatchEncoder/Galois）与 M16（BGV）标记完成；M14 补充“Evaluator 现按 scheme 分派 BFV/BGV”的说明；补充与 SEAL 的差异（无状态 GaloisTool、BGV 严格 NTT 校验、`encodeUnsigned/encodeSigned` 命名、key switch 仅 first level）。
2. 全量门禁：
```bash
zig fmt --check src tests build.zig
zig build test
zig build test -Doptimize=ReleaseSafe
zig build test -Doptimize=ReleaseFast
```
   记录每个配置的测试数量（预期 ≥ P1 106 + P2 新增，具体数字以实际为准）。
3. KAT 完整性：
   - 四个 JSON 可解析，`seal_commit` 一致；
   - `git diff --stat` 中 P1 KAT 未改动；
   - `p2_oracle` 重新生成到临时目录后与提交文件逐字节一致（在开发机执行；CI 不要求 C++）。
4. 负向/畸形测试复核：截断 JSON、截断 KAT、错误 magic、超大 dim、cf 越界均返回 `InvalidArgument`，无 panic/泄漏。
5. 新克隆验证 LF：`git clone` 到临时目录（`core.autocrlf=true`），`zig fmt --check` 通过。
6. 更新计划勾选框；在 `.superpowers/sdd/2026-12-06-p2-bgv-batching-rotation/progress.md` 记录任务/审查结论。
7. 最终提交：

```bash
git add -A
git commit -m "docs: complete P2 BGV, batching and rotation acceptance"
```

**P2 退出标准：**
- BGV 加解密、明文运算、乘法/平方/重线性化、模切换、噪声预算全部通过 KAT 字节/语义验证。
- BFV/BGV 的 BatchEncoder 无符号/有符号 encode/decode 与 SEAL 一致。
- GaloisKeys 生成/序列化、applyGalois、rotateRows/rotateColumns（含 NAF）与 SEAL 一致。
- SEAL examples 1/2/3/4/6 的数学行为一致。
- Debug/ReleaseSafe/ReleaseFast 全绿；P1 KAT/BFV 字节无回归。
- 文档状态与已知限制清晰（CKKS、自举、`rotate_vector`、低层 key switch 未做）。

---

## 风险与回退

- **BGV key switch 公式复杂**：若 KAT `relin` 字节不匹配，先单独比对 `prod`（点乘）与 `t_last`，再比对 `delta/corr`；可临时加 `std.debug.print` 输出前 4 个系数（不得提交）。
- **BatchEncoder 根顺序**：若 decode 槽位错位，先验证 `roots[1] == root^3`、`index_map` 前 8 项与 SEAL 手算值，再查 NTT 表的 bit-reverse 约定。
- **Galois 置换表**：若 rotation 数值正确但顺序反，检查 `reverse_bits(i, logN+1)` 与 `index_raw &= N-1` 的位宽。
- **性能**：P2 不设硬性能门槛；`GaloisTool` 每次操作分配置换表（N×4 字节）是可接受的临时实现，P4 可加缓存。
- **回退**：每个任务独立提交；若某任务 KAT 无法对齐，回退该任务提交，保留前序任务。不得强行改 KAT 适配实现。
