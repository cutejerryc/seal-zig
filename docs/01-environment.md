# 环境与工具链

本文记录 **2026-12-06 实测** 的本机环境。目标是让下一位开发者（或 CI）能复现同一套 Zig 0.17.1 + ZLS + SEAL 参考源。

## 1. 版本锁定

| 组件 | 版本 / 路径 | 说明 |
|---|---|---|
| Zig | **0.17.1**，`C:\Users\Jerry\zig-tools\zig-0.17.1\zig.exe` | 项目唯一支持版本 |
| ZLS | **0.17.0**，`C:\Users\Jerry\zig-tools\zls-0.17.0\zls.exe` | 与 0.17.1 实测可用 |
| ZLS 配置 | `C:\Users\Jerry\zig-tools\zls-0.17.0\zls.json` | 显式指向 0.17.1 |
| Zig 语言参考 | `E:\Desktop\创作\ziglang\zig-docs-0.17\langref.html` | 0.17.1 文档快照 |
| Zig 标准库文档 | `zig std` 本地服务 | 见 §4 |
| SEAL 参考源 | `E:\Desktop\创作\ziglang\seal-ref` | v4.7.3，commit `61cc4c7` |
| 项目仓库 | `E:\Desktop\创作\ziglang\seal-zig` | 远端 `cutejerryc/seal-zig` |
| CMake | 3.28.0-rc2 | 构建 C++ SEAL oracle 用 |
| Visual Studio | 2022（已安装） | MSVC 工具链；`cl` 未在 PATH |
| Zig C++ | `zig c++`（clang 22.1.8） | 可作为备用 C++ 编译器 |
| CPU | Intel i5-1235U，10 核 / 12 线程 | 性能基线机 |

## 2. ZLS 配置

`C:\Users\Jerry\zig-tools\zls-0.17.0\zls.json`：

```json
{
  "zig_exe": "C:\\Users\\Jerry\\zig-tools\\zig-0.17.1\\zig.exe",
  "zig_lib_path": "C:\\Users\\Jerry\\zig-tools\\zig-0.17.1\\lib",
  "enable_build_on_save": false,
  "warn_style": true,
  "inlay_hints_show_variable_type_hints": true,
  "inlay_hints_show_parameter_name": true
}
```

实测：

```text
$ zls.exe --version
0.17.0
```

一次原始 LSP 握手（initialize → didOpen → hover）返回了 `fn add(a: i32, b: i32) i32`，说明 ZLS 能正确加载 0.17.1 的 std 与配置。

## 3. LSP MCP 配置

ZCode 的 LSP MCP 使用 `lsp-mcp-server`，配置文件为 `C:\Users\Jerry\.lsp-mcp.json`。已加入 `zig` server：

```json
{
  "id": "zig",
  "extensions": [".zig", ".zon"],
  "languageIds": ["zig"],
  "command": "C:/Users/Jerry/zig-tools/zls-0.17.0/zls.exe",
  "args": [
    "--config-path",
    "C:/Users/Jerry/zig-tools/zls-0.17.0/zls.json"
  ],
  "rootPatterns": ["build.zig", "build.zig.zon", ".git"]
}
```

**重要**：`lsp-mcp-server` 在进程启动时读取配置。本次会话中 MCP 进程是在修改配置前启动的，因此本会话的 `lsp_start_server(server_id="zig")` 仍会报 `SERVER_NOT_FOUND`。**重启 ZCode 后**，`zig` server 即可用；ZLS 本体已验证无误。

验证方式（重启后）：

- `lsp_server_status` 应列出 `zig`；
- 对任意 `.zig` 文件调用 `lsp_hover` / `lsp_document_symbols`；
- 或直接调用 `lsp_start_server`，`workspace_root` 指向 `seal-zig`。

## 4. Zig 0.17.1 文档

本地语言参考：

```text
E:\Desktop\创作\ziglang\zig-docs-0.17\langref.html
```

标准库文档服务：

```bash
zig std --no-open-browser -p 8090
# 浏览器打开 http://127.0.0.1:8090
```

本次会话已启动该服务；如果端口被占用，换 `-p 8091`。`zig std` 文档来自本机 0.17.1 的 `lib/docs`，与编译器版本一致，不会出现网页文档与本地 std 不同步的问题。

其他查文档方式：

```bash
zig env                      # 查看 zig_exe / lib_dir / std_dir
zig --help
zig std --help
```

## 5. SEAL 参考源

```text
路径：E:\Desktop\创作\ziglang\seal-ref
远端：https://github.com/microsoft/SEAL.git
版本：v4.7.3
commit：61cc4c779e4fac2ef13f8d3daab716298d345e2e
```

目录结构：

```text
native/src/seal/          C++ 核心与公共头文件
native/src/seal/c/        C API（P/Invoke 风格）
native/src/seal/util/     底层算术、NTT、RNS、序列化工具
native/tests/seal/        单元测试（40 个 .cpp）
native/examples/          8 个示例
dotnet/                   .NET 绑定（本项目非目标）
```

统计：147 个 `.cpp/.h`，约 57.6k 行（含头文件）；`util/` 约 21.2k 行，C API 约 6.4k 行。

> 参考源只读，不复制进 `seal-zig`。需要对照时直接打开该路径；实现中引用算法/常量时在注释中注明来源文件与 commit。

## 6. C++ SEAL oracle 的构建选项

差分测试需要把 C++ SEAL 编译成共享库（C API），供 Zig 测试调用。当前机器有两条可行路线：

### 路线 A：Visual Studio 2022 + CMake

```bash
cmake -S seal-ref -B build/seal-cpp \
  -G "Visual Studio 17 2022" -A x64 \
  -DCMAKE_BUILD_TYPE=Release \
  -DSEAL_BUILD_EXAMPLES=OFF \
  -DSEAL_BUILD_TESTS=OFF \
  -DSEAL_BUILD_DEPS=OFF \
  -DSEAL_USE_MSGSL=OFF \
  -DSEAL_USE_ZLIB=OFF \
  -DSEAL_USE_ZSTD=OFF \
  -DSEAL_USE_INTEL_HEXL=OFF
cmake --build build/seal-cpp --config Release
```

产物：`sealc` 共享库（C API）与 `seal` 静态库。`cl` 未加入 PATH，但 CMake 可通过 VS generator 找到 MSVC。

### 路线 B：Zig 作为 C++ 编译器

```bash
cmake -S seal-ref -B build/seal-cpp-zig \
  -DCMAKE_C_COMPILER="zig cc" \
  -DCMAKE_CXX_COMPILER="zig c++" \
  -DCMAKE_BUILD_TYPE=Release \
  -DSEAL_BUILD_EXAMPLES=OFF \
  -DSEAL_BUILD_TESTS=OFF \
  -DSEAL_BUILD_DEPS=OFF \
  -DSEAL_USE_MSGSL=OFF \
  -DSEAL_USE_ZLIB=OFF \
  -DSEAL_USE_ZSTD=OFF
cmake --build build/seal-cpp-zig
```

`zig c++` 已实测可编译并运行 C++（clang 22.1.8，target `x86_64-unknown-windows-gnu`）。若 CMake 的依赖探测不兼容，优先用 VS 路线，或改在 Linux CI 上构建 oracle。

### 压缩库策略

- 差分测试初期统一使用 `compr_mode=none`，避免压缩实现差异干扰。
- `bitpack` 是 SEAL 自带的确定性压缩，适合逐字节比较。
- zlib/zstd 只做“解压后逐字节等价”测试；zstd 写出不是首版目标。

## 7. 已验证的 Zig 0.17 特性

以下片段均在本机 0.17.1 编译/运行通过，可直接作为编码依据：

- `std.Thread.spawn(.{}, fn, args)` 可用；
- `callconv(.c)` 与 `export fn` 可用于 C ABI；
- `std.ArrayList(T)` 是 unmanaged：`var list: std.ArrayList(u8) = .empty; try list.appendSlice(gpa, bytes);`；
- `std.Io.Writer.fixed(&buf)` + `writeAll` 可用；
- `std.mem.writeInt` / `readInt` 支持显式端序；
- `std.Random.DefaultPrng.init(seed)` 可用；
- `std.crypto.hash.blake2.Blake2b256` 可用；
- `std.heap.smp_allocator` 是常量 allocator；`DebugAllocator` 用 `.init` / `.allocator()` / `.deinit()`。

更完整的 0.17 迁移注意事项见 [03-zig-0.17-guidelines.md](03-zig-0.17-guidelines.md)。

## 8. 待办

- [ ] 重启 ZCode，确认 LSP MCP 中出现 `zig` server。
- [ ] 在实现阶段加入 `build.zig.zon`，`minimum_zig_version = "0.17.1"`。
- [ ] 在 CI 中固定 Zig 0.17.1 与 ZLS 0.17.0 的下载哈希。
- [ ] 构建 C++ SEAL oracle，并记录 DLL 路径与 ABI。
