# Third-Party Notices

本项目（`seal-zig`）是 Microsoft SEAL 的独立 Zig 重构，不是 Microsoft 官方项目。

## Microsoft SEAL

- 项目：Microsoft SEAL
- 来源：<https://github.com/microsoft/SEAL>
- 参考版本：v4.7.3，commit `61cc4c779e4fac2ef13f8d3daab716298d345e2e`
- 许可证：MIT
- 版权：Copyright (c) Microsoft Corporation. All rights reserved.

本项目的设计文档、算法说明、常量与后续移植代码参考了 Microsoft SEAL。移植/改写其代码或实质性部分时，将保留上述版权与许可声明。以下为 SEAL 的 MIT 许可全文：

```text
MIT License

Copyright (c) Microsoft Corporation. All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE
```

## Zig

- 项目：Zig Programming Language
- 来源：<https://github.com/ziglang/zig>
- 许可证：MIT
- 用途：编译器、标准库、语言参考与文档

## 其他参考

自举设计引用了 IACR ePrint 论文（见 `docs/05-bootstrapping.md` 的参考文献）；论文本身不随本仓库分发。
