<h1 align="center">Patina RV64</h1>
<p align="center"><strong>面向 RISC-V 的 Rust UEFI DXE Core 社区移植</strong></p>
<p align="center">
  <img src="docs/assets/arch.svg" alt="arch: RV64">
  <img src="docs/assets/firmware.svg" alt="firmware: Rust">
  <img src="docs/assets/upstream.svg" alt="upstream: Patina">
  <img src="docs/assets/core.svg" alt="core: UEFI DXE">
</p>
<p align="center"><a href="README.md">English</a> · <strong>简体中文</strong></p>
<p align="center"><a href="#软件架构">软件架构</a> · <a href="#支持矩阵">支持矩阵</a> · <a href="#上游差异">上游差异</a> · <a href="#接入指南">接入指南</a> · <a href="#路线图">路线图</a> · <a href="#参与贡献">参与贡献</a></p>

**Patina RV64** 将 [Patina](https://github.com/OpenDevicePartnership/patina) 的驱动执行环境（DXE）核心移植到 64 位 RISC-V。固件开发者可以在适配新平台 CPU、内存和定时器的同时，让原生 Rust 组件与现有 EFI 驱动协作。这是独立维护的社区 Fork，本仓库不代表上游官方支持或已接受该移植。

**运行进展**　锁定版本在 QEMU 10.2.4 `virt` 上进入了 UEFI Shell 2.2，也能将 Linux `6.12.107-patina` 启动至 BusyBox 1.36.1。即使 Linux 使用四个 hart，DXE 仍只在启动 hart 上运行。以上是单一平台的集成结果。

> **源码分支（`rv64`，分阶段合入中）。** 基于上游 Patina [`fa674785`](https://github.com/OpenDevicePartnership/patina/commit/fa6747851658c34a7c64b9a74f3939f64de1e6ec)（v24.0.0）的 RV64 移植正按四个阶段合入 `rv64`（SDK → CPU/Sv39 → DXE Core → Debugger）。QEMU `virt` 参考启动链、RustLoader、固件卷组装与端到端启动脚本请见 [TongmingLAIC/RISCV-UEFI-BOOT](https://github.com/TongmingLAIC/RISCV-UEFI-BOOT)。上游原版 README 保留在 [docs/UPSTREAM_README.md](docs/UPSTREAM_README.md)。

## 软件架构

[UEFI 和 PI](https://uefi.org/specifications) 规定了相互衔接的接口。UEFI 定义应用和操作系统加载器可见的服务。平台初始化（PI）规范描述各固件阶段如何交换数据，以及 DXE 如何发现驱动。Patina 用 Rust 实现固件核心，通过组件模型为原生代码提供带类型的依赖，同时由 PI 调度器加载传统 EFI 驱动，包括选用的 [EDK II](https://github.com/tianocore/edk2) 模块。

![原生组件和 PI 驱动通过共同的协议数据库协作，更新 UEFI 系统表](docs/assets/architecture.svg)


### Rust 组件与 EFI 驱动协作示例

1. 平台可以通过 `ComponentInfo` 注册组件、配置和服务。Core 也注册内置组件。组件调度器解析带类型的依赖，服务就绪后再次尝试调度等待中的组件。PI 调度器依据固件文件的依赖表达式启动满足条件的驱动。
2. 内置 Rust 组件 `SystemTableChecksumInstaller` 通过依赖注入获得 `Service<dyn ProtocolServices>`，为 Metronome 等架构协议注册通知。参考平台直接使用这个内置组件。
3. EDK II Metronome 驱动发布协议后，Rust 通知回调重新计算表校验和。Core 的 `Stall` 还会通过该协议调用 `WaitForTick`。驱动只需遵循 EFI 协议 ABI。回调路径有源码依据，客体记录显示驱动已加载，定时测试覆盖了服务行为。

## 支持矩阵

**Supported** 表示已在参考配置上运行。**Partially Supported** 表示存在明确限制。**Experimental** 表示实现范围较窄、仍需验证。**Unverified** 表示缺少对应运行证据。**Planned** 和 **Not Supported** 分别表示后续计划和当前不支持的功能。

| 能力 | 状态 | 提供方及适用边界 |
| --- | --- | --- |
| RV64 与 EFI 调用约定 | Supported | Fork 目标和平台入口采用 `extern "efiapi"`、整数 LP64 和 16 字节对齐栈。Linux LP64D 属于另一套 ABI。 |
| CPU 初始化与 CSR | Supported | Fork 在早期全局一致性域（GCD）加锁前初始化 CPU。平台提供启动 hart 和 S 模式环境。 |
| 异常上下文与陷阱 | Partially Supported | Fork 提供 RV64 寄存器上下文、S 模式陷阱入口及同步异常处理分派。此路径不支持任意 EFI 异常回调和嵌套恢复。 |
| 中断和定时器 | Partially Supported | Fork 控制 S 模式中断，使用 SBI TIME，将定时回调推迟到正常执行上下文。通用外部中断控制器未经验证。 |
| 内存、HOB 与 GCD | Supported | 上游分配器和 GCD 使用 PI 资源描述。Fork 补充 RV64 地址与映射支持，前级加载器生成 HOB。 |
| Sv39 分页 | Partially Supported | Fork 为参考平台的内存和选定 MMIO 页实现单 hart 恒等映射。设备地址仍依赖 QEMU。 |
| 缓存维护 | Experimental | SDK 有 Zicbom 原语。参考 EFI 路径使用平台的 QEMU 一致性模型。实体缓存维护和非一致性 DMA 为 Unverified。 |
| PE/COFF 映像 | Supported | Fork 扩展 Core 的映像加载器，处理 RV64 机器类型 `0x5064`、`DIR64` 重定位及 `ABSOLUTE` 填充。Core 本身由前级加载器重定位。 |
| UEFI 启动服务 | Partially Supported | Core 的内存、映像、事件和协议服务配合选定驱动运行到 `ExitBootServices`。Linux EFI Stub 报告过只读重映射警告。 |
| UEFI 运行时服务 | Partially Supported | Core 运行时映像支持、EDK II 运行时驱动和平台 RTC 绑定共同工作。已测试虚拟地址转换后的时钟访问。变量易失，`SetTime` 年份限于 2000–2099。 |
| SBI 与平台后端 | Partially Supported | Fork 使用 S 模式可调用的服务。参考平台提供串口、DTB 策略和设备绑定。RustSBI 和 OpenSBI 分别作为 M 模式固件运行。 |
| RV64 固件 MP Services 和 RTC 唤醒闹钟 | Not Supported | 参考 DXE 路径只使用一个 hart。Linux 在固件交接后管理 SMP。 |
| 其他虚拟平台与实体开发板 | Planned | 按目标重新核对内存布局、定时器、缓存行为和设备驱动。 |

## 上游差异

下表比较 Fork 的[上游基线 `fa674785`](https://github.com/OpenDevicePartnership/patina/commit/fa6747851658c34a7c64b9a74f3939f64de1e6ec) 和参考平台锁定的修订，只列当时与移植有关的主要变化。对照其他版本时请重新核对修订。

| 模块 | 上游基线 | RV64 实现 | 状态 |
| --- | --- | --- | --- |
| `sdk/patina` | X64 和 AArch64 固件后端、PI 类型 | S 模式原语及 64 位 HOB 地址 | Supported |
| `core/patina_internal_cpu` | CPU、中断与分页抽象 | RV64 上下文、陷阱处理与 Sv39 后端 | Partially Supported |
| `patina_dxe_core` | 通用 DXE 调度、内存和映像服务 | CPU 初始化顺序、RV64 PE 处理、启动 hart 协议、FDT 和定时器集成 | Partially Supported |
| `core/patina_debugger` | X64 和 AArch64 GDB 调试目标抽象 | 有界 RV64 寄存器布局、XML 目标描述与断点基础支持 | Partially Supported |
| `components` | 原生组件库 | 沿用上游实现，各组件仍需分别验证。 | Unverified（整套） |

平台 EFI 入口、前级加载器、FV 组装工具、启动介质和设备专用库由集成工程提供。Fork 的分页与定时器代码仍保留部分 QEMU 固定假设，后续将优先拆分。

## 接入指南

![前级加载器、平台入口、通用 Core、RV64 代码与 EFI 驱动的接口边界](docs/assets/rv64-support.svg)


[`RISCV-UEFI-BOOT`](https://github.com/TongmingLAIC/RISCV-UEFI-BOOT) 是参考集成平台。其他加载器可以接入相同接口，但需要提供等效平台状态或替换参考适配层。仅提供通用 HOB 列表还不够。

1. **准备 CPU。** 确定唯一的 S 模式启动 hart，提供有效栈、可访问的监管者 CSR、可用时钟源及所需 SBI 服务。参考入口要求关闭分页并屏蔽中断。保留实际启动 hart ID，包括非零值。
2. **描述内存。** 装载并重定位 Core，同步取指，提供含交接信息表、资源、内存分配、FV 位置和结束标记的 PI HOB 列表。栈、映像、内存描述和扁平设备树（FDT）应在平台及 Core 使用期间保持有效。
3. **实现适配层。** 通过 `PlatformInfo` 提供 `MemoryInfo`、`CpuInfo`、`ComponentInfo` 和固件节提取器。准备早期 I/O 和设备树处理。参考平台的 `patina_dxe_entry` 接收 HOB 物理指针并调用 `Core::entry_point`。该 DXE 入口与使用两个参数的 UEFI 应用入口不同。
4. **组装 FV。** 提供 RV64 EFI 驱动、依赖表达式、控制台和启动策略。提供 BDS 实现或等效适配以满足 Core 的 BDS 协议调用。启动 Linux 时核对 FDT 配置表、RISC-V Boot Protocol、内核映像和 initrd 访问。
5. **逐段验证。** 从单 hart 开始，确认 Core 入口、驱动调度和 Shell 命令。另行验证操作系统路径，依次检查 `ExitBootServices` 成功返回、内核启动和 PID 1。声明运行时支持前，还应验证地址转换后的服务调用。

开发平台使用 Rust `nightly-2026-07-21`、定制 RV64 ELF 目标、经过修改的 EDK II `edk2-stable202505` GenFw 和平台 Cargo 工作区。本仓默认工具链（`rust-toolchain.toml`，Rust `1.99.1`）面向宿主单元测试以及 X64/AArch64 UEFI 回归编译检查。端到端 RV64 固件构建、映像转换工具与 QEMU 启动编排由 [`TongmingLAIC/RISCV-UEFI-BOOT`](https://github.com/TongmingLAIC/RISCV-UEFI-BOOT) 维护。

### 分支说明与宿主快速验证

- `rv64`：当前 RV64 移植主开发分支（基于上游 `fa674785` / v24.0.0）
- `main`：跟踪上游 `OpenDevicePartnership/patina`，供后续同步与 Rebase 使用

```bash
# 运行宿主单元测试
RUST_LOG=warn cargo test -p patina -p patina_internal_cpu -p patina_debugger --lib
RUST_LOG=warn cargo test -p patina_dxe_core --lib --no-default-features -- --test-threads=1

# 检查 X64 / AArch64 UEFI 编译无回归
cargo check -p patina -p patina_internal_cpu -p patina_dxe_core -p patina_debugger --target x86_64-unknown-uefi
cargo check -p patina -p patina_internal_cpu -p patina_dxe_core -p patina_debugger --target aarch64-unknown-uefi
```

## 路线图

![CPU 与内存完善、平台拆分、兼容性测试和上游贡献计划](docs/assets/roadmap.svg)


计划扩展异常、分页和内存管理测试，通过明确接口隔离平台策略，并验证更多 UEFI 服务及驱动。自动化检查将覆盖宿主测试、跨架构编译、QEMU 启动，后续扩展到实体板。维护中将持续同步上游，分批提交经审查、可独立验证的补丁。

## 参与贡献

建议从 CPU 上下文、HOB 布局或某个 EFI 协议等单一接口入手。说明上游基线、目标、平台假设、预期行为和最小测试。分别记录宿主测试、编译成功、客体或实体板执行情况。请将平台策略与可复用的 Core 修改分开提交。面向上游的提案应遵守 Patina 的贡献及人工审阅要求。

### 致谢与许可

本项目基于 [OpenDevicePartnership/Patina](https://github.com/OpenDevicePartnership/patina) 开发，沿用上游的 [Apache License 2.0](LICENSE) 开源许可证。本项目新增的 RISC-V 架构适配代码及相关文档同样采用 Apache-2.0 许可证，除非另有明确说明。

上游代码版权归 Microsoft Corporation 及其他上游贡献者所有，详见各源文件。

[EDK II](https://github.com/tianocore/edk2) 保留 BSD-2-Clause-Patent 和逐文件许可条款。参考平台还使用 QEMU、RustSBI、OpenSBI、Linux 和 BusyBox 等开源项目，相关组件均遵循各自的版权声明及开源许可证。
