<h1 align="center">Patina RV64</h1>
<p align="center"><strong>A community port of the Rust UEFI DXE Core to RISC-V</strong></p>
<p align="center">
  <img src="docs/assets/arch.svg" alt="arch: RV64">
  <img src="docs/assets/firmware.svg" alt="firmware: Rust">
  <img src="docs/assets/upstream.svg" alt="upstream: Patina">
  <img src="docs/assets/core.svg" alt="core: UEFI DXE">
</p>
<p align="center"><strong>English</strong> · <a href="README.zh-CN.md">简体中文</a></p>
<p align="center"><a href="#architecture">Architecture</a> · <a href="#support-matrix">Support matrix</a> · <a href="#upstream-comparison">Upstream comparison</a> · <a href="#integration">Integration</a> · <a href="#roadmap">Roadmap</a> · <a href="#contributing">Contributing</a></p>

**Patina RV64** brings the [Patina](https://github.com/OpenDevicePartnership/patina) Driver Execution Environment (DXE) Core to 64-bit RISC-V. It gives firmware developers a way to run native Rust components alongside existing EFI drivers while adapting CPU, memory and timer support to a new platform. This is an independently maintained community fork. This fork makes no claim of upstream support or acceptance.

**Where it runs.** A pinned development build on QEMU 10.2.4 `virt` reached UEFI Shell 2.2 and booted Linux `6.12.107-patina` to BusyBox 1.36.1. DXE ran on one boot hart even when Linux used four. These are integration results for one platform.

> **Source branch (`rv64`, staged landing).** The RV64 port based on upstream Patina [`fa674785`](https://github.com/OpenDevicePartnership/patina/commit/fa6747851658c34a7c64b9a74f3939f64de1e6ec) (v24.0.0) is landing on `rv64` in four staged PRs (SDK → CPU/Sv39 → DXE Core → Debugger). For the reference QEMU `virt` boot chain, RustLoader, firmware volume assembly, and boot scripts, see [TongmingLAIC/RISCV-UEFI-BOOT](https://github.com/TongmingLAIC/RISCV-UEFI-BOOT). Upstream's original README is preserved at [docs/UPSTREAM_README.md](docs/UPSTREAM_README.md).

## Architecture

[UEFI and PI](https://uefi.org/specifications) define complementary interfaces. UEFI describes the services visible to applications and OS loaders. The Platform Initialization (PI) specifications describe how firmware stages exchange data and how DXE discovers drivers. Patina implements core firmware logic in Rust. Its Component Model gives native code typed dependencies while the PI dispatcher loads conventional EFI drivers, including selected [EDK II](https://github.com/tianocore/edk2) modules.

![The component and PI dispatchers share protocols and update the UEFI system table](docs/assets/architecture.svg)


### A Rust component and an EFI driver

1. The platform can register components, configuration and services through `ComponentInfo`. Core also registers built-in components. The component dispatcher resolves typed dependencies and retries pending components as services appear. The PI dispatcher evaluates firmware file dependencies and starts eligible drivers.
2. One built-in Rust component, `SystemTableChecksumInstaller`, receives `Service<dyn ProtocolServices>` by injection. It registers notifications for architectural protocols including Metronome. The reference platform uses this default component without adding its own installer.
3. The EDK II Metronome driver publishes its protocol. The Rust notification callback recalculates table checksums. Separately, the Core's `Stall` implementation uses the protocol's `WaitForTick`. The driver only needs the EFI protocol ABI. The callback path is visible in source, while the guest records show the driver loading and timing tests exercise service behavior.

## Support matrix

**Supported** means exercised on the reference profile. **Partially Supported** identifies known limits. **Experimental** marks a narrow implementation that needs further validation. **Unverified** means there is no corresponding run evidence. **Planned** and **Not Supported** describe future work and current exclusions.

| Area | Status | Provider and boundary |
| --- | --- | --- |
| RV64, EFI calling convention | Supported | Fork target and platform entry use `extern "efiapi"`, integer LP64 and a 16-byte aligned stack. Linux LP64D is a separate ABI. |
| CPU initialization and CSRs | Supported | Fork initializes the supervisor CPU path before early Global Coherency Domain (GCD) locking. The platform supplies the boot hart and S-mode environment. |
| Exception context and traps | Partially Supported | Fork supplies the RV64 register context, supervisor trap entry and synchronous handler dispatch. Arbitrary EFI exception callbacks and nested recovery are outside this path. |
| Interrupts and timer | Partially Supported | Fork handles supervisor interrupt control and SBI TIME, deferring timer callbacks to normal execution. General external interrupt controllers remain unverified. |
| Memory, HOBs and GCD | Supported | Upstream allocator and GCD consume PI resource descriptions. The fork adds RV64 addresses and mapping support. The earlier loader produces the HOBs. |
| Sv39 paging | Partially Supported | Fork implements single-hart identity mappings for the reference RAM and selected MMIO pages. Device addresses still depend on QEMU. |
| Cache maintenance | Experimental | SDK includes Zicbom primitives. The reference EFI path uses the platform's coherent QEMU model. Physical cache maintenance and non-coherent DMA are Unverified. |
| PE/COFF images | Supported | Fork extends the Core image loader for RV64 machine `0x5064`, `DIR64` relocations and `ABSOLUTE` padding. The earlier loader relocates the Core itself. |
| UEFI Boot Services | Partially Supported | Core memory, image, event and protocol services work with selected drivers through `ExitBootServices`. The Linux EFI Stub reported a read-only remapping warning. |
| UEFI Runtime Services | Partially Supported | Core runtime image support, EDK II runtime drivers and the platform RTC binding work together. Clock access was tested after virtual address conversion. Variables are volatile and `SetTime` accepts years 2000–2099. |
| SBI and platform backends | Partially Supported | The fork consumes supervisor services. The reference platform provides console, DTB policy and device bindings. RustSBI and OpenSBI run separately in M-mode. |
| RV64 firmware MP Services and RTC wake alarms | Not Supported | The reference DXE path uses one hart. Linux manages SMP after firmware handoff. |
| Additional virtual platforms and boards | Planned | Revisit memory maps, timers, cache behavior and device drivers for each target. |

## Upstream comparison

This comparison uses the fork's [upstream base `fa674785`](https://github.com/OpenDevicePartnership/patina/commit/fa6747851658c34a7c64b9a74f3939f64de1e6ec) and the revision pinned by the reference platform. It describes selected changes at that point in history. Check the relevant revisions before applying it to another checkout.

| Module | Upstream at the base | RV64 implementation | Status |
| --- | --- | --- | --- |
| `sdk/patina` | X64 and AArch64 firmware backends, PI types | Supervisor primitives and 64-bit HOB addresses | Supported |
| `core/patina_internal_cpu` | CPU, interrupt and paging abstractions | RV64 context, trap handling and Sv39 backend | Partially Supported |
| `patina_dxe_core` | Common DXE dispatch, memory and image services | CPU initialization order, RV64 PE handling, boot hart protocol, FDT and timer integration | Partially Supported |
| `core/patina_debugger` | X64 and AArch64 GDB target abstractions | Bounded RV64 register layout, XML target description and breakpoint plumbing | Partially Supported |
| `components` | Native component library | Retained without a separate RV64 rewrite. Individual components need their own tests. | Unverified as a set |

The platform EFI entry, earlier loader, FV assembly tools, boot media and device-specific libraries live in the integration project. Some fixed QEMU assumptions remain in the fork's paging and timer code. Separating them is a maintenance priority.

## Integration

![Interfaces between an earlier loader, platform entry, common Core, RV64 code and EFI drivers](docs/assets/rv64-support.svg)


[`RISCV-UEFI-BOOT`](https://github.com/TongmingLAIC/RISCV-UEFI-BOOT) is the reference integration. An alternative loader can target the same interfaces, but it must supply equivalent platform state or replace the reference adapter. A generic HOB list alone is insufficient.

1. **Prepare the CPU.** Establish a single S-mode boot hart, a valid stack, accessible supervisor CSRs, a usable time source and the required SBI services. The reference entry expects paging off and interrupts masked. Preserve the actual boot hart ID even when it is nonzero.
2. **Describe memory.** Load and relocate the Core, synchronize instruction fetch and supply a PI HOB list with the handoff information table, resources, allocations, FV location and terminator. Keep the stack, image, memory descriptors and flattened device tree (FDT) available for as long as the platform and Core use them.
3. **Implement the adapter.** Provide `PlatformInfo` with `MemoryInfo`, `CpuInfo`, `ComponentInfo` and a section extractor. Set up early I/O and board-specific FDT handling. The reference `patina_dxe_entry` takes the physical HOB pointer and calls `Core::entry_point`. This is a DXE entry, distinct from a UEFI application's two arguments.
4. **Assemble the FV.** Supply RV64 EFI drivers, dependency expressions, console and boot policy. Include a BDS provider or equivalent integration for the Core's BDS protocol call. For Linux, check the FDT configuration table, RISC-V Boot Protocol, kernel image and initrd access.
5. **Validate each boundary.** Start with a single hart and confirm Core entry, driver dispatch and a Shell command. Test OS entry separately through a successful `ExitBootServices`, kernel startup and PID 1. Exercise runtime calls after address conversion before claiming runtime support.

The development platform uses Rust `nightly-2026-07-21`, a custom RV64 ELF target, a patched GenFw from EDK II `edk2-stable202505` and a platform Cargo workspace. The fork's default toolchain (`rust-toolchain.toml`, Rust `1.99.1`) targets host unit tests as well as X64 and AArch64 UEFI checks. End-to-end RV64 firmware builds, conversion tools and QEMU boot recipes are maintained in [`TongmingLAIC/RISCV-UEFI-BOOT`](https://github.com/TongmingLAIC/RISCV-UEFI-BOOT).

### Branches and quick host verification

- `rv64`: active RV64 port branch (based on upstream `fa674785` / v24.0.0)
- `main`: mirrors upstream `OpenDevicePartnership/patina` for future rebase/sync

```bash
# Host unit tests
RUST_LOG=warn cargo test -p patina -p patina_internal_cpu -p patina_debugger --lib
RUST_LOG=warn cargo test -p patina_dxe_core --lib --no-default-features -- --test-threads=1

# Cross-architecture UEFI regression checks
cargo check -p patina -p patina_internal_cpu -p patina_dxe_core -p patina_debugger --target x86_64-unknown-uefi
cargo check -p patina -p patina_internal_cpu -p patina_dxe_core -p patina_debugger --target aarch64-unknown-uefi
```

## Roadmap

![Planned CPU and memory work, platform separation, compatibility testing and upstream contributions](docs/assets/roadmap.svg)


We plan to extend exception and paging tests, move platform choices behind explicit interfaces and test more UEFI services and drivers. Automated checks should cover host tests, cross-architecture builds, QEMU boots and eventually board runs. We aim to track upstream changes and propose independently testable patches after review.

## Contributing

Start with a single boundary such as CPU context, HOB layout or an EFI protocol. Describe the upstream base, target, platform assumptions, expected behavior and a minimal test. Distinguish host tests, successful compilation and actual guest or board runs. Keep platform policy separate from reusable Core changes. For upstream proposals, follow Patina's contribution and human review guidelines.

## License

Unless otherwise stated, the original code and documentation
of this project are licensed under the Apache License 2.0.

See [LICENSE](LICENSE) for details.

Third-party components, including RustSBI, OpenSBI, Patina, EDK II and Linux, remain subject to their respective licenses and copyright notices.

