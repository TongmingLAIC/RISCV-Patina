//! RV64 supervisor-mode primitives.
//!
//! These explicit low-level operations do not select the SDK's complete `Arch` backend. Native supervisor
//! and timer dispatch requires explicit Early or Installed authority, including on non-UEFI RV64 builds;
//! it must not be mistaken for a host stub. Cache and DMA admission are separate contracts.
//! The public enable primitive requires the `core` feature. Internal restoration and masking do not
//! establish their own platform authority; the safe SDK interface validates it before using these primitives.
//!
//! See the RISC-V Privileged Architecture, Supervisor Status Register (`sstatus`).
//!
//! ## License
//!
//! SPDX-License-Identifier: Apache-2.0

use crate::{error::EfiError, pi::protocol::cpu_arch::CpuFlushType};
use core::arch::asm;

// sstatus.SIE is bit 1 in the RISC-V supervisor status register.
const SSTATUS_SIE: usize = 1 << 1;

/// Enables supervisor interrupts on the current hart by setting only `sstatus.SIE`.
///
/// This does not configure `sie`, trap delegation, `stvec`, or an interrupt controller. A pending, individually
/// enabled interrupt can be taken immediately. This is a compiler memory barrier, not a hardware memory fence.
///
/// # Safety
///
/// The caller must execute in RV64 S-mode with access to `sstatus` and ensure the trap vector, stack, context
/// preservation, and handlers are ready to service every enabled interrupt safely.
#[cfg(feature = "core")]
pub unsafe fn enable_interrupts() {
    // SAFETY: The caller guarantees the full IRQ/trap contract required by this primitive.
    unsafe { restore_interrupts() };
}

/// Restores observed SIE for an internal, validated installed-owner guard only.
/// # Safety
/// The caller must guarantee permitted supervisor CSR access and a resident trap environment on the
/// same hart, ready to service every enabled `sie` source. Installed callers must validate the real
/// retained owner; this primitive neither enables sources nor supplies installation authority.
pub(crate) unsafe fn restore_interrupts() {
    // SAFETY: The caller guarantees CSR access and readiness to service interrupts. The immediate CSR set operation
    // changes only SIE. Omitting `nomem` keeps memory accesses from moving across the interrupt-enable operation.
    unsafe {
        asm!("csrsi sstatus, {sie}", sie = const SSTATUS_SIE, options(nostack));
    }
}

/// Disables supervisor interrupts on the current hart by clearing only `sstatus.SIE`.
///
/// This does not disable synchronous exceptions, machine-mode interrupts, or interrupts on other harts, and does
/// not modify the individual source enables in `sie`. It is not a hardware memory fence or an SMP lock.
///
/// # Safety
///
/// The caller must execute in RV64 S-mode with access to `sstatus` and ensure masking supervisor interrupts does
/// not violate the execution environment's interrupt or synchronization requirements.
pub unsafe fn disable_interrupts() {
    // SAFETY: The caller guarantees CSR access and a valid interrupt-masking context. The immediate CSR clear
    // operation changes only SIE. Omitting `nomem` keeps memory accesses from moving across the masking operation.
    unsafe {
        asm!("csrci sstatus, {sie}", sie = const SSTATUS_SIE, options(nostack));
    }
}

/// Returns the current hart's supervisor global interrupt-enable bit, `sstatus.SIE`.
///
/// This is a snapshot, not a test for pending interrupts or individually enabled sources. It does not report
/// `sstatus.SPIE`, which records the previous supervisor interrupt-enable state across trap entry and return.
///
/// # Safety
///
/// The caller must execute in RV64 S-mode with access to `sstatus`.
pub unsafe fn interrupts_enabled() -> bool {
    let sstatus: usize;
    // SAFETY: The caller guarantees access to sstatus. A CSR read with a zero source register does not write it.
    unsafe {
        asm!("csrr {status}, sstatus", status = out(reg) sstatus, options(nostack));
    }
    sstatus & SSTATUS_SIE != 0
}

/// Reads the RV64 `time` counter in ticks from an arbitrary epoch.
///
/// This reads all 64 bits with one `rdtime` instruction. The counter measures elapsed time, not processor cycles
/// or retired instructions. Its frequency must be obtained from the execution environment; this operation neither
/// discovers a frequency nor programs a timer interrupt. It does not select the SDK's `Timer` backend.
///
/// See the RISC-V Unprivileged ISA, Zicntr extension, and the Privileged Architecture, `mcounteren.TM`.
///
/// # Safety
///
/// The caller must execute in RV64 S-mode in an environment that provides access to `time`, either directly or
/// through transparent emulation. Direct access requires Zicntr and permission from higher privilege levels,
/// including `mcounteren.TM`. A denied read traps; this primitive does not install a trap handler or recover from it.
pub unsafe fn get_timer_value() -> u64 {
    let value: u64;
    // SAFETY: The caller guarantees access to time. rdtime is a read-only CSR operation on RV64 and returns all
    // 64 bits without a high/low retry sequence. No counter, interrupt enable, or timer comparator is modified.
    unsafe {
        asm!("rdtime {value}", value = out(reg) value, options(nostack));
    }
    value
}

/// Performs Zicbom cache maintenance over an effective address range.
///
/// `block_size` must come from the platform's cache-block discovery mechanism, not a default. All blocks
/// intersecting `[start, start + length)` are operated on, including bytes outside an unaligned range. A zero
/// length performs no cache operation or fence. Full I/O and memory fences order accesses before and after the
/// cache operations; they do not replace device synchronization or establish a DMA ownership protocol.
///
/// This does not translate EFI physical addresses or implement the SDK's `CacheMgmt` backend. An EFI adapter
/// needs a valid mapping to effective addresses and a separately established DMA buffer alignment requirement.
/// See the RISC-V CMO specification, Zicbom and the environment configuration registers.
///
/// # Errors
///
/// Returns [`EfiError::InvalidParameter`] if `block_size` is zero or not a power of two, or
/// [`EfiError::DeviceError`] if the exclusive end address overflows. These checks precede all cache operations.
/// Hardware access faults are not converted into these errors.
///
/// # Safety
///
/// The caller must execute in RV64 S-mode with Zicbom enabled by the execution environment. `menvcfg.CBCFE`
/// must permit clean/flush; for invalidate, `menvcfg.CBIE` must permit invalidation rather than substituting a
/// flush. Any additional higher-privilege controls must also permit the operation.
///
/// This function is compiled with Zicbom enabled; the caller must guarantee platform support even for a zero
/// length or invalid parameter call. The function-level target feature does not detect runtime capabilities or
/// enable Zicbom for other functions.
///
/// For a nonempty range that passes the checks above, `block_size` must equal the actual Zicbom block size.
/// Every entire rounded block must be mapped to the intended memory, accessible to CBO instructions, and have
/// uniform PMP permissions and PMAs.
/// The caller must own or synchronize access to all affected bytes and ensure invalidation cannot discard live
/// dirty data or write stale data over device output. No trap recovery or capability detection is provided.
#[target_feature(enable = "zicbom")]
pub unsafe fn flush_data_cache_range(
    start: usize,
    length: usize,
    flush_type: CpuFlushType,
    block_size: usize,
) -> Result<(), EfiError> {
    if !block_size.is_power_of_two() {
        return Err(EfiError::InvalidParameter);
    }
    let end = start.checked_add(length).ok_or(EfiError::DeviceError)?;
    if length == 0 {
        return Ok(());
    }

    let mut address = start & !(block_size - 1);
    // SAFETY: A fence does not access memory. Zicbom operations are ordered as W/O by FENCE, according to PMAs.
    // This orders preceding accesses before the CBO sequence without assuming a platform-specific DMA protocol.
    unsafe {
        asm!("fence iorw, iorw", options(nostack));
    }
    while address < end {
        // SAFETY: The caller guarantees Zicbom permissions, the real block size, valid mappings, and ownership of
        // the entire affected blocks. The checked range and aligned iteration select every intersecting block.
        unsafe {
            match flush_type {
                CpuFlushType::EfiCpuFlushTypeWriteBack => {
                    asm!("cbo.clean ({address})", address = in(reg) address, options(nostack));
                }
                CpuFlushType::EfiCpuFlushTypeInvalidate => {
                    asm!("cbo.inval ({address})", address = in(reg) address, options(nostack));
                }
                CpuFlushType::EfiCpuFlushTypeWriteBackInvalidate => {
                    asm!("cbo.flush ({address})", address = in(reg) address, options(nostack));
                }
            }
        }
        let Some(next) = address.checked_add(block_size) else {
            // The last representable block has already been processed; no further block can intersect the range.
            break;
        };
        address = next;
    }
    // SAFETY: A fence does not access memory. Including W/O orders the CBO sequence before subsequent accesses.
    unsafe {
        asm!("fence iorw, iorw", options(nostack));
    }
    Ok(())
}

/// Executes WFI without enabling global interrupt delivery.
///
/// # Safety
/// The caller must independently guarantee permitted S-mode WFI (TW=0 or a
/// suitable higher-privilege contract), a live locally enabled wake source,
/// SIE=0, single-hart execution and resident installation resources. WFI may
/// return spuriously; its return says nothing about software event readiness.
/// See RISC-V Privileged Architecture, Wait-for-Interrupt instruction.
#[inline(never)]
pub unsafe fn wait_for_interrupt() {
    // SAFETY: The caller establishes execution permission and the masked wake contract.
    // Do not use nomem: software work checks must remain before the instruction.
    unsafe { asm!("wfi", options(nostack)) };
}
