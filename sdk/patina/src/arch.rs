//! Arch Specific abstractions for Patina.
//!
//! ## License
//!
//! Copyright (c) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!

use crate::{error::EfiError, pi::protocol::cpu_arch::CpuFlushType, standard::efi};
use core::num::{NonZeroU32, NonZeroU64};

#[cfg(any(test, target_arch = "aarch64", target_arch = "riscv64"))]
mod cache;

/// Hart-local RV64 capability handoff; this does not select the full architecture backend.
pub mod riscv64_services;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;

cfg_if::cfg_if! {
    if #[cfg(not(target_os = "uefi"))] {
        #[cfg_attr(coverage, coverage(off))]
        pub mod stub;
        type Arch = stub::StubArch;

        // Republish the compiled architecture stub module so that `patina::arch::aarch64` /
        // `patina::arch::x64` paths resolve on host builds.
        #[doc(hidden)]
        pub use stub::*;
    } else if #[cfg(target_arch = "aarch64")] {
        #[cfg_attr(coverage, coverage(off))] // Architecture code cannot be unit tested.
        pub mod aarch64;
        type Arch = aarch64::AArch64;
    } else if #[cfg(target_arch = "x86_64")] {
        #[cfg_attr(coverage, coverage(off))] // Architecture code cannot be unit tested.
        pub mod x64;
        type Arch = x64::X64;
    }
}

#[allow(unused)]
/// A trait for architecture-specific functionality. It inherits from subtraits
/// for code organization.
trait ArchSupport: Interrupts + CacheMgmt + Timer {}

//
// Interrupts support.
//
// Only `with_interrupts_disabled` is being exposed publically for now to
// avoid misuse of direct interrupt manipulation.
//

trait Interrupts {
    fn enable_interrupts();
    fn disable_interrupts();
    fn interrupts_enabled() -> bool;

    /// Causes the CPU to enter a low power state until the next interrupt.
    fn enable_interrupts_and_sleep();
}

#[cfg(feature = "core")]
/// Enables CPU interrupts on the current architecture. This is only exposed to core modules
/// due to its inherent risk of misuse. Most components should use TPLs to manage execution priority.
/// On RV64, this requires the permanent installed owner and its validated interrupt-source contract.
/// An unavailable or invalid owner terminates without logging rather than enabling interrupts.
pub fn enable_interrupts() {
    #[cfg(target_arch = "riscv64")]
    riscv64_services::global::enable_interrupts().unwrap_or_else(|_| riscv64_services::terminal());
    #[cfg(not(target_arch = "riscv64"))]
    <Arch as Interrupts>::enable_interrupts();
}

#[cfg(feature = "core")]
/// Disables CPU interrupts on the current architecture. This is only exposed to core modules
/// due to its inherent risk of misuse. Most components should use TPLs to manage execution priority.
/// On RV64, requires admitted Early or permanent installed Runtime services. An illegal call fail-stops
/// without logging; the infallible signature cannot represent `NotReady` or a lost execution contract.
pub fn disable_interrupts() {
    #[cfg(target_arch = "riscv64")]
    riscv64_services::disable_interrupts().unwrap_or_else(|_| riscv64_services::terminal());
    #[cfg(not(target_arch = "riscv64"))]
    <Arch as Interrupts>::disable_interrupts();
}

/// Returns whether CPU interrupts are currently enabled on the current architecture.
/// On RV64, an uninitialized or invalid capability fail-stops rather than returning a fictitious value.
pub fn interrupts_enabled() -> bool {
    #[cfg(target_arch = "riscv64")]
    {
        riscv64_services::interrupts_enabled().unwrap_or_else(|_| riscv64_services::terminal())
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        <Arch as Interrupts>::interrupts_enabled()
    }
}

/// Causes the current architecture's CPU to enter a low power state until the next interrupt.
///
/// On RV64 the caller must mask SIE before its final work check and retain that
/// mask through this call. A permanently installed owner must independently admit
/// WFI and a live locally enabled wake source. WFI executes with SIE clear, then
/// delivery is enabled before return. A return is not evidence that work is ready.
/// Missing authority or an invalid handoff fail-stops without logging.
pub fn enable_interrupts_and_sleep() {
    #[cfg(target_arch = "riscv64")]
    riscv64_services::global::enable_interrupts_and_sleep().unwrap_or_else(|_| riscv64_services::terminal());
    #[cfg(not(target_arch = "riscv64"))]
    <Arch as Interrupts>::enable_interrupts_and_sleep();
}

/// Executes a low-level serial operation with interrupts masked.
///
/// RV64 uses Early authority before real installation, then the permanently retained Runtime owner.
/// Other architectures retain their existing interrupt save/restore semantics. A missing RV64 capability
/// is propagated to the serial caller without logging or running the closure.
pub(crate) fn with_interrupts_disabled<F, R>(f: F) -> Result<R, EfiError>
where
    F: FnOnce() -> R,
{
    #[cfg(target_arch = "riscv64")]
    {
        riscv64_services::with_interrupts_disabled(f)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let enabled = <Arch as Interrupts>::interrupts_enabled();
        if enabled {
            <Arch as Interrupts>::disable_interrupts();
        }
        let result = f();
        if enabled {
            <Arch as Interrupts>::enable_interrupts();
        }
        Ok(result)
    }
}

/// Architecture-specific cache management operations.
///
/// This trait is implemented by the per-architecture zero-sized `Arch` type. Callers should use
/// the free functions in this module rather than referencing the trait directly.
trait CacheMgmt {
    /// Flush CPU data cache. If the instruction cache is fully coherent
    /// with all DMA operations then function can just return Success.
    ///
    /// start             Physical address to start flushing from.
    /// length            Number of bytes to flush. Round up to chipset granularity.
    /// `flush_type`        Specifies the type of flush operation to perform.
    ///
    /// ## Errors
    ///
    /// Success       If cache was flushed
    /// Unsupported   If flush type is not supported.
    /// `DeviceError`   If requested range could not be flushed.
    fn flush_data_cache(start: efi::PhysicalAddress, length: u64, flush_type: CpuFlushType) -> Result<(), EfiError>;

    /// Returns the cache writeback granule size in bytes.
    ///
    /// This value is used to populate the `dma_buffer_alignment` field in the
    /// `EFI_CPU_ARCH_PROTOCOL`. DMA buffer allocations must be aligned to this
    /// boundary to prevent cache coherency issues where a writeback of an
    /// adjacent dirty cache line could corrupt DMA data.
    fn cache_writeback_granule() -> u32;
}

/// Architecture-specific timer operations.
///
/// This trait is implemented by the per-architecture zero-sized `Arch` type. Callers should use
/// the free functions in this module rather than referencing the trait directly.
trait Timer {
    /// Returns the current value of the CPU's timer counter, in ticks. There is no
    /// inherent time interval between ticks; it is a function of the CPU frequency.
    fn get_timer_value() -> u64;

    /// Returns the frequency of the CPU's counter, in Hz, or `None` if it cannot be determined.
    fn get_timer_frequency() -> Option<NonZeroU64>;
}

/// Flushes a range of the current architecture's CPU data cache.
pub fn flush_data_cache(start: efi::PhysicalAddress, length: u64, flush_type: CpuFlushType) -> Result<(), EfiError> {
    #[cfg(target_arch = "riscv64")]
    {
        cache::riscv64_flush_data_cache(start, length, flush_type)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        <Arch as CacheMgmt>::flush_data_cache(start, length, flush_type)
    }
}

/// Returns the current value of the current architecture's timer counter, in ticks.
///
/// On RV64, missing or invalid timer authority fail-stops without logging. The fallible
/// [`riscv64_services::timer_value`] entry point is available to callers that can propagate errors.
pub fn get_timer_value() -> u64 {
    #[cfg(target_arch = "riscv64")]
    {
        riscv64_services::timer_value().unwrap_or_else(|_| riscv64_services::terminal())
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        <Arch as Timer>::get_timer_value()
    }
}

/// Returns the frequency of the current architecture's timer counter, in Hz, or `None` if it
/// cannot be determined. On some platforms, this is expected to fail and the Timer Service should be queried instead.
/// On RV64, `None` means admitted access with unknown frequency; missing or invalid authority
/// fail-stops without logging, rather than being reported as an unknown frequency.
pub fn get_timer_frequency() -> Option<NonZeroU64> {
    #[cfg(target_arch = "riscv64")]
    {
        riscv64_services::timer_frequency().unwrap_or_else(|_| riscv64_services::terminal())
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        <Arch as Timer>::get_timer_frequency()
    }
}

/// Returns the cache writeback granule size in bytes for the current architecture.
///
/// This compatibility entry point retains the historical infallible return type. On RV64, where
/// no authorized DMA alignment is currently published, an unsupported result is terminal rather
/// than an invented alignment. New consumers must use [`try_cache_writeback_granule`] so they can
/// propagate the admission error.
pub fn cache_writeback_granule() -> u32 {
    #[cfg(target_arch = "riscv64")]
    {
        riscv64_services::cache_writeback_granule().unwrap_or_else(|_| riscv64_services::terminal()).get()
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        <Arch as CacheMgmt>::cache_writeback_granule()
    }
}

/// Returns the cache writeback granule only when a valid DMA alignment can be established.
///
/// `Unsupported` is deliberate on RV64: supervisor/timer capabilities and a cache-maintenance
/// block size do not establish a DMA coherency or alignment contract. The legacy infallible wrapper
/// must not be used by code that can handle this error.
pub fn try_cache_writeback_granule() -> Result<NonZeroU32, EfiError> {
    #[cfg(target_arch = "riscv64")]
    {
        riscv64_services::cache_writeback_granule()
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        NonZeroU32::new(<Arch as CacheMgmt>::cache_writeback_granule()).ok_or(EfiError::Unsupported)
    }
}
