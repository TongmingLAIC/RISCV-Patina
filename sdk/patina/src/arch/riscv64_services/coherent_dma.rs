//! Separate, permanent coherent-DMA publication. No CPU cache instruction or device access.
//!
//! SPDX-License-Identifier: Apache-2.0

use crate::{error::EfiError, pi::protocol::cpu_arch::CpuFlushType};
use core::{
    num::NonZeroU32,
    ops::Range,
    sync::atomic::{AtomicU8, AtomicU64, Ordering, fence},
};

const EMPTY: u8 = 0;
const PUBLISHING: u8 = 1;
const AVAILABLE: u8 = 2;

pub(super) struct CoherentDma {
    phase: AtomicU8,
    start: AtomicU64,
    end: AtomicU64,
}

impl CoherentDma {
    const fn new() -> Self {
        Self { phase: AtomicU8::new(EMPTY), start: AtomicU64::new(0), end: AtomicU64::new(0) }
    }

    // Only the unsafe trusted issuer in global may publish. Atomics make the range
    // immutable after Release publication without manufacturing a mutable static reference.
    pub(super) fn publish(
        &self,
        ram: Range<u64>,
        validate: impl FnOnce() -> Result<(), EfiError>,
    ) -> Result<(), EfiError> {
        if ram.start >= ram.end {
            return Err(EfiError::InvalidParameter);
        }
        validate()?;
        self.phase
            .compare_exchange(EMPTY, PUBLISHING, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| EfiError::AlreadyStarted)?;
        self.start.store(ram.start, Ordering::Relaxed);
        self.end.store(ram.end, Ordering::Relaxed);
        self.phase.store(AVAILABLE, Ordering::Release);
        Ok(())
    }

    fn range(&self, validate: impl FnOnce() -> Result<(), EfiError>) -> Result<Range<u64>, EfiError> {
        match self.phase.load(Ordering::Acquire) {
            EMPTY => return Err(EfiError::Unsupported),
            AVAILABLE => (),
            _ => return Err(EfiError::NotReady),
        }
        validate()?;
        Ok(self.start.load(Ordering::Relaxed)..self.end.load(Ordering::Relaxed))
    }

    pub(super) fn alignment(&self, validate: impl FnOnce() -> Result<(), EfiError>) -> Result<NonZeroU32, EfiError> {
        self.range(validate)?;
        // Fully coherent DMA has no CPU cache-line sharing constraint. Device-specific
        // buffer/descriptor alignment and DMA mapping/ordering remain the driver's duty.
        Ok(NonZeroU32::MIN)
    }

    pub(super) fn flush(
        &self,
        start: u64,
        length: u64,
        flush_type: CpuFlushType,
        validate: impl FnOnce() -> Result<(), EfiError>,
    ) -> Result<(), EfiError> {
        let end = start.checked_add(length).ok_or(EfiError::DeviceError)?;
        let ram = self.range(validate)?;
        if start < ram.start || start >= ram.end || end > ram.end {
            return Err(EfiError::DeviceError);
        }
        // These are all representable SDK flush types; no unknown EFI discriminant
        // can be constructed by safe Rust. The existing protocol ABI is unchanged.
        match flush_type {
            CpuFlushType::EfiCpuFlushTypeWriteBackInvalidate
            | CpuFlushType::EfiCpuFlushTypeWriteBack
            | CpuFlushType::EfiCpuFlushTypeInvalidate => (),
        }
        // PI permits success without cache maintenance only for fully coherent DMA.
        // Keep CPU memory operations ordered; this is not a device-specific DMA barrier
        // or instruction-cache synchronization and does not touch the physical buffer.
        fence(Ordering::SeqCst);
        Ok(())
    }
}

#[cfg(target_arch = "riscv64")]
pub(super) static PLATFORM: CoherentDma = CoherentDma::new();

#[cfg(test)]
mod tests {
    use super::*;

    const FLUSH: CpuFlushType = CpuFlushType::EfiCpuFlushTypeWriteBackInvalidate;
    const RAM: Range<u64> = 0x8000_0000..0xa000_0000;

    #[test]
    fn no_implicit_or_partial_grant() {
        let c = CoherentDma::new();
        assert_eq!(c.alignment(|| panic!("missing grant must not access owner")), Err(EfiError::Unsupported));
        assert_eq!(c.flush(RAM.start, 0, FLUSH, || Ok(())), Err(EfiError::Unsupported));
        c.phase.store(PUBLISHING, Ordering::Relaxed);
        assert_eq!(c.alignment(|| panic!("partial grant")), Err(EfiError::NotReady));
        assert_eq!(c.flush(RAM.start, 1, FLUSH, || Ok(())), Err(EfiError::NotReady));
    }

    #[test]
    fn invalid_issuer_or_range_cannot_publish() {
        let c = CoherentDma::new();
        assert_eq!(c.publish(RAM, || Err(EfiError::NotReady)), Err(EfiError::NotReady));
        assert_eq!(c.publish(4..4, || Ok(())), Err(EfiError::InvalidParameter));
        assert_eq!(c.publish(Range { start: 8, end: 4 }, || Ok(())), Err(EfiError::InvalidParameter));
        assert_eq!(c.phase.load(Ordering::Acquire), EMPTY);
    }

    #[test]
    fn exact_grant_and_owner_revalidation() {
        let c = CoherentDma::new();
        assert_eq!(c.publish(RAM, || Ok(())), Ok(()));
        assert_eq!(c.alignment(|| Ok(())).map(NonZeroU32::get), Ok(1));
        assert_eq!(c.publish(1..2, || Ok(())), Err(EfiError::AlreadyStarted));
        assert_eq!(c.alignment(|| Err(EfiError::InvalidParameter)), Err(EfiError::InvalidParameter));
        assert_eq!(c.flush(RAM.start, 1, FLUSH, || Err(EfiError::NotReady)), Err(EfiError::NotReady));
        assert_eq!(c.alignment(|| Ok(())).map(NonZeroU32::get), Ok(1));
    }

    #[test]
    fn all_three_flush_types_are_coherent() {
        let c = CoherentDma::new();
        c.publish(RAM, || Ok(())).unwrap();
        for operation in [
            CpuFlushType::EfiCpuFlushTypeWriteBackInvalidate,
            CpuFlushType::EfiCpuFlushTypeWriteBack,
            CpuFlushType::EfiCpuFlushTypeInvalidate,
        ] {
            assert_eq!(c.flush(RAM.start + 1, 63, operation, || Ok(())), Ok(()));
        }
    }

    #[test]
    fn flush_only_admitted_ram_without_overflow_or_dereference() {
        let c = CoherentDma::new();
        c.publish(RAM, || Ok(())).unwrap();
        for (start, length) in [(RAM.start, 0), (RAM.start + 1, 63), (RAM.end - 1, 1), (RAM.start, RAM.end - RAM.start)]
        {
            assert_eq!(c.flush(start, length, FLUSH, || Ok(())), Ok(()));
        }
        for (start, length) in [(RAM.start - 1, 1), (RAM.end, 0), (RAM.end - 1, 2), (u64::MAX, 1), (0, 1)] {
            assert_eq!(c.flush(start, length, FLUSH, || Ok(())), Err(EfiError::DeviceError));
        }
    }
}
