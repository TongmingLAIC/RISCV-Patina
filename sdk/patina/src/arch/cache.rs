//! Cache management helpers.
//!
//! ## License
//!
//! Copyright (c) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!

#[cfg(any(test, target_arch = "riscv64"))]
use crate::error::EfiError;

/// Uses only the separately published coherent-DMA grant; no cache instruction is implied.
#[cfg(any(test, target_arch = "riscv64"))]
pub(super) fn riscv64_flush_data_cache(
    start: crate::standard::efi::PhysicalAddress,
    length: u64,
    flush_type: crate::pi::protocol::cpu_arch::CpuFlushType,
) -> Result<(), EfiError> {
    start.checked_add(length).ok_or(EfiError::DeviceError)?;
    super::riscv64_services::flush_coherent_dma(start, length, flush_type)
}

/// Decode `CTR_EL0.CWG` (bits [27:24]) without changing the architectural fallback.
#[cfg(any(test, target_arch = "aarch64"))]
pub(super) fn aarch64_writeback_granule(ctr_el0: u64) -> u32 {
    let cwg = ((ctr_el0 >> 24) & 0xF) as u32;
    // CWG is log2 of the maximum size in words; zero retains the Armv8-A 2 KiB fallback.
    if cwg > 0 { 4 << cwg } else { crate::base::SIZE_2KB as u32 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn riscv64_cache_maintenance_rejects_without_platform_authority() {
        use crate::pi::protocol::cpu_arch::CpuFlushType::*;
        for operation in [EfiCpuFlushTypeWriteBackInvalidate, EfiCpuFlushTypeWriteBack, EfiCpuFlushTypeInvalidate] {
            assert_eq!(riscv64_flush_data_cache(0, 0, operation), Err(EfiError::Unsupported));
        }
        assert_eq!(riscv64_flush_data_cache(1, 63, EfiCpuFlushTypeWriteBack), Err(EfiError::Unsupported));
        assert_eq!(riscv64_flush_data_cache(u64::MAX, 0, EfiCpuFlushTypeInvalidate), Err(EfiError::Unsupported));
        assert_eq!(riscv64_flush_data_cache(u64::MAX, 1, EfiCpuFlushTypeWriteBack), Err(EfiError::DeviceError));
    }

    #[test]
    fn aarch64_all_cwg_values_preserve_alignment() {
        for cwg in 0..=15 {
            let expected = if cwg == 0 { 2048 } else { 4 << cwg };
            assert_eq!(aarch64_writeback_granule(cwg << 24), expected);
            let unrelated_bits = !(0xF_u64 << 24);
            assert_eq!(aarch64_writeback_granule((cwg << 24) | unrelated_bits), expected);
        }
    }

    #[test]
    #[cfg(not(target_os = "uefi"))]
    fn host_stub_preserves_alignment() {
        let legacy: u32 = crate::arch::cache_writeback_granule();
        assert_eq!(legacy, 64);
        assert_eq!(crate::arch::try_cache_writeback_granule().unwrap().get(), legacy);
    }
}
