//! Checked RV64 trap-cause decoding and private handler-table indexing.
//!
//! Raw `scause` is the Patina callback ID; a dense slot is only an internal storage index. The interrupt bit is bit
//! 63 on RV64. The remaining 63 bits are preserved, not truncated to the minimum five implemented cause bits.
//! See <https://docs.riscv.org/reference/isa/priv/supervisor.html#supervisor-cause-scause-register>.
//!
//! ## License
//!
//! SPDX-License-Identifier: Apache-2.0

use patina::{error::EfiError, standard::efi::protocols::debug_support};

pub(crate) const INTERRUPT_BIT: u64 = 1 << 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TrapCause {
    is_interrupt: bool,
    code: u64,
}

impl TrapCause {
    pub(crate) const fn from_scause(scause: u64) -> Self {
        Self { is_interrupt: scause & INTERRUPT_BIT != 0, code: scause & !INTERRUPT_BIT }
    }

    const fn exception(code: debug_support::ExceptionType) -> Self {
        Self { is_interrupt: false, code: code.cast_unsigned() as u64 }
    }

    const fn interrupt(code: debug_support::ExceptionType) -> Self {
        Self { is_interrupt: true, code: code.cast_unsigned() as u64 }
    }
}

/// Classification only: a timer cause is not evidence that its source or delivery is authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrapClass {
    Exception,
    SupervisorTimerInterrupt,
    OtherInterrupt,
}

pub(crate) const fn classify_scause(scause: u64) -> TrapClass {
    let cause = TrapCause::from_scause(scause);
    if !cause.is_interrupt {
        TrapClass::Exception
    } else if cause.code == debug_support::EXCEPT_RISCV_SUPERVISOR_TIMER_INT as u64 {
        TrapClass::SupervisorTimerInterrupt
    } else {
        TrapClass::OtherInterrupt
    }
}

// This initial S-mode policy is not an enumeration of every architectural trap. Registration does not enable a
// hardware source. Machine/virtual-supervisor, counter-overflow, custom and other unlisted causes are unsupported.
// Reuse EFI cause codes, but keep the interrupt class separate to avoid exception/interrupt ID collisions.
pub(crate) const SUPPORTED_TRAPS: &[TrapCause] = &[
    TrapCause::exception(debug_support::EXCEPT_RISCV_INST_MISALIGNED),
    TrapCause::exception(debug_support::EXCEPT_RISCV_INST_ACCESS_FAULT),
    TrapCause::exception(debug_support::EXCEPT_RISCV_ILLEGAL_INST),
    TrapCause::exception(debug_support::EXCEPT_RISCV_BREAKPOINT),
    TrapCause::exception(debug_support::EXCEPT_RISCV_LOAD_ADDRESS_MISALIGNED),
    TrapCause::exception(debug_support::EXCEPT_RISCV_LOAD_ACCESS_FAULT),
    TrapCause::exception(debug_support::EXCEPT_RISCV_STORE_AMO_ADDRESS_MISALIGNED),
    TrapCause::exception(debug_support::EXCEPT_RISCV_STORE_AMO_ACCESS_FAULT),
    TrapCause::exception(debug_support::EXCEPT_RISCV_ENV_CALL_FROM_UMODE),
    TrapCause::exception(debug_support::EXCEPT_RISCV_ENV_CALL_FROM_SMODE),
    TrapCause::exception(debug_support::EXCEPT_RISCV_INST_PAGE_FAULT),
    TrapCause::exception(debug_support::EXCEPT_RISCV_LOAD_PAGE_FAULT),
    TrapCause::exception(debug_support::EXCEPT_RISCV_STORE_AMO_PAGE_FAULT),
    TrapCause::interrupt(debug_support::EXCEPT_RISCV_SUPERVISOR_SOFTWARE_INT),
    TrapCause::interrupt(debug_support::EXCEPT_RISCV_SUPERVISOR_TIMER_INT),
    TrapCause::interrupt(debug_support::EXCEPT_RISCV_SUPERVISOR_EXTERNAL_INT),
];

pub(crate) fn exception_slot(exception_type: usize) -> Result<usize, EfiError> {
    let scause = u64::try_from(exception_type).map_err(|_| EfiError::Unsupported)?;
    let cause = TrapCause::from_scause(scause);
    SUPPORTED_TRAPS.iter().position(|&supported| supported == cause).ok_or(EfiError::Unsupported)
}

/// Restrict a synchronous-only entry to exception causes, even if the shared table contains IRQ IDs.
/// Registration of an IRQ slot does not establish an installed handler or source ownership.
pub(crate) fn synchronous_exception_slot(scause: usize) -> Result<usize, EfiError> {
    let raw = u64::try_from(scause).map_err(|_| EfiError::Unsupported)?;
    if classify_scause(raw) != TrapClass::Exception {
        return Err(EfiError::Unsupported);
    }
    exception_slot(scause)
}

#[cfg(test)]
#[cfg_attr(coverage, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn timer_classification_is_exact_and_does_not_authorize_delivery() {
        assert_eq!(classify_scause(INTERRUPT_BIT | 5), TrapClass::SupervisorTimerInterrupt);
        for code in [0, 1, 4, 6, 9, 33, 1 << 62, INTERRUPT_BIT - 1] {
            assert_eq!(classify_scause(INTERRUPT_BIT | code), TrapClass::OtherInterrupt);
        }
        for code in [0, 3, 5, 9, INTERRUPT_BIT - 1] {
            assert_eq!(classify_scause(code), TrapClass::Exception);
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn synchronous_entry_rejects_irq_slots_even_if_registered() {
        for code in [1, 5, 9] {
            let irq = usize::try_from(INTERRUPT_BIT | code).unwrap();
            assert!(exception_slot(irq).is_ok());
            assert_eq!(synchronous_exception_slot(irq), Err(EfiError::Unsupported));
        }
        assert_eq!(synchronous_exception_slot(3), exception_slot(3));
        assert_eq!(synchronous_exception_slot(11), Err(EfiError::Unsupported));
    }

    #[test]
    fn test_scause_decode_preserves_class_and_full_code() {
        for code in [0, 1, 5, 9, 33, 1 << 62, INTERRUPT_BIT - 1] {
            for is_interrupt in [false, true] {
                let raw = code | if is_interrupt { INTERRUPT_BIT } else { 0 };
                assert_eq!(TrapCause::from_scause(raw), TrapCause { is_interrupt, code });
            }
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_scause_supported_slots_are_distinct_and_dense() {
        let raw_ids =
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 15, INTERRUPT_BIT | 1, INTERRUPT_BIT | 5, INTERRUPT_BIT | 9];
        assert_eq!(SUPPORTED_TRAPS.len(), raw_ids.len());
        for (slot, raw) in raw_ids.into_iter().enumerate() {
            assert_eq!(exception_slot(usize::try_from(raw).unwrap()), Ok(slot));
        }
        for (index, cause) in SUPPORTED_TRAPS.iter().enumerate() {
            assert!(!SUPPORTED_TRAPS.iter().skip(index + 1).any(|other| other == cause));
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_scause_unsupported_codes_do_not_alias_supported_slots() {
        for raw in [
            10,
            11,
            14,
            16,
            18,
            19,
            20,
            21,
            23,
            24,
            31,
            32,
            33,
            48,
            63,
            64,
            (1 << 62) | 1,
            INTERRUPT_BIT,
            INTERRUPT_BIT | 2,
            INTERRUPT_BIT | 3,
            INTERRUPT_BIT | 7,
            INTERRUPT_BIT | 0x0b,
            INTERRUPT_BIT | 0x0d,
            INTERRUPT_BIT | 16,
            INTERRUPT_BIT | 0x21,
            u64::MAX,
        ] {
            assert_eq!(exception_slot(usize::try_from(raw).unwrap()), Err(EfiError::Unsupported));
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_scause_efi_signed_round_trip_retains_interrupt_bit() {
        for code in [1, 5, 9] {
            let raw = usize::try_from(INTERRUPT_BIT | code).unwrap();
            let efi_type: patina::pi::protocol::cpu_arch::EfiExceptionType = raw.cast_signed();
            assert!(efi_type < 0);
            assert_eq!(efi_type.cast_unsigned(), raw);
        }
    }
}
