//! RISC-V 64-bit exception context data and checked trap-cause indexing.
//!
//! The CPU facade activates platform-provided resources; constructing it never installs a trap.
//!
//! ## License
//!
//! Copyright (c) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!

#[cfg(any(test, target_arch = "riscv64"))]
mod bootstrap;

#[cfg(any(test, target_arch = "riscv64"))]
pub(crate) mod facade;

use crate::log_registers;
use patina::standard::efi::protocols::debug_support::SystemContextRiscV64;

#[cfg(any(test, target_arch = "riscv64"))]
pub(crate) mod cause;

#[cfg(any(test, target_arch = "riscv64"))]
pub(crate) mod trap;

/// Native RV64 exception context, including the standard EFI register record and supervisor trap CSRs.
///
/// The standard subobject is defined by UEFI 2.11 section 18.2.4 and is reused directly from r-efi. It contains GPRs
/// and FPRs, but no program counter. The four CSR fields are Patina extensions, not part of `EFI_SYSTEM_CONTEXT_RISCV64`.
/// An EFI callback receives only the standard subobject; a native handler can also access the CSR fields.
///
/// This is not an assembly trap frame. Storage for FPRs does not imply that floating-point state was captured or is
/// valid. A future trap implementation must track extension-state validity and preserve any active vector state
/// separately before exposing a resumable context.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct ExceptionContextRiscV64 {
    /// Standard EFI GPR and FPR storage, with its original field order and ABI.
    pub system_context: SystemContextRiscV64,
    /// Supervisor exception program counter; the standard EFI subobject has no corresponding field.
    pub sepc: u64,
    /// Supervisor status register captured at trap entry.
    pub sstatus: u64,
    /// Raw supervisor trap cause, including the interrupt bit.
    pub scause: u64,
    /// Supervisor trap value register.
    pub stval: u64,
}

impl super::EfiExceptionInfoDump for ExceptionContextRiscV64 {
    fn dump_stack_trace(&self) {
        log::error!("RV64 stack unwinding is unsupported.");
    }

    fn dump_system_context_registers(&self) {
        log::error!("Stored RV64 context (capture validity is not recorded):");
        log::error!("Supervisor trap CSRs:");
        log_registers!("SEPC", self.sepc, "SSTATUS", self.sstatus, "SCAUSE", self.scause, "STVAL", self.stval);

        log::error!("General-Purpose Registers:");
        let context = &self.system_context;
        log_registers!(
            "ZERO",
            context.zero,
            "RA",
            context.ra,
            "SP",
            context.sp,
            "GP",
            context.gp,
            "TP",
            context.tp,
            "T0",
            context.t0,
            "T1",
            context.t1,
            "T2",
            context.t2,
            "S0FP",
            context.s0fp,
            "S1",
            context.s1,
            "A0",
            context.a0,
            "A1",
            context.a1,
            "A2",
            context.a2,
            "A3",
            context.a3,
            "A4",
            context.a4,
            "A5",
            context.a5,
            "A6",
            context.a6,
            "A7",
            context.a7,
            "S2",
            context.s2,
            "S3",
            context.s3,
            "S4",
            context.s4,
            "S5",
            context.s5,
            "S6",
            context.s6,
            "S7",
            context.s7,
            "S8",
            context.s8,
            "S9",
            context.s9,
            "S10",
            context.s10,
            "S11",
            context.s11,
            "T3",
            context.t3,
            "T4",
            context.t4,
            "T5",
            context.t5,
            "T6",
            context.t6,
        );

        log::error!("FPR and vector state omitted: capture validity is not recorded.");
    }
}

#[cfg(test)]
#[cfg_attr(coverage, coverage(off))]
mod tests {
    use super::*;
    use crate::interrupts::EfiExceptionInfoDump;
    use std::sync::Mutex;

    #[test]
    fn test_stored_context_diagnostics() {
        struct TestLogger(Mutex<Vec<String>>);

        impl log::Log for TestLogger {
            fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
                metadata.level() == log::Level::Error
            }

            fn log(&self, record: &log::Record<'_>) {
                if self.enabled(record.metadata()) && record.target().ends_with("interrupts::riscv64") {
                    self.0.lock().expect("test log should not be poisoned").push(format!("{}", record.args()));
                }
            }

            fn flush(&self) {}
        }

        static LOGGER: TestLogger = TestLogger(Mutex::new(Vec::new()));
        log::set_logger(&LOGGER).expect("test logger should only be initialized once");
        let previous_level = log::max_level();
        log::set_max_level(log::LevelFilter::Error);

        // SAFETY: The context contains only u64 and u128 fields, for which zero is valid. This is synthetic
        // stored data for a diagnostic test, not captured or resumable hardware state.
        let mut context: ExceptionContextRiscV64 = unsafe { core::mem::zeroed() };
        let standard = &mut context.system_context;
        for (index, register) in [
            &mut standard.zero,
            &mut standard.ra,
            &mut standard.sp,
            &mut standard.gp,
            &mut standard.tp,
            &mut standard.t0,
            &mut standard.t1,
            &mut standard.t2,
            &mut standard.s0fp,
            &mut standard.s1,
            &mut standard.a0,
            &mut standard.a1,
            &mut standard.a2,
            &mut standard.a3,
            &mut standard.a4,
            &mut standard.a5,
            &mut standard.a6,
            &mut standard.a7,
            &mut standard.s2,
            &mut standard.s3,
            &mut standard.s4,
            &mut standard.s5,
            &mut standard.s6,
            &mut standard.s7,
            &mut standard.s8,
            &mut standard.s9,
            &mut standard.s10,
            &mut standard.s11,
            &mut standard.t3,
            &mut standard.t4,
            &mut standard.t5,
            &mut standard.t6,
        ]
        .into_iter()
        .enumerate()
        {
            *register = u64::try_from(index).expect("register index should fit in u64");
        }
        standard.ft0 = u128::MAX;
        context.sepc = 0x1234;
        context.sstatus = 0x6000;
        context.scause = (1 << 63) | 5;
        context.stval = u64::MAX;

        context.dump_system_context_registers();
        context.dump_stack_trace();
        log::set_max_level(previous_level);

        let messages = LOGGER.0.lock().expect("test log should not be poisoned").join("\n");
        for (index, name) in [
            "ZERO", "RA", "SP", "GP", "TP", "T0", "T1", "T2", "S0FP", "S1", "A0", "A1", "A2", "A3", "A4", "A5", "A6",
            "A7", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9", "S10", "S11", "T3", "T4", "T5", "T6",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(messages.contains(&format!("{name:>4}:  {index:#018X}")));
        }
        for (name, value) in
            [("SEPC", context.sepc), ("SSTATUS", context.sstatus), ("SCAUSE", context.scause), ("STVAL", context.stval)]
        {
            assert!(messages.contains(&format!("{name:>4}:  {value:#018X}")));
        }
        assert!(messages.contains("Stored RV64 context (capture validity is not recorded):"));
        assert!(messages.contains("FPR and vector state omitted: capture validity is not recorded."));
        assert!(!messages.contains(&format!("{:#X}", u128::MAX)));
        assert!(messages.contains("RV64 stack unwinding is unsupported."));
    }
}

#[cfg(target_arch = "riscv64")]
pub mod platform;
