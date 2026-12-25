//! UEFI Interrupt Module
//!
//! This module provides implementation for handling interrupts.
//!
//! This module provides implementation for [`InterruptManager`]. The [Interrupts] struct is the only accessible struct
//! when using this module. The other structs are architecture specific implementations and replace the [Interrupts]
//! struct at compile time based on the target architecture.
//!
//! If compiling for AARCH64, the `gic_manager` module is also available.
//!
//! ## License
//!
//! Copyright (c) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!

use core::ops::{Deref, DerefMut};
use patina::{error::EfiError, pi::protocol::cpu_arch::EfiSystemContext, standard};

mod exception_handling;
pub(crate) mod riscv64;

pub use riscv64::ExceptionContextRiscV64;

// The aarch64 module contains all exception handlers and architecture specific code, of little testing value.
#[cfg_attr(coverage, coverage(off))]
#[cfg(any(target_arch = "aarch64", test))]
mod aarch64;
#[cfg_attr(coverage, coverage(off))]
#[cfg(not(target_os = "uefi"))]
mod stub;
#[cfg(any(target_arch = "x86_64", test))]
pub(crate) mod x64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::gic_manager;

// RV64 always uses the validated preinstalled backend, including bare-metal witnesses.
// Other non-UEFI builds retain their existing host/testing stub.
cfg_if::cfg_if! {
    if #[cfg(target_arch = "riscv64")] {
        pub use riscv64::facade::{EfiCpuRiscV64, InterruptsRiscV64 as Interrupts};
    } else if #[cfg(not(target_os = "uefi"))] {
        /// A stand in implementation of the Interrupts struct. This will be architecture structure defined by the platform
        /// compilation.
        pub type Interrupts = stub::InterruptsStub;
    } else if #[cfg(target_arch = "x86_64")] {
        pub type Interrupts = x64::InterruptsX64;
    } else if #[cfg(target_arch = "aarch64")] {
        pub type Interrupts = aarch64::InterruptsAarch64;
    }
}

/// Republished structure for x64 exception context as defined by the UEFI specification.
pub type ExceptionContextX64 = standard::efi::protocols::debug_support::SystemContextX64;
/// Republished structure for `AArch64` exception context as defined by the UEFI specification.
pub type ExceptionContextAArch64 = standard::efi::protocols::debug_support::SystemContextAArch64;

cfg_if::cfg_if! {
    if #[cfg(any(test, doc))] {
        /// The wrapped architecture specific exception context structure. This will be the appropriate structure based on the
        /// target architecture. See [`ExceptionContextX64`] and [`ExceptionContextAArch64`] for the specific structures.
        pub type ExceptionContextArch = stub::ExceptionContextStub;
    } else if #[cfg(target_arch = "x86_64")] {
        pub type ExceptionContextArch = ExceptionContextX64;
    } else if #[cfg(target_arch = "aarch64")] {
        pub type ExceptionContextArch = ExceptionContextAArch64;
    } else if #[cfg(target_arch = "riscv64")] {
        pub type ExceptionContextArch = ExceptionContextRiscV64;
    }
}

/// Zero-cost wrapper for the architectural specific context structure.
/// The internal structure are defined by the UEFI specification section 18.2.
///
/// ## Testing
///
/// This structure uses generics to allow for easier testing across architectures.
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub struct ExceptionContext<T = ExceptionContextArch>(T);

impl<T> Deref for ExceptionContext<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for ExceptionContext<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Type for storing the exception type. This should correspond to the architecture
/// specific interrupt type ID.
///
/// Patina RV64 IDs retain the complete raw `scause`, including bit 63 for interrupts. Standard EFI RISC-V cause
/// constants supply only the cause code; interrupt IDs must also carry that bit. Internal handler-table slots are
/// not public IDs. EFI callbacks receive the same bits as an `isize`, so RV64 interrupt IDs are negative there.
pub type ExceptionType = usize;

/// This macro pretty prints registers in groups of four per line.
/// The expected input is a list of name, value pairs.
#[macro_export]
macro_rules! log_registers {
    ( $( $name:expr, $value:expr ),+ $(,)? ) => {
        let registers = [$(($name, $value),)+];
        for chunk in registers.chunks(4) {
            match chunk {
                [c1, c2, c3, c4] => {
                    log::error!(
                        "{:>4}:  {:#018X}   {:>4}:  {:#018X}   {:>4}:  {:#018X}   {:>4}:  {:#018X}",
                        c1.0, c1.1, c2.0, c2.1, c3.0, c3.1, c4.0, c4.1
                    );
                },
                [c1, c2, c3] => {
                    log::error!(
                        "{:>4}:  {:#018X}   {:>4}:  {:#018X}   {:>4}:  {:#018X}",
                        c1.0, c1.1, c2.0, c2.1, c3.0, c3.1
                    );
                },
                [c1, c2] => {
                    log::error!(
                        "{:>4}:  {:#018X}   {:>4}:  {:#018X}",
                        c1.0, c1.1, c2.0, c2.1,
                    );
                },
                [c1] => {
                    log::error!(
                        "{:>4}:  {:#018X}",
                        c1.0, c1.1
                    );
                },
                _ => {
                    log::error!("");
                }
            }
        }
    };
}

/// Trait for converting the architecture specific context structures into the
/// UEFI System Context structure.
pub(crate) trait EfiSystemContextFactory {
    /// Creates a `EfiSystemContext` wrapper pointing to the architecture specific context.
    fn create_efi_system_context(&mut self) -> EfiSystemContext;
}

impl EfiSystemContextFactory for ExceptionContextRiscV64 {
    fn create_efi_system_context(&mut self) -> EfiSystemContext {
        EfiSystemContext { system_context_riscv64: core::ptr::from_mut(&mut self.system_context) }
    }
}

/// Trait for dumping stack trace for architecture specific context.
pub(crate) trait EfiExceptionInfoDump {
    /// Dump the stack trace for architecture specific context.
    fn dump_stack_trace(&self);

    /// Dump system context registers for architecture specific context.
    fn dump_system_context_registers(&self);
}

/// Trait for structs that implement and manage interrupts.
///
/// Generic trait that can be used to abstract the architecture and platform
/// specifics for handling interrupts and exceptions. The interrupt manage will
/// configure the hardware to take interrupts, manage the entry point for interrupts,
/// and provide a callback mechanism for callers to handle exceptions.
///
pub trait InterruptManager {
    /// Registers a callback for the given exception type.
    ///
    /// The RV64 default returns [`Unsupported`](EfiError::Unsupported) without accessing the handler table.
    /// RV64 implementations must provide an explicit, owner-validated registration path.
    fn register_exception_handler(&self, exception_type: ExceptionType, handler: HandlerType) -> Result<(), EfiError> {
        #[cfg(target_arch = "riscv64")]
        {
            // An arbitrary implementer does not own the retained installation or its registered handlers.
            let _ = (exception_type, handler);
            Err(EfiError::Unsupported)
        }
        #[cfg(not(target_arch = "riscv64"))]
        exception_handling::register_exception_handler(exception_type, handler)
    }

    /// Removes the registered exception handlers for the given exception type.
    ///
    /// The RV64 default returns [`Unsupported`](EfiError::Unsupported) without accessing the handler table.
    /// RV64 implementations must validate both the installation and their ownership of the handler.
    fn unregister_exception_handler(&self, exception_type: ExceptionType) -> Result<(), EfiError> {
        #[cfg(target_arch = "riscv64")]
        {
            let _ = exception_type;
            Err(EfiError::Unsupported)
        }
        #[cfg(not(target_arch = "riscv64"))]
        exception_handling::unregister_exception_handler(exception_type)
    }
}

/// Type for storing the handler for a given exception.
pub enum HandlerType {
    /// No handler is registered.
    None,
    /// Handler is a UEFI compliant routine.
    UefiRoutine(patina::pi::protocol::cpu_arch::InterruptHandler),
    /// Handler is a implementation of the interrupt handler trait.
    Handler(&'static dyn InterruptHandler),
}

impl HandlerType {
    /// Returns true if the handler is None.
    fn is_none(&self) -> bool {
        matches!(self, HandlerType::None)
    }
}

/// Trait for structs to handle interrupts.
///
/// Interrupt handlers are expected to be static and are called from the exception
/// handler. Because exceptions can be reentrant, any mutable state within the
/// handler is expected to leverage internal locking.
///
pub trait InterruptHandler<T = ExceptionContextArch>: Sync {
    /// Invoked when the registered interrupt is triggered.
    ///
    /// Upon return, the processor will be resumed from the exception with any
    /// changes made to the provided exception context. If it is not safe to resume,
    /// then the handler should panic or otherwise halt the system.
    ///
    fn handle_interrupt(&'static self, exception_type: ExceptionType, context: &mut ExceptionContext<T>);
}

#[cfg_attr(coverage, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use core::{mem, ptr};
    use patina::standard::efi::protocols::debug_support::SystemContextRiscV64;

    fn riscv64_context() -> ExceptionContextRiscV64 {
        // SAFETY: The r-efi context contains only u64 GPRs and u128 FPRs; the Patina extension contains only u64s.
        // Zero is a valid value for every field. This is test data, not a captured or resumable CPU state.
        unsafe { mem::zeroed() }
    }

    #[test]
    fn test_riscv64_efi_context_layout() {
        // UEFI 2.11 section 18.2.4 specifies 32 UINT64 GPRs followed by 32 UINT128 FPRs.
        assert_eq!(mem::size_of::<SystemContextRiscV64>(), 768);
        assert_eq!(mem::align_of::<SystemContextRiscV64>(), 16);

        macro_rules! check_offsets {
            ($base:expr, $width:expr; $($field:ident),+ $(,)?) => {
                for (index, offset) in [$(mem::offset_of!(SystemContextRiscV64, $field)),+].into_iter().enumerate() {
                    assert_eq!(offset, $base + index * $width);
                }
            };
        }

        check_offsets!(0, 8;
            zero, ra, sp, gp, tp, t0, t1, t2, s0fp, s1, a0, a1, a2, a3, a4, a5, a6, a7,
            s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, t3, t4, t5, t6,
        );
        check_offsets!(256, 16;
            ft0, ft1, ft2, ft3, ft4, ft5, ft6, ft7, fs0, fs1, fa0, fa1, fa2, fa3, fa4, fa5, fa6, fa7,
            fs2, fs3, fs4, fs5, fs6, fs7, fs8, fs9, fs10, fs11, ft8, ft9, ft10, ft11,
        );
    }

    #[test]
    fn test_riscv64_native_context_layout() {
        assert_eq!(mem::size_of::<ExceptionContextRiscV64>(), 800);
        assert_eq!(mem::align_of::<ExceptionContextRiscV64>(), 16);
        assert_eq!(mem::offset_of!(ExceptionContextRiscV64, system_context), 0);
        assert_eq!(mem::offset_of!(ExceptionContextRiscV64, sepc), 768);
        assert_eq!(mem::offset_of!(ExceptionContextRiscV64, sstatus), 776);
        assert_eq!(mem::offset_of!(ExceptionContextRiscV64, scause), 784);
        assert_eq!(mem::offset_of!(ExceptionContextRiscV64, stval), 792);

        let context = ExceptionContext(riscv64_context());
        assert_eq!(ptr::from_ref(&context).cast::<()>(), ptr::from_ref(&context.system_context).cast::<()>());
        assert_exception_context_layout(context.0);
    }

    #[test]
    fn test_riscv64_efi_context_borrows_standard_fields() {
        let mut context = riscv64_context();
        context.system_context.sp = u64::MAX;
        context.system_context.ft0 = u128::MAX;
        context.sepc = u64::MAX;
        context.sstatus = u64::MAX;
        context.scause = u64::MAX;
        context.stval = u64::MAX;

        let expected = ptr::from_mut(&mut context.system_context);
        let efi_context = context.create_efi_system_context();
        // SAFETY: create_efi_system_context initialized this exact union member from context.system_context.
        let standard = unsafe { efi_context.system_context_riscv64 };
        assert_eq!(standard, expected);

        // Model an EFI callback's edits through a safe borrow of the same standard subobject.
        let standard = &mut context.system_context;
        let _: &mut u64 = &mut standard.sp;
        let _: &mut u128 = &mut standard.ft0;
        standard.sp = 42;
        assert_eq!(context.system_context.sp, 42);
        assert_eq!(context.system_context.ft0, u128::MAX);
        for csr in [context.sepc, context.sstatus, context.scause, context.stval] {
            assert_eq!(mem::size_of_val(&csr), 8);
            assert_eq!(csr, u64::MAX);
        }
    }

    fn assert_exception_context_layout<T>(value: T) {
        assert_eq!(mem::size_of::<ExceptionContext<T>>(), mem::size_of::<T>());
        assert_eq!(mem::align_of::<ExceptionContext<T>>(), mem::align_of::<T>());

        let exception_context = ExceptionContext(value);
        assert_eq!(ptr::from_ref(&exception_context).cast::<()>(), ptr::from_ref(&exception_context.0).cast::<()>());
    }

    #[test]
    fn test_exception_context_layout() {
        assert_exception_context_layout(42u64);
    }

    #[test]
    fn test_exception_context_aligned_layout() {
        #[repr(align(16))]
        struct Aligned {
            _value: u64,
        }

        assert_exception_context_layout(Aligned { _value: 42 });
    }

    #[test]
    fn test_exception_context_zero_sized_layout() {
        assert_exception_context_layout(());
    }

    #[test]
    fn test_exception_context_deref() {
        let mut exception_context = ExceptionContext(0u64);
        *exception_context = 42;
        let exception_context = exception_context;
        assert_eq!(*exception_context, 42u64);
    }
}

/// Permanent RV64 platform resource provision and architecture initialization.
#[cfg(target_arch = "riscv64")]
pub use riscv64::platform as rv64_platform;
