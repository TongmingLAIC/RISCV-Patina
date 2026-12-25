//! Module for architecture agnostic handling of exceptions. These have to be
//! statically defined
//!
//! ## License
//!
//! Copyright (C) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!

use patina::error::EfiError;
use spin::rwlock::RwLock;

use crate::interrupts::EfiExceptionInfoDump;

use super::{EfiSystemContextFactory, ExceptionContext, ExceptionType, HandlerType};

// Architecture-specific exception type counts.
// x86_64: 256 IDT entries
// AArch64: 4 types (Synchronous, IRQ, FIQ, SError)
#[cfg(any(test, target_arch = "x86_64"))]
const NUM_EXCEPTION_TYPES_X86_64: usize = 256;
#[cfg(any(test, target_arch = "aarch64"))]
const NUM_EXCEPTION_TYPES_AARCH64: usize = 4;
#[cfg(any(test, target_arch = "riscv64"))]
const NUM_EXCEPTION_TYPES_RISCV64: usize = super::riscv64::cause::SUPPORTED_TRAPS.len();

// Different architecture have a different number of exception types.
#[cfg(any(test, target_arch = "x86_64"))]
const NUM_EXCEPTION_TYPES: ExceptionType = NUM_EXCEPTION_TYPES_X86_64;
#[cfg(all(not(test), target_arch = "aarch64"))]
const NUM_EXCEPTION_TYPES: ExceptionType = NUM_EXCEPTION_TYPES_AARCH64;
#[cfg(all(not(test), target_arch = "riscv64"))]
const NUM_EXCEPTION_TYPES: ExceptionType = NUM_EXCEPTION_TYPES_RISCV64;

#[cfg(any(test, target_arch = "x86_64", target_arch = "aarch64"))]
fn exception_slot(exception_type: ExceptionType) -> Result<usize, EfiError> {
    Ok(exception_type)
}

#[cfg(all(not(test), target_arch = "riscv64"))]
use super::riscv64::cause::exception_slot;

// Bind storage and ID mapping once, so register, unregister and dispatch cannot use different mappings.
// RwLock retains the existing nested-exception and callback lifetime behavior.
struct ExceptionHandlers<const N: usize> {
    handlers: [RwLock<HandlerType>; N],
    exception_slot: fn(ExceptionType) -> Result<usize, EfiError>,
}

impl<const N: usize> ExceptionHandlers<N> {
    const fn new(exception_slot: fn(ExceptionType) -> Result<usize, EfiError>) -> Self {
        // This clippy warning can be ignored. Each array element must have a distinct lock.
        #[allow(clippy::declare_interior_mutable_const)]
        const INIT: RwLock<HandlerType> = RwLock::new(HandlerType::None);
        Self { handlers: [INIT; N], exception_slot }
    }

    fn entry(&self, exception_type: ExceptionType) -> Result<&RwLock<HandlerType>, EfiError> {
        let slot = (self.exception_slot)(exception_type)?;
        self.handlers.get(slot).ok_or(EfiError::InvalidParameter)
    }

    fn register(&self, exception_type: ExceptionType, handler: HandlerType) -> Result<(), EfiError> {
        if handler.is_none() {
            return Err(EfiError::InvalidParameter);
        }

        let mut entry = self.entry(exception_type)?.write();
        if !(*entry).is_none() {
            return Err(EfiError::AlreadyStarted);
        }

        *entry = handler;
        Ok(())
    }

    fn unregister(&self, exception_type: ExceptionType) -> Result<(), EfiError> {
        let mut entry = self.entry(exception_type)?.write();
        if (*entry).is_none() {
            return Err(EfiError::InvalidParameter);
        }

        *entry = HandlerType::None;
        Ok(())
    }

    fn dispatch(&self, exception_type: ExceptionType, context: &mut ExceptionContext) {
        let handler_lock = self
            .entry(exception_type)
            .unwrap_or_else(|_| panic!("Invalid exception type: {exception_type}"))
            .try_read()
            .expect("Failed to read lock in exception handler!");

        match *handler_lock {
            HandlerType::UefiRoutine(handler) => {
                let efi_system_context = context.create_efi_system_context();
                handler(exception_type.cast_signed(), efi_system_context);
            }
            HandlerType::Handler(handler) => {
                handler.handle_interrupt(exception_type, context);
            }
            HandlerType::None => {
                log::error!("Unhandled Exception! {exception_type:#X}");
                log::error!("");
                context.dump_system_context_registers();
                log::error!("");
                context.dump_stack_trace();
                panic!("Unhandled Exception! {exception_type:#X}");
            }
        }
    }
}

static EXCEPTION_HANDLERS: ExceptionHandlers<NUM_EXCEPTION_TYPES> = ExceptionHandlers::new(exception_slot);

/// Registers a handler callback for the provided exception type.
///
/// # Errors
///
/// Returns [`InvalidParameter`](EfiError::InvalidParameter) if the exception type is above the expected range.
/// Returns [`Unsupported`](EfiError::Unsupported) for an RV64 cause outside the supported trap set.
/// Returns [`AlreadyStarted`](EfiError::AlreadyStarted) if a callback has already been registered.
///
pub(crate) fn register_exception_handler(exception_type: ExceptionType, handler: HandlerType) -> Result<(), EfiError> {
    EXCEPTION_HANDLERS.register(exception_type, handler)
}

/// Removes a handler callback for the provided exception type.
///
/// # Errors
///
/// Returns [`InvalidParameter`](EfiError::InvalidParameter) if the exception type is above the expected range.
/// Returns [`Unsupported`](EfiError::Unsupported) for an RV64 cause outside the supported trap set.
/// Returns [`InvalidParameter`](EfiError::InvalidParameter) if no callback currently exists.
///
pub(crate) fn unregister_exception_handler(exception_type: ExceptionType) -> Result<(), EfiError> {
    EXCEPTION_HANDLERS.unregister(exception_type)
}

// This function does actually have coverage but no_mangle functions confuse the coverage tool.
#[cfg_attr(coverage, coverage(off))]
/// The architecture agnostic entry of the exception handler stack.
///
/// This will be invoked by the architectures assembly entry and so requires
/// EFIAPI for a consistent calling convention.
///
/// # Panics
///
/// Panics if no callback has been registered for a given exception or the handler
/// read lock cannot be acquired.
///
#[unsafe(no_mangle)]
pub(super) extern "efiapi" fn exception_handler(exception_type: usize, context: &mut ExceptionContext) {
    EXCEPTION_HANDLERS.dispatch(exception_type, context);
}

#[cfg(test)]
#[cfg_attr(coverage, coverage(off))]
mod tests {
    extern crate std;

    use patina::pi::protocol::cpu_arch::{EfiExceptionType, EfiSystemContext};

    use super::*;
    use crate::interrupts::InterruptManager;
    use core::sync::atomic::AtomicBool;
    use serial_test::serial;

    const CALLBACK_EXCEPTION: usize = 0;
    const HANDLER_EXCEPTION: usize = 1;
    static mut CALLBACK_INVOKED: bool = false;

    struct TestHandler {
        pub invoked: AtomicBool,
    }

    impl crate::interrupts::InterruptHandler for TestHandler {
        fn handle_interrupt(&'static self, exception_type: usize, _context: &mut ExceptionContext) {
            assert_eq!(exception_type, HANDLER_EXCEPTION);
            self.invoked.store(true, core::sync::atomic::Ordering::SeqCst);
        }
    }

    extern "efiapi" fn test_callback(exception_type: EfiExceptionType, _context: EfiSystemContext) {
        assert_eq!(exception_type, CALLBACK_EXCEPTION.cast_signed());
        // SAFETY: This is a test only static mutable variable.
        unsafe { CALLBACK_INVOKED = true };
    }

    // These tests exercise the RV64 trait defaults, not the host/stub defaults.
    #[cfg(target_arch = "riscv64")]
    mod rv64_defaults {
        use super::*;
        use crate::interrupts::InterruptHandler;

        struct DefaultManager;
        impl InterruptManager for DefaultManager {}

        static HANDLER: TestHandler = TestHandler { invoked: AtomicBool::new(false) };

        #[test]
        #[serial(exception_handlers)]
        fn default_methods_reject_without_locking_or_changing_any_handler() {
            // Model a handler owned by bootstrap or another manager. Only this private fixture may install it.
            register_exception_handler(HANDLER_EXCEPTION, HandlerType::Handler(&HANDLER)).unwrap();
            let manager = DefaultManager;
            // Holding every read lock makes any accidental write observable as a bounded-test timeout.
            // No installed owner or trap/CSR access is needed: defaults have no authority in any context.
            let guards: Vec<_> = EXCEPTION_HANDLERS.handlers.iter().map(RwLock::read).collect();
            for raw in
                [0, HANDLER_EXCEPTION, 2, 10, 11, 14, 16, (1 << 63) | 1, (1 << 63) | 5, (1 << 63) | 9, usize::MAX]
            {
                for handler in
                    [HandlerType::None, HandlerType::Handler(&HANDLER), HandlerType::UefiRoutine(test_callback)]
                {
                    assert_eq!(manager.register_exception_handler(raw, handler), Err(EfiError::Unsupported));
                }
                assert_eq!(manager.unregister_exception_handler(raw), Err(EfiError::Unsupported));
                for (slot, entry) in guards.iter().enumerate() {
                    if slot == HANDLER_EXCEPTION {
                        let HandlerType::Handler(handler) = &**entry else { panic!("owner handler changed") };
                        assert!(core::ptr::addr_eq(*handler, &HANDLER as &dyn InterruptHandler));
                    } else {
                        assert!(entry.is_none());
                    }
                }
            }
            drop(guards);
            unregister_exception_handler(HANDLER_EXCEPTION).unwrap();
        }

        struct ReentrantHandler(AtomicBool);
        impl InterruptHandler for ReentrantHandler {
            fn handle_interrupt(&'static self, raw: usize, _: &mut ExceptionContext) {
                assert_eq!(DefaultManager.unregister_exception_handler(raw), Err(EfiError::Unsupported));
                assert_eq!(
                    DefaultManager.register_exception_handler(raw, HandlerType::Handler(self)),
                    Err(EfiError::Unsupported)
                );
                self.0.store(true, core::sync::atomic::Ordering::Relaxed);
            }
        }

        #[test]
        #[serial(exception_handlers)]
        fn default_methods_reject_during_dispatch() {
            static REENTRANT: ReentrantHandler = ReentrantHandler(AtomicBool::new(false));
            REENTRANT.0.store(false, core::sync::atomic::Ordering::Relaxed);
            register_exception_handler(2, HandlerType::Handler(&REENTRANT)).unwrap();
            let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
            // Dispatch holds the current handler's read lock across the callback.
            exception_handler(2, &mut context);
            assert!(REENTRANT.0.load(core::sync::atomic::Ordering::Relaxed));
            let entry = EXCEPTION_HANDLERS.entry(2).unwrap().read();
            let HandlerType::Handler(handler) = &*entry else { panic!("dispatched handler changed") };
            assert!(core::ptr::addr_eq(*handler, &REENTRANT as &dyn InterruptHandler));
            drop(entry);
            unregister_exception_handler(2).unwrap();
        }
    }

    #[test]
    #[serial(exception_handlers)]
    fn test_uefi_routine() {
        // SAFETY: Reset before exercising the callback so that the post-invocation
        // assertion proves the callback actually fired in this test.
        unsafe { CALLBACK_INVOKED = false };

        let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
        register_exception_handler(NUM_EXCEPTION_TYPES, HandlerType::UefiRoutine(test_callback))
            .expect_err("Allowed invalid exception number!");

        register_exception_handler(CALLBACK_EXCEPTION, HandlerType::UefiRoutine(test_callback))
            .expect("Failed to register exception handler!");
        register_exception_handler(CALLBACK_EXCEPTION, HandlerType::UefiRoutine(test_callback))
            .expect_err("Allowed double register!");
        exception_handler(CALLBACK_EXCEPTION, &mut context);
        // SAFETY: This is a test only static mutable variable.
        unsafe {
            assert!(CALLBACK_INVOKED);
            CALLBACK_INVOKED = false;
        }
        unregister_exception_handler(CALLBACK_EXCEPTION).expect("Failed to unregister handler!");
        unregister_exception_handler(CALLBACK_EXCEPTION).expect_err("Allowed double unregister!");
    }

    #[test]
    #[serial(exception_handlers)]
    fn test_handler() {
        let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
        let handler = Box::leak(Box::new(TestHandler { invoked: AtomicBool::new(false) }));

        register_exception_handler(NUM_EXCEPTION_TYPES, HandlerType::Handler(handler))
            .expect_err("Allowed invalid exception number!");

        register_exception_handler(HANDLER_EXCEPTION, HandlerType::Handler(handler))
            .expect("Failed to register exception handler!");
        register_exception_handler(HANDLER_EXCEPTION, HandlerType::Handler(handler))
            .expect_err("Allowed double register!");

        exception_handler(HANDLER_EXCEPTION, &mut context);
        assert!(handler.invoked.load(core::sync::atomic::Ordering::SeqCst));

        unregister_exception_handler(HANDLER_EXCEPTION).expect("Failed to unregister handler!");
        unregister_exception_handler(HANDLER_EXCEPTION).expect_err("Allowed double unregister!");
    }

    #[test]
    #[serial(exception_handlers)]
    fn test_with_interrupt_manager() {
        let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
        let handler = Box::leak(Box::new(TestHandler { invoked: AtomicBool::new(false) }));
        let interrupt_manager = crate::interrupts::stub::InterruptsStub::new();

        interrupt_manager
            .register_exception_handler(HANDLER_EXCEPTION, HandlerType::Handler(handler))
            .expect("Failed to register exception handler!");

        exception_handler(HANDLER_EXCEPTION, &mut context);
        assert!(handler.invoked.load(core::sync::atomic::Ordering::SeqCst));

        interrupt_manager.unregister_exception_handler(HANDLER_EXCEPTION).expect("Failed to unregister handler!");
    }

    #[test]
    fn test_invalid_input() {
        register_exception_handler(NUM_EXCEPTION_TYPES, HandlerType::UefiRoutine(test_callback))
            .expect_err("Allowed N+1 exception type registration!");

        unregister_exception_handler(NUM_EXCEPTION_TYPES).expect_err("Allowed N+1 exception type un-registration!");

        register_exception_handler(0, HandlerType::None).expect_err("Allowed none exception handler registration!");
    }

    #[cfg(target_pointer_width = "64")]
    fn riscv64_ids() -> [usize; NUM_EXCEPTION_TYPES_RISCV64] {
        let interrupt = usize::try_from(super::super::riscv64::cause::INTERRUPT_BIT).unwrap();
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 15, interrupt | 1, interrupt | 5, interrupt | 9]
    }

    struct RawIdHandler {
        observed: core::sync::atomic::AtomicUsize,
    }

    impl crate::interrupts::InterruptHandler for RawIdHandler {
        fn handle_interrupt(&'static self, exception_type: usize, _context: &mut ExceptionContext) {
            self.observed.store(exception_type, core::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_riscv64_registration_and_dispatch_preserve_raw_ids() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::panic::{AssertUnwindSafe, catch_unwind};

        static EFI_OBSERVED: AtomicUsize = AtomicUsize::new(usize::MAX);
        extern "efiapi" fn callback(exception_type: EfiExceptionType, _context: EfiSystemContext) {
            EFI_OBSERVED.store(exception_type.cast_unsigned(), Ordering::SeqCst);
        }

        let handler = Box::leak(Box::new(RawIdHandler { observed: AtomicUsize::new(usize::MAX) }));
        let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
        for use_efi in [false, true] {
            let table =
                ExceptionHandlers::<NUM_EXCEPTION_TYPES_RISCV64>::new(super::super::riscv64::cause::exception_slot);
            for raw in riscv64_ids() {
                let callback =
                    || if use_efi { HandlerType::UefiRoutine(callback) } else { HandlerType::Handler(handler) };
                assert_eq!(table.unregister(raw), Err(EfiError::InvalidParameter));
                assert_eq!(table.register(raw, callback()), Ok(()));
                assert_eq!(table.register(raw, callback()), Err(EfiError::AlreadyStarted));
            }

            for raw in riscv64_ids() {
                handler.observed.store(usize::MAX, Ordering::SeqCst);
                EFI_OBSERVED.store(usize::MAX, Ordering::SeqCst);
                table.dispatch(raw, &mut context);
                assert_eq!(handler.observed.load(Ordering::SeqCst), if use_efi { usize::MAX } else { raw });
                assert_eq!(EFI_OBSERVED.load(Ordering::SeqCst), if use_efi { raw } else { usize::MAX });
            }

            for raw in riscv64_ids().into_iter().rev() {
                assert_eq!(table.unregister(raw), Ok(()));
                assert_eq!(table.unregister(raw), Err(EfiError::InvalidParameter));
                let result = catch_unwind(AssertUnwindSafe(|| table.dispatch(raw, &mut context)));
                assert!(result.unwrap_err().downcast_ref::<String>().unwrap().starts_with("Unhandled Exception!"));
                assert_eq!(table.register(raw, HandlerType::Handler(handler)), Ok(()));
                assert_eq!(table.unregister(raw), Ok(()));
            }
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_riscv64_load_fault_and_timer_irq_are_independent() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        static IRQ_OBSERVED: AtomicUsize = AtomicUsize::new(usize::MAX);
        extern "efiapi" fn timer_callback(exception_type: EfiExceptionType, _context: EfiSystemContext) {
            IRQ_OBSERVED.store(exception_type.cast_unsigned(), Ordering::SeqCst);
        }

        let load_fault = 5;
        let timer_irq = usize::try_from(super::super::riscv64::cause::INTERRUPT_BIT).unwrap() | 5;
        let table = ExceptionHandlers::<NUM_EXCEPTION_TYPES_RISCV64>::new(super::super::riscv64::cause::exception_slot);
        let handler = Box::leak(Box::new(RawIdHandler { observed: AtomicUsize::new(usize::MAX) }));
        let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
        IRQ_OBSERVED.store(usize::MAX, Ordering::SeqCst);
        assert_eq!(table.register(load_fault, HandlerType::Handler(handler)), Ok(()));
        assert_eq!(table.register(timer_irq, HandlerType::UefiRoutine(timer_callback)), Ok(()));
        table.dispatch(load_fault, &mut context);
        assert_eq!(handler.observed.load(Ordering::SeqCst), load_fault);
        assert_eq!(IRQ_OBSERVED.load(Ordering::SeqCst), usize::MAX);

        assert_eq!(table.unregister(load_fault), Ok(()));
        table.dispatch(timer_irq, &mut context);
        assert_eq!(IRQ_OBSERVED.load(Ordering::SeqCst), timer_irq);
        assert_eq!(table.register(timer_irq, HandlerType::UefiRoutine(timer_callback)), Err(EfiError::AlreadyStarted));
        assert_eq!(table.register(load_fault, HandlerType::Handler(handler)), Ok(()));
        assert_eq!(table.unregister(timer_irq), Ok(()));
        handler.observed.store(usize::MAX, Ordering::SeqCst);
        table.dispatch(load_fault, &mut context);
        assert_eq!(handler.observed.load(Ordering::SeqCst), load_fault);
        assert_eq!(table.unregister(load_fault), Ok(()));
        assert_eq!(table.unregister(timer_irq), Err(EfiError::InvalidParameter));
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_riscv64_invalid_ids_do_not_change_supported_handlers() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let table = ExceptionHandlers::<NUM_EXCEPTION_TYPES_RISCV64>::new(super::super::riscv64::cause::exception_slot);
        let handler = Box::leak(Box::new(RawIdHandler { observed: AtomicUsize::new(usize::MAX) }));
        let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
        for raw in riscv64_ids() {
            assert_eq!(table.register(raw, HandlerType::Handler(handler)), Ok(()));
        }

        let interrupt = usize::try_from(super::super::riscv64::cause::INTERRUPT_BIT).unwrap();
        for raw in [
            10,
            11,
            14,
            33,
            (1 << 62) | 1,
            interrupt,
            interrupt | 3,
            interrupt | 7,
            interrupt | 0x0d,
            interrupt | 0x21,
            usize::MAX,
        ] {
            handler.observed.store(usize::MAX, Ordering::SeqCst);
            assert_eq!(table.register(raw, HandlerType::None), Err(EfiError::InvalidParameter));
            assert_eq!(table.register(raw, HandlerType::Handler(handler)), Err(EfiError::Unsupported));
            assert_eq!(table.unregister(raw), Err(EfiError::Unsupported));
            let result = catch_unwind(AssertUnwindSafe(|| table.dispatch(raw, &mut context)));
            assert!(result.unwrap_err().downcast_ref::<String>().unwrap().starts_with("Invalid exception type:"));
            assert_eq!(handler.observed.load(Ordering::SeqCst), usize::MAX);
            for supported in riscv64_ids() {
                table.dispatch(supported, &mut context);
                assert_eq!(handler.observed.load(Ordering::SeqCst), supported);
            }
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn test_riscv64_dispatch_busy_slot_and_storage_bounds() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let table = ExceptionHandlers::<NUM_EXCEPTION_TYPES_RISCV64>::new(super::super::riscv64::cause::exception_slot);
        let handler = Box::leak(Box::new(RawIdHandler { observed: AtomicUsize::new(usize::MAX) }));
        let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
        assert_eq!(table.register(1, HandlerType::Handler(handler)), Ok(()));
        {
            let _busy = table.entry(1).unwrap().write();
            let result = catch_unwind(AssertUnwindSafe(|| table.dispatch(1, &mut context)));
            assert!(result.unwrap_err().downcast_ref::<String>().unwrap().starts_with("Failed to read lock"));
        }
        table.dispatch(1, &mut context);
        assert_eq!(handler.observed.load(Ordering::SeqCst), 1);

        let empty = ExceptionHandlers::<0>::new(super::super::riscv64::cause::exception_slot);
        assert_eq!(empty.register(1, HandlerType::Handler(handler)), Err(EfiError::InvalidParameter));
        assert_eq!(empty.unregister(1), Err(EfiError::InvalidParameter));
        assert!(catch_unwind(AssertUnwindSafe(|| empty.dispatch(1, &mut context))).is_err());
    }

    #[test]
    fn test_legacy_handler_table_identity_mapping() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        fn check_table<const N: usize>() {
            let table = ExceptionHandlers::<N>::new(exception_slot);
            let handler = Box::leak(Box::new(RawIdHandler { observed: AtomicUsize::new(usize::MAX) }));
            let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
            for raw in 0..N {
                assert_eq!(table.register(raw, HandlerType::Handler(handler)), Ok(()));
                table.dispatch(raw, &mut context);
                assert_eq!(handler.observed.load(Ordering::SeqCst), raw);
                assert_eq!(table.unregister(raw), Ok(()));
            }
            for raw in [N, usize::MAX] {
                assert_eq!(table.register(raw, HandlerType::Handler(handler)), Err(EfiError::InvalidParameter));
                assert_eq!(table.unregister(raw), Err(EfiError::InvalidParameter));
            }
        }

        check_table::<NUM_EXCEPTION_TYPES_X86_64>();
        check_table::<NUM_EXCEPTION_TYPES_AARCH64>();
    }

    #[test]
    #[serial(exception_handlers)]
    fn test_global_handler_table_last_slot() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        let last = NUM_EXCEPTION_TYPES - 1;
        let handler = Box::leak(Box::new(RawIdHandler { observed: AtomicUsize::new(usize::MAX) }));
        let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
        assert_eq!(register_exception_handler(last, HandlerType::Handler(handler)), Ok(()));
        exception_handler(last, &mut context);
        assert_eq!(handler.observed.load(Ordering::SeqCst), last);
        assert_eq!(unregister_exception_handler(last), Ok(()));
    }

    #[test]
    fn test_dispatch_holds_read_lock_during_callback() {
        use core::sync::atomic::Ordering;

        struct LockCheckingHandler {
            table: &'static ExceptionHandlers<NUM_EXCEPTION_TYPES_AARCH64>,
            invoked: AtomicBool,
        }

        impl crate::interrupts::InterruptHandler for LockCheckingHandler {
            fn handle_interrupt(&'static self, exception_type: usize, _context: &mut ExceptionContext) {
                assert!(self.table.entry(exception_type).unwrap().try_write().is_none());
                self.invoked.store(true, Ordering::SeqCst);
            }
        }

        let table = Box::leak(Box::new(ExceptionHandlers::new(exception_slot)));
        let handler = Box::leak(Box::new(LockCheckingHandler { table, invoked: AtomicBool::new(false) }));
        let mut context = ExceptionContext(crate::interrupts::stub::ExceptionContextStub {});
        assert_eq!(table.register(0, HandlerType::Handler(handler)), Ok(()));
        table.dispatch(0, &mut context);
        assert!(handler.invoked.load(Ordering::SeqCst));
        assert!(table.entry(0).unwrap().try_write().is_some());
        assert_eq!(table.unregister(0), Ok(()));
    }

    #[test]
    fn test_num_exception_types() {
        // Verify expected exception type counts per architecture.
        // If changing these values, verify they match the assembly definitions.
        assert_eq!(NUM_EXCEPTION_TYPES, 256);
        assert_eq!(NUM_EXCEPTION_TYPES_AARCH64, 4);
    }
}
