//! Hart-local CPU consumers of the permanently retained Runtime installation.
//!
//! Constructors do not install hardware. CPU initialization activates platform-provided permanent
//! resources before the InterruptManager borrows the real Runtime. No uninstall or token escapes.
//! A single initialized manager owns only the synchronous handlers it successfully registered.
//!
//! SPDX-License-Identifier: Apache-2.0

use super::cause::synchronous_exception_slot;
use crate::interrupts::{ExceptionType, HandlerType, InterruptManager, exception_handling};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use patina::error::EfiError;

#[cfg(target_arch = "riscv64")]
fn validate_owner() -> Result<(), EfiError> {
    super::trap::installation::runtime::validate_retained()
}

// Host fixtures exercise the same policy without issuing hardware authority.
#[cfg(not(target_arch = "riscv64"))]
fn validate_owner() -> Result<(), EfiError> {
    Err(EfiError::NotReady)
}

fn with_owner<T>(operation: impl FnOnce() -> Result<T, EfiError>) -> Result<T, EfiError> {
    #[cfg(target_arch = "riscv64")]
    let _boot = super::trap::installation::runtime::retained_for_paging()?;
    #[cfg(not(target_arch = "riscv64"))]
    validate_owner()?;
    operation()
}

static MANAGER_CLAIMED: AtomicBool = AtomicBool::new(false);

/// Boot-time activation of the platform-provided permanent RV64 resources.
#[derive(Default)]
pub struct EfiCpuRiscV64;

impl EfiCpuRiscV64 {
    /// Installs the provided Runtime once, then checks the actual token, hart and CSR/resource pairing.
    /// S-mode/V=0 CSR access is attested by the platform issuer, not inferred by probing privilege.
    pub fn initialize(&mut self) -> Result<(), EfiError> {
        #[cfg(target_arch = "riscv64")]
        super::platform::initialize_cpu()?;
        with_owner(validate_owner)
    }
}

/// Software handler ownership borrowing the existing, permanently retained hardware owner.
///
/// Initialization is exclusive and irreversible for this firmware lifetime. Dropping a manager
/// neither removes static callbacks nor relinquishes its claim. Every operation revalidates the
/// real owner, and trap-context calls are rejected by its sscratch/stack validation before locking.
#[derive(Default)]
pub struct InterruptsRiscV64 {
    initialized: bool,
    registered: AtomicUsize,
}

impl InterruptsRiscV64 {
    /// Creates an uninitialized consumer without CSR writes, a token, or a trap stack.
    pub const fn new() -> Self {
        Self { initialized: false, registered: AtomicUsize::new(0) }
    }

    /// Admits the sole manager only after a valid permanent installation has been published.
    pub fn initialize(&mut self) -> Result<(), EfiError> {
        with_owner(|| self.initialize_with(validate_owner, &MANAGER_CLAIMED))
    }

    fn initialize_with(
        &mut self,
        validate: impl FnOnce() -> Result<(), EfiError>,
        claim: &AtomicBool,
    ) -> Result<(), EfiError> {
        if self.initialized {
            return Err(EfiError::AlreadyStarted);
        }
        validate()?;
        claim
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| EfiError::AlreadyStarted)?;
        // No fallible work or hardware changes follow the claim. An interrupted claimant cannot be
        // replaced by another manager: permanent fail-closed ownership is intentional.
        self.initialized = true;
        Ok(())
    }

    fn admit(&self, validate: impl FnOnce() -> Result<(), EfiError>) -> Result<(), EfiError> {
        if !self.initialized {
            return Err(EfiError::NotReady);
        }
        validate()
    }

    fn register_with(
        &self,
        exception_type: ExceptionType,
        handler: HandlerType,
        validate: impl FnOnce() -> Result<(), EfiError>,
    ) -> Result<(), EfiError> {
        self.admit(validate)?;
        let slot = synchronous_exception_slot(exception_type)?;
        match handler {
            HandlerType::None => return Err(EfiError::InvalidParameter),
            // EFI_SYSTEM_CONTEXT_RISCV64 has no PC. Do not extend its ABI or imply resumable EFI
            // callbacks before an independent return policy exists. Native callbacks use the real
            // extended context and remain subject to the existing TrapFrame return validator.
            HandlerType::UefiRoutine(_) => return Err(EfiError::Unsupported),
            HandlerType::Handler(_) => (),
        }
        exception_handling::register_exception_handler(exception_type, handler)?;
        self.registered.fetch_or(1 << slot, Ordering::Relaxed);
        Ok(())
    }

    fn unregister_with(
        &self,
        exception_type: ExceptionType,
        validate: impl FnOnce() -> Result<(), EfiError>,
    ) -> Result<(), EfiError> {
        self.admit(validate)?;
        let slot = synchronous_exception_slot(exception_type)?;
        let bit = 1 << slot;
        if self.registered.load(Ordering::Relaxed) & bit == 0 {
            // In particular, never unregister the platform's preinstalled critical handlers.
            return Err(EfiError::InvalidParameter);
        }
        exception_handling::unregister_exception_handler(exception_type)?;
        self.registered.fetch_and(!bit, Ordering::Relaxed);
        Ok(())
    }
}

impl InterruptManager for InterruptsRiscV64 {
    fn register_exception_handler(&self, exception_type: ExceptionType, handler: HandlerType) -> Result<(), EfiError> {
        with_owner(|| self.register_with(exception_type, handler, validate_owner))
    }

    fn unregister_exception_handler(&self, exception_type: ExceptionType) -> Result<(), EfiError> {
        with_owner(|| self.unregister_with(exception_type, validate_owner))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interrupts::{ExceptionContext, InterruptHandler};
    use serial_test::serial;

    static CALLS: AtomicUsize = AtomicUsize::new(0);
    struct Handler;
    impl InterruptHandler for Handler {
        fn handle_interrupt(&'static self, raw: usize, _: &mut ExceptionContext) {
            assert_eq!(raw, 2);
            CALLS.fetch_add(1, Ordering::Relaxed);
        }
    }
    static HANDLER: Handler = Handler;
    extern "efiapi" fn efi_handler(_: isize, _: patina::pi::protocol::cpu_arch::EfiSystemContext) {
        panic!("unsupported EFI callback must not be invoked");
    }

    #[test]
    fn uninstalled_interrupted_and_invalid_owner_fail_closed() {
        let claim = AtomicBool::new(false);
        let mut manager = InterruptsRiscV64::new();
        assert_eq!(EfiCpuRiscV64.initialize(), Err(EfiError::NotReady));
        assert_eq!(manager.initialize(), Err(EfiError::NotReady));
        assert_eq!(manager.unregister_with(2, || Ok(())), Err(EfiError::NotReady));
        for error in [EfiError::NotReady, EfiError::AccessDenied, EfiError::NoMapping] {
            assert_eq!(manager.initialize_with(|| Err(error), &claim), Err(error));
            assert!(!claim.load(Ordering::Relaxed));
        }
        // Model an interrupted permanent claimant. It must never be stolen or reset.
        claim.store(true, Ordering::Relaxed);
        assert_eq!(manager.initialize_with(|| Ok(()), &claim), Err(EfiError::AlreadyStarted));
        assert!(!manager.initialized);
    }

    #[test]
    #[serial(exception_handlers)]
    fn invalid_owner_is_rejected_during_dispatch_before_table_lock() {
        struct TrapContextHandler(InterruptsRiscV64);
        impl InterruptHandler for TrapContextHandler {
            fn handle_interrupt(&'static self, raw: usize, _: &mut ExceptionContext) {
                let before = self.0.registered.load(Ordering::Relaxed);
                // Model the real validator rejecting sscratch=0 in trap context. Dispatch already
                // holds this slot's read lock, so reaching a table write would deadlock the test.
                for error in [EfiError::NotReady, EfiError::AccessDenied, EfiError::NoMapping] {
                    assert_eq!(self.0.unregister_with(raw, || Err(error)), Err(error));
                    assert_eq!(self.0.register_with(raw, HandlerType::Handler(self), || Err(error)), Err(error));
                    assert_eq!(self.0.registered.load(Ordering::Relaxed), before);
                }
            }
        }
        let claim = AtomicBool::new(false);
        let mut manager = InterruptsRiscV64::new();
        manager.initialize_with(|| Ok(()), &claim).unwrap();
        let handler = Box::leak(Box::new(TrapContextHandler(manager)));
        handler.0.register_with(2, HandlerType::Handler(handler), || Ok(())).unwrap();
        for _ in 0..2 {
            exception_handling::exception_handler(
                2,
                &mut ExceptionContext(crate::interrupts::stub::ExceptionContextStub {}),
            );
            assert_eq!(handler.0.registered.load(Ordering::Relaxed), 1 << 2);
        }
        handler.0.unregister_with(2, || Ok(())).unwrap();
        assert_eq!(handler.0.registered.load(Ordering::Relaxed), 0);
        assert!(claim.load(Ordering::Relaxed));
    }

    #[test]
    #[serial(exception_handlers)]
    fn registration_uses_dispatch_table_and_protects_other_owners() {
        let claim = AtomicBool::new(false);
        let mut manager = InterruptsRiscV64::new();
        assert_eq!(manager.initialize_with(|| Ok(()), &claim), Ok(()));
        assert_eq!(manager.initialize_with(|| Ok(()), &claim), Err(EfiError::AlreadyStarted));
        let mut second = InterruptsRiscV64::new();
        assert_eq!(second.initialize_with(|| Ok(()), &claim), Err(EfiError::AlreadyStarted));
        exception_handling::register_exception_handler(3, HandlerType::Handler(&HANDLER)).unwrap();
        assert_eq!(manager.unregister_with(3, || Ok(())), Err(EfiError::InvalidParameter));
        assert_eq!(manager.register_with(3, HandlerType::Handler(&HANDLER), || Ok(())), Err(EfiError::AlreadyStarted));
        for raw in [10, 11, 14, 16, usize::MAX, (1_usize << 63) | 5] {
            assert_eq!(
                manager.register_with(raw, HandlerType::Handler(&HANDLER), || Ok(())),
                Err(EfiError::Unsupported)
            );
            assert_eq!(manager.unregister_with(raw, || Ok(())), Err(EfiError::Unsupported));
        }
        assert_eq!(
            manager.register_with(2, HandlerType::UefiRoutine(efi_handler), || Ok(())),
            Err(EfiError::Unsupported)
        );
        assert_eq!(manager.register_with(2, HandlerType::None, || Ok(())), Err(EfiError::InvalidParameter));
        assert_eq!(
            manager.register_with(2, HandlerType::Handler(&HANDLER), || Err(EfiError::AccessDenied)),
            Err(EfiError::AccessDenied)
        );
        assert_eq!(manager.register_with(2, HandlerType::Handler(&HANDLER), || Ok(())), Ok(()));
        assert_eq!(manager.register_with(2, HandlerType::Handler(&HANDLER), || Ok(())), Err(EfiError::AlreadyStarted));
        let before = CALLS.load(Ordering::Relaxed);
        exception_handling::exception_handler(
            2,
            &mut ExceptionContext(crate::interrupts::stub::ExceptionContextStub {}),
        );
        assert_eq!(CALLS.load(Ordering::Relaxed), before + 1);
        assert_eq!(manager.unregister_with(2, || Err(EfiError::AccessDenied)), Err(EfiError::AccessDenied));
        assert_eq!(manager.unregister_with(2, || Ok(())), Ok(()));
        assert_eq!(manager.unregister_with(2, || Ok(())), Err(EfiError::InvalidParameter));
        exception_handling::unregister_exception_handler(3).unwrap();
        assert!(claim.load(Ordering::Relaxed));
        assert_eq!(second.initialize_with(|| Ok(()), &claim), Err(EfiError::AlreadyStarted));
    }
}
