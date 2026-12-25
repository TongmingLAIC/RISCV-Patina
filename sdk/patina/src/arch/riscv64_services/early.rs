//! Restricted pre-Core capabilities, independent of the installed Runtime services.
//!
//! This permits masking on a permanently retained single hart that already has SIE=0 and sie=0.
//! An optional separately issued timer capability permits time reads. No IRQ, cache, DMA, WFI or Trap authority is granted.
//! Consumers use the parent state-aware dispatcher; bootstrap operations are not public bypasses of Installed validation.
//!
//! SPDX-License-Identifier: Apache-2.0

#[cfg(any(target_arch = "riscv64", test))]
use super::{Services, SupervisorAccess, TimerAccess};
#[cfg(any(target_arch = "riscv64", test))]
use crate::error::EfiError;
#[cfg(any(target_arch = "riscv64", test))]
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicU8, Ordering},
};

#[cfg(any(target_arch = "riscv64", test))]
const EMPTY: u8 = 0;
#[cfg(any(target_arch = "riscv64", test))]
const PUBLISHING: u8 = 1;
#[cfg(any(target_arch = "riscv64", test))]
const AVAILABLE: u8 = 2;

#[cfg(any(target_arch = "riscv64", test))]
struct Early {
    phase: AtomicU8,
    services: UnsafeCell<Option<Services<'static>>>,
}

// SAFETY: A single publisher initializes the cell before release publication. Readers use acquire,
// and the unsafe issuer guarantees all uses remain on the single issuing hart until termination.
#[cfg(any(target_arch = "riscv64", test))]
unsafe impl Sync for Early {}

#[cfg(any(target_arch = "riscv64", test))]
impl Early {
    const fn new() -> Self {
        Self { phase: AtomicU8::new(EMPTY), services: UnsafeCell::new(None) }
    }

    /// # Safety
    /// Both authorities and their resources remain valid on the sole issuing hart until termination.
    unsafe fn publish(
        &self,
        supervisor: &'static SupervisorAccess,
        timer: Option<&'static TimerAccess>,
    ) -> Result<(), EfiError> {
        self.phase
            .compare_exchange(EMPTY, PUBLISHING, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| EfiError::AlreadyStarted)?;
        // SAFETY: The successful CAS is the only writer; readers cannot access the cell before AVAILABLE.
        unsafe { self.services.get().write(Some(Services::borrow(supervisor, timer))) };
        self.phase.store(AVAILABLE, Ordering::Release);
        Ok(())
    }

    fn get(&self) -> Result<&Services<'static>, EfiError> {
        if self.phase.load(Ordering::Acquire) != AVAILABLE {
            return Err(EfiError::NotReady);
        }
        // SAFETY: Acquire observes the sole completed publication; the cell is never changed afterwards.
        unsafe { &*self.services.get() }.as_ref().ok_or(EfiError::NotReady)
    }
}

#[cfg(target_arch = "riscv64")]
static EARLY: Early = Early::new();

/// Checks observable restrictions, without treating observations as permission or authentication.
#[cfg(any(target_arch = "riscv64", test))]
fn validate_state(enabled: bool, sie: usize, satp: usize) -> Result<(), EfiError> {
    if enabled || sie != 0 || satp != 0 { Err(EfiError::Unsupported) } else { Ok(()) }
}

/// Publishes a permanent early authority before Core entry or serial logging.
///
/// The capability only supports initially masked operations. Runtime publication remains independent
/// and still requires real CPU installation. Publish Early before any serial/bootstrap timer use,
/// then install and retain the real Runtime before publishing Installed services. Early is no longer
/// selected after Installed publication starts, but its static resources cannot be reclaimed.
/// Duplicate or post-Installed initialization cannot replace the authority.
///
/// # Safety
/// The platform must retain this authority, its old exception handler, code, data and normal stack until
/// termination. Publication and every Early-selected operation require the issuing single hart,
/// S-mode, V=0 and Bare, with lawful access to sstatus, sie and satp. After Installed publication starts,
/// Early is never selected again. The same retained installation may then perform only the private,
/// resource-proved address-space transition in `super::global::initialize`'s contract; all these
/// retained resources must remain mapped. No hart migration, permission revocation or concurrent CSR
/// owner is allowed. This function grants no address-space transition authority.
/// Observed hart identity must have been checked against the trusted initializer's handoff. This API
/// checks CSR values, not privilege authorization; provenance strings cannot satisfy these obligations.
#[cfg(target_arch = "riscv64")]
pub unsafe fn initialize(supervisor: &'static SupervisorAccess) -> Result<(), EfiError> {
    // SAFETY: The caller guarantees the complete initialization contract.
    unsafe { initialize_with_timer(supervisor, None) }
}

/// Publishes optional timer authority together with the early supervisor authority.
///
/// # Safety
/// The `initialize` contract applies. Any timer must be retained permanently on the same hart, with
/// its issuer guaranteeing uninterrupted lawful time access and, if supplied, a genuine stable Hz value.
#[cfg(target_arch = "riscv64")]
pub unsafe fn initialize_with_timer(
    supervisor: &'static SupervisorAccess,
    timer: Option<&'static TimerAccess>,
) -> Result<(), EfiError> {
    if super::global::started() {
        return Err(EfiError::AlreadyStarted);
    }
    let services = Services::borrow(supervisor, timer);
    // SAFETY: The caller guarantees supervisor access, Bare execution and single-hart CSR ownership.
    let (sie, satp) = unsafe { configuration() };
    validate_state(services.interrupts_enabled(), sie, satp)?;
    // SAFETY: The caller guarantees permanent authority retention and a single non-migrating hart.
    unsafe { EARLY.publish(supervisor, timer) }
}

#[cfg(target_arch = "riscv64")]
unsafe fn configuration() -> (usize, usize) {
    let (sie, satp);
    // SAFETY: The caller guarantees supervisor CSR access. These instructions do not write CSRs.
    unsafe { core::arch::asm!("csrr {}, sie", "csrr {}, satp", out(reg) sie, out(reg) satp, options(nostack)) };
    (sie, satp)
}

#[cfg(target_arch = "riscv64")]
struct Masked;

#[cfg(target_arch = "riscv64")]
impl Drop for Masked {
    fn drop(&mut self) {
        // SAFETY: A guard is created only after obtaining permanent authority on its issuing hart.
        // Normal return and unwinding keep SIE=0; no unproven IRQ-enable operation is performed.
        unsafe { super::super::riscv64::disable_interrupts() };
    }
}

/// Executes a serial operation only after early admission, with SIE kept masked.
///
/// Before admission returns NotReady without touching hardware or calling the closure. Initial SIE=1,
/// nonzero sie or non-Bare execution returns Unsupported without invoking the closure. Nested operations
/// are allowed with SIE=0. The closure must not enable interrupts or reenter a blocking serial lock.
/// Panic-abort and hardware faults use the platform's resident fail-stop; they cannot run Rust Drop.
#[cfg(target_arch = "riscv64")]
pub(super) fn with_interrupts_disabled<F, R>(f: F) -> Result<R, EfiError>
where
    F: FnOnce() -> R,
{
    let services = EARLY.get()?;
    // SAFETY: Published authority guarantees the CSR read permissions and current-hart execution.
    let (sie, satp) = unsafe { configuration() };
    validate_state(services.interrupts_enabled(), sie, satp)?;
    services.disable_interrupts();
    let _masked = Masked;
    Ok(f())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uninitialized_and_duplicate_publication() {
        let early = Early::new();
        assert!(matches!(early.get(), Err(EfiError::NotReady)));
        // SAFETY: Host-only publication policy test; the retained capability is never used for a CSR.
        let authority = std::boxed::Box::leak(std::boxed::Box::new(unsafe {
            SupervisorAccess::establish("host policy fixture").expect("nonempty source")
        }));
        // SAFETY: This local policy fixture executes no hardware access and retains its authority.
        assert_eq!(unsafe { early.publish(authority, None) }, Ok(()));
        assert_eq!(early.get().expect("published").timer_frequency(), Err(EfiError::Unsupported));
        // SAFETY: Same local retained fixture; replacement must be refused.
        assert_eq!(unsafe { early.publish(authority, None) }, Err(EfiError::AlreadyStarted));
    }

    #[test]
    fn timer_publication_distinguishes_missing_unknown_and_partial() {
        let early = Early::new();
        assert!(matches!(early.get(), Err(EfiError::NotReady)));
        early.phase.store(PUBLISHING, Ordering::Relaxed);
        assert!(matches!(early.get(), Err(EfiError::NotReady)));
        early.phase.store(EMPTY, Ordering::Relaxed);
        // SAFETY: Host policy test, retained fixtures are never used for CSR access.
        let supervisor =
            std::boxed::Box::leak(std::boxed::Box::new(unsafe { SupervisorAccess::establish("fixture").unwrap() }));
        // SAFETY: This host-only fixture is retained and never used for a hardware read.
        let timer =
            std::boxed::Box::leak(std::boxed::Box::new(unsafe { TimerAccess::establish("fixture", None).unwrap() }));
        // SAFETY: Local single-threaded policy test with permanently retained fixtures.
        assert_eq!(unsafe { early.publish(supervisor, Some(timer)) }, Ok(()));
        assert_eq!(early.get().unwrap().timer_frequency(), Ok(None));
        // SAFETY: Duplicate publication cannot replace the retained capability.
        assert_eq!(unsafe { early.publish(supervisor, None) }, Err(EfiError::AlreadyStarted));
        assert_eq!(early.get().unwrap().timer_frequency(), Ok(None));
    }

    #[test]
    fn initial_state_restrictions() {
        assert_eq!(validate_state(false, 0, 0), Ok(()));
        assert_eq!(validate_state(true, 0, 0), Err(EfiError::Unsupported));
        assert_eq!(validate_state(false, 1, 0), Err(EfiError::Unsupported));
        assert_eq!(validate_state(false, 0, 8 << 60), Err(EfiError::Unsupported));
    }
}

/// Reads actual SIE only after Early authority and its restricted execution state have been checked.
#[cfg(target_arch = "riscv64")]
pub(super) fn interrupts_enabled() -> Result<bool, EfiError> {
    let services = EARLY.get()?;
    let enabled = services.interrupts_enabled();
    // SAFETY: The permanent Early issuer guarantees same-hart access to these supervisor CSRs.
    let (sie, satp) = unsafe { configuration() };
    validate_state(enabled, sie, satp)?;
    Ok(enabled)
}

/// Reads the retained bootstrap timer only while the top-level dispatcher still selects Early.
#[cfg(target_arch = "riscv64")]
pub(super) fn timer_value() -> Result<u64, EfiError> {
    EARLY.get()?.timer_value()
}

#[cfg(target_arch = "riscv64")]
pub(super) fn timer_frequency() -> Result<Option<core::num::NonZeroU64>, EfiError> {
    EARLY.get()?.timer_frequency()
}
