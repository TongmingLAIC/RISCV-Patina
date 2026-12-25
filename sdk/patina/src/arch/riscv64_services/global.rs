//! Firmware execution ownership: only the admitted boot hart may access this installation.
//! Other physical harts may run the M-mode SEE; they remain HSM STOPPED until OS handoff.
//! After EBS seals Boot admission, OS-started harts initialize independent kernel state and
//! must never call this retained firmware SDK, its stack table, or its Boot Services globals.
//! Permanent publication of the existing hart-local services, not complete ArchSupport admission.
//!
//! Early logging uses the separate bootstrap publication. After real CPU installation, the platform
//! publishes a retained owner and its own timer capability here; no Early timer is required.
//! Once this publication starts, SDK dispatch cannot fall back to bootstrap services.
//! Uninitialized/reentrant calls return NotReady without logging, allocation or hardware access.
//! Physical publication has no reset or withdrawal: its owner remains resident. Boot dispatch is revocable
//! through the owner's admission record; that closure alone does not permit reclaiming the static owner.
//!
//! SPDX-License-Identifier: Apache-2.0

#[cfg(any(target_arch = "riscv64", test))]
use super::Services;
use crate::error::EfiError;
#[cfg(target_arch = "riscv64")]
use core::num::NonZeroU64;
#[cfg(any(target_arch = "riscv64", test))]
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicU8, Ordering},
};

/// Read-only validation of a permanently retained, real installation owner.
///
/// Implementations must not log, allocate, mutate installation state or recurse into SDK dispatch.
/// This interface does not grant authority: initialize's unsafe caller must provide the actual owner.
pub trait InstalledState {
    /// Checks identity, live Trap pairing and the bounded supervisor execution contract.
    fn validate(&self) -> Result<(), EfiError>;

    /// The same admission record must cover all SDK and private CPU resource consumers.
    fn boot_lifecycle(&self) -> &super::boot_lifecycle::BootLifecycle;

    /// Independently admits masked WFI with a live, locally enabled wake source.
    ///
    /// Successful implementations must meet initialize's additional sleep contract;
    /// ordinary supervisor access, timer reads and installation alone do not grant it.
    /// Default owners deliberately cannot sleep.
    fn validate_sleep(&self) -> Result<(), EfiError> {
        Err(EfiError::Unsupported)
    }
}

#[cfg(any(target_arch = "riscv64", test))]
struct Published {
    services: Services<'static>,
    owner: &'static dyn InstalledState,
}

#[cfg(any(target_arch = "riscv64", test))]
impl Published {
    fn guard(&self) -> Result<super::boot_lifecycle::BootGuard<'_>, EfiError> {
        let guard = self.owner.boot_lifecycle().enter()?;
        self.validate()?;
        Ok(guard)
    }

    fn validate(&self) -> Result<(), EfiError> {
        self.owner.validate()
    }

    fn begin_commit(
        &self,
        expected: &dyn InstalledState,
        interrupts_enabled: impl FnOnce() -> bool,
    ) -> Result<EbsCommitPermit<'_>, EfiError> {
        if !core::ptr::addr_eq(self.owner, expected) {
            return Err(EfiError::AccessDenied);
        }
        let guard = self.guard()?;
        if interrupts_enabled() {
            return Err(EfiError::NotReady);
        }
        drop(guard);
        let preparation = self.owner.boot_lifecycle().begin_prepare()?;
        // Validate again inside the reversible reservation. No SDK admission is reopened.
        self.validate()?;
        Ok(EbsCommitPermit { published: self, lease: preparation.commit() })
    }

    fn timer_frequency(&self) -> Result<Option<core::num::NonZeroU64>, EfiError> {
        let _guard = self.guard()?;
        self.services.timer_frequency()
    }

    fn admit_sleep(&self, interrupts_enabled: impl FnOnce() -> bool) -> Result<(), EfiError> {
        self.validate()?;
        if interrupts_enabled() {
            return Err(EfiError::InvalidParameter);
        }
        self.owner.validate_sleep()
    }
}
/// Narrow installed-owner authority for the irreversible EBS tail, not ordinary SDK admission.
/// Only interrupt masking, validation and completion are exposed. It is not Clone, Send or Sync.
/// Dropping an unfinished permit never reopens admission or authorizes resource reclamation.
#[cfg(any(target_arch = "riscv64", test))]
#[must_use]
pub struct EbsCommitPermit<'a> {
    published: &'a Published,
    lease: super::boot_lifecycle::CommitLease<'a>,
}

#[cfg(any(target_arch = "riscv64", test))]
impl EbsCommitPermit<'_> {
    fn validate(&self) -> Result<(), EfiError> {
        self.lease.validate(self.published.owner.boot_lifecycle(), self.lease.epoch())?;
        // Includes the retained owner, issuing hart, root, stack and trap identity, not a count alone.
        self.published.validate()
    }

    /// Masks SIE without admitting timer reads, WFI, logging, callbacks or ordinary Boot SDK calls.
    #[cfg(target_arch = "riscv64")]
    pub fn disable_interrupts(&self) -> Result<(), EfiError> {
        self.validate()?;
        self.published.services.disable_interrupts();
        if self.published.services.interrupts_enabled() {
            return Err(EfiError::DeviceError);
        }
        Ok(())
    }

    /// Invalidates this one-shot capability. Admission remains permanently closed.
    pub fn finish(self) -> Result<(), EfiError> {
        self.validate()?;
        self.lease.finish()
    }
}

/// Issues only for the identical permanently published CPU owner, with delivery already masked.
/// This low-level cross-crate interface is not an EFI service or a readiness issuer.
///
/// # Safety
/// Only the trusted CPU EBS coordinator may call this after the real readiness check and the last
/// fallible ordinary operation. It must have stopped interrupt sources and completed callbacks,
/// bind the exact retained owner, retain all execution/trap resources until Loader takeover, and
/// fail-stop on every subsequent error or unfinished permit. No caller may manufacture readiness.
#[cfg(target_arch = "riscv64")]
pub unsafe fn begin_ebs_commit(expected: &'static dyn InstalledState) -> Result<EbsCommitPermit<'static>, EfiError> {
    let installed = GLOBAL.get()?;
    installed.begin_commit(expected, || installed.services.interrupts_enabled())
}

#[cfg(any(target_arch = "riscv64", test))]
const EMPTY: u8 = 0;
#[cfg(any(target_arch = "riscv64", test))]
const PUBLISHING: u8 = 1;
#[cfg(any(target_arch = "riscv64", test))]
const AVAILABLE: u8 = 2;

#[cfg(any(target_arch = "riscv64", test))]
struct Global {
    phase: AtomicU8,
    services: UnsafeCell<Option<Published>>,
}

// SAFETY: The single winning publisher writes once before a Release publication; readers use Acquire.
// Publication requires the whole system to remain on one hart, including interrupt callbacks. It does not
// turn a local capability into multi-hart authority. No public reference to the stored view can escape.
#[cfg(any(target_arch = "riscv64", test))]
unsafe impl Sync for Global {}

#[cfg(any(target_arch = "riscv64", test))]
impl Global {
    const fn new() -> Self {
        Self { phase: AtomicU8::new(EMPTY), services: UnsafeCell::new(None) }
    }

    /// # Safety
    /// All firmware use must remain on its single owning hart without migration. The static
    /// view must borrow an installed, permanently retained resource owner; no uninstall or resource reuse
    /// is allowed. Initialize with interrupts masked. A stalled publisher remains `NotReady`, never usable.
    unsafe fn publish(&self, services: Services<'static>, owner: &'static dyn InstalledState) -> Result<(), EfiError> {
        if self.phase.load(Ordering::Acquire) != EMPTY {
            return Err(EfiError::AlreadyStarted);
        }
        owner.validate()?;
        services.timer_frequency()?;
        self.phase
            .compare_exchange(EMPTY, PUBLISHING, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| EfiError::AlreadyStarted)?;
        // SAFETY: The CAS gives exclusive write access. No fallible operation follows; readers cannot
        // touch this cell until the Release store, after which neither the cell nor its owner is mutated.
        unsafe { self.services.get().write(Some(Published { services, owner })) };
        self.phase.store(AVAILABLE, Ordering::Release);
        Ok(())
    }

    fn started(&self) -> bool {
        self.phase.load(Ordering::Acquire) != EMPTY
    }

    fn get(&self) -> Result<&Published, EfiError> {
        if self.phase.load(Ordering::Acquire) != AVAILABLE {
            return Err(EfiError::NotReady);
        }
        // SAFETY: Acquire observed the complete immutable publication. The unsafe publisher guaranteed
        // permanent owner retention and single-hart use, even from callbacks or after losing its handle.
        unsafe { &*self.services.get() }.as_ref().ok_or(EfiError::NotReady)
    }
}

#[cfg(target_arch = "riscv64")]
static GLOBAL: Global = Global::new();

/// Permanently publishes Installed services and their timer, independently of Early initialization.
///
/// The real installation and its resources must already be retained. Publication requires timer
/// access (its frequency may be unknown); it does not inherit a timer from Early. No cache/DMA
/// authority or independent WFI grant is supplied by this operation.
///
/// # Safety
/// The initializer must guarantee a single executing hart without migration until firmware termination,
/// masked interrupts during publication, and an installed static owner that can never be uninstalled.
/// All original capability and resident-resource obligations remain in force. No authentication occurs here.
/// Publication requires the original S-mode, V=0, Bare installation on the issuing hart, with masked
/// interrupt sources and the exact installed stvec/sscratch pair. The owner must retain the real installation
/// token and validate the issuing hart, execution state, permitted sie sources and Trap resources on every call.
/// After publication, only that same retained installation may perform a single, private Bare-to-Sv39
/// transaction. Before switching, it must prove identity mappings, permissions and permanent ownership of all
/// live code, data, stacks, Trap resources and page-table access resources. Preparation must preserve Bare
/// admission; switching must reject ordinary services and reentry. The transaction must bind the exact MODE,
/// root PPN, ASID, hart and original Trap installation, write and read back the real CSR, and synchronize address
/// translation. A failed or uncertain switch must fail closed, never resume services under an assumed identity.
/// After switching, validation must accept only that bound Sv39 identity and the original execution/Trap
/// constraints. Managed page-table updates must preserve the proof for the remaining lifetime. This is not
/// permission for SDK callers to write satp, supply a replacement owner or install an arbitrary address space.
/// Core `StartImage` may additionally lease exact, uniquely owned `ImageStack` allocations within that bound
/// address space on the issuing hart. The owner must verify the unmapped guard and RW+NX body before transfer,
/// preserve them against mapping changes and page release, and revoke only on the parent after return. Nested
/// leases must be LIFO and cannot relax Trap-context or original bootstrap stack checks. No safe SDK issuer
/// may authorize arbitrary memory as a stack; the retained installation and permanent resources never withdraw.
/// The owner must support SIE=0/1 with no enabled IRQ sources or a separately authorized live source and handler.
/// Physical uninstall remains forbidden. Boot dispatch may close admission only through the shared record;
/// closing it does not discharge static borrows or grant resource reclamation. No additional hart, IRQ,
/// WFI or cache capability is granted.
/// This permits restoring SIE, not enabling IRQ sources. If validate_sleep returns Ok, the caller
/// additionally guarantees permitted S-mode WFI (including higher-privilege TW controls), a live locally
/// enabled source that resumes WFI with SIE=0, and exclusive source ownership through WFI and subsequent
/// SIE restoration. No hart/agent may consume pending work during that handoff. The owner must reject
/// missing/revoked permission or an inactive source; timer read permission is not WFI permission.
#[cfg(target_arch = "riscv64")]
pub unsafe fn initialize(services: Services<'static>, owner: &'static dyn InstalledState) -> Result<(), EfiError> {
    // SAFETY: The caller guarantees permanent ownership, exclusive hart execution and masked publication.
    unsafe { GLOBAL.publish(services, owner) }
}

/// Publishes a permanent, fully coherent DMA contract for a platform's normal physical RAM.
///
/// This is separate from supervisor/timer installation and never enables a device or IRQ.
/// One byte is the CPU cache-maintenance alignment, not a device descriptor alignment.
///
/// # Safety
/// The trusted platform issuer must prove that *all* exposed DMA agents and the CPU share
/// coherent normal RAM throughout `ram`, with no cache-maintenance requirement for any of
/// the three CPU Architectural Protocol flush types. The platform configuration, including
/// acceleration and device topology, must remain fixed for the firmware lifetime; no unproved
/// hotplug, passthrough, noncoherent agent or hart may be added. The existing retained owner
/// must remain authoritative. Neither a DTB flag, source string nor Zicbom establishes this
/// contract. The grant survives lost tokens and cannot be replaced or withdrawn.
#[cfg(target_arch = "riscv64")]
pub unsafe fn initialize_coherent_dma(ram: core::ops::Range<u64>) -> Result<(), EfiError> {
    let _guard = boot_guard()?;
    super::coherent_dma::PLATFORM.publish(ram, validate_owner)
}

/// Acquires installed Boot admission and validates the real owner before any service use.
#[cfg(target_arch = "riscv64")]
pub(super) fn boot_guard() -> Result<super::boot_lifecycle::BootGuard<'static>, EfiError> {
    GLOBAL.get()?.guard()
}

#[cfg(target_arch = "riscv64")]
pub(super) fn validate_owner() -> Result<(), EfiError> {
    let _guard = boot_guard()?;
    Ok(())
}

/// Reads SIE only after publication; does not assert IRQ readiness.
#[cfg(target_arch = "riscv64")]
#[inline(never)]
pub fn interrupts_enabled() -> Result<bool, EfiError> {
    let installed = GLOBAL.get()?;
    let _guard = installed.guard()?;
    Ok(installed.services.interrupts_enabled())
}

/// Enables global SIE only under the permanent owner's validated interrupt-source contract.
///
/// This does not enable `sie` sources, authorize a timer or provide WFI. Repeated calls are idempotent.
/// Early or partially published state is rejected; the infallible SDK wrapper fail-stops on errors.
#[cfg(target_arch = "riscv64")]
#[inline(never)]
pub fn enable_interrupts() -> Result<(), EfiError> {
    let installed = GLOBAL.get()?;
    let _guard = installed.guard()?;
    // SAFETY: The permanent installed owner validates the same hart, Trap and permitted interrupt-source state.
    // The platform contract forbids other agents from changing these resources across this operation.
    unsafe { super::super::riscv64::restore_interrupts() };
    Ok(())
}

/// Completes a single-hart final-check handoff without opening an IRQ-before-WFI window.
///
/// Rejects Early, incomplete publication, invalid owners, enabled SIE and missing
/// independent WFI/source authority before executing WFI. No deadline is created.
/// Spurious returns are allowed; callers must recheck their own work after return.
#[cfg(target_arch = "riscv64")]
#[inline(never)]
pub fn enable_interrupts_and_sleep() -> Result<(), EfiError> {
    let installed = GLOBAL.get()?;
    let _guard = installed.guard()?;
    installed.admit_sleep(|| installed.services.interrupts_enabled())?;
    // SAFETY: The permanently retained owner independently admits WFI with SIE=0,
    // a live locally enabled wake source, no migration and resident trap resources.
    // Pending IRQs cannot run and clear their source before this instruction.
    unsafe { super::super::riscv64::wait_for_interrupt() };
    let _guard = installed.guard()?;
    installed.admit_sleep(|| installed.services.interrupts_enabled())?;
    // SAFETY: Revalidated owner/source and retained resources admit delivery. This
    // occurs only after WFI, never between the caller's final check and WFI.
    unsafe { super::super::riscv64::restore_interrupts() };
    Ok(())
}

/// Masks SIE using the published supervisor authority.
#[cfg(target_arch = "riscv64")]
#[inline(never)]
pub fn disable_interrupts() -> Result<(), EfiError> {
    let installed = GLOBAL.get()?;
    let _guard = installed.guard()?;
    installed.services.disable_interrupts();
    Ok(())
}

/// Whether the existing Runtime publication has started. A partial publication must not fall back to Early.
#[cfg(target_arch = "riscv64")]
pub(super) fn started() -> bool {
    GLOBAL.started()
}

#[cfg(target_arch = "riscv64")]
struct Masked<'a> {
    installed: &'a Published,
    enabled: bool,
}

#[cfg(target_arch = "riscv64")]
impl Drop for Masked<'_> {
    fn drop(&mut self) {
        if self.installed.validate().is_err() {
            super::terminal();
        }
        let changed = self.installed.services.interrupts_enabled();
        self.installed.services.disable_interrupts();
        if changed {
            super::terminal();
        }
        if self.enabled {
            // SAFETY: The permanently borrowed real token was revalidated after masking. Its initializer
            // guarantees same-hart residency and safe Trap handling for every admitted source until termination.
            // Only the observed incoming SIE is restored; no IRQ source is enabled and no sleep is attempted.
            unsafe { super::super::riscv64::restore_interrupts() };
        }
    }
}

/// Masks a validated installed hart, then restores only its observed SIE on normal return/unwind.
/// Nested calls save zero. A closure must not change SIE, sie, satp, the Trap pair or installation state,
/// nor reenter a blocking serial lock. Invalid exit state fail-stops without re-enabling interrupts.
/// Panic-abort/hardware faults do not run Drop; the retained token and resident terminal path remain valid.
#[cfg(target_arch = "riscv64")]
pub fn with_interrupts_disabled<F, R>(f: F) -> Result<R, EfiError>
where
    F: FnOnce() -> R,
{
    let installed = GLOBAL.get()?;
    let _guard = installed.guard()?;
    let enabled = installed.services.interrupts_enabled();
    installed.services.disable_interrupts();
    let _masked = Masked { installed, enabled };
    Ok(f())
}

/// Reads time only after permanent timer authority has been published.
#[cfg(target_arch = "riscv64")]
#[inline(never)]
pub fn timer_value() -> Result<u64, EfiError> {
    let installed = GLOBAL.get()?;
    let _guard = installed.guard()?;
    installed.services.timer_value()
}

/// None means unknown frequency; NotReady means no published service.
#[cfg(target_arch = "riscv64")]
pub fn timer_frequency() -> Result<Option<NonZeroU64>, EfiError> {
    let installed = GLOBAL.get()?;
    installed.timer_frequency()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::riscv64_services::{SupervisorAccess, TimerAccess};

    static BOOT: super::super::boot_lifecycle::BootLifecycle = super::super::boot_lifecycle::BootLifecycle::new();

    struct HostOwner;
    impl InstalledState for HostOwner {
        fn boot_lifecycle(&self) -> &super::super::boot_lifecycle::BootLifecycle {
            &BOOT
        }
        fn validate(&self) -> Result<(), EfiError> {
            Ok(())
        }
    }
    static OWNER: HostOwner = HostOwner;
    struct RejectedOwner;
    impl InstalledState for RejectedOwner {
        fn boot_lifecycle(&self) -> &super::super::boot_lifecycle::BootLifecycle {
            &BOOT
        }
        fn validate(&self) -> Result<(), EfiError> {
            Err(EfiError::AccessDenied)
        }
    }
    static REJECTED: RejectedOwner = RejectedOwner;

    #[test]
    fn commit_scope_is_owner_bound_and_cannot_reenter_ordinary_dispatch() {
        use super::super::boot_lifecycle::BootLifecycle;
        use core::cell::Cell;
        struct Owner {
            boot: BootLifecycle,
            valid: Cell<bool>,
        }
        impl InstalledState for Owner {
            fn boot_lifecycle(&self) -> &BootLifecycle {
                &self.boot
            }
            fn validate(&self) -> Result<(), EfiError> {
                if self.valid.get() { Ok(()) } else { Err(EfiError::AccessDenied) }
            }
        }
        let owner =
            std::boxed::Box::leak(std::boxed::Box::new(Owner { boot: BootLifecycle::new(), valid: Cell::new(true) }));
        let published = Published { services: fixture(true), owner };
        assert!(matches!(published.begin_commit(&OWNER, || panic!("wrong owner")), Err(EfiError::AccessDenied)));
        assert!(matches!(published.begin_commit(owner, || true), Err(EfiError::NotReady)));
        assert!(owner.boot.snapshot().accepting);
        let ordinary = published.guard().unwrap();
        assert!(matches!(published.begin_commit(owner, || false), Err(EfiError::NotReady)));
        drop(ordinary);
        let commit = published.begin_commit(owner, || false).unwrap();
        assert!(commit.validate().is_ok());
        assert!(published.guard().is_err());
        assert!(published.timer_frequency().is_err());
        assert!(published.begin_commit(owner, || false).is_err());
        owner.valid.set(false);
        assert_eq!(commit.validate(), Err(EfiError::AccessDenied));
        owner.valid.set(true);
        commit.finish().unwrap();
        assert!(owner.boot.snapshot().sealed);
        assert!(published.guard().is_err());
    }

    #[test]
    fn rejected_owner_never_claims_publication() {
        let global = Global::new();
        // SAFETY: Host-only policy fixture; no hardware or platform authority is exercised.
        assert_eq!(unsafe { global.publish(fixture(true), &REJECTED) }, Err(EfiError::AccessDenied));
        assert_eq!(global.phase.load(Ordering::Acquire), EMPTY);
        assert!(matches!(global.get(), Err(EfiError::NotReady)));
        // SAFETY: Same policy-only fixture, permanently leaked views.
        assert_eq!(unsafe { global.publish(fixture(true), &OWNER) }, Ok(()));
    }

    #[test]
    fn ordinary_installed_owner_does_not_grant_wfi() {
        let global = Global::new();
        // SAFETY: Host publication-policy fixture; no CSR or WFI operation is executed.
        assert_eq!(unsafe { global.publish(fixture(true), &OWNER) }, Ok(()));
        let published = global.get().expect("published");
        assert_eq!(published.validate(), Ok(()));
        assert_eq!(published.owner.validate_sleep(), Err(EfiError::Unsupported));
    }

    #[test]
    fn sleep_admission_checks_owner_before_csr_and_rejects_enabled_delivery() {
        let rejected = Published { services: fixture(true), owner: &REJECTED };
        assert_eq!(rejected.admit_sleep(|| panic!("invalid owner must not access CSR")), Err(EfiError::AccessDenied));
        let ordinary = Published { services: fixture(true), owner: &OWNER };
        assert_eq!(ordinary.admit_sleep(|| true), Err(EfiError::InvalidParameter));
        assert_eq!(ordinary.admit_sleep(|| false), Err(EfiError::Unsupported));
    }

    #[test]
    fn timer_dispatch_never_retries_early_after_publication_starts() {
        use super::super::dispatch_timer;
        let global = Global::new();
        let query = || global.get()?.timer_frequency();
        assert_eq!(
            dispatch_timer(global.started(), || Ok(core::num::NonZeroU64::new(1)), query),
            Ok(core::num::NonZeroU64::new(1))
        );
        global.phase.store(PUBLISHING, Ordering::Relaxed);
        assert_eq!(
            dispatch_timer(global.started(), || panic!("must not fall back to Early"), query),
            Err(EfiError::NotReady)
        );
        let rejected = Published { services: fixture(true), owner: &REJECTED };
        assert_eq!(
            dispatch_timer(true, || panic!("must not bypass owner"), || rejected.timer_frequency()),
            Err(EfiError::AccessDenied)
        );
    }

    #[test]
    fn installed_timer_is_independent_of_early_and_revalidates_owner() {
        use core::{cell::Cell, num::NonZeroU64};

        struct RevocableOwner(Cell<bool>);
        impl InstalledState for RevocableOwner {
            fn boot_lifecycle(&self) -> &super::super::boot_lifecycle::BootLifecycle {
                &BOOT
            }
            fn validate(&self) -> Result<(), EfiError> {
                if self.0.get() { Ok(()) } else { Err(EfiError::AccessDenied) }
            }
        }
        // Policy fixture only: revocation must reject the query, not grant any hardware permission.
        let owner = std::boxed::Box::leak(std::boxed::Box::new(RevocableOwner(Cell::new(true))));
        let mut services = fixture(true);
        // SAFETY: Retained host-only fixture; no CSR operation is performed.
        let timer = std::boxed::Box::leak(std::boxed::Box::new(unsafe {
            TimerAccess::establish("Installed-only timer fixture", NonZeroU64::new(24_000_000)).unwrap()
        }));
        services.timer = Some(timer);
        let global = Global::new();
        // SAFETY: Isolated publication-policy fixture with permanent storage and no hardware use.
        assert_eq!(unsafe { global.publish(services, owner) }, Ok(()));
        // No Early publication is needed to read the Installed view's own frequency.
        assert_eq!(global.get().unwrap().timer_frequency(), Ok(NonZeroU64::new(24_000_000)));
        owner.0.set(false);
        assert_eq!(global.get().unwrap().timer_frequency(), Err(EfiError::AccessDenied));
    }

    #[test]
    fn published_operation_guards_close_admission_and_release_on_validation_failure() {
        use super::super::boot_lifecycle::BootLifecycle;
        use core::cell::Cell;
        struct Owner {
            boot: BootLifecycle,
            valid: Cell<bool>,
        }
        impl InstalledState for Owner {
            fn boot_lifecycle(&self) -> &BootLifecycle {
                &self.boot
            }
            fn validate(&self) -> Result<(), EfiError> {
                if self.valid.get() { Ok(()) } else { Err(EfiError::AccessDenied) }
            }
        }
        let owner =
            std::boxed::Box::leak(std::boxed::Box::new(Owner { boot: BootLifecycle::new(), valid: Cell::new(true) }));
        let published = Published { services: fixture(true), owner };
        let operation = published.guard().unwrap();
        let nested = published.guard().unwrap();
        assert_eq!(owner.boot.snapshot().in_flight, 2);
        assert!(owner.boot.begin_prepare().is_err());
        drop(nested);
        drop(operation);
        owner.valid.set(false);
        assert!(matches!(published.guard(), Err(EfiError::AccessDenied)));
        assert_eq!(owner.boot.snapshot().in_flight, 0);
        owner.valid.set(true);
        let preparation = owner.boot.begin_prepare().unwrap();
        assert_eq!(published.timer_frequency(), Err(EfiError::NotReady));
        assert!(published.guard().is_err());
        drop(preparation);
        assert_eq!(published.timer_frequency(), Ok(None));
        owner.boot.begin_prepare().unwrap().seal();
        assert_eq!(published.timer_frequency(), Err(EfiError::NotReady));
    }

    #[test]
    fn restoration_destructor_runs_before_operation_guard_is_released() {
        use super::super::boot_lifecycle::BootLifecycle;
        struct Restore<'a>(&'a BootLifecycle);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                assert_eq!(self.0.snapshot().in_flight, 1);
                assert!(self.0.begin_prepare().is_err());
            }
        }
        let boot = BootLifecycle::new();
        {
            let _operation = boot.enter().unwrap();
            let _restore = Restore(&boot);
        }
        assert_eq!(boot.snapshot().in_flight, 0);
        assert!(boot.begin_prepare().is_ok());
        // Native SIE/CSR readback is separately required; this checks Rust destruction ordering only.
    }

    fn fixture(timer: bool) -> Services<'static> {
        // Host-only policy fixture. It executes no CSR and does not grant platform permission.
        // SAFETY: Test views are leaked to model retention; only publication policy is inspected on host.
        let supervisor = std::boxed::Box::leak(std::boxed::Box::new(unsafe {
            SupervisorAccess::establish("host policy fixture").expect("fixture")
        }));
        let timer = if timer {
            // SAFETY: Same host-only fixture restriction; no hardware method is called.
            Some(&*std::boxed::Box::leak(std::boxed::Box::new(unsafe {
                TimerAccess::establish("host policy fixture", None).expect("fixture")
            })))
        } else {
            None
        };
        Services::borrow(supervisor, timer)
    }

    #[test]
    fn prepublication_and_interrupted_publisher_are_not_ready() {
        let global = Global::new();
        assert!(matches!(global.get(), Err(EfiError::NotReady)));
        global.phase.store(PUBLISHING, Ordering::Relaxed);
        assert!(matches!(global.get(), Err(EfiError::NotReady)));
        // SAFETY: Host-only policy fixture; this loses the CAS and never publishes.
        assert_eq!(unsafe { global.publish(fixture(true), &OWNER) }, Err(EfiError::AlreadyStarted));
    }

    #[test]
    fn missing_timer_rejects_before_claim_and_can_be_retried() {
        let global = Global::new();
        // SAFETY: Host-only policy fixture; no hardware access or permission is exercised.
        assert_eq!(unsafe { global.publish(fixture(false), &OWNER) }, Err(EfiError::Unsupported));
        assert_eq!(global.phase.load(Ordering::Relaxed), EMPTY);
        assert!(matches!(global.get(), Err(EfiError::NotReady)));
        // SAFETY: Same isolated host-only policy fixture, permanently leaked.
        assert_eq!(unsafe { global.publish(fixture(true), &OWNER) }, Ok(()));
        assert_eq!(global.get().expect("published").services.timer_frequency(), Ok(None));
    }

    #[test]
    fn duplicate_publication_preserves_original_view() {
        let global = Global::new();
        // SAFETY: Isolated host-only policy fixture; no hardware operations.
        assert_eq!(unsafe { global.publish(fixture(true), &OWNER) }, Ok(()));
        let first = core::ptr::from_ref(global.get().expect("published"));
        // SAFETY: Same fixture, duplicate publication must not touch storage.
        assert_eq!(unsafe { global.publish(fixture(true), &OWNER) }, Err(EfiError::AlreadyStarted));
        assert_eq!(core::ptr::from_ref(global.get().expect("original")), first);
    }
}
