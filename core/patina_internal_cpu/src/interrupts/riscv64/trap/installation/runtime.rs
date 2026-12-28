//! Firmware execution ownership: only the admitted boot hart may access this installation.
//! Other physical harts may run the M-mode SEE; they remain HSM STOPPED until OS handoff.
//! After EBS seals Boot admission, OS-started harts initialize independent kernel state and
//! must never call this retained firmware SDK, its stack table, or its Boot Services globals.
//! Private, single-hart platform reservations and real synchronous-trap token ownership.
//!
//! A reservation is an unsafe platform obligation, not physical memory discovery. It deliberately has no
//! release operation: the restored Loader protocol still needs its code, data and ordinary stack. Forgetting
//! an owner never permits those resources to be reclaimed. No SDK backend or general IRQ service is selected.
//!
//! SPDX-License-Identifier: Apache-2.0

use super::{Installation, PlatformDetails, TrustedPlatform};
use core::{marker::PhantomData, num::NonZeroU64, num::NonZeroUsize};
use patina::error::EfiError;

use patina::arch::riscv64_services::Services;
pub(crate) use patina::arch::riscv64_services::{SupervisorAccess, TimerAccess};

/// Platform DMA coherency/alignment evidence, independently of any Zicbom block size.
/// This is not a cache-maintenance implementation and cannot produce CacheMgmt by itself.
pub(crate) struct DmaCoherency {
    source: &'static str,
    granule: NonZeroUsize,
}

impl DmaCoherency {
    /// # Safety
    /// The initializer must establish this actual DMA alignment/coherency granule and its applicable memory
    /// domain for the whole reservation. Device visibility and cache maintenance remain separate obligations.
    pub(crate) unsafe fn establish(source: &'static str, granule: NonZeroUsize) -> Result<Self, EfiError> {
        if source.is_empty() || !granule.get().is_power_of_two() {
            return Err(EfiError::InvalidParameter);
        }
        Ok(Self { source, granule })
    }
}

#[derive(Default)]
pub(crate) struct Capabilities {
    pub(crate) timer: Option<TimerAccess>,
    pub(crate) supervisor: Option<SupervisorAccess>,
    pub(crate) dma: Option<DmaCoherency>,
}

/// Unique platform-owned reservation of the actual PlatformDetails resources. Not Clone, Send or Sync.
/// A mutable borrow prevents taking two runtime owners; consumed details live in the real token thereafter.
pub(crate) struct Reservation {
    platform: Option<TrustedPlatform>,
    capabilities: Capabilities,
    taken: bool,
    _hart: PhantomData<*mut ()>,
}

impl Reservation {
    /// # Safety
    /// The real initializer must own and permanently reserve every resource and permission required by
    /// TrustedPlatform::attest, including the old handler after uninstall. Capabilities must cover this same
    /// hart/lifetime; there must be no competing reservation. This function cannot authenticate a range.
    /// The bounded QEMU process initializer retains all memory until process destruction.
    pub(crate) unsafe fn reserve(details: PlatformDetails, capabilities: Capabilities) -> Result<Self, EfiError> {
        // SAFETY: The initializer assumes the complete attest contract plus exclusive permanent reservation.
        let platform = unsafe { TrustedPlatform::attest(details) }?;
        Ok(Self { platform: Some(platform), capabilities, taken: false, _hart: PhantomData })
    }

    /// Installs and retains the existing owner permanently, then publishes early SDK services.
    ///
    /// # Safety
    /// Same real install contract as Runtime::install, plus one executing hart, no hart migration, masked
    /// publication and permanent resource retention until shutdown. After any post-install error, the
    /// caller must fail-stop; the static token remains held and is never implicitly dropped or released.
    #[cfg(target_arch = "riscv64")]
    pub(crate) unsafe fn retain_for_sdk(self) -> Result<&'static Runtime<'static>, EfiError> {
        use core::{
            cell::UnsafeCell,
            mem::MaybeUninit,
            sync::atomic::{AtomicBool, Ordering},
        };
        struct Storage {
            claimed: AtomicBool,
            reservation: UnsafeCell<MaybeUninit<Reservation>>,
            runtime: UnsafeCell<MaybeUninit<Runtime<'static>>>,
        }
        // SAFETY: Only the successful one-time claimant accesses these slots; the unsafe caller guarantees
        // one executing hart and permanent retention. Shared handles are published only after initialization.
        unsafe impl Sync for Storage {}
        static STORAGE: Storage = Storage {
            claimed: AtomicBool::new(false),
            reservation: UnsafeCell::new(MaybeUninit::uninit()),
            runtime: UnsafeCell::new(MaybeUninit::uninit()),
        };
        self.capabilities.supervisor.as_ref().ok_or(EfiError::Unsupported)?;
        self.capabilities.timer.as_ref().ok_or(EfiError::Unsupported)?;
        STORAGE
            .claimed
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| EfiError::AlreadyStarted)?;
        // SAFETY: This caller owns both never-reused slots. Their static addresses stay valid forever;
        // the reservation is initialized before borrowing it, then the actual runtime is initialized.
        let runtime = unsafe {
            (*STORAGE.reservation.get()).write(self);
            let reservation = (&mut *STORAGE.reservation.get()).assume_init_mut();
            (*STORAGE.runtime.get()).write(reservation.take()?);
            (&mut *STORAGE.runtime.get()).assume_init_mut()
        };
        // SAFETY: The caller maintains the unchanged real installation contract and masked interrupts.
        unsafe { runtime.install() }?;
        // SAFETY: The static owner and its resources will never be uninstalled or reclaimed.
        unsafe { runtime.publish_sdk() }?;
        Ok(runtime)
    }

    pub(crate) fn take(&mut self) -> Result<Runtime<'_>, EfiError> {
        if self.taken {
            return Err(EfiError::AlreadyStarted);
        }
        self.taken = true;
        Ok(Runtime {
            reservation: self,
            state: State::Prepared,
            boot: patina::arch::riscv64_services::boot_lifecycle::BootLifecycle::new(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Prepared,
    Installing,
    Installed,
    Restored,
    Failed,
}

enum State {
    Prepared,
    Installing,
    Installed(Installation),
    Restored,
    Failed,
}

/// A private service view whose borrow cannot outlive whole-operation admission.
pub(crate) struct BootServices<'a> {
    services: Services<'a>,
    _guard: patina::arch::riscv64_services::boot_lifecycle::BootGuard<'a>,
}

impl<'a> core::ops::Deref for BootServices<'a> {
    type Target = Services<'a>;
    fn deref(&self) -> &Self::Target {
        &self.services
    }
}

/// Keeps a real token and exclusive reservation together. It has no token extraction or implicit uninstall.
/// On failed cleanup it retains the active token. Dropping it while installed terminates rather than releasing
/// a borrowed environment. Explicit uninstall leaves the reservation alive and unavailable for reuse.
pub(crate) struct Runtime<'a> {
    boot: patina::arch::riscv64_services::boot_lifecycle::BootLifecycle,
    reservation: &'a mut Reservation,
    state: State,
}

impl Runtime<'_> {
    pub(crate) fn phase(&self) -> Phase {
        match self.state {
            State::Prepared => Phase::Prepared,
            State::Installing => Phase::Installing,
            State::Installed(_) => Phase::Installed,
            State::Restored => Phase::Restored,
            State::Failed => Phase::Failed,
        }
    }

    fn begin_install(&mut self) -> Result<TrustedPlatform, EfiError> {
        if self.phase() != Phase::Prepared {
            return Err(EfiError::AlreadyStarted);
        }
        let platform = self.reservation.platform.take().ok_or(EfiError::NotReady)?;
        self.state = State::Installing;
        Ok(platform)
    }

    fn finish_install(&mut self, result: Result<Installation, EfiError>) -> Result<(), EfiError> {
        match result {
            Ok(token) => {
                self.state = State::Installed(token);
                Ok(())
            }
            Err(error) => {
                self.state = State::Failed;
                Err(error)
            }
        }
    }

    /// # Safety
    /// The owning platform must maintain the real install contract, including masked SIE/sie, normal stack,
    /// authentic hart and stable mappings/permissions. The reservation alone does not observe live CSRs.
    #[cfg(target_arch = "riscv64")]
    pub(crate) unsafe fn install(&mut self) -> Result<(), EfiError> {
        let platform = self.begin_install()?;
        // SAFETY: The runtime caller maintains the full installation contract for this reserved environment.
        let result = unsafe { platform.install() };
        self.finish_install(result)
    }

    /// # Safety
    /// Same contract as Installation::uninstall, including SIE/sie masked and execution outside the trap.
    /// A rejected cleanup keeps the token and its resources held; the caller must recover safely or terminate.
    #[cfg(target_arch = "riscv64")]
    pub(crate) unsafe fn uninstall(&mut self) -> Result<(), EfiError> {
        let State::Installed(token) = &mut self.state else {
            return Err(EfiError::NotStarted);
        };
        // SAFETY: The caller maintains the original uninstall and retained old-handler protocol guarantees.
        unsafe { token.uninstall() }?;
        self.state = State::Restored;
        Ok(())
    }

    pub(crate) fn timer_frequency(&self) -> Result<Option<NonZeroU64>, EfiError> {
        self.reservation.capabilities.timer.as_ref().map(TimerAccess::frequency).ok_or(EfiError::Unsupported)
    }

    #[cfg(target_arch = "riscv64")]
    pub(crate) fn timer_value(&self) -> Result<u64, EfiError> {
        self.sdk_services()?.timer_value()
    }

    pub(crate) fn dma_granule(&self) -> Result<NonZeroUsize, EfiError> {
        self.reservation.capabilities.dma.as_ref().map(|dma| dma.granule).ok_or(EfiError::Unsupported)
    }

    /// Holds admission for the entire private service borrow, including preflight callers.
    /// Deref cannot expose a service reference beyond this guard's lifetime.
    pub(crate) fn sdk_services(&self) -> Result<BootServices<'_>, EfiError> {
        let guard = self.boot.enter()?;
        let services = self.publication_services()?;
        #[cfg(target_arch = "riscv64")]
        {
            let State::Installed(token) = &self.state else { return Err(EfiError::NotReady) };
            token.validate_services()?;
        }
        Ok(BootServices { services, _guard: guard })
    }

    // Only static publication may retain this uncounted view. Every dispatch through that
    // publication must hold the same admission record before touching these capabilities.
    fn publication_services(&self) -> Result<Services<'_>, EfiError> {
        if self.phase() != Phase::Installed {
            return Err(EfiError::NotReady);
        }
        let capabilities = &self.reservation.capabilities;
        let supervisor = capabilities.supervisor.as_ref().ok_or(EfiError::Unsupported)?;
        Ok(Services::borrow(supervisor, capabilities.timer.as_ref()))
    }

    /// Permanently borrows this installed owner for the SDK's early global services.
    ///
    /// # Safety
    /// All access to this firmware installation must remain on its one boot hart without migration, and interrupts must be masked during
    /// publication. This static borrow deliberately prevents uninstall. It does not admit full ArchSupport.
    #[cfg(target_arch = "riscv64")]
    pub(crate) unsafe fn publish_sdk(&'static self) -> Result<(), EfiError> {
        let State::Installed(token) = &self.state else { return Err(EfiError::NotReady) };
        // Publication retains the original Bare-only admission even if future service validation
        // accepts a privately migrated address space. Check before any timer or global publication.
        token.validate_publication()?;
        let _guard = self.boot.enter()?;
        let services = self.publication_services()?;
        services.timer_frequency()?;
        // SAFETY: The static runtime retains the real token and permissions; the caller guarantees the
        // system-wide single-hart and permanent-resource contract of the SDK publication boundary.
        unsafe { patina::arch::riscv64_services::global::initialize(services, self) }?;
        // SDK publication is the sole one-time gate. No fallible operation follows it. An interrupted
        // publication leaves the CPU facade unavailable, never authorized by a partially written view.
        // SAFETY: The successful SDK publisher exclusively writes this slot once, with a static real
        // owner under the same single-hart, masked-interrupt and permanent retention contract.
        unsafe { RETAINED.owner.get().write(Some(self)) };
        RETAINED.available.store(true, core::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// Admission only, never a promise of a complete ArchSupport implementation.
    pub(crate) fn sdk_ready(&self) -> Result<(), EfiError> {
        self.timer_frequency()?;
        self.dma_granule()?;
        // Full IRQ handling, cache-domain operations and predicate/wakeup handshake remain unimplemented.
        Err(EfiError::Unsupported)
    }
}

#[cfg(target_arch = "riscv64")]
impl patina::arch::riscv64_services::global::InstalledState for Runtime<'_> {
    fn boot_lifecycle(&self) -> &patina::arch::riscv64_services::boot_lifecycle::BootLifecycle {
        &self.boot
    }

    fn validate(&self) -> Result<(), EfiError> {
        let State::Installed(token) = &self.state else { return Err(EfiError::NotReady) };
        token.validate_services()
    }

    fn validate_sleep(&self) -> Result<(), EfiError> {
        self.validate()?;
        let State::Installed(token) = &self.state else { return Err(EfiError::NotReady) };
        token.timer_sleep()
    }
}

/// CPU consumers borrow precisely the owner published to the SDK, never its token or mutable state.
#[cfg(target_arch = "riscv64")]
struct Retained {
    available: core::sync::atomic::AtomicBool,
    owner: core::cell::UnsafeCell<Option<&'static Runtime<'static>>>,
}

// SAFETY: The only writer is the successful one-time SDK publisher, on the attested sole hart with
// interrupts masked. Acquire readers see an immutable, permanently retained owner. The owner's
// real token is validated on every operation; this cell does not grant installation authority.
#[cfg(target_arch = "riscv64")]
unsafe impl Sync for Retained {}

#[cfg(target_arch = "riscv64")]
static RETAINED: Retained =
    Retained { available: core::sync::atomic::AtomicBool::new(false), owner: core::cell::UnsafeCell::new(None) };

#[cfg(target_arch = "riscv64")]
pub(crate) fn validate_retained() -> Result<(), EfiError> {
    let _boot = retained_for_paging()?;
    Ok(())
}

impl Drop for Runtime<'_> {
    fn drop(&mut self) {
        if matches!(self.state, State::Installing | State::Installed(_)) {
            #[cfg(target_arch = "riscv64")]
            {
                unsafe extern "C" {
                    fn patina_riscv64_trap_halt() -> !;
                }
                // SAFETY: This resident stackless terminal vector does not release resources or return.
                unsafe { patina_riscv64_trap_halt() }
            }
            #[cfg(not(target_arch = "riscv64"))]
            panic!("active RV64 runtime cannot be dropped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reservation() -> Reservation {
        // Policy-only fixture using real platform types. This is not a host attestation or CSR operation.
        Reservation {
            platform: Some(super::super::tests::platform()),
            capabilities: Capabilities::default(),
            taken: false,
            _hart: PhantomData,
        }
    }

    #[test]
    fn preparation_is_exclusive_and_unknown_capabilities_deny_ready() {
        let mut resources = reservation();
        {
            let runtime = resources.take().expect("first owner");
            assert_eq!(runtime.phase(), Phase::Prepared);
            assert_eq!(runtime.timer_frequency(), Err(EfiError::Unsupported));
            assert_eq!(runtime.dma_granule(), Err(EfiError::Unsupported));
            assert_eq!(runtime.sdk_ready(), Err(EfiError::Unsupported));
        }
        assert!(matches!(resources.take(), Err(EfiError::AlreadyStarted)));
    }

    #[test]
    fn failed_real_token_result_never_becomes_installed() {
        let mut resources = reservation();
        let mut runtime = resources.take().expect("owner");
        let _platform = runtime.begin_install().expect("real authority moved");
        assert_eq!(runtime.phase(), Phase::Installing);
        assert!(runtime.reservation.platform.is_none());
        assert!(matches!(runtime.begin_install(), Err(EfiError::AlreadyStarted)));
        assert_eq!(runtime.finish_install(Err(EfiError::Unsupported)), Err(EfiError::Unsupported));
        assert_eq!(runtime.phase(), Phase::Failed);
        assert!(matches!(runtime.begin_install(), Err(EfiError::AlreadyStarted)));
    }

    #[test]
    fn unknown_frequency_is_independent_from_missing_permission() {
        let mut resources = reservation();
        // Internal policy fixture only; no hardware read takes place on the host.
        // SAFETY: This policy fixture never executes hardware operations or grants production authorization.
        resources.capabilities.timer =
            Some(unsafe { TimerAccess::establish("policy fixture; no hardware operation", None) }.expect("fixture"));
        let runtime = resources.take().expect("owner");
        assert_eq!(runtime.timer_frequency(), Ok(None));
        assert_eq!(runtime.sdk_ready(), Err(EfiError::Unsupported));
        assert_eq!(
            runtime.reservation.capabilities.timer.as_ref().map(TimerAccess::source),
            Some("policy fixture; no hardware operation")
        );
    }
    #[test]
    fn sdk_services_cannot_be_published_before_real_install_or_after_failure() {
        let mut resources = reservation();
        let mut runtime = resources.take().expect("owner");
        assert!(matches!(runtime.sdk_services(), Err(EfiError::NotReady)));
        let _platform = runtime.begin_install().expect("authority consumed");
        assert!(matches!(runtime.sdk_services(), Err(EfiError::NotReady)));
        assert_eq!(runtime.finish_install(Err(EfiError::Unsupported)), Err(EfiError::Unsupported));
        assert_eq!(runtime.phase(), Phase::Failed);
        assert!(matches!(runtime.sdk_services(), Err(EfiError::NotReady)));
    }
    #[test]
    fn every_rejected_install_keeps_services_unpublished_and_reservation_consumed() {
        // Host policy only: no privileged operation, real installation, or success token is simulated.
        for error in [EfiError::InvalidParameter, EfiError::AccessDenied, EfiError::NoMapping, EfiError::Unsupported] {
            let mut resources = reservation();
            {
                let mut runtime = resources.take().expect("exclusive fixture");
                assert!(matches!(runtime.sdk_services(), Err(EfiError::NotReady)));
                let _authority = runtime.begin_install().expect("prepared authority");
                assert_eq!(runtime.phase(), Phase::Installing);
                assert!(matches!(runtime.sdk_services(), Err(EfiError::NotReady)));
                assert_eq!(runtime.finish_install(Err(error)), Err(error));
                assert_eq!(runtime.phase(), Phase::Failed);
                assert!(matches!(runtime.sdk_services(), Err(EfiError::NotReady)));
                assert!(matches!(runtime.begin_install(), Err(EfiError::AlreadyStarted)));
            }
            // Dropping a failed owner never permits resources or a token lifetime to be recycled.
            assert!(matches!(resources.take(), Err(EfiError::AlreadyStarted)));
        }
    }
}

/// Identity-only observation, never a replacement for validation or a transferable owner.
#[cfg(target_arch = "riscv64")]
pub(crate) fn retained_identity() -> Result<(usize, usize), EfiError> {
    let _guard = retained_for_paging()?;
    // SAFETY: The acquire validation above observed the immutable permanent publication.
    let owner = unsafe { &*RETAINED.owner.get() }.ok_or(EfiError::NotReady)?;
    Ok((core::ptr::addr_of!(RETAINED) as usize, core::ptr::from_ref(owner) as usize))
}

/// A private, whole-operation borrow of the installed token. No static token reference escapes.
#[cfg(target_arch = "riscv64")]
pub(crate) struct RetainedBoot {
    owner: &'static Installation,
    guard: patina::arch::riscv64_services::boot_lifecycle::BootGuard<'static>,
}

#[cfg(target_arch = "riscv64")]
impl core::ops::Deref for RetainedBoot {
    type Target = Installation;
    fn deref(&self) -> &Installation {
        self.owner
    }
}

#[cfg(target_arch = "riscv64")]
impl RetainedBoot {
    pub(crate) fn lease_image_stack(
        self,
        allocation: core::ops::Range<usize>,
        root: u64,
    ) -> Result<super::image_stack::ImageStackLease, EfiError> {
        self.owner.lease_image_stack(allocation, root, self.guard)
    }
}

#[cfg(target_arch = "riscv64")]
pub(crate) fn retained_for_paging() -> Result<RetainedBoot, EfiError> {
    let token = retained_token()?;
    token.validate_services()?;
    Ok(token)
}

/// No allocation may reclaim an armed or active `ImageStack`, including its guard page.
/// Before owner publication there cannot be an issued stack lease.
#[cfg(target_arch = "riscv64")]
pub fn check_image_stack_free(range: core::ops::Range<usize>) -> Result<(), EfiError> {
    if !RETAINED.available.load(core::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    retained_for_paging()?.with_stacks(|stacks| stacks.check_free(&range))
}

#[cfg(target_arch = "riscv64")]
pub(crate) fn check_image_stack_update(
    range: core::ops::Range<usize>,
    access: super::image_stack::StackAccess,
) -> Result<(), EfiError> {
    retained_for_paging()?.with_stacks(|stacks| stacks.check_update(&range, access))
}

#[cfg(target_arch = "riscv64")]
pub(in crate::interrupts::riscv64) fn retained_token() -> Result<RetainedBoot, EfiError> {
    if !RETAINED.available.load(core::sync::atomic::Ordering::Acquire) {
        return Err(EfiError::NotReady);
    }
    // SAFETY: Acquire observes the one-time immutable publication, retained forever on this hart.
    let owner = unsafe { &*RETAINED.owner.get() }.ok_or(EfiError::NotReady)?;
    let guard = owner.boot.enter()?;
    let State::Installed(token) = &owner.state else { return Err(EfiError::NotReady) };
    Ok(RetainedBoot { owner: token, guard })
}

/// Reversible admission-only dry run on the current, validated execution resources.
/// Success means operations drained while residents stayed held, not EBS readiness or retirement.
/// The reservation is rolled back before returning; hardware and memory ownership are unchanged.
#[cfg(target_arch = "riscv64")]
pub(crate) fn prepare_handoff() -> Result<(), EfiError> {
    // First validate identity while counted. No normal caller receives a static owner reference.
    let boot = retained_for_paging()?;
    boot.address_space.installed_sv39()?;
    // Closing admission while SIE is set could race the still-owned timer trap bridge.
    // Reject rather than mask or quiesce hardware here: this reversible API has no shutdown owner.
    // SAFETY: The counted, validated installation owns these S-mode CSR observations.
    let current = unsafe { super::hardware::snapshot() };
    if current.status & (1 << 1) != 0 {
        return Err(EfiError::NotReady);
    }
    drop(boot);
    // SAFETY: retained_for_paging observed the completed, immutable single-hart publication.
    let owner = unsafe { &*RETAINED.owner.get() }.ok_or(EfiError::NotReady)?;
    let _preparation = owner.boot.begin_prepare()?;
    // validate_services above checked the current bootstrap/ImageStack and exact trap/root identity.
    // Its ordinary operation guard is now drained; execution leases remain with their real owners.
    // This reservation is only a dry run. EBS must independently establish timer quiescence,
    // Runtime residency and the retained publication's termination contract before sealing.
    Ok(())
}

/// Diagnostics only; a snapshot cannot be used to issue a capability or a handoff proof.
#[cfg(target_arch = "riscv64")]
pub(crate) fn boot_snapshot() -> Result<patina::arch::riscv64_services::boot_lifecycle::BootSnapshot, EfiError> {
    let _boot = retained_for_paging()?;
    // SAFETY: The live counted borrow observed permanent immutable owner publication.
    let owner = unsafe { &*RETAINED.owner.get() }.ok_or(EfiError::NotReady)?;
    Ok(owner.boot.snapshot())
}

/// Copy only the trusted boot identity while a validated, counted owner borrow remains live.
#[cfg(target_arch = "riscv64")]
pub(crate) fn boot_hart_id() -> Result<usize, EfiError> {
    let owner = retained_for_paging()?;
    Ok(owner.platform.0.hart_id)
}

/// Commit entry is private to the CPU coordinator. The caller must already possess real readiness,
/// have drained callbacks and stopped sources, and fail-stop rather than return any error after EXIT.
#[cfg(target_arch = "riscv64")]
pub(crate) unsafe fn begin_ebs_commit()
-> Result<patina::arch::riscv64_services::global::EbsCommitPermit<'static>, EfiError> {
    let boot = retained_for_paging()?;
    boot.address_space.installed_sv39()?;
    // SAFETY: The live retained owner authorizes these read-only S-mode CSR observations.
    let current = unsafe { super::hardware::snapshot() };
    if current.status & (1 << 1) != 0 || current.sie != 0 {
        return Err(EfiError::NotReady);
    }
    drop(boot);
    // SAFETY: The counted validation observed the immutable, permanent, single-hart publication.
    let owner = unsafe { &*RETAINED.owner.get() }.ok_or(EfiError::NotReady)?;
    // SAFETY: The private CPU coordinator supplies the identical retained owner. Its trusted caller
    // established readiness, stopped sources, retained resources and the irreversible fail-stop tail.
    unsafe { patina::arch::riscv64_services::global::begin_ebs_commit(owner) }
}

/// Whether this trap entered after closure. This read-only path grants no Boot SDK or return capability.
/// The existing assembly entry/TrapStack remain resident and unchanged until Loader-owned takeover.
#[cfg(target_arch = "riscv64")]
pub(crate) fn transition_trap_epoch() -> Option<usize> {
    if !RETAINED.available.load(core::sync::atomic::Ordering::Acquire) {
        return None;
    }
    // SAFETY: Acquire sees the immutable permanently retained owner; no ordinary operation is entered.
    let owner = unsafe { &*RETAINED.owner.get() }.as_ref()?;
    owner.boot.transition_trap_epoch()
}
