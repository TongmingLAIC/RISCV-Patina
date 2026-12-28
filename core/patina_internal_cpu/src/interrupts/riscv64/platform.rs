//! Firmware execution ownership: only the admitted boot hart may access this installation.
//! Other physical harts may run the M-mode SEE; they remain HSM STOPPED until OS handoff.
//! After EBS seals Boot admission, OS-started harts initialize independent kernel state and
//! must never call this retained firmware SDK, its stack table, or its Boot Services globals.
//! Permanent platform installation boundary; no token extraction or replacement.
//!
//! SPDX-License-Identifier: Apache-2.0

use super::trap::installation::{IdentityLocation, PlatformDetails, ResidentResources, runtime};
use core::ops::Range;
use patina::{
    arch::riscv64_services::{SupervisorAccess, TimerAccess},
    error::EfiError,
};

#[cfg(target_arch = "riscv64")]
static HANDOFF_CHECK: spin::Once<fn() -> Result<(), EfiError>> = spin::Once::new();

/// Registers the DXE Core's bounded Runtime handoff contract exactly once.
/// A missing callback keeps readiness fail-closed.
#[cfg(target_arch = "riscv64")]
pub fn register_handoff_check(check: fn() -> Result<(), EfiError>) {
    HANDOFF_CHECK.call_once(|| check);
}

/// Resources owned by the actual single-hart platform initializer, not by an untrusted HOB.
pub struct Resources {
    /// Authentic hart identity and permanent resident provider.
    pub hart: usize,
    pub current_hart: fn() -> usize,
    pub identity_state: Range<usize>,
    /// Complete accessible RAM, resident Loader code/data, loaded CPU image and ordinary stack.
    pub ram: Range<usize>,
    pub resident_code: Range<usize>,
    pub resident_data: Range<usize>,
    pub image: Range<usize>,
    pub stack: Range<usize>,
}

/// Installs and permanently retains the real synchronous-trap Runtime, then publishes SDK services.
///
/// # Safety
/// The caller is the trusted S-mode V=0, sole-hart platform initializer. Every supplied range is
/// permanently reserved normal RAM with actual PMP/PMA permissions; the hart identity never changes.
/// The fixed QEMU virt/TCG RAM uses default PMA, equivalent to the platform's WB policy (not MMIO).
/// This assertion is supplied by the reviewed platform initializer, never inferred from HOB bytes or
/// source strings. It grants no cache programming, PBMT, cache maintenance or DMA capability.
/// Mappings and permissions remain valid for the retained owner. The only permitted address-space change
/// after SDK publication is the same installation's private, resource-proved, one-shot Bare-to-Sv39
/// transaction described by `patina::arch::riscv64_services::global::initialize`. That contract is not a
/// page-table/resource proof and does not grant a cache policy or permission to change satp directly.
/// The provider is resident, reads only `identity_state`, and returns the authentic executing hart.
/// `image` contains all CPU code/statics and its linked trap stack. `stack` contains all normal frames.
/// A/Zicsr/Zifencei and SRET are available, CFI/double-trap features are disabled, FS/VS/XS are Off, satp is Bare,
/// and SIE/sie are masked. The resident Direct old vector/sscratch pair remains valid permanently.
/// Supervisor/timer capabilities cover these same resources and lifetime (including mcounteren.TM).
/// No concurrent initializer, CSR writer, migration, uninstall or reclamation is permitted. On any
/// failure after installation starts, fail-stop: reserved static slots are deliberately never reused.
pub unsafe fn install(resources: Resources, supervisor: SupervisorAccess, timer: TimerAccess) -> Result<(), EfiError> {
    // SAFETY: The caller supplies the same permanent resource and capability contract.
    let reservation = unsafe { reserve(resources, supervisor, timer) }?;
    // SAFETY: Same exclusive, masked, permanent installation contract. No token escapes this boundary.
    unsafe { reservation.retain_for_sdk() }?;
    Ok(())
}

/// Additional platform grants activated only after the real CPU Runtime is installed.
/// Supplying a value is an unsafe platform attestation under `prepare`'s contract.
#[derive(Default)]
pub struct InitializationGrants {
    pub timer_frequency: Option<core::num::NonZeroU64>,
    pub coherent_dma: Option<Range<u64>>,
}

struct Prepared {
    reservation: runtime::Reservation,
    grants: InitializationGrants,
}

static BOOTSTRAP: super::bootstrap::Bootstrap<Prepared> = super::bootstrap::Bootstrap::new();

/// Provides permanent resources for the existing CPU initialization entry point.
/// This validates resource bounds without changing stvec/sscratch or publishing Installed services.
/// Duplicate publication, including after a failed activation, is rejected.
///
/// # Safety
/// All `install` obligations apply and remain valid until shutdown, including while Core logs
/// through its separately admitted Early supervisor service. The old vector and matching scratch
/// must remain a valid terminal handler until CPU initialization performs the guarded transition.
/// Every subsequent CPU initialization runs on this same sole, non-migrating hart in the admitted
/// masked Bare state. A supplied timer frequency attests the entire `authorize_timer` contract;
/// a coherent DMA range attests `global::initialize_coherent_dma`'s independent coherency contract.
/// These are platform grants, never authority derived from an untrusted HOB or a frequency value.
/// A CPU initialization failure is terminal; the resources may never be replaced or reclaimed.
pub unsafe fn prepare(
    resources: Resources,
    supervisor: SupervisorAccess,
    timer: TimerAccess,
    grants: InitializationGrants,
) -> Result<(), EfiError> {
    // SAFETY: The caller supplies the same permanent resource and capability contract as install.
    let reservation = unsafe { reserve(resources, supervisor, timer) }?;
    // SAFETY: The caller retains all resources on the sole issuing hart through CPU initialization.
    unsafe { BOOTSTRAP.publish(Prepared { reservation, grants }) }
}

/// Called only by the architecture CPU facade; no platform callback enters generic Core state.
pub(super) fn initialize_cpu() -> Result<(), EfiError> {
    BOOTSTRAP.initialize(
        |prepared| {
            // SAFETY: prepare permanently retained the old handler, resources and capabilities on this
            // hart. The existing installer independently checks live state before changing any CSR.
            unsafe { prepared.reservation.retain_for_sdk() }?;
            if let Some(frequency) = prepared.grants.timer_frequency {
                // SAFETY: This independent timer grant was attested at the unsafe prepare boundary.
                unsafe { authorize_timer(frequency.get()) }?;
            }
            if let Some(ram) = prepared.grants.coherent_dma {
                // SAFETY: This independent DMA grant was attested at the unsafe prepare boundary.
                unsafe { patina::arch::riscv64_services::global::initialize_coherent_dma(ram) }?;
            }
            Ok(())
        },
        runtime::validate_retained,
    )
}

unsafe fn reserve(
    resources: Resources,
    supervisor: SupervisorAccess,
    timer: TimerAccess,
) -> Result<runtime::Reservation, EfiError> {
    let details = PlatformDetails {
        hart_id: resources.hart,
        current_hart: resources.current_hart,
        current_hart_location: IdentityLocation::Resident,
        current_hart_state: Some(resources.identity_state),
        default_pma_wb: true,
        ram: resources.ram,
        resident: ResidentResources { code: resources.resident_code, data: resources.resident_data },
        image: resources.image,
        stack: resources.stack,
        platform_source: "Reviewed single-hart S-mode initializer; no CFI/double trap; integer codegen",
        memory_source: "Permanent normal RAM reservations; fixed QEMU/OpenSBI PMP/PMA contract",
        identity_source: "Resident identity initialized from the OpenSBI boot hart argument",
        floating_point: None,
    };
    let capabilities = runtime::Capabilities { supervisor: Some(supervisor), timer: Some(timer), ..Default::default() };
    // SAFETY: The caller establishes the complete resource, permission and lifetime contract above.
    let reservation = unsafe { runtime::Reservation::reserve(details, capabilities) }?;
    Ok(reservation)
}

/// Read-only identity observations of the *actual* retained owner, never installation authority.
/// A successful call revalidates the token, executing hart and live trap CSR pairing.
pub fn retained_identity() -> Result<(usize, usize), EfiError> {
    runtime::retained_identity()
}

/// Returns the authentic boot hart from the validated retained platform, not a HOB claim.
/// This read-only Boot Services operation holds admission until the identity has been copied.
#[cfg(target_arch = "riscv64")]
pub fn boot_hart_id() -> Result<usize, EfiError> {
    runtime::boot_hart_id()
}

/// Attests the fixed single-hart SBI TIME and masked-WFI wake contract.
///
/// # Safety
/// The trusted platform owns this hart's timer exclusively until firmware shutdown. SBI TIME
/// is present, STIP is delegated, time advances at exactly `frequency`, and WFI with STIE set
/// wakes for pending timer interrupts even with SIE clear. M-mode permits WFI and routes S-mode
/// ecalls back to firmware. No competing comparator/CSR writer, migration or hotplug is allowed.
/// This is not derived from `TimerAccess`, a driver request, or an untrusted HOB.
#[cfg(target_arch = "riscv64")]
pub unsafe fn authorize_timer(frequency: u64) -> Result<(), EfiError> {
    runtime::retained_token()?.authorize_timer(frequency)
}

/// Programs only an already attested retained timer, in the exact installed Sv39 address space.
/// Caller must mask global interrupts; this never grants a new source or owner.
#[cfg(target_arch = "riscv64")]
pub fn set_timer_period(period_100ns: u64) -> Result<(), EfiError> {
    runtime::retained_token()?.timer_period(period_100ns)
}

/// Takes elapsed IRQ time on a validated normal stack, with global interrupts masked.
/// No synthetic ticks are generated; zero means no hard IRQ time has been published.
#[cfg(target_arch = "riscv64")]
pub fn take_timer_time() -> Result<u64, EfiError> {
    runtime::retained_token()?.timer_drain()
}

/// A single normal-stack idle window, not permanent sleep authority.
#[cfg(target_arch = "riscv64")]
pub struct IdleLease(runtime::RetainedBoot);

#[cfg(target_arch = "riscv64")]
impl Drop for IdleLease {
    fn drop(&mut self) {
        self.0.end_idle();
    }
}

/// Opens one idle window for the Core's masked final-check/WFI handoff.
///
/// # Safety
/// The trusted Core caller must be at logical `TPL_APPLICATION` before WFI, on its validated
/// ordinary stack, with no allocator, page-table, event or other non-sleepable lock held.
/// It must keep SIE clear from its final event check through SDK WFI and recheck events
/// after return. The lease may not escape this synchronous idle call or be forgotten.
/// Ordinary drivers cannot safely issue this grant from an arbitrary critical section.
#[cfg(target_arch = "riscv64")]
pub unsafe fn prepare_idle() -> Result<IdleLease, EfiError> {
    let token = runtime::retained_token()?;
    token.begin_idle()?;
    Ok(IdleLease(token))
}

/// Checks readiness before the irreversible EBS boundary; currently fails closed.
/// Admission preparation alone does not establish timer quiescence, Runtime residency or
/// termination of retained SDK references. Active return resources must remain resident;
/// pre-return destruction of page tables or coroutine stacks is not required.
/// Never infer readiness from a MapKey, identity observation or an untrusted loader request.
#[cfg(target_arch = "riscv64")]
#[inline(never)]
pub fn require_handoff_ready() -> Result<(), EfiError> {
    // boot_snapshot validates the installed owner/hart under one counted borrow.
    // It grants no retirement authority; the observed epoch is not a commit permit.
    let snapshot = runtime::boot_snapshot()?;
    if !snapshot.accepting || snapshot.sealed || snapshot.in_flight != 1 || snapshot.execution_residents == 0 {
        return Err(EfiError::NotReady);
    }
    // The DXE Core callback checks the bounded Runtime contract for this actual image. Admission
    // observations must never bypass that contract, and an unregistered callback remains NotReady.
    HANDOFF_CHECK.get().ok_or(EfiError::NotReady)?()
}

/// Attempts a reversible admission-only dry run on the installed Sv39 owner.
/// Active operation guards reject without waiting; validated execution leases remain resident.
/// Success restores admission and does not grant EBS readiness, stop a timer or retire resources.
#[cfg(target_arch = "riscv64")]
pub fn prepare_handoff() -> Result<(), EfiError> {
    runtime::prepare_handoff()
}

/// Read-only Boot admission diagnostics, never resource-transfer or Runtime authority.
#[cfg(target_arch = "riscv64")]
pub fn boot_snapshot() -> Result<patina::arch::riscv64_services::boot_lifecycle::BootSnapshot, EfiError> {
    runtime::boot_snapshot()
}

/// Unique internal EBS tail authority. This is not an EFI service, readiness proof or resource owner.
/// An unfinished permit is terminal; neither Drop nor completion can reopen ordinary SDK admission.
#[cfg(target_arch = "riscv64")]
#[must_use]
pub struct EbsCommitPermit(Option<patina::arch::riscv64_services::global::EbsCommitPermit<'static>>);

#[cfg(target_arch = "riscv64")]
impl EbsCommitPermit {
    /// Masks interrupts using the narrow installed capability, not a new ordinary BootGuard.
    pub fn disable_interrupts(&self) {
        if self.0.as_ref().is_none_or(|permit| permit.disable_interrupts().is_err()) {
            ebs_fail_stop();
        }
    }

    /// Invalidates the one-shot capability while keeping admission closed and resources retained.
    pub fn finish(mut self) {
        let Some(permit) = self.0.take() else { ebs_fail_stop() };
        if permit.finish().is_err() {
            ebs_fail_stop();
        }
    }
}

#[cfg(target_arch = "riscv64")]
impl Drop for EbsCommitPermit {
    fn drop(&mut self) {
        if self.0.is_some() {
            ebs_fail_stop();
        }
    }
}

/// Acquires the EBS-only capability after rechecking the real readiness gate.
///
/// # Safety
/// Only the trusted public EBS tail may call this, after final MapKey/freeze validation and all
/// callbacks, logs, TPL restoration and other ordinary SDK work. Interrupt sources must be stopped,
/// SIE masked and old execution resources retained. A failure after EXIT must be terminal, not retry.
#[cfg(target_arch = "riscv64")]
pub unsafe fn begin_ebs_commit() -> Result<EbsCommitPermit, EfiError> {
    require_handoff_ready()?;
    // Readiness takes ordinary TPL locks whose restoration may enable SIE. All callbacks
    // have now completed; mask again through the installed SDK before closing admission.
    // The CPU coordinator still independently checks both SIE and every local source.
    patina::arch::riscv64_services::global::disable_interrupts()?;
    // SAFETY: The trusted EBS caller supplies the readiness, callback and source-stop contract above.
    unsafe { runtime::begin_ebs_commit() }.map(|permit| EbsCommitPermit(Some(permit)))
}

/// Resident, stackless terminal path. It never logs, allocates, takes ordinary locks or returns.
#[cfg(target_arch = "riscv64")]
pub fn ebs_fail_stop() -> ! {
    unsafe extern "C" {
        fn patina_riscv64_trap_halt() -> !;
    }
    // SAFETY: This resident terminal assembly releases nothing and cannot resume invalid execution.
    unsafe { patina_riscv64_trap_halt() }
}
