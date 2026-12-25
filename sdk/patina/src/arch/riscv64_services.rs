//! Scoped native RV64 services backed by explicit platform authority.
//!
//! This is a candidate platform boundary, not an implementation of the complete SDK ArchSupport contract.
//! Tokens are hart-local and non-cloneable. Their unsafe issuer must keep permissions and resources valid even
//! if tokens are forgotten. Source text records provenance; it neither grants nor authenticates permission.
//!
//! SPDX-License-Identifier: Apache-2.0

/// Permanent single-hart publication after real CPU installation.
pub mod global;

/// Whole-operation Boot admission shared by the installed SDK and its CPU owner.
pub mod boot_lifecycle;

/// Restricted pre-Core CSR access, independent of installation and Runtime publication.
pub mod early;

#[cfg(any(target_arch = "riscv64", test))]
mod coherent_dma;

use crate::error::EfiError;
use core::{
    marker::PhantomData,
    num::{NonZeroU32, NonZeroU64},
};

/// Authority for supervisor status reads and interrupt masking on the issuing hart.
pub struct SupervisorAccess {
    source: &'static str,
    _hart: PhantomData<*mut ()>,
}

impl SupervisorAccess {
    /// Records authority established by the platform initializer.
    ///
    /// # Safety
    /// The issuer must guarantee RV64 S-mode, V=0 and permitted sstatus access on this hart. Masking SIE must
    /// be legal at every use, with valid resident exception code, data and stacks. These guarantees and source
    /// storage must survive all references and lost tokens; no hart migration or concurrent CSR owner is permitted.
    /// A private address-space transition must preserve these resources and permissions as required by
    /// `global::initialize`; this capability does not authorize that transition.
    /// This does not authorize enabling interrupts, servicing IRQs or sleeping.
    pub unsafe fn establish(source: &'static str) -> Result<Self, EfiError> {
        if source.is_empty() {
            return Err(EfiError::InvalidParameter);
        }
        Ok(Self { source, _hart: PhantomData })
    }

    /// Returns the issuer's diagnostic provenance, not an authentication result.
    pub fn source(&self) -> &'static str {
        self.source
    }
}

/// Authority to read time; frequency is independent and may remain unknown.
pub struct TimerAccess {
    source: &'static str,
    frequency: Option<NonZeroU64>,
    _hart: PhantomData<*mut ()>,
}

impl TimerAccess {
    /// Records counter access established by the platform initializer.
    ///
    /// # Safety
    /// The issuer must guarantee RV64 S-mode time access or transparent emulation on the issuing hart for
    /// every use, including higher-privilege counter controls. Source storage and permission must survive
    /// lost tokens; no hart migration is permitted. The private address-space transition described by
    /// `global::initialize` must preserve those resources and counter permissions; this token cannot
    /// authorize it. A DTB, source string or successful read is not authority.
    /// Any supplied frequency must be genuine and stable. None means unknown, not lack of access.
    pub unsafe fn establish(source: &'static str, frequency: Option<NonZeroU64>) -> Result<Self, EfiError> {
        if source.is_empty() {
            return Err(EfiError::InvalidParameter);
        }
        Ok(Self { source, frequency, _hart: PhantomData })
    }

    /// Returns the known counter frequency, independently of its access permission.
    pub fn frequency(&self) -> Option<NonZeroU64> {
        self.frequency
    }

    /// Returns diagnostic provenance, not an authentication result.
    pub fn source(&self) -> &'static str {
        self.source
    }
}

/// A borrowed set of native services. It cannot outlive, clone or transfer its hart-local authority.
/// No general IRQ, WFI, `CacheMgmt` or DMA service can be obtained from this partial set.
pub struct Services<'a> {
    _supervisor: &'a SupervisorAccess,
    timer: Option<&'a TimerAccess>,
}

impl<'a> Services<'a> {
    /// Borrows established authority. The resource owner decides when this view may be issued.
    pub fn borrow(supervisor: &'a SupervisorAccess, timer: Option<&'a TimerAccess>) -> Self {
        Self { _supervisor: supervisor, timer }
    }

    /// Reads SIE, not SPIE or an IRQ readiness indication.
    #[cfg(target_arch = "riscv64")]
    #[inline(never)]
    pub fn interrupts_enabled(&self) -> bool {
        // SAFETY: The borrowed authority guarantees hart-local S-mode CSR access.
        unsafe { super::riscv64::interrupts_enabled() }
    }

    /// Masks SIE without changing sie or claiming a complete interrupt-manager implementation.
    #[cfg(target_arch = "riscv64")]
    #[inline(never)]
    pub fn disable_interrupts(&self) {
        // SAFETY: The borrowed authority guarantees access and permits masking in this environment.
        unsafe { super::riscv64::disable_interrupts() }
    }

    /// Reads all 64 time bits. Missing authority is rejected before executing rdtime.
    #[cfg(target_arch = "riscv64")]
    #[inline(never)]
    pub fn timer_value(&self) -> Result<u64, EfiError> {
        self.timer.ok_or(EfiError::Unsupported)?;
        // SAFETY: A TimerAccess can only be issued with a persistent, hart-local time-read guarantee.
        Ok(unsafe { super::riscv64::get_timer_value() })
    }

    /// Distinguishes a permitted counter with unknown frequency from an unavailable counter.
    pub fn timer_frequency(&self) -> Result<Option<NonZeroU64>, EfiError> {
        self.timer.map(TimerAccess::frequency).ok_or(EfiError::Unsupported)
    }
}

/// Queries the separately authorized coherent-DMA alignment, never inferred from timer or Zicbom access.
///
/// Without a retained platform grant this remains Unsupported, including on an installed CPU.
pub fn cache_writeback_granule() -> Result<NonZeroU32, EfiError> {
    #[cfg(target_arch = "riscv64")]
    {
        let _guard = global::boot_guard()?;
        coherent_dma::PLATFORM.alignment(global::validate_owner)
    }
    #[cfg(not(target_arch = "riscv64"))]
    Err(EfiError::Unsupported)
}

#[cfg(any(target_arch = "riscv64", test))]
pub(crate) fn flush_coherent_dma(
    start: u64,
    length: u64,
    flush_type: crate::pi::protocol::cpu_arch::CpuFlushType,
) -> Result<(), EfiError> {
    #[cfg(target_arch = "riscv64")]
    {
        let _guard = global::boot_guard()?;
        coherent_dma::PLATFORM.flush(start, length, flush_type, global::validate_owner)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = flush_type;
        start.checked_add(length).ok_or(EfiError::DeviceError)?;
        Err(EfiError::Unsupported)
    }
}

/// Terminal path for an illegal infallible SDK call or unsafe state change. No logger or CSR access.
#[cfg(target_arch = "riscv64")]
#[inline(never)]
pub(crate) fn terminal() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Reads real SIE through the existing installed owner, otherwise the restricted Early authority.
/// An incomplete Runtime publication returns NotReady; it never manufactures an Early answer.
#[cfg(target_arch = "riscv64")]
pub fn interrupts_enabled() -> Result<bool, EfiError> {
    if global::started() { global::interrupts_enabled() } else { early::interrupts_enabled() }
}

/// Masks real SIE after validating the current Early or installed Runtime contract.
#[cfg(target_arch = "riscv64")]
pub fn disable_interrupts() -> Result<(), EfiError> {
    if global::started() { global::disable_interrupts() } else { early::with_interrupts_disabled(|| ()) }
}

/// State-aware serial critical section; this is not an SMP lock or a general IRQ capability.
#[cfg(target_arch = "riscv64")]
pub(crate) fn with_interrupts_disabled<F, R>(f: F) -> Result<R, EfiError>
where
    F: FnOnce() -> R,
{
    if global::started() { global::with_interrupts_disabled(f) } else { early::with_interrupts_disabled(f) }
}

// Keep both timer queries on the same one-way publication boundary. Errors from the selected
// Installed path are returned directly; they never trigger an Early retry.
#[cfg(any(target_arch = "riscv64", test))]
fn dispatch_timer<R>(
    installed_started: bool,
    early: impl FnOnce() -> Result<R, EfiError>,
    installed: impl FnOnce() -> Result<R, EfiError>,
) -> Result<R, EfiError> {
    if installed_started { installed() } else { early() }
}

/// Dispatches timer reads to exactly one published authority.
///
/// Before Runtime publication, Early is the only permitted source. Once publication starts, this
/// function never falls back to Early: `PUBLISHING` returns `NotReady`, and `AVAILABLE` delegates
/// to the validated Installed owner and its retained service view.
#[cfg(target_arch = "riscv64")]
pub fn timer_value() -> Result<u64, EfiError> {
    dispatch_timer(global::started(), early::timer_value, global::timer_value)
}

/// Returns None only when the selected retained timer authority has an unknown frequency.
///
/// The same Early-to-Installed state boundary as [`timer_value`] applies; an invalid owner error
/// is propagated rather than bypassed by reading the Early capability.
#[cfg(target_arch = "riscv64")]
pub fn timer_frequency() -> Result<Option<NonZeroU64>, EfiError> {
    dispatch_timer(global::started(), early::timer_frequency, global::timer_frequency)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_provenance_is_rejected_without_creating_authority() {
        // SAFETY: Empty inputs are rejected before any authority or CSR operation exists.
        assert!(matches!(unsafe { SupervisorAccess::establish("") }, Err(EfiError::InvalidParameter)));
        // SAFETY: Same rejection-only path; this is not host hardware authorization.
        assert!(matches!(unsafe { TimerAccess::establish("", None) }, Err(EfiError::InvalidParameter)));
    }

    #[test]
    fn permission_and_unknown_frequency_are_distinct() {
        // Policy fixtures only: never execute privileged hardware operations on the host.
        let supervisor = SupervisorAccess { source: "policy fixture", _hart: PhantomData };
        let timer = TimerAccess { source: "policy fixture", frequency: None, _hart: PhantomData };
        assert_eq!(Services::borrow(&supervisor, None).timer_frequency(), Err(EfiError::Unsupported));
        assert_eq!(Services::borrow(&supervisor, Some(&timer)).timer_frequency(), Ok(None));
        assert_eq!(supervisor.source(), "policy fixture");
        assert_eq!(timer.source(), "policy fixture");
    }

    #[test]
    fn known_frequency_is_preserved_without_substitution() {
        let supervisor = SupervisorAccess { source: "policy fixture", _hart: PhantomData };
        let frequency = NonZeroU64::new(10_000_000);
        let timer = TimerAccess { source: "policy fixture", frequency, _hart: PhantomData };
        assert_eq!(Services::borrow(&supervisor, Some(&timer)).timer_frequency(), Ok(frequency));
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    #[test]
    fn missing_dma_capability_is_unsupported() {
        assert_eq!(cache_writeback_granule(), Err(EfiError::Unsupported));
    }
}
