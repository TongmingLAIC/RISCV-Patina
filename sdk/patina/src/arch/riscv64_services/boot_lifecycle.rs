//! Revocable admission, not resource ownership or permission to change CPU state.
//!
//! A single atomic word linearizes entry against closure. Preparation never waits for an IRQ or
//! an interrupted caller: it rejects while any operation guard is live. Execution residency is counted
//! separately and grants no permission to enter another service. Both counts share the admission atomic.
//! No retirement/Ready issuer exists until an independent resource-transfer proof is implemented.
//!
//! SPDX-License-Identifier: Apache-2.0

use crate::error::EfiError;
use core::{
    marker::PhantomData,
    sync::atomic::{AtomicUsize, Ordering},
};

const PREPARING: usize = 1;
const QUIESCED: usize = 2;
#[cfg(any(target_arch = "riscv64", test))]
const COMMITTING: usize = 3;
const PHASE_MASK: usize = 3;
const GUARD: usize = 4;
// Split the remaining bits between operations and execution residents. A count cannot carry
// into its neighbour; conversion and admission closure share this one atomic word.
const RESIDENT: usize = 1 << (2 + (usize::BITS - 2) / 2);
const OPERATION_MASK: usize = (RESIDENT - 1) & !PHASE_MASK;

/// Permanent admission record. This does not own any reclaimable page, CSR or stack.
/// Storage and callers must remain resident; closing admission does not end existing Rust references.
pub struct BootLifecycle {
    state: AtomicUsize,
    epoch: AtomicUsize,
}

/// A whole-operation borrow. Deliberately neither Send, Sync nor Clone.
#[must_use]
pub struct BootGuard<'a> {
    lifecycle: &'a BootLifecycle,
    _hart: PhantomData<*mut ()>,
}

/// Residency accounting for an already-owned execution resource, not a Boot operation.
/// The resource owner must still enforce mappings, identity, revocation and Drop ordering.
/// Deliberately neither Send, Sync nor Clone; dropping it never reopens admission.
#[must_use]
pub struct ExecutionLease<'a> {
    lifecycle: &'a BootLifecycle,
    _hart: PhantomData<*mut ()>,
}

/// Unique reversible preparation. No CSR, timer or allocator mutation is authorized by this ticket.
#[must_use]
pub struct Preparation<'a> {
    lifecycle: &'a BootLifecycle,
    _hart: PhantomData<*mut ()>,
}

/// Private admission capability used only by the installed SDK commit wrapper.
/// It cannot enter services, reopen admission or authorize retirement of any resource.
#[must_use]
#[cfg(any(target_arch = "riscv64", test))]
pub(crate) struct CommitLease<'a> {
    lifecycle: &'a BootLifecycle,
    epoch: usize,
    _hart: PhantomData<*mut ()>,
}

/// Read-only observations, not an issuer of capabilities or resource-transfer evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootSnapshot {
    /// Admission is closed while preparing or quiesced.
    pub accepting: bool,
    /// Number of whole-operation borrows, excluding execution residency.
    pub in_flight: usize,
    /// Number of execution leases. This is accounting, not evidence that their resources are safe.
    pub execution_residents: usize,
    /// Monotonic preparation identity; rollback never reuses an epoch.
    pub epoch: usize,
    /// Irreversibly closed by this admission record, not a hardware quiescence claim.
    pub sealed: bool,
}

impl Default for BootLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl BootLifecycle {
    /// Creates an admission record; grants no architectural or platform authority.
    pub const fn new() -> Self {
        Self { state: AtomicUsize::new(0), epoch: AtomicUsize::new(0) }
    }

    // Use the same CAS primitive as enter on both pinned Host and RV64 firmware toolchains.
    fn update_state(&self, update: impl Fn(usize) -> Option<usize>) -> Result<usize, usize> {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            let next = update(state).ok_or(state)?;
            match self.state.compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(previous) => return Ok(previous),
                Err(current) => state = current,
            }
        }
    }

    /// Enters only while open. Callers must independently validate hardware identity under the guard.
    pub fn enter(&self) -> Result<BootGuard<'_>, EfiError> {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & PHASE_MASK != 0 {
                return Err(EfiError::NotReady);
            }
            if state & OPERATION_MASK == OPERATION_MASK {
                return Err(EfiError::OutOfResources);
            }
            let next = state + GUARD;
            match self.state.compare_exchange_weak(state, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(BootGuard { lifecycle: self, _hart: PhantomData }),
                Err(current) => state = current,
            }
        }
    }

    /// Rejects, rather than waits, if any operation (including nested calls, IRQ or idle) is live.
    /// Existing execution residents remain counted but do not prevent closing new entry atomically.
    /// The caller must separately validate their resources before any irreversible shutdown work.
    pub fn begin_prepare(&self) -> Result<Preparation<'_>, EfiError> {
        self.update_state(|state| (state & (PHASE_MASK | OPERATION_MASK) == 0).then_some(state | PREPARING))
            .map_err(|_| EfiError::NotReady)?;
        let Some(epoch) = self.epoch.load(Ordering::Acquire).checked_add(1) else {
            self.state.fetch_xor(PREPARING | QUIESCED, Ordering::AcqRel);
            return Err(EfiError::OutOfResources);
        };
        // The unique PREPARING owner is the sole epoch writer, including across rollback.
        self.epoch.store(epoch, Ordering::Release);
        Ok(Preparation { lifecycle: self, _hart: PhantomData })
    }

    /// Read-only selection of the terminal trap contract during preparation, commit and termination.
    /// This grants neither a `BootGuard` nor permission to resume or reclaim any resource.
    pub fn transition_trap_epoch(&self) -> Option<usize> {
        let state = self.state.load(Ordering::Acquire);
        (state & PHASE_MASK != 0).then(|| self.epoch.load(Ordering::Acquire))
    }

    /// Snapshot for diagnostics only. No cross-field transactional identity is implied.
    pub fn snapshot(&self) -> BootSnapshot {
        let state = self.state.load(Ordering::Acquire);
        BootSnapshot {
            accepting: state & PHASE_MASK == 0,
            in_flight: (state & OPERATION_MASK) / GUARD,
            execution_residents: state / RESIDENT,
            epoch: self.epoch.load(Ordering::Acquire),
            sealed: state & QUIESCED != 0,
        }
    }
}

impl Preparation<'_> {
    /// Prevents rollback before the caller starts any irreversible operation.
    /// This seals admission only: it does not claim escrow, hardware quiescence, Ready or OS ownership.
    pub fn seal(self) {
        // No operation can enter while PREPARING. Residents may drop independently.
        self.lifecycle.state.fetch_xor(PREPARING | QUIESCED, Ordering::AcqRel);
    }
}

#[cfg(any(target_arch = "riscv64", test))]
impl<'a> Preparation<'a> {
    /// The installed-owner wrapper must validate identity and hardware before calling this.
    pub(crate) fn commit(self) -> CommitLease<'a> {
        let epoch = self.lifecycle.epoch.load(Ordering::Acquire);
        // Only this unique preparation can change PREPARING to COMMITTING. Resident drops
        // preserve the phase; ordinary admission is already closed and stays closed forever.
        self.lifecycle.state.fetch_or(QUIESCED, Ordering::AcqRel);
        CommitLease { lifecycle: self.lifecycle, epoch, _hart: PhantomData }
    }
}

#[cfg(any(target_arch = "riscv64", test))]
impl CommitLease<'_> {
    pub(crate) fn validate(&self, lifecycle: &BootLifecycle, epoch: usize) -> Result<(), EfiError> {
        if !core::ptr::eq(self.lifecycle, lifecycle)
            || self.epoch != epoch
            || lifecycle.epoch.load(Ordering::Acquire) != epoch
            || lifecycle.state.load(Ordering::Acquire) & PHASE_MASK != COMMITTING
        {
            return Err(EfiError::AccessDenied);
        }
        Ok(())
    }

    pub(crate) fn epoch(&self) -> usize {
        self.epoch
    }

    pub(crate) fn finish(self) -> Result<(), EfiError> {
        self.validate(self.lifecycle, self.epoch)?;
        self.lifecycle.state.fetch_and(!PREPARING, Ordering::AcqRel);
        Ok(())
    }
}

impl Drop for Preparation<'_> {
    fn drop(&mut self) {
        // Only uncommitted preparation can reopen admission. In particular seal never rolls back.
        let _ = self.lifecycle.update_state(|state| (state & PHASE_MASK == PREPARING).then_some(state & !PHASE_MASK));
    }
}

impl<'a> BootGuard<'a> {
    /// Registers residency while this operation remains counted until its normal Drop.
    /// This permits fallible resource registration without an uncounted admission window or an
    /// orphaned credential. It establishes no resource ownership: the caller must validate the
    /// resource under this guard and retain its existing revocation credential alongside the lease.
    pub fn retain_execution(&self) -> Result<ExecutionLease<'a>, EfiError> {
        self.lifecycle
            .update_state(|state| {
                if state & PHASE_MASK != 0 || state / RESIDENT == usize::MAX / RESIDENT {
                    None
                } else {
                    // The caller keeps this operation counted throughout fallible resource registration.
                    Some(state + RESIDENT)
                }
            })
            .map_err(|_| EfiError::OutOfResources)?;
        Ok(ExecutionLease { lifecycle: self.lifecycle, _hart: PhantomData })
    }
}

impl Drop for ExecutionLease<'_> {
    fn drop(&mut self) {
        self.lifecycle.state.fetch_sub(RESIDENT, Ordering::Release);
    }
}

impl Drop for BootGuard<'_> {
    fn drop(&mut self) {
        // Preparation cannot close while a guard is live, so no terminal resource state is reachable here.
        self.lifecycle.state.fetch_sub(GUARD, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transition_traps_never_obtain_boot_admission_or_a_resume_grant() {
        let boot = BootLifecycle::new();
        assert_eq!(boot.transition_trap_epoch(), None);
        let preparation = boot.begin_prepare().unwrap();
        assert_eq!(boot.transition_trap_epoch(), Some(1));
        assert!(boot.enter().is_err());
        drop(preparation);
        assert_eq!(boot.transition_trap_epoch(), None);
        let permit = boot.begin_prepare().unwrap().commit();
        assert_eq!(boot.transition_trap_epoch(), Some(2));
        assert!(boot.enter().is_err());
        permit.finish().unwrap();
        assert_eq!(boot.transition_trap_epoch(), Some(2));
        assert!(boot.enter().is_err());
    }

    #[test]
    fn commit_lease_is_bound_to_record_and_epoch_and_never_opens_services() {
        let boot = BootLifecycle::new();
        let other = BootLifecycle::new();
        let resident = boot.enter().unwrap().retain_execution().unwrap();
        let commit = boot.begin_prepare().unwrap().commit();
        assert!(boot.snapshot().sealed);
        assert!(boot.enter().is_err());
        assert!(boot.begin_prepare().is_err());
        assert!(commit.validate(&boot, commit.epoch()).is_ok());
        assert!(commit.validate(&other, commit.epoch()).is_err());
        assert!(commit.validate(&boot, commit.epoch() + 1).is_err());
        assert_eq!(boot.snapshot().execution_residents, 1);
        commit.finish().unwrap();
        assert!(boot.snapshot().sealed);
        assert!(boot.enter().is_err());
        drop(resident);
        assert_eq!(boot.snapshot().execution_residents, 0);
    }

    #[test]
    fn abandoned_commit_is_irreversible_and_cannot_issue_a_second_permit() {
        let boot = BootLifecycle::new();
        {
            let _commit = boot.begin_prepare().unwrap().commit();
        }
        assert!(boot.snapshot().sealed);
        assert!(boot.begin_prepare().is_err());
        assert!(boot.enter().is_err());
    }

    #[test]
    fn changed_epoch_rejects_an_existing_commit_lease() {
        let boot = BootLifecycle::new();
        let commit = boot.begin_prepare().unwrap().commit();
        boot.epoch.fetch_add(1, Ordering::AcqRel);
        assert!(commit.validate(&boot, commit.epoch()).is_err());
        assert!(commit.finish().is_err());
        assert!(boot.snapshot().sealed);
    }

    #[test]
    fn nested_guards_cover_the_whole_operation_and_block_preparation() {
        let lifecycle = BootLifecycle::new();
        let outer = lifecycle.enter().unwrap();
        let inner = lifecycle.enter().unwrap();
        assert_eq!(lifecycle.snapshot().in_flight, 2);
        assert!(matches!(lifecycle.begin_prepare(), Err(EfiError::NotReady)));
        assert!(lifecycle.snapshot().accepting);
        drop(inner);
        assert!(lifecycle.begin_prepare().is_err());
        drop(outer);
        assert_eq!(lifecycle.snapshot().in_flight, 0);
        let preparation = lifecycle.begin_prepare().unwrap();
        assert!(matches!(lifecycle.enter(), Err(EfiError::NotReady)));
        assert!(lifecycle.begin_prepare().is_err());
        drop(preparation);
        assert!(lifecycle.enter().is_ok());
        assert_eq!(lifecycle.snapshot().epoch, 1);
        drop(lifecycle.begin_prepare().unwrap());
        assert_eq!(lifecycle.snapshot().epoch, 2);
    }

    #[test]
    fn sealed_preparation_cannot_reopen_or_issue_a_ready_claim() {
        let lifecycle = BootLifecycle::new();
        lifecycle.begin_prepare().unwrap().seal();
        assert!(lifecycle.snapshot().sealed);
        assert!(!lifecycle.snapshot().accepting);
        assert!(lifecycle.enter().is_err());
        assert!(lifecycle.begin_prepare().is_err());
    }

    #[test]
    fn checked_counter_and_epoch_exhaustion_fail_closed() {
        let lifecycle = BootLifecycle::new();
        lifecycle.state.store(usize::MAX & !PHASE_MASK, Ordering::Relaxed);
        assert!(matches!(lifecycle.enter(), Err(EfiError::OutOfResources)));
        lifecycle.state.store(0, Ordering::Relaxed);
        lifecycle.epoch.store(usize::MAX, Ordering::Relaxed);
        assert!(matches!(lifecycle.begin_prepare(), Err(EfiError::OutOfResources)));
        assert!(lifecycle.snapshot().sealed);
        assert!(lifecycle.enter().is_err());
    }

    #[test]
    fn independent_records_do_not_authorize_or_close_each_other() {
        let boot = BootLifecycle::new();
        let independent = BootLifecycle::new();
        boot.begin_prepare().unwrap().seal();
        assert!(independent.enter().is_ok());
        // This tests record independence, not a firmware Runtime owner or CSR proof.
    }

    #[test]
    fn execution_residency_allows_preparation_but_never_new_operations() {
        let boot = BootLifecycle::new();
        let resident = boot.enter().unwrap().retain_execution().unwrap();
        assert_eq!(boot.snapshot().in_flight, 0);
        assert_eq!(boot.snapshot().execution_residents, 1);
        let preparation = boot.begin_prepare().unwrap();
        assert!(boot.enter().is_err());
        assert!(boot.begin_prepare().is_err());
        drop(preparation);
        assert!(boot.snapshot().accepting);
        assert_eq!(boot.snapshot().execution_residents, 1);
        boot.begin_prepare().unwrap().seal();
        drop(resident);
        assert!(boot.snapshot().sealed);
        assert_eq!(boot.snapshot().execution_residents, 0);
        assert!(boot.enter().is_err());
        assert!(boot.begin_prepare().is_err());
    }

    #[test]
    fn unrelated_operation_blocks_even_with_a_registered_resident() {
        let boot = BootLifecycle::new();
        let resident = boot.enter().unwrap().retain_execution().unwrap();
        let operation = boot.enter().unwrap();
        assert!(boot.begin_prepare().is_err());
        assert_eq!(boot.snapshot().epoch, 0);
        drop(operation);
        let preparation = boot.begin_prepare().unwrap();
        drop(resident);
        drop(preparation);
        assert!(boot.snapshot().accepting);
        assert_eq!(boot.snapshot().execution_residents, 0);
    }

    #[test]
    fn resident_overflow_does_not_consume_an_operation_or_reopen_admission() {
        let boot = BootLifecycle::new();
        boot.state.store(usize::MAX & !(PHASE_MASK | OPERATION_MASK), Ordering::Relaxed);
        assert!(matches!(boot.enter().unwrap().retain_execution(), Err(EfiError::OutOfResources)));
        assert_eq!(boot.snapshot().in_flight, 0);
        assert_eq!(boot.snapshot().execution_residents, usize::MAX / RESIDENT);
    }

    #[test]
    fn resident_drop_and_closure_preserve_each_others_state() {
        use std::sync::{Arc, Barrier};
        for _ in 0..64 {
            let boot = Arc::new(BootLifecycle::new());
            let barrier = Arc::new(Barrier::new(2));
            let other = boot.clone();
            let start = barrier.clone();
            let thread = std::thread::spawn(move || {
                let resident = other.enter().unwrap().retain_execution().unwrap();
                start.wait();
                drop(resident);
            });
            barrier.wait();
            boot.begin_prepare().unwrap().seal();
            thread.join().unwrap();
            assert_eq!(boot.snapshot().execution_residents, 0);
            assert!(boot.snapshot().sealed);
            assert!(boot.enter().is_err());
        }
    }

    #[test]
    fn entry_and_closure_share_one_linearization_point() {
        use std::sync::{Arc, Barrier};
        for _ in 0..64 {
            let lifecycle = Arc::new(BootLifecycle::new());
            let barrier = Arc::new(Barrier::new(2));
            let other = lifecycle.clone();
            let start = barrier.clone();
            let thread = std::thread::spawn(move || {
                start.wait();
                if let Ok(guard) = other.enter() {
                    assert!(other.snapshot().accepting);
                    std::thread::yield_now();
                    assert!(!other.snapshot().sealed);
                    drop(guard);
                }
            });
            barrier.wait();
            if let Ok(preparation) = lifecycle.begin_prepare() {
                assert_eq!(lifecycle.snapshot().in_flight, 0);
                preparation.seal();
            }
            thread.join().unwrap();
        }
    }
}
