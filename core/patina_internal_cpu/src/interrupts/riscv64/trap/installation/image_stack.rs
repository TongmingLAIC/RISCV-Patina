//! Bounded, allocation-free stack leases within one single-hart retained installation.
//!
//! No address-based public issuer exists. The native adapter admits only a Core-owned page
//! allocation after checking its live Sv39 mappings. No SDK, allocator or TPL operation runs
//! while the policy is borrowed. Reentrant borrows fail closed rather than spinning.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::{cell::RefCell, ops::Range};
use patina::error::EfiError;

const PAGE: usize = 4096;
// Resource bound, not an architectural limit. Exhaustion is reported before switching stacks.
const MAX_STACKS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Identity {
    pub(super) satp: u64,
    pub(super) hart: usize,
}

#[derive(Clone, Copy)]
struct Bounds {
    start: usize,
    end: usize,
}

impl Bounds {
    fn contains(self, sp: usize) -> bool {
        sp & 15 == 0 && self.start <= sp && sp.checked_add(16).is_some_and(|end| end <= self.end)
    }

    fn overlaps(self, range: &Range<usize>) -> bool {
        self.start < range.end && range.start < self.end
    }
}

#[derive(Clone, Copy)]
struct Entry {
    allocation: Bounds,
    parent: Bounds,
    identity: Identity,
    serial: u64,
    observed: bool,
}

impl Entry {
    fn body(self) -> Bounds {
        Bounds { start: self.allocation.start + PAGE, end: self.allocation.end }
    }
}

struct State {
    entries: [Option<Entry>; MAX_STACKS],
    depth: usize,
    serial: u64,
}

pub(super) struct StackSet(RefCell<State>);

/// Non-cloneable, LIFO credential. The owner address prevents cross-owner or stale reuse.
pub(super) struct Ticket {
    owner: *const StackSet,
    serial: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StackAccess {
    Unmapped,
    ReadWriteNoExecute,
    Other,
}

impl StackSet {
    pub(super) const fn new() -> Self {
        Self(RefCell::new(State { entries: [None; MAX_STACKS], depth: 0, serial: 0 }))
    }

    pub(super) fn register(
        &self,
        allocation: Range<usize>,
        bootstrap: &Range<usize>,
        identity: Identity,
        sp: usize,
    ) -> Result<Ticket, EfiError> {
        if allocation.start & (PAGE - 1) != 0
            || allocation.end & (PAGE - 1) != 0
            || allocation.end.checked_sub(allocation.start).is_none_or(|len| len < 2 * PAGE)
            || identity.satp >> 60 != 8
        {
            return Err(EfiError::InvalidParameter);
        }
        let mut state = self.0.try_borrow_mut().map_err(|_| EfiError::NotReady)?;
        if state.depth == MAX_STACKS {
            return Err(EfiError::OutOfResources);
        }
        let parent = if state.depth == 0 {
            Bounds { start: bootstrap.start, end: bootstrap.end }
        } else {
            let top = state.entries.get(state.depth - 1).and_then(|entry| *entry).ok_or(EfiError::NotReady)?;
            if top.identity != identity || !top.observed {
                return Err(EfiError::AccessDenied);
            }
            top.body()
        };
        if !parent.contains(sp) {
            return Err(EfiError::AccessDenied);
        }
        let bounds = Bounds { start: allocation.start, end: allocation.end };
        if bounds.overlaps(bootstrap)
            || state.entries.iter().flatten().any(|entry| entry.allocation.overlaps(&allocation))
        {
            return Err(EfiError::AlreadyStarted);
        }
        let serial = state.serial.checked_add(1).ok_or(EfiError::OutOfResources)?;
        let index = state.depth;
        *state.entries.get_mut(index).ok_or(EfiError::OutOfResources)? =
            Some(Entry { allocation: bounds, parent, identity, serial, observed: false });
        state.serial = serial;
        state.depth += 1;
        Ok(Ticket { owner: core::ptr::from_ref(self), serial })
    }

    /// The first actual service call on the child observes activation; no guessed SP is supplied
    /// by production callers. Native identity and Trap checks must precede this policy operation.
    pub(super) fn admit(&self, identity: Identity, sp: usize) -> Result<(), EfiError> {
        let mut state = self.0.try_borrow_mut().map_err(|_| EfiError::NotReady)?;
        for entry in state.entries.iter_mut().flatten() {
            if entry.identity == identity && entry.body().contains(sp) {
                entry.observed = true;
                return Ok(());
            }
        }
        Err(EfiError::NoMapping)
    }

    pub(super) fn revoke(&self, ticket: &Ticket, identity: Identity, sp: usize) -> Result<(), EfiError> {
        if !core::ptr::eq(self, ticket.owner) {
            return Err(EfiError::AccessDenied);
        }
        let mut state = self.0.try_borrow_mut().map_err(|_| EfiError::NotReady)?;
        let index = state.depth.checked_sub(1).ok_or(EfiError::NotFound)?;
        let top = state.entries.get(index).and_then(|entry| *entry).ok_or(EfiError::NotFound)?;
        if top.serial != ticket.serial || top.identity != identity || !top.parent.contains(sp) {
            return Err(EfiError::AccessDenied);
        }
        *state.entries.get_mut(index).ok_or(EfiError::NotFound)? = None;
        state.depth = index;
        Ok(())
    }

    pub(super) fn check_update(&self, range: &Range<usize>, access: StackAccess) -> Result<(), EfiError> {
        let state = self.0.try_borrow().map_err(|_| EfiError::NotReady)?;
        for entry in state.entries.iter().flatten() {
            let guard = Bounds { start: entry.allocation.start, end: entry.body().start };
            if (guard.overlaps(range) && access != StackAccess::Unmapped)
                || (entry.body().overlaps(range) && access != StackAccess::ReadWriteNoExecute)
            {
                return Err(EfiError::AccessDenied);
            }
        }
        Ok(())
    }

    pub(super) fn check_free(&self, range: &Range<usize>) -> Result<(), EfiError> {
        let state = self.0.try_borrow().map_err(|_| EfiError::NotReady)?;
        if state.entries.iter().flatten().any(|entry| entry.allocation.overlaps(range)) {
            return Err(EfiError::AccessDenied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: Identity = Identity { satp: (8 << 60) | 0x123, hart: 0 };
    const BOOT: Range<usize> = 0x1000..0x3000;
    const CHILD: Range<usize> = 0x5000..0x9000;

    #[test]
    fn execution_residency_preserves_stack_credentials_during_preparation() {
        use patina::arch::riscv64_services::boot_lifecycle::BootLifecycle;
        let boot = BootLifecycle::new();
        let stacks = StackSet::new();
        let operation = boot.enter().unwrap();
        let resident = operation.retain_execution().unwrap();
        let ticket = stacks.register(CHILD, &BOOT, ID, 0x2000).unwrap();
        assert!(boot.begin_prepare().is_err());
        drop(operation);
        stacks.admit(ID, 0x8000).unwrap();
        let unrelated = boot.enter().unwrap();
        assert!(boot.begin_prepare().is_err());
        drop(unrelated);
        let preparation = boot.begin_prepare().unwrap();
        assert!(boot.enter().is_err());
        assert_eq!(boot.snapshot().execution_residents, 1);
        assert_eq!(stacks.check_free(&CHILD), Err(EfiError::AccessDenied));
        assert_eq!(stacks.revoke(&ticket, ID, 0x8000), Err(EfiError::AccessDenied));
        drop(preparation);
        assert!(boot.snapshot().accepting);
        assert_eq!(stacks.admit(ID, 0x8000), Ok(()));
        stacks.revoke(&ticket, ID, 0x2000).unwrap();
        drop(resident);
        assert_eq!(boot.snapshot().execution_residents, 0);
        assert_eq!(stacks.check_free(&CHILD), Ok(()));
    }

    #[test]
    fn lifetime_guard_permissions_and_stale_credentials() {
        let stacks = StackSet::new();
        let ticket = stacks.register(CHILD, &BOOT, ID, 0x2000).unwrap();
        for sp in [0x5000, 0x5ff0, 0x9000, 0x7001, 0x4000] {
            assert_eq!(stacks.admit(ID, sp), Err(EfiError::NoMapping));
        }
        assert_eq!(stacks.admit(ID, 0x8000), Ok(()));
        assert_eq!(stacks.check_update(&(0x5000..0x6000), StackAccess::Unmapped), Ok(()));
        assert_eq!(
            stacks.check_update(&(0x5000..0x6000), StackAccess::ReadWriteNoExecute),
            Err(EfiError::AccessDenied)
        );
        for access in [StackAccess::Other, StackAccess::Unmapped] {
            assert_eq!(stacks.check_update(&(0x8000..0x9000), access), Err(EfiError::AccessDenied));
        }
        assert_eq!(stacks.check_update(&(0x6000..0x9000), StackAccess::ReadWriteNoExecute), Ok(()));
        assert_eq!(stacks.check_free(&(0x8000..0xa000)), Err(EfiError::AccessDenied));
        assert_eq!(stacks.revoke(&ticket, ID, 0x8000), Err(EfiError::AccessDenied));
        assert_eq!(stacks.revoke(&ticket, ID, 0x2000), Ok(()));
        assert_eq!(stacks.admit(ID, 0x8000), Err(EfiError::NoMapping));
        assert_eq!(stacks.check_free(&CHILD), Ok(()));
        let replacement = stacks.register(CHILD, &BOOT, ID, 0x2000).unwrap();
        assert_eq!(stacks.revoke(&ticket, ID, 0x2000), Err(EfiError::AccessDenied));
        assert_eq!(stacks.revoke(&replacement, ID, 0x2000), Ok(()));
        assert_eq!(stacks.revoke(&replacement, ID, 0x2000), Err(EfiError::NotFound));
    }

    #[test]
    fn nested_lifo_and_failed_switch_cleanup() {
        let stacks = StackSet::new();
        let first = stacks.register(CHILD, &BOOT, ID, 0x2000).unwrap();
        assert!(stacks.register(0xa000..0xd000, &BOOT, ID, 0x2000).is_err());
        stacks.admit(ID, 0x8000).unwrap();
        let second = stacks.register(0xa000..0xd000, &BOOT, ID, 0x8000).unwrap();
        assert!(stacks.revoke(&first, ID, 0x2000).is_err());
        stacks.admit(ID, 0xc000).unwrap();
        assert!(stacks.revoke(&second, ID, 0xc000).is_err());
        stacks.revoke(&second, ID, 0x8000).unwrap();
        // An armed stack which was never switched to can also be revoked on its parent.
        let third = stacks.register(0xa000..0xd000, &BOOT, ID, 0x8000).unwrap();
        stacks.revoke(&third, ID, 0x8000).unwrap();
        stacks.revoke(&first, ID, 0x2000).unwrap();
    }

    #[test]
    fn bounded_depth_and_generation_exhaustion_are_atomic() {
        let stacks = StackSet::new();
        let mut tickets = std::vec::Vec::new();
        let mut sp = 0x2000;
        for index in 0..MAX_STACKS {
            let start = 0x10000 + index * 0x4000;
            tickets.push((stacks.register(start..start + 0x3000, &BOOT, ID, sp).unwrap(), sp));
            sp = start + 0x2000;
            stacks.admit(ID, sp).unwrap();
        }
        assert!(matches!(stacks.register(0x100000..0x103000, &BOOT, ID, sp), Err(EfiError::OutOfResources)));
        assert_eq!(stacks.0.borrow().depth, MAX_STACKS);
        while let Some((ticket, parent)) = tickets.pop() {
            stacks.revoke(&ticket, ID, parent).unwrap();
        }
        stacks.0.borrow_mut().serial = u64::MAX;
        assert!(matches!(stacks.register(CHILD, &BOOT, ID, 0x2000), Err(EfiError::OutOfResources)));
        assert_eq!(stacks.0.borrow().depth, 0);
        assert_eq!(stacks.check_free(&CHILD), Ok(()));
    }

    #[test]
    fn identity_overlap_alignment_and_reentrancy_rejection() {
        let stacks = StackSet::new();
        let other = StackSet::new();
        for range in [0x5001..0x9000, 0x5000..0x9001, 0x5000..0x6000, Range { start: 0x9000, end: 0x5000 }] {
            assert!(stacks.register(range, &BOOT, ID, 0x2000).is_err());
        }
        assert!(stacks.register(0x1000..0x4000, &BOOT, ID, 0x2000).is_err());
        let ticket = stacks.register(CHILD, &BOOT, ID, 0x2000).unwrap();
        stacks.admit(ID, 0x8000).unwrap();
        assert!(stacks.register(CHILD, &BOOT, ID, 0x8000).is_err());
        for identity in [Identity { hart: 1, ..ID }, Identity { satp: ID.satp + 1, ..ID }] {
            assert!(stacks.admit(identity, 0x8000).is_err());
            assert!(stacks.revoke(&ticket, identity, 0x2000).is_err());
            assert!(stacks.register(0xa000..0xd000, &BOOT, identity, 0x8000).is_err());
        }
        assert!(other.revoke(&ticket, ID, 0x2000).is_err());
        let _borrow = stacks.0.borrow_mut();
        assert_eq!(stacks.admit(ID, 0x8000), Err(EfiError::NotReady));
        assert_eq!(stacks.check_free(&CHILD), Err(EfiError::NotReady));
        assert_eq!(stacks.revoke(&ticket, ID, 0x2000), Err(EfiError::NotReady));
    }
}

/// Core-owned allocation lease. No `Clone`/`Send`/`Sync` or public constructor is provided.
/// Dropping on the wrong stack or in the wrong execution identity fails closed.
#[cfg(target_arch = "riscv64")]
pub struct ImageStackLease {
    _execution: patina::arch::riscv64_services::boot_lifecycle::ExecutionLease<'static>,
    owner: &'static super::Installation,
    ticket: Ticket,
}

#[cfg(target_arch = "riscv64")]
impl super::Installation {
    pub(crate) fn lease_image_stack(
        &'static self,
        allocation: Range<usize>,
        root: u64,
        guard: patina::arch::riscv64_services::boot_lifecycle::BootGuard<'static>,
    ) -> Result<ImageStackLease, EfiError> {
        self.validate_services()?;
        let expected = self.address_space.installed_sv39()?;
        if expected != (8 << 60) | (root >> 12) || root & 4095 != 0 {
            return Err(EfiError::AccessDenied);
        }
        // SAFETY: The retained, validated native installation authorizes CSR reads on this hart.
        let current = unsafe { super::hardware::snapshot() };
        let identity = Identity { satp: current.satp, hart: self.platform.0.hart_id };
        // Reserve residency before the fallible registration, with the operation still counted.
        // On error both counters unwind normally and no stack credential is orphaned.
        let execution = guard.retain_execution()?;
        let ticket =
            self.with_stacks(|stacks| stacks.register(allocation, &self.platform.0.stack, identity, current.sp))?;
        Ok(ImageStackLease { owner: self, ticket, _execution: execution })
    }
}

#[cfg(target_arch = "riscv64")]
impl Drop for ImageStackLease {
    fn drop(&mut self) {
        let revoke = || {
            self.owner.validate_services()?;
            // SAFETY: Successful owner validation preserves native CSR access and exact identity.
            let current = unsafe { super::hardware::snapshot() };
            let identity = Identity { satp: current.satp, hart: self.owner.platform.0.hart_id };
            self.owner.with_stacks(|stacks| stacks.revoke(&self.ticket, identity, current.sp))
        };
        if revoke().is_err() {
            unsafe extern "C" {
                fn patina_riscv64_trap_transition_stop() -> !;
            }
            // SAFETY: The permanent trap installation owns this terminal entry. An invalid
            // release cannot return to PageFree, unwind or expose the still-authorized allocation.
            unsafe { patina_riscv64_trap_transition_stop() }
        }
    }
}
