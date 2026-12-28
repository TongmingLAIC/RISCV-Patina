//! One-way publication of hart-local CPU initialization resources.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicU8, Ordering},
};
use patina::error::EfiError;

const EMPTY: u8 = 0;
const PUBLISHING: u8 = 1;
const READY: u8 = 2;
const ACTIVATING: u8 = 3;
const COMPLETE: u8 = 4;
const FAILED: u8 = 5;

/// Private one-shot handoff. A failed or interrupted activation can never be retried.
/// Publication alone neither installs hardware nor authorizes an SDK operation.
pub(super) struct Bootstrap<T> {
    phase: AtomicU8,
    resources: UnsafeCell<Option<T>>,
}

// SAFETY: publish's unsafe contract restricts publication and every subsequent access to
// one non-migrating hart. The phase CAS serializes even reentrant calls on that hart.
unsafe impl<T> Sync for Bootstrap<T> {}

impl<T> Bootstrap<T> {
    pub(super) const fn new() -> Self {
        Self { phase: AtomicU8::new(EMPTY), resources: UnsafeCell::new(None) }
    }

    /// # Safety
    /// The publisher permanently retains the resources and all their prerequisites.
    /// All publication, activation and validation uses stay on the same sole executing hart.
    pub(super) unsafe fn publish(&self, resources: T) -> Result<(), EfiError> {
        self.phase
            .compare_exchange(EMPTY, PUBLISHING, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| EfiError::AlreadyStarted)?;
        // SAFETY: Only the successful publisher writes the cell. No reader is admitted yet.
        unsafe { self.resources.get().write(Some(resources)) };
        self.phase.store(READY, Ordering::Release);
        Ok(())
    }

    pub(super) fn initialize(
        &self,
        install: impl FnOnce(T) -> Result<(), EfiError>,
        validate: impl FnOnce() -> Result<(), EfiError>,
    ) -> Result<(), EfiError> {
        match self.phase.compare_exchange(READY, ACTIVATING, Ordering::AcqRel, Ordering::Acquire) {
            // Completion is never sufficient by itself: recheck the actual CPU owner every time.
            Err(COMPLETE) => return validate(),
            // Preserve consumers of the existing direct platform installer, without treating
            // an empty Bootstrap as evidence that an owner exists.
            Err(EMPTY) => return validate(),
            Err(PUBLISHING) => return Err(EfiError::NotReady),
            Err(_) => return Err(EfiError::AlreadyStarted),
            Ok(_) => (),
        }
        // SAFETY: Acquire sees the completed publication. This unique claimant takes the
        // resources once; reentrant callers see ACTIVATING and cannot touch the cell.
        let result = unsafe { &mut *self.resources.get() }
            .take()
            .ok_or(EfiError::NotReady)
            .and_then(install)
            .and_then(|()| validate());
        self.phase.store(if result.is_ok() { COMPLETE } else { FAILED }, Ordering::Release);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn publication_does_not_install_and_completion_revalidates_cpu() {
        let slot = Bootstrap::new();
        let installs = Cell::new(0);
        assert_eq!(
            slot.initialize(|_: usize| panic!("empty install"), || Err(EfiError::NotReady)),
            Err(EfiError::NotReady)
        );
        // SAFETY: Single-threaded local host fixture with no hardware resources.
        unsafe { slot.publish(7).unwrap() };
        assert_eq!(installs.get(), 0);
        assert_eq!(
            slot.initialize(
                |hart| {
                    assert_eq!(hart, 7);
                    installs.set(1);
                    Ok(())
                },
                || Ok(())
            ),
            Ok(())
        );
        assert_eq!(
            slot.initialize(|_| panic!("reinstall"), || Err(EfiError::AccessDenied)),
            Err(EfiError::AccessDenied)
        );
        assert_eq!(slot.initialize(|_| panic!("reinstall"), || Err(EfiError::NoMapping)), Err(EfiError::NoMapping));
        assert_eq!(installs.get(), 1);
        // SAFETY: Replacement of the local fixture must fail.
        assert_eq!(unsafe { slot.publish(9) }, Err(EfiError::AlreadyStarted));
    }

    #[test]
    fn direct_installer_compatibility_requires_the_real_owner() {
        let slot: Bootstrap<usize> = Bootstrap::new();
        assert_eq!(slot.initialize(|_| panic!("unexpected installer"), || Ok(())), Ok(()));
        assert_eq!(
            slot.initialize(|_| panic!("unexpected installer"), || Err(EfiError::NoMapping)),
            Err(EfiError::NoMapping)
        );
    }

    #[test]
    fn partial_publication_and_reentrant_activation_fail_closed() {
        let slot = Bootstrap::new();
        slot.phase.store(PUBLISHING, Ordering::Relaxed);
        assert_eq!(slot.initialize(|_: usize| panic!("partial"), || Ok(())), Err(EfiError::NotReady));
        slot.phase.store(EMPTY, Ordering::Relaxed);
        // SAFETY: Local single-threaded fixture, no hardware authority.
        unsafe { slot.publish(3).unwrap() };
        assert_eq!(
            slot.initialize(
                |_| {
                    assert_eq!(slot.initialize(|_| panic!("reentrant"), || Ok(())), Err(EfiError::AlreadyStarted));
                    Ok(())
                },
                || Ok(())
            ),
            Ok(())
        );
    }

    #[test]
    fn failed_install_or_owner_check_never_reuses_resources() {
        for fail_install in [true, false] {
            let slot = Bootstrap::new();
            // SAFETY: Local single-threaded fixture, no hardware authority.
            unsafe { slot.publish(0).unwrap() };
            let result = slot.initialize(
                |_| if fail_install { Err(EfiError::NoMapping) } else { Ok(()) },
                || if fail_install { panic!("validate after failed install") } else { Err(EfiError::AccessDenied) },
            );
            assert_eq!(result, Err(if fail_install { EfiError::NoMapping } else { EfiError::AccessDenied }));
            assert_eq!(
                slot.initialize(|_| panic!("retry failed install"), || panic!("failed owner")),
                Err(EfiError::AlreadyStarted)
            );
            // SAFETY: Replacing a failed local fixture must be refused.
            assert_eq!(unsafe { slot.publish(1) }, Err(EfiError::AlreadyStarted));
        }
    }
}
