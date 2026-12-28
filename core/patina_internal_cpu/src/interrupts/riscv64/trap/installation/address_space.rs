//! One-shot address-space identity inside the retained installation.
//!
//! This is an identity policy, not a page-table issuer or an executable migration transaction.
//! Native preparation requires the paging adapter's private resource proof. Integer observations are
//! consumed only by the hardware adapter after an actual CSR readback (or by policy tests).
//! Publication never makes an arbitrary nonzero satp acceptable.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use patina::error::EfiError;

const INSTALLED_BARE: u8 = 0;
const PREPARED_SV39: u8 = 1;
const SWITCHING: u8 = 2;
const INSTALLED_SV39: u8 = 3;
const MODE_SV39: u64 = 8 << 60;
const PPN_MASK: u64 = (1 << 44) - 1;

/// Interior mutation is limited to atomic identity publication. No mutable token alias is created.
pub(super) struct AddressSpace {
    phase: AtomicU8,
    expected: AtomicU64,
}

/// Non-cloneable, owner-bound preparation. Losing it does not revoke the Bare owner or permit retry.
pub(super) struct Preparation<'a> {
    space: &'a AddressSpace,
    satp: u64,
    hart: usize,
}

impl AddressSpace {
    pub(super) const fn new() -> Self {
        Self { phase: AtomicU8::new(INSTALLED_BARE), expected: AtomicU64::new(0) }
    }

    pub(super) fn installed_sv39(&self) -> Result<u64, EfiError> {
        if self.phase.load(Ordering::Acquire) != INSTALLED_SV39 {
            return Err(EfiError::NotReady);
        }
        Ok(self.expected.load(Ordering::Acquire))
    }

    pub(super) fn validate(&self, satp: u64) -> Result<(), EfiError> {
        match self.phase.load(Ordering::Acquire) {
            INSTALLED_BARE | PREPARED_SV39 if satp == 0 => Ok(()),
            INSTALLED_SV39 if satp == self.expected.load(Ordering::Acquire) => Ok(()),
            SWITCHING => Err(EfiError::NotReady),
            _ => Err(EfiError::AccessDenied),
        }
    }

    /// First publication is stricter than validation of an already published owner.
    /// In particular, preparation does not authorize a second publication or a different publisher.
    pub(super) fn validate_publication(&self, satp: u64) -> Result<(), EfiError> {
        match self.phase.load(Ordering::Acquire) {
            INSTALLED_BARE if satp == 0 => Ok(()),
            INSTALLED_BARE => Err(EfiError::AccessDenied),
            SWITCHING => Err(EfiError::NotReady),
            _ => Err(EfiError::AlreadyStarted),
        }
    }

    /// Reject reentrant services before invoking the identity provider or reading trap-owned state.
    pub(super) fn admit_services(&self) -> Result<(), EfiError> {
        if self.phase.load(Ordering::Acquire) == SWITCHING { Err(EfiError::NotReady) } else { Ok(()) }
    }

    pub(super) fn prepare(&self, root: u64, hart: usize) -> Result<Preparation<'_>, EfiError> {
        if root == 0 || root & 0xfff != 0 || root >> 12 > PPN_MASK {
            return Err(EfiError::InvalidParameter);
        }
        let satp = MODE_SV39 | (root >> 12); // ASID=0, exact 44-bit PPN.
        // Reserve the identity only once, including while the phase is still Bare. A failed/repeated
        // preparation cannot overwrite an identity already used by readers or a prior credential.
        self.expected
            .compare_exchange(0, satp, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| EfiError::AlreadyStarted)?;
        self.phase.store(PREPARED_SV39, Ordering::Release);
        Ok(Preparation { space: self, satp, hart })
    }

    pub(super) fn begin(&self, preparation: &Preparation<'_>, hart: usize) -> Result<u64, EfiError> {
        if !core::ptr::eq(self, preparation.space)
            || preparation.hart != hart
            || self.expected.load(Ordering::Acquire) != preparation.satp
        {
            return Err(EfiError::AccessDenied);
        }
        self.phase
            .compare_exchange(PREPARED_SV39, SWITCHING, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| EfiError::AlreadyStarted)?;
        Ok(preparation.satp)
    }

    /// Only the sibling hardware adapter may complete production transitions after native readback.
    pub(super) fn complete(&self, preparation: &Preparation<'_>, hart: usize, observed: u64) -> Result<(), EfiError> {
        if !core::ptr::eq(self, preparation.space)
            || hart != preparation.hart
            || observed != preparation.satp
            || observed != self.expected.load(Ordering::Acquire)
        {
            return Err(EfiError::AccessDenied);
        }
        self.phase
            .compare_exchange(SWITCHING, INSTALLED_SV39, Ordering::Release, Ordering::Relaxed)
            .map_err(|_| EfiError::NotReady)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_keeps_bare_admission_and_binds_exact_identity() {
        let space = AddressSpace::new();
        assert_eq!(space.validate(0), Ok(()));
        let key = space.prepare(0x1234_5000, 7).unwrap();
        assert_eq!(space.validate(0), Ok(()));
        assert!(space.validate(key.satp).is_err());
        assert_eq!(space.begin(&key, 8), Err(EfiError::AccessDenied));
        assert_eq!(space.begin(&key, 7), Ok((8 << 60) | 0x12345));
        assert_eq!(space.admit_services(), Err(EfiError::NotReady));
        assert_eq!(space.validate(0), Err(EfiError::NotReady));
        assert_eq!(space.validate(key.satp), Err(EfiError::NotReady));
        assert_eq!(space.complete(&key, 7, key.satp + 1), Err(EfiError::AccessDenied));
        assert_eq!(space.admit_services(), Err(EfiError::NotReady));
        assert_eq!(space.complete(&key, 7, key.satp), Ok(()));
        assert_eq!(space.validate(key.satp), Ok(()));
        for wrong in [0, key.satp ^ 1, key.satp | (1 << 44), key.satp ^ (1 << 60)] {
            assert_eq!(space.validate(wrong), Err(EfiError::AccessDenied));
        }
        assert_eq!(space.begin(&key, 7), Err(EfiError::AlreadyStarted));
        assert!(matches!(space.prepare(0x2000, 7), Err(EfiError::AlreadyStarted)));
    }

    #[test]
    fn wrong_owner_stale_and_invalid_prepare_cannot_publish() {
        let first = AddressSpace::new();
        let other = AddressSpace::new();
        for root in [0, 1, 0x1001, 1 << 56, u64::MAX] {
            assert!(matches!(first.prepare(root, 0), Err(EfiError::InvalidParameter)));
            assert_eq!(first.validate(0), Ok(()));
        }
        {
            let key = first.prepare(0x1000, 0).unwrap();
            assert_eq!(other.begin(&key, 0), Err(EfiError::AccessDenied));
            assert_eq!(other.complete(&key, 0, key.satp), Err(EfiError::AccessDenied));
            assert_eq!(other.validate(0), Ok(()));
            assert_eq!(first.complete(&key, 0, key.satp), Err(EfiError::NotReady));
        }
        assert!(matches!(first.prepare(0x2000, 0), Err(EfiError::AlreadyStarted)));
        assert_eq!(first.validate(0), Ok(()));
    }

    #[test]
    fn publication_is_bare_only_even_when_service_identity_can_migrate() {
        let space = AddressSpace::new();
        assert_eq!(space.validate_publication(0), Ok(()));
        assert_eq!(space.validate_publication(1), Err(EfiError::AccessDenied));
        let key = space.prepare(0x2000, 3).unwrap();
        assert_eq!(space.validate(0), Ok(()));
        assert_eq!(space.validate_publication(0), Err(EfiError::AlreadyStarted));
        let expected = space.begin(&key, 3).unwrap();
        assert_eq!(space.validate_publication(0), Err(EfiError::NotReady));
        assert_eq!(space.validate_publication(expected), Err(EfiError::NotReady));
        space.complete(&key, 3, expected).unwrap();
        assert_eq!(space.validate(expected), Ok(()));
        assert_eq!(space.validate_publication(expected), Err(EfiError::AlreadyStarted));
        assert_eq!(space.validate_publication(0), Err(EfiError::AlreadyStarted));
    }

    #[test]
    fn completion_requires_the_same_owner_credential_and_hart() {
        let first = AddressSpace::new();
        let second = AddressSpace::new();
        // Equal numerical satp values are not interchangeable owner credentials.
        let first_key = first.prepare(0x2000, 3).unwrap();
        let second_key = second.prepare(0x2000, 3).unwrap();
        let expected = first.begin(&first_key, 3).unwrap();
        second.begin(&second_key, 3).unwrap();
        assert_eq!(first.complete(&second_key, 3, expected), Err(EfiError::AccessDenied));
        assert_eq!(first.complete(&first_key, 4, expected), Err(EfiError::AccessDenied));
        assert_eq!(first.admit_services(), Err(EfiError::NotReady));
        assert_eq!(first.complete(&first_key, 3, expected), Ok(()));
        assert_eq!(first.complete(&first_key, 3, expected), Err(EfiError::NotReady));
        assert_eq!(second.admit_services(), Err(EfiError::NotReady));
    }
}
