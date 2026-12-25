//! Policy shared by bounded timer admission and host-only negative tests.

use patina::error::EfiError;

const STIE: usize = 1 << 5;

pub(super) fn admit_arm(status: usize, sie: usize, delay: u64, timeout: u64) -> Result<(), EfiError> {
    if status & 2 != 0 || sie != 0 || delay == 0 || timeout <= delay {
        return Err(EfiError::InvalidParameter);
    }
    Ok(())
}

pub(super) fn cancellation_complete(sbi_success: bool, pending: usize) -> bool {
    sbi_success && pending & STIE == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_enabled_or_unapproved_sources_and_invalid_deadlines() {
        assert!(admit_arm(0, 0, 1, 2).is_ok());
        for (status, sie, delay, timeout) in
            [(2, 0, 1, 2), (0, STIE, 1, 2), (0, 2, 1, 2), (0, 1 << 9, 1, 2), (0, 0, 0, 2), (0, 0, 2, 2)]
        {
            assert_eq!(admit_arm(status, sie, delay, timeout), Err(EfiError::InvalidParameter));
        }
    }

    #[test]
    fn failed_cancel_or_stip_never_proves_disarmed() {
        assert!(!cancellation_complete(false, 0));
        assert!(!cancellation_complete(false, STIE));
        assert!(!cancellation_complete(true, STIE));
        assert!(cancellation_complete(true, 0));
    }
}
