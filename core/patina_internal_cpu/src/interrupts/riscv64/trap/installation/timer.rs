//! Single-hart SBI TIME lease contained in the retained Installation.
//!
//! The hard IRQ does not call the SDK, take a lock or allocate. Elapsed time is consumed
//! on a validated normal stack with interrupts masked; Core owns event delivery and TPL.
//!
//! SPDX-License-Identifier: Apache-2.0

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use patina::error::EfiError;

pub(super) const STIE: u64 = 1 << 5;
const STIP: u64 = 1 << 5;
const UNITS_PER_SECOND: u64 = 10_000_000;

pub(super) struct Timer {
    idle: AtomicBool,
    frequency: AtomicU64,
    root: AtomicU64,
    period: AtomicU64,
    last: AtomicU64,
    pending: AtomicU64,
    remainder: AtomicU64,
}

impl Timer {
    pub(super) const fn new() -> Self {
        Self {
            idle: AtomicBool::new(false),
            frequency: AtomicU64::new(0),
            root: AtomicU64::new(0),
            period: AtomicU64::new(0),
            last: AtomicU64::new(0),
            pending: AtomicU64::new(0),
            remainder: AtomicU64::new(0),
        }
    }

    pub(super) fn authorize(&self, frequency: u64) -> Result<(), EfiError> {
        if frequency == 0 || frequency > UNITS_PER_SECOND {
            return Err(EfiError::Unsupported);
        }
        self.frequency
            .compare_exchange(0, frequency, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| EfiError::AlreadyStarted)
    }

    pub(super) fn ticks(&self, period: u64) -> Result<u64, EfiError> {
        let hz = self.frequency.load(Ordering::Acquire);
        if hz == 0 {
            return Err(EfiError::Unsupported);
        }
        let ticks = (u128::from(period) * u128::from(hz)).div_ceil(u128::from(UNITS_PER_SECOND));
        u64::try_from(ticks).map_err(|_| EfiError::InvalidParameter)
    }

    pub(super) fn bind(&self, root: u64) -> Result<(), EfiError> {
        if root >> 60 != 8 || (root >> 44) & 0xffff != 0 {
            return Err(EfiError::AccessDenied);
        }
        match self.root.compare_exchange(0, root, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Ok(()),
            Err(old) if old == root => Ok(()),
            _ => Err(EfiError::AccessDenied),
        }
    }

    pub(super) fn active(&self, root: u64) -> bool {
        self.frequency.load(Ordering::Acquire) != 0
            && self.root.load(Ordering::Acquire) == root
            && root != 0
            && self.period.load(Ordering::Acquire) != 0
    }

    pub(super) fn begin_idle(&self, root: u64) -> Result<(), EfiError> {
        if !self.active(root) {
            return Err(EfiError::Unsupported);
        }
        self.idle
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| EfiError::AlreadyStarted)
    }

    pub(super) fn end_idle(&self) {
        self.idle.store(false, Ordering::Release);
    }

    pub(super) fn commit(&self, ticks: u64, now: u64) {
        self.last.store(now, Ordering::Release);
        self.period.store(ticks, Ordering::Release);
    }

    pub(super) fn interrupt(&self, root: u64, now: u64) -> Result<u64, EfiError> {
        if !self.active(root) {
            return Err(EfiError::AccessDenied);
        }
        let last = self.last.load(Ordering::Acquire);
        let period = self.period.load(Ordering::Acquire);
        // An interrupt before its programmed deadline is not evidence of elapsed time.
        if now < last.checked_add(period).ok_or(EfiError::DeviceError)? {
            return Err(EfiError::NotReady);
        }
        let elapsed = now.checked_sub(last).ok_or(EfiError::DeviceError)?;
        let next = now.checked_add(period).ok_or(EfiError::DeviceError)?;
        // Single hart, no nested IRQ; the normal consumer masks SIE. No concurrent writer exists.
        let pending = self.pending.load(Ordering::Acquire).checked_add(elapsed).ok_or(EfiError::DeviceError)?;
        self.pending.store(pending, Ordering::Release);
        self.last.store(now, Ordering::Release);
        Ok(next)
    }

    pub(super) fn drain(&self) -> Result<u64, EfiError> {
        let hz = self.frequency.load(Ordering::Acquire);
        if hz == 0 {
            return Ok(0);
        }
        let elapsed = self.pending.swap(0, Ordering::AcqRel);
        let value =
            u128::from(elapsed) * u128::from(UNITS_PER_SECOND) + u128::from(self.remainder.load(Ordering::Acquire));
        let time = u64::try_from(value / u128::from(hz)).map_err(|_| EfiError::DeviceError)?;
        self.remainder.store((value % u128::from(hz)) as u64, Ordering::Release);
        Ok(time)
    }
}

#[cfg(target_arch = "riscv64")]
pub(super) mod native {
    use super::super::{
        Installation,
        hardware::{snapshot, top},
    };
    use super::{EfiError, Ordering, STIE, STIP};
    unsafe extern "C" {
        fn patina_riscv64_sync_trap_entry();
    }
    use core::arch::asm;

    pub(super) fn time() -> u64 {
        let now;
        // SAFETY: Only used under the retained platform's permanent time CSR authority.
        unsafe {
            asm!("rdtime {}", out(reg) now, options(nomem, nostack));
        }
        now
    }

    fn sbi(extension: usize, function: usize, arg: usize) -> (usize, usize) {
        let error;
        let value;
        // SAFETY: The platform attests the SBI ABI and M-mode ecall routing. This changes
        // only the explicitly requested TIME comparator, or probes the BASE extension.
        unsafe {
            asm!("ecall", inlateout("a0") arg => error, lateout("a1") value,
            in("a6") function, in("a7") extension, options(nostack));
        }
        (error, value)
    }

    fn set(deadline: u64) -> Result<(), EfiError> {
        if sbi(0x5449_4d45, 0, deadline as usize).0 == 0 { Ok(()) } else { Err(EfiError::DeviceError) }
    }

    fn source_stopped() -> bool {
        let (sie, sip): (u64, u64);
        // SAFETY: The retained installation exclusively owns the timer source; callers mask SIE
        // before changing the comparator and only use this read for a bounded stop confirmation.
        unsafe {
            asm!("csrr {}, sie", "csrr {}, sip", out(reg) sie, out(reg) sip, options(nostack));
        }
        sie & STIE == 0 && sip & STIP == 0
    }

    impl Installation {
        /// The unsafe platform issuer independently attests TIME/WFI/delegation ownership.
        pub(in crate::interrupts::riscv64) fn authorize_timer(&self, hz: u64) -> Result<(), EfiError> {
            self.validate_services()?;
            // SAFETY: The retained installation permits CSR reads on this hart.
            let state = unsafe { snapshot() };
            if state.sie != 0 || state.status & 2 != 0 {
                return Err(EfiError::AccessDenied);
            }
            if sbi(0x10, 3, 0x5449_4d45) != (0, 1) {
                return Err(EfiError::Unsupported);
            }
            set(u64::MAX)?; // SBI set_timer clears the old pending interrupt, not a sip write.
            self.timer.authorize(hz)
        }

        pub(in crate::interrupts::riscv64) fn timer_period(&self, period: u64) -> Result<(), EfiError> {
            self.validate_services()?;
            // SAFETY: Read-only observation under the permanent CSR authority.
            let state = unsafe { snapshot() };
            if state.status & 2 != 0 {
                return Err(EfiError::AccessDenied);
            }
            let ticks = self.timer.ticks(period)?;
            self.timer.bind(self.address_space.installed_sv39()?)?;
            let now = time();
            let deadline =
                if ticks == 0 { u64::MAX } else { now.checked_add(ticks).ok_or(EfiError::InvalidParameter)? };
            // SAFETY: This exact retained owner exclusively controls STIE, with SIE masked.
            unsafe {
                asm!("csrc sie, {}", in(reg) STIE, options(nostack));
            }
            set(deadline)?;
            if ticks == 0 && !source_stopped() {
                return Err(EfiError::DeviceError);
            }
            self.timer.commit(ticks, now);
            if ticks != 0 {
                // SAFETY: Complete root/owner publication and comparator programming precede source enable.
                unsafe {
                    asm!("csrs sie, {}", in(reg) STIE, options(nostack));
                }
            }
            Ok(())
        }

        pub(in crate::interrupts::riscv64) fn timer_drain(&self) -> Result<u64, EfiError> {
            self.validate_services()?;
            // SAFETY: Read-only normal-context observation. No trap can enter with SIE clear.
            if unsafe { snapshot() }.status & 2 != 0 {
                return Err(EfiError::AccessDenied);
            }
            self.timer.drain()
        }

        pub(in crate::interrupts::riscv64) fn begin_idle(&self) -> Result<(), EfiError> {
            self.validate_services()?;
            // SAFETY: The retained platform permits this read; no asynchronous callback runs masked.
            let state = unsafe { snapshot() };
            if state.status & 2 != 0 || state.sie != STIE {
                return Err(EfiError::AccessDenied);
            }
            self.timer.begin_idle(state.satp)
        }

        pub(in crate::interrupts::riscv64) fn end_idle(&self) {
            self.timer.end_idle();
        }

        pub(in crate::interrupts::riscv64::trap) fn timer_sleep(&self) -> Result<(), EfiError> {
            self.validate_services()?;
            // SAFETY: Read-only snapshot; validation already excludes trap context and wrong stack/hart.
            let state = unsafe { snapshot() };
            if state.status & 2 != 0
                || state.sie != STIE
                || !self.timer.active(state.satp)
                || !self.timer.idle.load(Ordering::Acquire)
            {
                return Err(EfiError::Unsupported);
            }
            Ok(())
        }

        pub(in crate::interrupts::riscv64::trap) fn validate_timer_frame(
            &self,
            frame: &super::super::super::TrapFrame,
        ) -> Result<(), EfiError> {
            // Validate the interrupted normal context, not a fabricated ordinary SDK call in Trap.
            // SAFETY: The formal assembly entry saved all GPRs and set sscratch=0, SIE=0.
            let current = unsafe { snapshot() };
            if !self.active
                || !super::super::CLAIMED.load(Ordering::Acquire)
                || current.scratch != 0
                || current.sie != STIE
                || current.status & 2 != 0
                || current.vector != patina_riscv64_sync_trap_entry as *const () as usize
                || current.flen != self.platform.flen()
                || (self.platform.0.current_hart)() != self.platform.0.hart_id
                || !self.timer.active(current.satp)
            {
                return Err(EfiError::AccessDenied);
            }
            self.validate_service_state(super::super::Snapshot { sie: 0, ..current })?;
            let sp = frame.context.system_context.sp as usize;
            if !super::super::contains(&self.platform.0.stack, sp, 16) {
                self.stacks.admit(
                    super::super::image_stack::Identity { satp: current.satp, hart: self.platform.0.hart_id },
                    sp,
                )?;
            }
            if frame.sscratch != top() as u64 {
                return Err(EfiError::AccessDenied);
            }
            Ok(())
        }

        pub(in crate::interrupts::riscv64::trap) fn timer_interrupt(
            &self,
            frame: &super::super::super::TrapFrame,
        ) -> Result<(), EfiError> {
            self.validate_timer_frame(frame)?;
            // Disarm first so even a long handler cannot leave the old interrupt asserted.
            set(u64::MAX)?;
            // SAFETY: Read the same exclusively retained address space observed by frame validation.
            let current = unsafe { snapshot() };
            let next = self.timer.interrupt(current.satp, time())?;
            set(next)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: u64 = (8 << 60) | 0x80001;
    #[test]
    fn source_lifecycle_and_elapsed_time() {
        let t = Timer::new();
        assert_eq!(t.ticks(1), Err(EfiError::Unsupported));
        t.authorize(10_000_000).unwrap();
        t.bind(ROOT).unwrap();
        assert_eq!(t.authorize(10_000_000), Err(EfiError::AlreadyStarted));
        t.commit(t.ticks(100).unwrap(), 1000);
        assert!(t.active(ROOT));
        assert_eq!(t.interrupt(ROOT, 1099), Err(EfiError::NotReady));
        assert_eq!(t.interrupt(ROOT, 1100), Ok(1200));
        assert_eq!(t.interrupt(ROOT, 1100), Err(EfiError::NotReady));
        assert_eq!(t.drain(), Ok(100));
        assert_eq!(t.drain(), Ok(0));
        assert_eq!(t.interrupt(ROOT, 1500), Ok(1600));
        assert_eq!(t.drain(), Ok(400));
        t.commit(0, 1500);
        assert!(!t.active(ROOT));
        assert_eq!(t.interrupt(ROOT, 2000), Err(EfiError::AccessDenied));
        t.commit(20, 2000);
        assert_eq!(t.interrupt(ROOT, 2020), Ok(2040));
    }
    #[test]
    fn idle_lease_requires_active_source_and_is_non_reentrant() {
        let t = Timer::new();
        assert_eq!(t.begin_idle(ROOT), Err(EfiError::Unsupported));
        t.authorize(10_000_000).unwrap();
        t.bind(ROOT).unwrap();
        t.commit(10, 0);
        assert_eq!(t.begin_idle(ROOT + 1), Err(EfiError::Unsupported));
        t.begin_idle(ROOT).unwrap();
        assert_eq!(t.begin_idle(ROOT), Err(EfiError::AlreadyStarted));
        t.end_idle();
        t.begin_idle(ROOT).unwrap();
        t.end_idle();
        t.commit(0, 10);
        assert_eq!(t.begin_idle(ROOT), Err(EfiError::Unsupported));
    }
    #[test]
    fn wrong_root_invalid_frequency_and_overflow() {
        let t = Timer::new();
        for hz in [0, 10_000_001] {
            assert_eq!(t.authorize(hz), Err(EfiError::Unsupported));
        }
        t.authorize(10_000_000).unwrap();
        for root in [0, (9 << 60) | 1, ROOT | (1 << 44)] {
            assert_eq!(t.bind(root), Err(EfiError::AccessDenied));
        }
        t.bind(ROOT).unwrap();
        assert_eq!(t.bind(ROOT + 1), Err(EfiError::AccessDenied));
        t.commit(10, u64::MAX - 5);
        assert_eq!(t.interrupt(ROOT, u64::MAX), Err(EfiError::DeviceError));
        assert_eq!(t.drain(), Ok(0));
        assert!(!t.active(ROOT + 1));
    }
    #[test]
    fn conversion_rounds_up_and_keeps_fractional_time() {
        let t = Timer::new();
        t.authorize(3).unwrap();
        t.bind(ROOT).unwrap();
        assert_eq!(t.ticks(1), Ok(1));
        t.commit(1, 0);
        for now in 1..=3 {
            t.interrupt(ROOT, now).unwrap();
        }
        assert_eq!(t.drain(), Ok(10_000_000));
    }
}
