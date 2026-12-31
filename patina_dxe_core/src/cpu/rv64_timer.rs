//! Fixed-platform Timer Architectural Protocol with deferred normal-stack delivery.
//!
//! The retained CPU owner alone owns SBI TIME/STIE. Hard IRQs publish elapsed time;
//! Core consumes it at `HIGH_LEVEL` after releasing locks, never on the Trap stack.
//! SPDX-License-Identifier: Apache-2.0

use core::{
    ffi::c_void,
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering},
};
use patina::{error::EfiError, pi::protocol::timer, standard::efi};
use patina_internal_cpu::interrupts::rv64_platform;

static HANDLER: AtomicPtr<()> = AtomicPtr::new(ptr::null_mut());
static PERIOD: AtomicU64 = AtomicU64::new(0);
static DRAINING: AtomicBool = AtomicBool::new(false);

// The SDK's existing Rust callback type cannot express NULL unregistration. Keep that
// API unchanged: the private C ABI view admits NULL without constructing an invalid fn.
#[repr(C)]
struct RawTimerProtocol {
    register_handler: extern "efiapi" fn(*mut timer::TimerProtocol, Option<timer::EfiTimerNotify>) -> efi::Status,
    set_timer_period: timer::EfiTimerSetTimerPeriod,
    get_timer_period: timer::EfiTimerGetTimerPeriod,
    generate_soft_interrupt: timer::EfiTimerGenerateSoftInterrupt,
}
static PROTOCOL: RawTimerProtocol = RawTimerProtocol {
    register_handler: register,
    set_timer_period: set_period,
    get_timer_period: get_period,
    generate_soft_interrupt: soft,
};
const _: () = {
    assert!(core::mem::size_of::<RawTimerProtocol>() == core::mem::size_of::<timer::TimerProtocol>());
    assert!(core::mem::align_of::<RawTimerProtocol>() == core::mem::align_of::<timer::TimerProtocol>());
    assert!(
        core::mem::offset_of!(RawTimerProtocol, register_handler)
            == core::mem::offset_of!(timer::TimerProtocol, register_handler)
    );
    assert!(
        core::mem::offset_of!(RawTimerProtocol, set_timer_period)
            == core::mem::offset_of!(timer::TimerProtocol, set_timer_period)
    );
    assert!(
        core::mem::offset_of!(RawTimerProtocol, get_timer_period)
            == core::mem::offset_of!(timer::TimerProtocol, get_timer_period)
    );
    assert!(
        core::mem::offset_of!(RawTimerProtocol, generate_soft_interrupt)
            == core::mem::offset_of!(timer::TimerProtocol, generate_soft_interrupt)
    );
};
fn valid(this: *mut timer::TimerProtocol) -> bool {
    ptr::eq(this.cast::<RawTimerProtocol>(), ptr::from_ref(&PROTOCOL))
}
extern "efiapi" fn register(this: *mut timer::TimerProtocol, notify: Option<timer::EfiTimerNotify>) -> efi::Status {
    if !valid(this) {
        return efi::Status::INVALID_PARAMETER;
    }
    let old = crate::events::raise_tpl(efi::TPL_HIGH_LEVEL);
    let next = notify.map_or(ptr::null_mut(), |f| f as *mut ());
    let prev = HANDLER.load(Ordering::Acquire);
    let status = if !prev.is_null() && !next.is_null() {
        efi::Status::ALREADY_STARTED
    } else if prev.is_null() && next.is_null() {
        efi::Status::INVALID_PARAMETER
    } else {
        HANDLER.store(next, Ordering::Release);
        efi::Status::SUCCESS
    };
    crate::events::restore_tpl(old);
    status
}
extern "efiapi" fn set_period(this: *mut timer::TimerProtocol, period: u64) -> efi::Status {
    if !valid(this) {
        return efi::Status::INVALID_PARAMETER;
    }
    let old = crate::events::raise_tpl(efi::TPL_HIGH_LEVEL);
    let result = rv64_platform::set_timer_period(period);
    if result.is_ok() {
        PERIOD.store(period, Ordering::Release);
    }
    crate::events::restore_tpl(old);
    result.map_or_else(Into::into, |()| efi::Status::SUCCESS)
}
extern "efiapi" fn get_period(this: *mut timer::TimerProtocol, out: *mut u64) -> efi::Status {
    if !valid(this) || out.is_null() {
        return efi::Status::INVALID_PARAMETER;
    }
    // SAFETY: The EFI caller guarantees a writable TimerPeriod output. Unaligned access is supported.
    unsafe {
        out.write_unaligned(PERIOD.load(Ordering::Acquire));
    }
    efi::Status::SUCCESS
}
extern "efiapi" fn soft(this: *mut timer::TimerProtocol) -> efi::Status {
    if !valid(this) {
        return efi::Status::INVALID_PARAMETER;
    }
    efi::Status::UNSUPPORTED
}

/// Called only with logical `HIGH_LEVEL` and SIE clear, after releasing the prior lock.
/// Recursion from allocator/EventDb guard drops cannot consume or reenter a callback.
pub(crate) fn drain() -> bool {
    if DRAINING.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return false;
    }
    let time = rv64_platform::take_timer_time().expect("Invalid retained RV64 timer state");
    let callback = HANDLER.load(Ordering::Acquire);
    if time != 0 && !callback.is_null() {
        // SAFETY: Only a valid EFI fn pointer (or NULL) enters HANDLER through register;
        // source and callback updates are serialized by this sole hart's masked HIGH_LEVEL.
        let callback: timer::EfiTimerNotify = unsafe { core::mem::transmute(callback) };
        callback(time);
    }
    DRAINING.store(false, Ordering::Release);
    time != 0
}

pub(crate) fn initialize() -> Result<(), EfiError> {
    // No capability means this fixed-platform service must not be published on another RV64 platform.
    let old = crate::events::raise_tpl(efi::TPL_HIGH_LEVEL);
    let result = rv64_platform::set_timer_period(100_000); // 10 ms, in the PI-defined 100 ns units.
    if result.is_ok() {
        PERIOD.store(100_000, Ordering::Release);
    }
    crate::events::restore_tpl(old);
    result?;
    crate::protocols::core_install_protocol_interface(
        None,
        timer::PROTOCOL_GUID.into_inner(),
        ptr::from_ref(&PROTOCOL).cast_mut().cast::<c_void>(),
    )?;
    Ok(())
}
