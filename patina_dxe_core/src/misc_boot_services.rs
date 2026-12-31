//! DXE Core Miscellaneous Boot Services
//!
//! ## License
//!
//! Copyright (c) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
use core::{ffi::c_void, slice::from_raw_parts, sync::atomic::Ordering};
use patina::arch as interrupts;
use patina::standard::efi;
use patina::{
    crc32,
    error::EfiError,
    guid as base_guids, log_debug_assert,
    pi::{protocol, status_code},
    uefi::event::EXIT_BOOT_SERVICES_FAILED_EVENT_GROUP_GUID,
};
use spin::Once;

use crate::{
    GCD,
    allocator::terminate_memory_map,
    events::EVENT_DB,
    protocols::PROTOCOL_DB,
    systemtables::{EfiSystemTable, SYSTEM_TABLE},
};

struct ArchProtocolPtr<T>(Once<*mut T>);

impl<T> ArchProtocolPtr<T> {
    const fn new() -> Self {
        ArchProtocolPtr(Once::new())
    }

    fn get(&self) -> Option<*mut T> {
        self.0.get().copied()
    }

    // SAFETY: ptr must be a valid pointer to T and init must only be called once.
    unsafe fn init(&self, ptr: *mut c_void) {
        if self.0.is_completed() {
            log_debug_assert!("Attempted to initialize ArchProtocolPtr more than once.");
            return;
        }
        let _ = self.0.call_once(|| ptr.cast::<T>());
    }
}

// SAFETY: ArchProtocolPtr is Send because the pointer is initialized once and never mutates the pointed-to data.
unsafe impl<T> Send for ArchProtocolPtr<T> {}
// SAFETY: ArchProtocolPtr is Sync because the pointer is initialized once and never mutates the pointed-to data.
unsafe impl<T> Sync for ArchProtocolPtr<T> {}

static METRONOME_ARCH_PTR: ArchProtocolPtr<protocol::metronome::MetronomeProtocol> = ArchProtocolPtr::new();
static WATCHDOG_ARCH_PTR: ArchProtocolPtr<protocol::watchdog::WatchdogProtocol> = ArchProtocolPtr::new();

/// Returns true once both the Metronome and Watchdog Timer Architectural Protocols have been located.
pub(crate) fn timing_arch_protocols_ready() -> bool {
    METRONOME_ARCH_PTR.get().is_some() && WATCHDOG_ARCH_PTR.get().is_some()
}

// TODO [BEGIN]: LOCAL (TEMP) GUID DEFINITIONS (MOVE LATER)

// These will likely get moved to different places. DXE Core GUID is the GUID of this DXE Core instance.
// Exit Boot Services Failed is an edk2 customization.

// Pre-EBS GUID is a Project Mu defined GUID. It should be removed in favor of the UEFI Spec defined
// Before Exit Boot Services event group when all platform usage is confirmed to be transitioned to that.
// { 0x5f1d7e16, 0x784a, 0x4da2, { 0xb0, 0x84, 0xf8, 0x12, 0xf2, 0x3a, 0x8d, 0xce }}
pub const PRE_EBS_GUID: patina::BinaryGuid = patina::BinaryGuid::from_string("5F1D7E16-784A-4DA2-B084-F812F23A8DCE");
// TODO [END]: LOCAL (TEMP) GUID DEFINITIONS (MOVE LATER)

/// Calculates the CRC32 of the given data buffer.
///
/// # Safety
///
/// The caller is responsible for ensuring that `data` points to valid, readable memory of at least
/// `data_size` bytes and that `crc_32` points to valid, writable memory. Both pointers are
/// null-checked, but validity of the referenced memory is the caller's responsibility.
unsafe extern "efiapi" fn calculate_crc32(data: *mut c_void, data_size: usize, crc_32: *mut u32) -> efi::Status {
    if data.is_null() || data_size == 0 || crc_32.is_null() {
        return efi::Status::INVALID_PARAMETER;
    }
    // SAFETY: caller must ensure that data and crc_32 are valid pointers. They are null-checked above.
    unsafe {
        let buffer = from_raw_parts(data.cast::<u8>(), data_size);
        crc_32.write_unaligned(crc32::calculate_crc32(buffer));
    }

    efi::Status::SUCCESS
}

// Induces a fine-grained stall. Stalls execution on the processor for at least the requested number of microseconds.
// Execution of the processor is not yielded for the duration of the stall.
//
// This is the pure-Rust implementation used by the C ABI `stall` wrapper and by the `TimingServices` component
// service.
pub(crate) fn core_stall(microseconds: usize) -> Result<(), EfiError> {
    let Some(metronome_ptr) = METRONOME_ARCH_PTR.get() else {
        return Err(EfiError::NotReady); //technically this should be NOT_AVAILABLE_YET.
    };
    // SAFETY: The installed architectural protocol is retained for Boot Services.
    // Its period and callback are immutable; a shared borrow permits reentrant Stall.
    let metronome = unsafe { metronome_ptr.as_ref() }.ok_or(EfiError::DeviceError)?;
    #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
    // Hard IRQs only accumulate time on RV64. Bound hardware waits to 10 ms so
    // RestoreTPL can deliver deferred timer work on the caller's normal stack.
    let chunk_ticks = if metronome.tick_period == 0 { 1 } else { 100_000 / metronome.tick_period }.max(1);
    #[cfg(not(all(target_arch = "riscv64", target_os = "uefi")))]
    let chunk_ticks = u32::MAX;
    stall_ticks(
        microseconds,
        metronome.tick_period,
        chunk_ticks,
        |ticks| EfiError::status_to_result((metronome.wait_for_tick)(metronome_ptr, ticks)),
        || {
            #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
            {
                // Preserve the caller's TPL, including HIGH_LEVEL. Never deliver a
                // notification at or below it, or invoke callbacks on the Trap stack.
                let previous = crate::events::raise_tpl(efi::TPL_HIGH_LEVEL);
                crate::events::restore_tpl(previous);
            }
        },
    )
}

fn stall_ticks(
    microseconds: usize,
    tick_period: u32,
    chunk_ticks: u32,
    mut wait: impl FnMut(u32) -> Result<(), EfiError>,
    mut checkpoint: impl FnMut(),
) -> Result<(), EfiError> {
    if tick_period == 0 || chunk_ticks == 0 {
        return Err(EfiError::DeviceError);
    }
    let mut ticks = ((microseconds as u128) * 10).div_ceil(u128::from(tick_period));
    while ticks != 0 {
        let chunk = ticks.min(u128::from(chunk_ticks)) as u32;
        wait(chunk)?;
        ticks -= u128::from(chunk);
        checkpoint();
    }
    Ok(())
}

extern "efiapi" fn stall(microseconds: usize) -> efi::Status {
    match core_stall(microseconds) {
        Ok(()) => efi::Status::SUCCESS,
        Err(err) => err.into(),
    }
}

// The SetWatchdogTimer() function sets the system's watchdog timer.
// If the watchdog timer expires, the event is logged by the firmware. The system may then either reset with the Runtime
// Service ResetSystem() or perform a platform specific action that must eventually cause the platform to be reset. The
// watchdog timer is armed before the firmware's boot manager invokes an EFI boot option. The watchdog must be set to a
// period of 5 minutes. The EFI Image may reset or disable the watchdog timer as needed. If control is returned to the
// firmware's boot manager, the watchdog timer must be disabled.
//
// The watchdog timer is only used during boot services. On successful completion of
// EFI_BOOT_SERVICES.ExitBootServices() the watchdog timer is disabled.
// Pure-Rust implementation of SetWatchdogTimer used both by the C ABI `set_watchdog_timer` wrapper
// and by the `TimingServices` component service. `timeout` is expressed in seconds.
pub(crate) fn core_set_watchdog_timer(timeout: usize, _watchdog_code: u64) -> Result<(), EfiError> {
    const WATCHDOG_TIMER_CALIBRATE_PER_SECOND: u64 = 10000000;
    let Some(watchdog_ptr) = WATCHDOG_ARCH_PTR.get() else {
        return Err(EfiError::NotReady);
    };
    // SAFETY: watchdog_ptr is guaranteed to be a valid pointer to the watchdog protocol if it is Some.
    let watchdog = unsafe { watchdog_ptr.as_mut().expect("Watchdog pointer should not be null.") };
    let timeout = (timeout as u64).saturating_mul(WATCHDOG_TIMER_CALIBRATE_PER_SECOND);
    let status = (watchdog.set_timer_period)(watchdog_ptr, timeout);
    if status.is_error() {
        return Err(EfiError::DeviceError);
    }
    Ok(())
}

extern "efiapi" fn set_watchdog_timer(
    timeout: usize,
    watchdog_code: u64,
    _data_size: usize,
    _data: *mut efi::Char16,
) -> efi::Status {
    match core_set_watchdog_timer(timeout, watchdog_code) {
        Ok(()) => efi::Status::SUCCESS,
        Err(err) => err.into(),
    }
}
// Requires excessive Mocking for the OK case.
#[cfg_attr(coverage, coverage(off))]
// This callback is invoked when the Metronome Architectural protocol is installed. It initializes the
// METRONOME_ARCH_PTR to point to the Metronome Architectural protocol interface.
extern "efiapi" fn metronome_arch_available(event: efi::Event, _context: *mut c_void) {
    match PROTOCOL_DB.locate_protocol(protocol::metronome::PROTOCOL_GUID.into_inner()) {
        Ok(metronome_arch_ptr) => {
            assert!(!metronome_arch_ptr.is_null(), "Located metronome protocol pointer is null.");
            // SAFETY: metronome_arch_ptr is expected to be a valid pointer to the metronome protocol since it is
            // associated with the metronome arch guid.
            unsafe { METRONOME_ARCH_PTR.init(metronome_arch_ptr) };
            if let Err(status_err) = EVENT_DB.close_event(event) {
                log::warn!("Could not close event for metronome_arch_available due to error {status_err}");
            }
        }
        Err(err) => panic!("Unable to retrieve metronome arch: {err}"),
    }
}
// Requires excessive Mocking for the OK case.
#[cfg_attr(coverage, coverage(off))]
// This callback is invoked when the Watchdog Timer Architectural protocol is installed. It initializes the
// WATCHDOG_ARCH_PTR to point to the Watchdog Timer Architectural protocol interface.
extern "efiapi" fn watchdog_arch_available(event: efi::Event, _context: *mut c_void) {
    match PROTOCOL_DB.locate_protocol(protocol::watchdog::PROTOCOL_GUID.into_inner()) {
        Ok(watchdog_arch_ptr) => {
            assert!(!watchdog_arch_ptr.is_null(), "Located watchdog protocol pointer is null.");
            // SAFETY: watchdog_arch_ptr is expected to be a valid pointer to the watchdog protocol since it is
            // associated with the watchdog arch guid.
            unsafe { WATCHDOG_ARCH_PTR.init(watchdog_arch_ptr) };
            if let Err(status_err) = EVENT_DB.close_event(event) {
                log::warn!("Could not close event for watchdog_arch_available due to error {status_err}");
            }
        }
        Err(err) => panic!("Unable to retrieve watchdog arch: {err}"),
    }
}

// Publish Once only after the existing synchronous TPL dispatcher has returned.
// Completion is checked separately, including deferred signals and active callbacks.
pub(crate) fn signal_before_exit_boot_services(once: &Once<()>) {
    once.call_once(|| {
        EVENT_DB.signal_group(PRE_EBS_GUID.into_inner());
        EVENT_DB.signal_group(efi::EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES);
    });
}

/// Terminates all boot services.
///
/// # Safety Considerations
///
/// This function is not marked `unsafe` because both parameters are safe to accept from unverified
/// sources:
/// - `_handle` is currently unused and has no effect on execution.
/// - `map_key` is validated against the current memory map key in [`terminate_memory_map`]; an
///   invalid key causes the call to fail gracefully with an error status rather than undefined
///   behavior.
pub extern "efiapi" fn exit_boot_services(_handle: efi::Handle, map_key: usize) -> efi::Status {
    static EXIT_BOOT_SERVICES_CALLED: Once<()> = Once::new();

    if let Err(error) = crate::events::require_ebs_context() {
        return error.into();
    }

    log::info!("EBS initiated.");
    signal_before_exit_boot_services(&EXIT_BOOT_SERVICES_CALLED);
    if let Err(error) = crate::events::require_ebs_notifications_complete() {
        return error.into();
    }

    // Disable the timer before taking the memory-space lock. A failed stop is a retryable
    // ExitBootServices failure; do not proceed as though the interrupt source were quiescent.
    match PROTOCOL_DB.locate_protocol(protocol::timer::PROTOCOL_GUID.into_inner()) {
        Ok(timer_arch_ptr) => {
            let timer_arch_ptr = timer_arch_ptr.cast::<protocol::timer::TimerProtocol>();
            // SAFETY: timer_arch_ptr comes from locate_protocol and is considered valid based on the successful
            // return status from locate_protocol.
            let timer_arch = unsafe { &*(timer_arch_ptr) };
            let status = (timer_arch.set_timer_period)(timer_arch_ptr, 0);
            if status.is_error() {
                log::error!("Unable to stop timer before ExitBootServices: {status}");
                EVENT_DB.signal_group(EXIT_BOOT_SERVICES_FAILED_EVENT_GROUP_GUID.into_inner());
                return status;
            }
        }
        Err(err) => {
            log::error!("Unable to locate timer arch before ExitBootServices: {err}");
            EVENT_DB.signal_group(EXIT_BOOT_SERVICES_FAILED_EVENT_GROUP_GUID.into_inner());
            return err.into();
        }
    }

    // Timer stop may itself release TPL guards and dispatch deferred work.
    if let Err(error) = crate::events::require_ebs_notifications_complete() {
        EVENT_DB.signal_group(EXIT_BOOT_SERVICES_FAILED_EVENT_GROUP_GUID.into_inner());
        return error.into();
    }

    // Reject incompatible runtime images before irreversible EXIT notification. The callback
    // repeats this read-only check under the image lock; successful validation changes no MapKey.
    #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
    if let Err(error) = crate::pi_dispatcher::runtime_protection::precheck() {
        EVENT_DB.signal_group(EXIT_BOOT_SERVICES_FAILED_EVENT_GROUP_GUID.into_inner());
        return error.into();
    }

    // Lock the memory space to prevent edits to the memory map after this point.
    GCD.lock_memory_space();

    // Terminate the memory map
    // According to UEFI spec, in case of an incomplete or failed EBS call we must restore boot services memory allocation functionality
    match terminate_memory_map(map_key) {
        Ok(()) => (),
        Err(err) => {
            log::error!("Failed to terminate memory map: {err}");
            GCD.unlock_memory_space();
            EVENT_DB.signal_group(EXIT_BOOT_SERVICES_FAILED_EVENT_GROUP_GUID.into_inner());
            return err.into();
        }
    }

    // RV64 cannot commit until the still-active firmware page tables and caller ImageStack
    // have real transfer owners and an independently retained Runtime execution contract.
    // Keep stale-key validation above unchanged. No EXIT event or System Table mutation may
    // make a missing handoff proof look like successful retirement.
    #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
    if let Err(error) = patina_internal_cpu::interrupts::rv64_platform::require_handoff_ready() {
        GCD.unlock_memory_space();
        EVENT_DB.signal_group(EXIT_BOOT_SERVICES_FAILED_EVENT_GROUP_GUID.into_inner());
        return error.into();
    }

    // Signal Exit Boot Services
    EVENT_DB.signal_group(efi::EVENT_GROUP_EXIT_BOOT_SERVICES);

    // Initialize StatusCode and send EFI_SW_BS_PC_EXIT_BOOT_SERVICES
    match PROTOCOL_DB.locate_protocol(protocol::status_code::PROTOCOL_GUID.into_inner()) {
        Ok(status_code_ptr) => {
            let status_code_ptr = status_code_ptr.cast::<protocol::status_code::StatusCodeProtocol>();
            // SAFETY: status_code_ptr comes from locate_protocol and is considered valid based on the successful
            // return status from locate_protocol.
            let status_code_protocol = unsafe { &*(status_code_ptr) };
            (status_code_protocol.report_status_code)(
                status_code::EFI_PROGRESS_CODE,
                status_code::EFI_SOFTWARE_EFI_BOOT_SERVICE | status_code::EFI_SW_BS_PC_EXIT_BOOT_SERVICES,
                0,
                &base_guids::DXE_CORE_ID.into_inner(),
                core::ptr::null(),
            );
        }
        Err(err) => log::error!("Unable to locate status code runtime protocol: {err}"),
    }

    // Resolve every ordinary lock/protocol/TPL operation before closing RV64 admission.
    // EXIT has already been signaled: all failures below are irreversible and must fail-stop.
    #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
    let (mut committed_system_table, runtime_finalization, runtime_arch) = {
        use crate::systemtables::EfiSystemTable;
        use patina_internal_cpu::interrupts::rv64_platform::ebs_fail_stop;
        let table = {
            let mut guard = match SYSTEM_TABLE.try_lock() {
                Some(table) => table,
                None => ebs_fail_stop(),
            };
            let Some(system_table) = guard.as_mut() else { ebs_fail_stop() };
            // SAFETY: This view owns no new allocation. The single-hart EBS coordinator is
            // the exclusive table writer after preparation; no further table access occurs
            // before the commit, and the original storage remains resident.
            unsafe { EfiSystemTable::from_raw_pointer(system_table.as_mut_ptr()) }
        };
        let finalization = match crate::runtime::prepare_runtime_finalization() {
            Ok(prepared) => prepared,
            Err(_) => ebs_fail_stop(),
        };
        let runtime_arch = PROTOCOL_DB.locate_protocol(protocol::runtime::PROTOCOL_GUID.into_inner()).ok();
        (table, finalization, runtime_arch)
    };

    #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
    if crate::events::require_ebs_notifications_complete().is_err() {
        patina_internal_cpu::interrupts::rv64_platform::ebs_fail_stop();
    }

    #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
    if terminate_memory_map(map_key).is_err() {
        patina_internal_cpu::interrupts::rv64_platform::ebs_fail_stop();
    }

    // Disable CPU interrupts while ordinary SDK access is still legal. TPL guard destructors above
    // have finished; the restricted tail will revalidate and mask without acquiring a BootGuard.
    interrupts::disable_interrupts();

    #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
    let commit_permit = {
        use patina_internal_cpu::interrupts::rv64_platform::{begin_ebs_commit, ebs_fail_stop};
        // No logger, ordinary lock, allocator, event, TPL guard or protocol dispatch may run below.
        // SAFETY: The unchanged real readiness gate passed above. Sources were stopped, callbacks
        // drained, final MapKey checked under freeze and all active execution resources retained.
        let permit = match unsafe { begin_ebs_commit() } {
            Ok(permit) => permit,
            Err(_) => ebs_fail_stop(),
        };
        permit.disable_interrupts();
        permit
    };

    // Clear non-runtime services from the EFI System Table
    // SAFETY: the required invariant is that this must only be after the exit_boot_services handler is invoked.
    // This is the exit_boot_services handler, so the invariant is upheld.
    #[cfg(not(all(target_arch = "riscv64", target_os = "uefi")))]
    unsafe {
        SYSTEM_TABLE
            .lock()
            .as_mut()
            .expect("The System Table pointer is null. This is invalid.")
            .clear_boot_time_services();
    }
    // SAFETY: Prepared from the same live table exclusively for this EBS tail; no allocation,
    // callback or lock occurs in the existing clear/checksum implementation.
    #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
    unsafe {
        committed_system_table.clear_boot_time_services()
    };

    #[cfg(not(all(target_arch = "riscv64", target_os = "uefi")))]
    let runtime_arch = PROTOCOL_DB.locate_protocol(protocol::runtime::PROTOCOL_GUID.into_inner()).ok();
    match runtime_arch {
        Some(rt_arch_ptr) => {
            let rt_arch_ptr = rt_arch_ptr.cast::<protocol::runtime::RuntimeProtocol>();
            // SAFETY: rt_arch_ptr comes from locate_protocol and is considered valid based on the successful
            // return status from locate_protocol.
            let rt_arch_protocol = unsafe { &mut *(rt_arch_ptr) };
            rt_arch_protocol.at_runtime.store(true, Ordering::SeqCst);
        }
        None => {
            #[cfg(not(all(target_arch = "riscv64", target_os = "uefi")))]
            log::error!("Unable to locate runtime architectural protocol");
        }
    }

    #[cfg(not(all(target_arch = "riscv64", target_os = "uefi")))]
    {
        crate::runtime::finalize_runtime_support();
        log::info!("EBS completed successfully.");
    }
    #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
    {
        // SAFETY: No callback or protocol mutation occurs after the captured, retained view.
        unsafe { runtime_finalization.commit() };
        commit_permit.finish();
    }

    efi::Status::SUCCESS
}

pub fn init_misc_boot_services_support(st: &mut EfiSystemTable) {
    let mut bs = st.boot_services().get();
    bs.calculate_crc32 = calculate_crc32;
    bs.exit_boot_services = exit_boot_services;
    bs.stall = stall;
    bs.set_watchdog_timer = set_watchdog_timer;
    st.boot_services().set(bs);

    //set up call back for metronome arch protocol installation.
    let event = EVENT_DB
        .create_event(efi::EVT_NOTIFY_SIGNAL, efi::TPL_CALLBACK, Some(metronome_arch_available), None, None)
        .expect("Failed to create metronome available callback.");

    PROTOCOL_DB
        .register_protocol_notify(protocol::metronome::PROTOCOL_GUID.into_inner(), event)
        .expect("Failed to register protocol notify on metronome available.");

    //set up call back for watchdog arch protocol installation.
    let event = EVENT_DB
        .create_event(efi::EVT_NOTIFY_SIGNAL, efi::TPL_CALLBACK, Some(watchdog_arch_available), None, None)
        .expect("Failed to create watchdog available callback.");

    PROTOCOL_DB
        .register_protocol_notify(protocol::watchdog::PROTOCOL_GUID.into_inner(), event)
        .expect("Failed to register protocol notify on metronome available.");
}

#[cfg(test)]
#[cfg_attr(coverage, coverage(off))]
mod tests {
    use super::*;
    use crate::{
        systemtables::{self, EfiSystemTable},
        test_support,
    };
    use core::{
        ffi::c_void,
        ptr,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use patina::char16;
    use patina::pi::protocol::watchdog;
    use patina::standard::efi;

    fn with_locked_state<F>(f: F)
    where
        F: Fn(&mut EfiSystemTable) + std::panic::RefUnwindSafe,
    {
        test_support::with_clean_global_lock(|| {
            test_support::init_test_logger();
            // SAFETY: Test code only - initializing test infrastructure with the test lock held
            // to prevent concurrent access during initialization.
            unsafe {
                crate::test_support::init_test_gcd(None);
                crate::test_support::init_test_protocol_db();
            }
            crate::systemtables::init_system_table(patina::UefiSpecVersion::V2_11);

            let mut st_guard = systemtables::SYSTEM_TABLE.lock();
            let st = st_guard.as_mut().expect("System Table not initialized!");
            f(st);
        })
        .unwrap();
    }

    #[test]
    fn test_init_misc_boot_services_support() {
        with_locked_state(|st| {
            init_misc_boot_services_support(st);
        });
    }

    #[test]
    fn test_misc_calc_crc32() {
        with_locked_state(|st| {
            init_misc_boot_services_support(st);

            static BUFFER: [u8; 16] = [0; 16];
            let mut data_crc: u32 = 0;

            // Test case 1: Valid parameters - successful CRC32 calculation
            // SAFETY: The passed in values are safe because they are constructed in this test case.
            let status = unsafe {
                (st.boot_services().get().calculate_crc32)(
                    BUFFER.as_ptr() as *mut c_void,
                    BUFFER.len(),
                    &raw mut data_crc,
                )
            };
            // Verify the function succeeded and CRC32 was calculated correctly for zero buffer
            if status == efi::Status::SUCCESS {
                let expected_crc = crc32::calculate_crc32(&BUFFER);
                if data_crc == expected_crc {
                    log::debug!("CRC32 calculation successful: {data_crc:#x}");
                } else {
                    log::warn!("CRC32 mismatch: got {data_crc:#x}, expected {expected_crc:#x}");
                }
            } else {
                log::warn!("CRC32 calculation failed with status: {status}");
            }

            // Test case 2: Zero data size - should return INVALID_PARAMETER
            // SAFETY: The passed in values are safe because they are constructed in this test case.
            let status = unsafe {
                (st.boot_services().get().calculate_crc32)(BUFFER.as_ptr() as *mut c_void, 0, &raw mut data_crc)
            };
            if status == efi::Status::INVALID_PARAMETER {
                log::debug!("Zero data size correctly returned INVALID_PARAMETER");
            } else {
                log::warn!("Zero data size returned unexpected status: {status}");
            }

            // Test case 3: Null data pointer - should return INVALID_PARAMETER
            // SAFETY: The passed in values are safe because they are constructed in this test case.
            let status = unsafe {
                (st.boot_services().get().calculate_crc32)(core::ptr::null_mut(), BUFFER.len(), &raw mut data_crc)
            };
            if status == efi::Status::INVALID_PARAMETER {
                log::debug!("Null data pointer correctly returned INVALID_PARAMETER");
            } else {
                log::warn!("Null data pointer returned unexpected status: {status}");
            }

            // Test case 4: Null output pointer - should return INVALID_PARAMETER
            // SAFETY: The passed in values are safe because they are constructed in this test case.
            let status = unsafe {
                (st.boot_services().get().calculate_crc32)(
                    BUFFER.as_ptr() as *mut c_void,
                    BUFFER.len(),
                    core::ptr::null_mut(),
                )
            };
            if status == efi::Status::INVALID_PARAMETER {
                log::debug!("Null output pointer correctly returned INVALID_PARAMETER");
            } else {
                log::warn!("Null output pointer returned unexpected status: {status}");
            }
        });
    }
    #[test]
    fn test_misc_watchdog_timer() {
        with_locked_state(|st| {
            init_misc_boot_services_support(st);

            // Test case 1: Set watchdog timer with null data - should return NOT_READY (no watchdog available in test)
            // SAFETY: The unsafe block is required because r-efi declares set_watchdog_timer as an
            // unsafe extern "efiapi" function pointer. The Patina implementation is fully safe.
            let status = unsafe { (st.boot_services().get().set_watchdog_timer)(300, 0, 0, ptr::null_mut()) };
            if status == efi::Status::NOT_READY {
                log::debug!("Set watchdog timer correctly returned NOT_READY (no watchdog protocol)");
            } else {
                log::warn!("Set watchdog timer returned unexpected status: {status}");
            }

            // Test case 2: Disable watchdog timer with null data - should return NOT_READY
            // SAFETY: The unsafe block is required because r-efi declares set_watchdog_timer as an
            // unsafe extern "efiapi" function pointer. The Patina implementation is fully safe.
            let status = unsafe { (st.boot_services().get().set_watchdog_timer)(0, 0, 0, ptr::null_mut()) };
            if status == efi::Status::NOT_READY {
                log::debug!("Disable watchdog timer correctly returned NOT_READY");
            } else {
                log::warn!("Disable watchdog timer returned unexpected status: {status}");
            }

            let data = char16!("Hello");
            let data_ptr = data.as_ptr().cast_mut();

            // Test case 3: Set the watchdog timer with non-null data - should return NOT_READY
            // SAFETY: The unsafe block is required because r-efi declares set_watchdog_timer as an
            // unsafe extern "efiapi" function pointer. The Patina implementation is fully safe.
            let status = unsafe {
                (st.boot_services().get().set_watchdog_timer)(300, 0, data.as_units_with_nul().len(), data_ptr)
            };
            if status == efi::Status::NOT_READY {
                log::debug!("Set watchdog timer with data correctly returned NOT_READY");
            } else {
                log::warn!("Set watchdog timer with data returned unexpected status: {status}");
            }

            // Test case 4: Disable the watchdog timer with non-null data - should return NOT_READY
            // SAFETY: The unsafe block is required because r-efi declares set_watchdog_timer as an
            // unsafe extern "efiapi" function pointer. The Patina implementation is fully safe.
            let status = unsafe {
                (st.boot_services().get().set_watchdog_timer)(0, 0, data.as_units_with_nul().len(), data_ptr)
            };
            if status == efi::Status::NOT_READY {
                log::debug!("Disable watchdog timer with data correctly returned NOT_READY");
            } else {
                log::warn!("Disable watchdog timer with data returned unexpected status: {status}");
            }

            //Mock a watchdog protocol
            static SET_PERIOD_CALLED: Once<()> = Once::new();
            extern "efiapi" fn register_handler(
                _this: *const patina::pi::protocol::watchdog::WatchdogProtocol,
                _notify: watchdog::WatchdogTimerNotify,
            ) -> efi::Status {
                unimplemented!()
            }
            extern "efiapi" fn set_timer_period(
                _this: *const patina::pi::protocol::watchdog::WatchdogProtocol,
                _period: u64,
            ) -> efi::Status {
                SET_PERIOD_CALLED.call_once(|| {
                    log::debug!("Mock set_timer_period called.");
                });
                efi::Status::SUCCESS
            }
            extern "efiapi" fn get_timer_period(
                _this: *const patina::pi::protocol::watchdog::WatchdogProtocol,
                _period: *mut u64,
            ) -> efi::Status {
                unimplemented!()
            }
            static WATCHDOG: protocol::watchdog::WatchdogProtocol =
                protocol::watchdog::WatchdogProtocol { register_handler, set_timer_period, get_timer_period };
            // SAFETY: WATCHDOG is a 'static, so the pointer remains valid for the rest of the process.
            unsafe {
                WATCHDOG_ARCH_PTR.init(&raw const WATCHDOG as *mut c_void);
            };
            // Test case 5: Set watchdog timer with null data - should return SUCCESS (watchdog protocol available)
            // SAFETY: The unsafe block is required because r-efi declares set_watchdog_timer as an
            // unsafe extern "efiapi" function pointer. The Patina implementation is fully safe.
            let status = unsafe { (st.boot_services().get().set_watchdog_timer)(300, 0, 0, ptr::null_mut()) };
            if status == efi::Status::SUCCESS {
                log::debug!("Set watchdog timer correctly returned SUCCESS (watchdog protocol available)");
                assert!(SET_PERIOD_CALLED.is_completed(), "set_timer_period was not called during set_watchdog_timer.");
            } else {
                log::warn!("Set watchdog timer returned unexpected status: {status}");
            }
        });
    }
    #[test]
    fn test_misc_stall() {
        with_locked_state(|st| {
            init_misc_boot_services_support(st);

            // Test case 1: Normal stall duration - should return NOT_READY (no metronome available in test)
            // SAFETY: The unsafe block is required because r-efi declares stall as an
            // unsafe extern "efiapi" function pointer. The Patina implementation is fully safe.
            let status = unsafe { (st.boot_services().get().stall)(10000) };
            if status == efi::Status::NOT_READY {
                log::debug!("Stall function correctly returned NOT_READY (no metronome protocol)");
            } else {
                log::warn!("Stall function returned unexpected status: {status}");
            }

            // Test case 2: Zero microseconds stall - should return NOT_READY
            // SAFETY: The unsafe block is required because r-efi declares stall as an
            // unsafe extern "efiapi" function pointer. The Patina implementation is fully safe.
            let status = unsafe { (st.boot_services().get().stall)(0) };
            if status == efi::Status::NOT_READY {
                log::debug!("Zero stall correctly returned NOT_READY");
            } else {
                log::warn!("Zero stall returned unexpected status: {status}");
            }

            // Test case 3: Maximum stall duration - should return NOT_READY
            // SAFETY: The unsafe block is required because r-efi declares stall as an
            // unsafe extern "efiapi" function pointer. The Patina implementation is fully safe.
            let status = unsafe { (st.boot_services().get().stall)(usize::MAX) };
            if status == efi::Status::NOT_READY {
                log::debug!("Maximum stall correctly returned NOT_READY");
            } else {
                log::warn!("Maximum stall returned unexpected status: {status}");
            }

            //Mock a metronome protocol
            static TICKS: AtomicUsize = AtomicUsize::new(0);
            extern "efiapi" fn wait_for_tick(
                _this: *const patina::pi::protocol::metronome::MetronomeProtocol,
                tick: u32,
            ) -> efi::Status {
                TICKS.fetch_add(tick as _, Ordering::SeqCst);
                log::debug!("Mock wait_for_tick called.");
                efi::Status::SUCCESS
            }

            static METRONOME: protocol::metronome::MetronomeProtocol =
                protocol::metronome::MetronomeProtocol { tick_period: 10000, wait_for_tick };

            // SAFETY: METRONOME is a 'static, so the pointer remains valid for the rest of the process.
            unsafe {
                METRONOME_ARCH_PTR.init(&raw const METRONOME as *mut c_void);
            }

            // Test case 4: Normal stall duration - should return SUCCESS (metronome protocol available)
            // SAFETY: The unsafe block is required because r-efi declares stall as an
            // unsafe extern "efiapi" function pointer. The Patina implementation is fully safe.
            let status = unsafe { (st.boot_services().get().stall)(5000) };
            if status == efi::Status::SUCCESS {
                log::debug!("Stall function correctly returned SUCCESS (metronome protocol available)");
                assert_eq!(
                    TICKS.load(Ordering::SeqCst),
                    5,
                    "wait_for_tick was not called the expected number of times during stall."
                );
            } else {
                log::warn!("Stall function returned unexpected status: {status}");
            }

            TICKS.store(0, Ordering::SeqCst);
            // Test case 5: minimum stall duration - tick should be called at least once.
            // SAFETY: The unsafe block is required because r-efi declares stall as an
            // unsafe extern "efiapi" function pointer. The Patina implementation is fully safe.
            let status = unsafe { (st.boot_services().get().stall)(1) };
            if status == efi::Status::SUCCESS {
                log::debug!("Stall function correctly returned SUCCESS (metronome protocol available)");
                assert_eq!(TICKS.load(Ordering::SeqCst), 1, "wait_for_tick was not called during stall.");
            } else {
                log::warn!("Stall function returned unexpected status: {status}");
            }
        });
    }

    #[test]
    fn test_misc_exit_boot_services() {
        test_support::with_clean_global_lock(|| {
            // SAFETY: Test global lock excludes other GCD/protocol database users.
            unsafe {
                test_support::init_test_gcd(None);
                test_support::init_test_protocol_db();
            }
            systemtables::init_system_table(patina::UefiSpecVersion::V2_11);
            let exit = {
                let mut table = SYSTEM_TABLE.lock();
                let st = table.as_mut().unwrap();
                init_misc_boot_services_support(st);
                st.boot_services().get().exit_boot_services
            };
            // A real loader calls outside the SystemTable lock at TPL_APPLICATION.
            // SAFETY: Neither argument is dereferenced by this entry.
            let status = unsafe { exit(0x1000 as efi::Handle, 0x2000) };
            assert_eq!(status, efi::Status::NOT_FOUND);
        })
        .unwrap();
    }
}

#[cfg(test)]
mod stall_tests {
    use super::*;
    #[test]
    fn stall_rounds_up_and_checks_between_bounded_waits() {
        let mut waits = alloc::vec::Vec::new();
        let mut checkpoints = 0;
        assert_eq!(
            stall_ticks(
                25,
                30,
                3,
                |n| {
                    waits.push(n);
                    Ok(())
                },
                || checkpoints += 1
            ),
            Ok(())
        );
        assert_eq!(waits, [3, 3, 3]);
        assert_eq!(checkpoints, 3);
        assert_eq!(stall_ticks(0, 1, 1, |_| panic!("zero delay waited"), || panic!("zero delay checkpoint")), Ok(()));
    }
    #[test]
    fn stall_rejects_zero_period_and_preserves_provider_error() {
        assert_eq!(stall_ticks(1, 0, 1, |_| panic!("invalid provider called"), || {}), Err(EfiError::DeviceError));
        let mut calls = 0;
        let mut checkpoints = 0;
        assert_eq!(
            stall_ticks(
                10,
                1,
                10,
                |_| {
                    calls += 1;
                    if calls == 2 { Err(EfiError::Timeout) } else { Ok(()) }
                },
                || checkpoints += 1
            ),
            Err(EfiError::Timeout)
        );
        assert_eq!(calls, 2);
        assert_eq!(checkpoints, 1);
    }
    #[test]
    fn stall_does_not_truncate_large_tick_counts() {
        let mut sum = 0u128;
        let mut calls = 0;
        let us = u32::MAX as usize;
        assert_eq!(
            stall_ticks(
                us,
                1,
                u32::MAX,
                |n| {
                    sum += u128::from(n);
                    calls += 1;
                    Ok(())
                },
                || {}
            ),
            Ok(())
        );
        assert_eq!(sum, us as u128 * 10);
        assert_eq!(calls, 10);
    }
}
