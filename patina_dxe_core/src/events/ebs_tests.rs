//! EBS notification completion tests. SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{GCD, allocator, misc_boot_services, test_support};
use patina::{error::EfiError, pi::protocol};
use spin::Once;
use std::{ptr, sync::atomic::AtomicUsize};

static CALLS: AtomicUsize = AtomicUsize::new(0);
static OBSERVED_TPL: AtomicUsize = AtomicUsize::new(0);
static OBSERVED_DEPTH: AtomicUsize = AtomicUsize::new(0);
static NEXT: AtomicUsize = AtomicUsize::new(0);
static ALLOCATION: AtomicUsize = AtomicUsize::new(0);

fn run(f: impl Fn() + std::panic::RefUnwindSafe) {
    test_support::with_clean_global_lock(|| {
        // SAFETY: Global test lock excludes all other users of test GCD/allocators.
        unsafe {
            test_support::init_test_gcd(None);
            test_support::init_test_protocol_db();
        }
        restore_tpl(efi::TPL_APPLICATION);
        CALLS.store(0, Ordering::SeqCst);
        NEXT.store(0, Ordering::SeqCst);
        ALLOCATION.store(0, Ordering::SeqCst);
        f();
    })
    .unwrap();
}

extern "efiapi" fn notify(_: efi::Event, _: *mut c_void) {
    CALLS.fetch_add(1, Ordering::SeqCst);
    OBSERVED_TPL.store(CURRENT_TPL.load(Ordering::SeqCst), Ordering::SeqCst);
    OBSERVED_DEPTH.store(CALLBACK_DEPTH.load(Ordering::SeqCst), Ordering::SeqCst);
    let next = NEXT.swap(0, Ordering::SeqCst);
    if next != 0 {
        let _ = EVENT_DB.signal_event(next as efi::Event);
    }
}

extern "efiapi" fn allocate(_: efi::Event, _: *mut c_void) {
    if let Ok(address) = allocator::core_allocate_pages(efi::ALLOCATE_ANY_PAGES, efi::BOOT_SERVICES_DATA, 1, 0, None) {
        ALLOCATION.store(address as usize, Ordering::SeqCst);
    }
    CALLS.fetch_add(1, Ordering::SeqCst);
}

fn event(tpl: efi::Tpl, callback: efi::EventNotify, group: Option<efi::Guid>) -> efi::Event {
    EVENT_DB.create_event(efi::EVT_NOTIFY_SIGNAL, tpl, Some(callback), None, group).unwrap()
}

fn key() -> usize {
    let mut map =
        [efi::MemoryDescriptor { r#type: 0, physical_start: 0, virtual_start: 0, number_of_pages: 0, attribute: 0 };
            128];
    GCD.efi_memory_map_snapshot(&mut map, 0, |_, count| count).unwrap().1.unwrap()
}

#[test]
fn empty_notifications_complete_and_high_tpl_rejected() {
    run(|| {
        assert_eq!(require_ebs_notifications_complete(), Ok(()));
        let old = raise_tpl(efi::TPL_HIGH_LEVEL);
        assert_eq!(misc_boot_services::exit_boot_services(ptr::null_mut(), 0), efi::Status::INVALID_PARAMETER);
        restore_tpl(old);
        assert_eq!(require_ebs_context(), Ok(()));
    });
}

#[test]
fn callback_scope_prevents_commit_even_with_empty_queue() {
    run(|| {
        let scope = CallbackScope::enter();
        assert_eq!(require_ebs_context(), Err(EfiError::NotReady));
        assert_eq!(require_ebs_notifications_complete(), Err(EfiError::NotReady));
        drop(scope);
        assert_eq!(require_ebs_notifications_complete(), Ok(()));
    });
}

#[test]
fn before_once_finishes_callbacks_before_publication() {
    run(|| {
        let before = event(efi::TPL_CALLBACK, notify, Some(efi::EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES));
        let once = Once::new();
        misc_boot_services::signal_before_exit_boot_services(&once);
        assert!(once.is_completed());
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(OBSERVED_TPL.load(Ordering::SeqCst), efi::TPL_CALLBACK);
        assert_eq!(OBSERVED_DEPTH.load(Ordering::SeqCst), 1);
        assert_eq!(require_ebs_notifications_complete(), Ok(()));
        misc_boot_services::signal_before_exit_boot_services(&once);
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        EVENT_DB.close_event(before).unwrap();
    });
}

#[test]
fn multiple_tpl_callbacks_and_secondary_signal_are_drained() {
    run(|| {
        let low = event(efi::TPL_CALLBACK, notify, None);
        let high = event(efi::TPL_NOTIFY, notify, None);
        NEXT.store(low as usize, Ordering::SeqCst);
        let old = raise_tpl(efi::TPL_HIGH_LEVEL);
        EVENT_DB.signal_event(high).unwrap();
        assert!(!EVENT_DB.notifications_complete());
        assert_eq!(CALLS.load(Ordering::SeqCst), 0);
        restore_tpl(efi::TPL_CALLBACK);
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(OBSERVED_TPL.load(Ordering::SeqCst), efi::TPL_NOTIFY);
        restore_tpl(old);
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
        assert_eq!(OBSERVED_TPL.load(Ordering::SeqCst), efi::TPL_CALLBACK);
        assert_eq!(require_ebs_notifications_complete(), Ok(()));
        EVENT_DB.close_event(low).unwrap();
        EVENT_DB.close_event(high).unwrap();
    });
}

#[test]
fn before_allocation_invalidates_key_and_retry_key_is_issued() {
    run(|| {
        let before = event(efi::TPL_CALLBACK, allocate, Some(efi::EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES));
        let old_key = key();
        let once = Once::new();
        misc_boot_services::signal_before_exit_boot_services(&once);
        assert_ne!(ALLOCATION.load(Ordering::SeqCst), 0);
        assert_eq!(allocator::terminate_memory_map(old_key), Err(EfiError::InvalidParameter));
        let new_key = key();
        assert_ne!(new_key, old_key);
        assert_eq!(allocator::terminate_memory_map(new_key), Ok(()));
        misc_boot_services::signal_before_exit_boot_services(&once);
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(allocator::terminate_memory_map(new_key), Ok(()));
        EVENT_DB.close_event(before).unwrap();
        // SAFETY: Exact page returned by the real allocator above, not used by any callback.
        unsafe {
            allocator::core_free_pages(ALLOCATION.load(Ordering::SeqCst) as u64, 1).unwrap();
        }
    });
}

#[test]
fn exit_notification_under_freeze_keeps_key_and_rejects_allocation() {
    run(|| {
        let exit = event(efi::TPL_CALLBACK, allocate, Some(efi::EVENT_GROUP_EXIT_BOOT_SERVICES));
        let current_key = key();
        GCD.lock_memory_space();
        EVENT_DB.signal_group(efi::EVENT_GROUP_EXIT_BOOT_SERVICES);
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(ALLOCATION.load(Ordering::SeqCst), 0);
        assert_eq!(require_ebs_notifications_complete(), Ok(()));
        assert_eq!(allocator::terminate_memory_map(current_key), Ok(()));
        GCD.unlock_memory_space();
        EVENT_DB.close_event(exit).unwrap();
    });
}

#[test]
fn timer_failure_and_stale_key_retries_remain_reversible() {
    run(|| {
        extern "efiapi" fn register(
            _: *mut protocol::timer::TimerProtocol,
            _: protocol::timer::EfiTimerNotify,
        ) -> efi::Status {
            efi::Status::UNSUPPORTED
        }
        static TIMER_OK: AtomicBool = AtomicBool::new(false);
        TIMER_OK.store(false, Ordering::SeqCst);
        extern "efiapi" fn period(_: *mut protocol::timer::TimerProtocol, _: u64) -> efi::Status {
            if TIMER_OK.load(Ordering::SeqCst) { efi::Status::SUCCESS } else { efi::Status::DEVICE_ERROR }
        }
        extern "efiapi" fn get(_: *mut protocol::timer::TimerProtocol, _: *mut u64) -> efi::Status {
            efi::Status::UNSUPPORTED
        }
        extern "efiapi" fn soft(_: *mut protocol::timer::TimerProtocol) -> efi::Status {
            efi::Status::UNSUPPORTED
        }
        let mut timer = protocol::timer::TimerProtocol {
            register_handler: register,
            set_timer_period: period,
            get_timer_period: get,
            generate_soft_interrupt: soft,
        };
        assert_eq!(misc_boot_services::exit_boot_services(ptr::null_mut(), 0), efi::Status::NOT_FOUND);
        let handle = crate::protocols::core_install_protocol_interface(
            None,
            protocol::timer::PROTOCOL_GUID.into_inner(),
            ptr::from_mut(&mut timer).cast(),
        )
        .unwrap();
        for _ in 0..2 {
            assert_eq!(misc_boot_services::exit_boot_services(handle, 0), efi::Status::DEVICE_ERROR);
            let page =
                allocator::core_allocate_pages(efi::ALLOCATE_ANY_PAGES, efi::BOOT_SERVICES_DATA, 1, 0, None).unwrap();
            // SAFETY: Exact allocation above is no longer referenced.
            unsafe {
                allocator::core_free_pages(page, 1).unwrap();
            }
        }
        TIMER_OK.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            assert_eq!(misc_boot_services::exit_boot_services(handle, 0), efi::Status::INVALID_PARAMETER);
            let page =
                allocator::core_allocate_pages(efi::ALLOCATE_ANY_PAGES, efi::BOOT_SERVICES_DATA, 1, 0, None).unwrap();
            // SAFETY: Exact allocation above is no longer referenced.
            unsafe {
                allocator::core_free_pages(page, 1).unwrap();
            }
        }
    });
}
