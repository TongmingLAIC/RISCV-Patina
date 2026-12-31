//! DXE Core Runtime Support
//!
//! ## License
//!
//! Copyright (c) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!

use core::{ffi::c_void, ptr};

use alloc::collections::LinkedList;
use patina::error::EfiError;
use patina::standard::efi;
use spin::Mutex;

use crate::{events::EVENT_DB, pecoff::relocation::RelocationBlock, protocols::PROTOCOL_DB};
use patina::pi::{list_entry, protocol::runtime};

struct RuntimeData {
    runtime_arch_ptr: *mut runtime::RuntimeProtocol,
    #[allow(clippy::linkedlist)]
    runtime_images: LinkedList<runtime::ImageEntry, &'static crate::allocator::UefiAllocatorWithFsb>,
    #[allow(clippy::linkedlist)]
    runtime_events: LinkedList<runtime::EventEntry, &'static crate::allocator::UefiAllocatorWithFsb>,
}

// SAFETY: RuntimeData is only accessed behind the RUNTIME_DATA mutex.
unsafe impl Sync for RuntimeData {}
// SAFETY: RuntimeData is only accessed behind the RUNTIME_DATA mutex.
unsafe impl Send for RuntimeData {}

static RUNTIME_DATA: Mutex<RuntimeData> = Mutex::new(RuntimeData::new());

impl RuntimeData {
    const fn new() -> Self {
        Self {
            runtime_arch_ptr: ptr::null_mut(),
            runtime_images: LinkedList::new_in(&crate::allocator::EFI_RUNTIME_SERVICES_DATA_ALLOCATOR),
            runtime_events: LinkedList::new_in(&crate::allocator::EFI_RUNTIME_SERVICES_DATA_ALLOCATOR),
        }
    }

    fn update_protocol_lists(&mut self) {
        if self.runtime_arch_ptr.is_null() {
            return;
        }

        // SAFETY: The protocol is identified by it's GUID and should be a valid
        //         pointer to a EFI_RUNTIME_ARCH_PROTOCOL structure.
        //         Raw pointers are used throughout to avoid creating aliasing &mut references
        //         when the list is empty (where prev == &mut image_head).
        unsafe {
            // Update the image links
            let mut prev: *mut _ = ptr::addr_of_mut!((*self.runtime_arch_ptr).image_head);
            for entry in &mut self.runtime_images {
                (*prev).forward_link = ptr::addr_of_mut!(entry.link);
                entry.link.back_link = prev;
                prev = ptr::addr_of_mut!(entry.link);
            }
            (*prev).forward_link = ptr::addr_of_mut!((*self.runtime_arch_ptr).image_head);
            (*self.runtime_arch_ptr).image_head.back_link = prev;

            // Update the event links
            let mut prev: *mut _ = ptr::addr_of_mut!((*self.runtime_arch_ptr).event_head);
            for entry in &mut self.runtime_events {
                (*prev).forward_link = ptr::addr_of_mut!(entry.link);
                entry.link.back_link = prev;
                prev = ptr::addr_of_mut!(entry.link);
            }
            (*prev).forward_link = ptr::addr_of_mut!((*self.runtime_arch_ptr).event_head);
            (*self.runtime_arch_ptr).event_head.back_link = prev;
        }
    }
}

pub fn init_runtime_support() {
    // Setup a event callback for the runtime protocol.
    let event = EVENT_DB
        .create_event(efi::EVT_NOTIFY_SIGNAL, efi::TPL_CALLBACK, Some(runtime_protocol_notify), None, None)
        .expect("Failed to create runtime protocol installation callback.");

    PROTOCOL_DB
        .register_protocol_notify(runtime::PROTOCOL_GUID.into_inner(), event)
        .expect("Failed to register protocol notify on runtime protocol.");
}

/// A bounded EBS-tail write prepared while ordinary admission and locks are still available.
/// It owns no allocation, has no destructor, and cannot invoke callbacks or SDK dispatch.
#[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
pub(crate) struct PreparedRuntimeFinalization(*mut runtime::RuntimeProtocol);

#[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
pub(crate) fn prepare_runtime_finalization() -> Result<PreparedRuntimeFinalization, EfiError> {
    let data = RUNTIME_DATA.try_lock().ok_or(EfiError::NotReady)?;
    Ok(PreparedRuntimeFinalization(data.runtime_arch_ptr))
}

#[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
impl PreparedRuntimeFinalization {
    /// # Safety
    /// The real EBS tail must have drained callbacks and retain the prepared protocol storage,
    /// with no further protocol database mutation until this write completes.
    pub(crate) unsafe fn commit(self) {
        if !self.0.is_null() {
            // SAFETY: Preparation captured the installed protocol; the EBS coordinator guarantees
            // retained storage and exclusive transition ordering without a lock or callback here.
            unsafe { (*self.0).at_runtime.store(true, core::sync::atomic::Ordering::Relaxed) };
        }
    }
}

pub fn finalize_runtime_support() {
    let data = RUNTIME_DATA.lock();
    if !data.runtime_arch_ptr.is_null() {
        // SAFETY: runtime_arch_ptr is set from the runtime protocol and checked for null.
        unsafe { (*data.runtime_arch_ptr).at_runtime.store(true, core::sync::atomic::Ordering::Relaxed) };
    }
}

extern "efiapi" fn runtime_protocol_notify(_event: efi::Event, _context: *mut c_void) {
    log::info!("Runtime protocol installed. Setting up pointers.");
    let ptr =
        PROTOCOL_DB.locate_protocol(runtime::PROTOCOL_GUID.into_inner()).expect("Failed to locate runtime protocol.");
    let mut data = RUNTIME_DATA.lock();
    data.runtime_arch_ptr = ptr.cast::<runtime::RuntimeProtocol>();
    data.update_protocol_lists();
}

pub fn add_runtime_event(
    event: efi::Event,
    event_type: u32,
    notify_tpl: efi::Tpl,
    notify_fn: Option<efi::EventNotify>,
    event_group: Option<efi::Guid>,
    context: Option<*mut c_void>,
) -> Result<(), EfiError> {
    let mut data = RUNTIME_DATA.lock();

    // The event modules will separate out the event group from the event type for consistency,
    // but the runtime architectural protocol expects them to be combined. Merge them here.
    let event_type = match event_group {
        Some(efi::EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE) => efi::EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE,
        _ => event_type,
    };

    let function = notify_fn.ok_or(EfiError::InvalidParameter)?;
    data.runtime_events.push_back(runtime::EventEntry {
        event_type,
        notify_tpl,
        notify_function: function,
        context: context.unwrap_or_default(),
        event,
        link: list_entry::Entry { forward_link: ptr::null_mut(), back_link: ptr::null_mut() },
    });

    data.update_protocol_lists();
    Ok(())
}

pub fn remove_runtime_event(event: efi::Event) -> Result<(), EfiError> {
    let mut data = RUNTIME_DATA.lock();
    for _ in data.runtime_events.extract_if(|entry| entry.event == event) {}
    data.update_protocol_lists();
    Ok(())
}

pub fn add_runtime_image(
    image_base: *mut c_void,
    image_size: u64,
    relocation_data: &[RelocationBlock],
    handle: efi::Handle,
) -> Result<(), EfiError> {
    let relocation_data = crate::pecoff::flatten_runtime_relocation_data(relocation_data).map_err(|err| {
        log::error!("add_runtime_image() failed to flatten relocation data: {err:?}");
        EfiError::Unsupported
    })?;

    let mut data = RUNTIME_DATA.lock();
    data.runtime_images.push_back(runtime::ImageEntry {
        image_base,
        image_size,
        relocation_data: relocation_data.as_mut_ptr().cast(),
        handle,
        link: list_entry::Entry { forward_link: ptr::null_mut(), back_link: ptr::null_mut() },
    });

    data.update_protocol_lists();
    Ok(())
}

pub fn remove_runtime_image(image_handle: efi::Handle) -> Result<(), EfiError> {
    let mut data = RUNTIME_DATA.lock();
    for _ in data.runtime_images.extract_if(|entry| entry.handle == image_handle) {}
    data.update_protocol_lists();
    Ok(())
}

/// Checks the active mapping and allocator ownership of a retained Runtime range.
/// Runtime PE data may share its image's RuntimeServicesCode allocation; page permissions,
/// rather than the allocation's name, distinguish writable data from executable code.
#[cfg(any(test, target_arch = "riscv64"))]
pub(crate) fn validate_resident_range(
    address: usize,
    length: usize,
    executable: bool,
    mut attributes: impl FnMut(usize) -> Result<u64, EfiError>,
) -> Result<(), EfiError> {
    if address == 0 || length == 0 {
        return Err(EfiError::InvalidParameter);
    }
    let last = address.checked_add(length - 1).ok_or(EfiError::InvalidParameter)?;
    let page_size = patina::UEFI_PAGE_SIZE;
    let first_page = address & !(page_size - 1);
    let last_page = last & !(page_size - 1);
    for page in (first_page..=last_page).step_by(page_size) {
        let attr = attributes(page)?;
        let access = if executable { efi::MEMORY_RO } else { efi::MEMORY_XP };
        if attr & efi::MEMORY_RUNTIME == 0
            || attr & efi::CACHE_ATTRIBUTE_MASK != efi::MEMORY_WB
            || attr & efi::MEMORY_ACCESS_MASK != access
        {
            return Err(EfiError::Unsupported);
        }
    }
    Ok(())
}

#[cfg(any(test, target_arch = "riscv64"))]
fn validate_event_contract(
    event: &runtime::EventEntry,
    mut code: impl FnMut(usize) -> Result<(), EfiError>,
) -> Result<(), EfiError> {
    // These records are dispatched only by SetVirtualAddressMap, never by the EBS event queue.
    // Non-null contexts and other runtime event classes need a separate dependency contract.
    if event.event_type != efi::EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE
        || !matches!(event.notify_tpl, efi::TPL_CALLBACK | efi::TPL_NOTIFY)
        || !event.context.is_null()
        || (event.event as usize) & (1usize << (usize::BITS - 1)) == 0
    {
        return Err(EfiError::Unsupported);
    }
    code(event.notify_function as usize)
}

/// Validates the bounded Runtime metadata contract used by the current RV64 EBS path.
/// The dispatcher separately validates retained image sections and relocation targets.
/// As with DXE dispatch, installed Runtime drivers are trusted firmware; residency checks
/// do not establish the correctness of arbitrary driver code or its private object graph.
#[cfg(target_arch = "riscv64")]
pub(crate) fn validate_handoff_contract() -> Result<(), EfiError> {
    let data = RUNTIME_DATA.try_lock().ok_or(EfiError::NotReady)?;
    let runtime_arch_ptr = core::ptr::NonNull::new(data.runtime_arch_ptr).ok_or(EfiError::NotReady)?;
    let check_range = |address, length, executable| {
        validate_resident_range(address, length, executable, |page| crate::GCD.runtime_image_page_attributes(page))
    };
    check_range(runtime_arch_ptr.as_ptr() as usize, size_of::<runtime::RuntimeProtocol>(), false)?;
    // SAFETY: Protocol notification supplies a live installed RuntimeProtocol. Its entire
    // storage was just checked against active writable Runtime mappings under the data lock.
    let protocol = unsafe { runtime_arch_ptr.as_ref() };
    if protocol.at_runtime.load(core::sync::atomic::Ordering::Acquire)
        || protocol.virtual_mode.load(core::sync::atomic::Ordering::Acquire)
    {
        return Err(EfiError::AlreadyStarted);
    }
    let check_code = |address: usize| {
        if !data.runtime_images.iter().any(|image| {
            let base = image.image_base as usize;
            base.checked_add(image.image_size as usize).is_some_and(|end| base <= address && address < end)
        }) {
            return Err(EfiError::Unsupported);
        }
        check_range(address, 1, true)
    };
    for image in &data.runtime_images {
        if image.image_base.is_null() || image.image_size == 0 || image.relocation_data.is_null() {
            return Err(EfiError::InvalidParameter);
        }
        check_range(core::ptr::from_ref(image) as usize, size_of::<runtime::ImageEntry>(), false)?;
        check_range(image.relocation_data as usize, 1, false)?;
    }
    for event in &data.runtime_events {
        check_range(core::ptr::from_ref(event) as usize, size_of::<runtime::EventEntry>(), false)?;
        validate_event_contract(event, check_code)?;
    }
    crate::systemtables::validate_runtime_handoff(|address, length, executable| {
        if executable {
            check_code(address)?;
        }
        check_range(address, length, executable)
    })
}

#[cfg(test)]
#[cfg_attr(coverage, coverage(off))]
mod tests {
    use super::*;
    use crate::test_support;
    use core::{ptr, sync::atomic::AtomicBool};

    fn setup_protocol_and_data() -> RuntimeData {
        let protocol = runtime::RuntimeProtocol {
            image_head: list_entry::Entry { forward_link: ptr::null_mut(), back_link: ptr::null_mut() },
            event_head: list_entry::Entry { forward_link: ptr::null_mut(), back_link: ptr::null_mut() },
            memory_descriptor_size: 0,
            memory_descriptor_version: 0,
            memory_map_size: 0,
            memory_map_physical: ptr::null_mut(),
            memory_map_virtual: ptr::null_mut(),
            virtual_mode: AtomicBool::new(false),
            at_runtime: AtomicBool::new(false),
        };
        let mut data = RuntimeData::new();
        data.runtime_arch_ptr = Box::leak(Box::new(protocol));
        data
    }

    extern "efiapi" fn dummy_notify(_event: efi::Event, _context: *mut core::ffi::c_void) {
        // Do nothing
    }

    fn new_image(handle: usize) -> runtime::ImageEntry {
        runtime::ImageEntry {
            image_base: ptr::null_mut(),
            image_size: 0,
            relocation_data: ptr::null_mut(),
            handle: handle as efi::Handle,
            link: list_entry::Entry { forward_link: ptr::null_mut(), back_link: ptr::null_mut() },
        }
    }

    fn new_event(event: usize) -> runtime::EventEntry {
        runtime::EventEntry {
            event_type: 0,
            notify_tpl: efi::TPL_APPLICATION,
            notify_function: dummy_notify,
            context: ptr::null_mut(),
            event: event as efi::Event,
            link: list_entry::Entry { forward_link: ptr::null_mut(), back_link: ptr::null_mut() },
        }
    }

    fn with_locked_state<F: Fn() + std::panic::RefUnwindSafe>(f: F) {
        test_support::with_clean_global_lock(|| {
            test_support::init_test_logger();
            // SAFETY: Test code only - initializing test infrastructure with the test lock held
            // prevents concurrent access during initialization.
            unsafe {
                crate::test_support::init_test_gcd(None);
                crate::test_support::init_test_protocol_db();
            }
            f();
        })
        .unwrap();
    }

    #[test]
    fn runtime_range_checks_every_page_and_rejects_boot_or_wx() {
        let resident = efi::MEMORY_RUNTIME | efi::MEMORY_WB;
        let mut pages = alloc::vec::Vec::new();
        assert_eq!(
            validate_resident_range(0x1ff8, 16, false, |page| {
                pages.push(page);
                Ok(resident | efi::MEMORY_XP)
            }),
            Ok(())
        );
        assert_eq!(pages, alloc::vec![0x1000, 0x2000]);
        assert_eq!(validate_resident_range(0x1000, 8, true, |_| Ok(resident | efi::MEMORY_RO)), Ok(()));
        for attributes in [efi::MEMORY_WB | efi::MEMORY_RO, resident, resident | efi::MEMORY_RO | efi::MEMORY_XP] {
            assert_eq!(validate_resident_range(0x1000, 8, true, |_| Ok(attributes)), Err(EfiError::Unsupported));
        }
        assert_eq!(
            validate_resident_range(usize::MAX, 2, false, |_| panic!("overflow must precede query")),
            Err(EfiError::InvalidParameter)
        );
        assert_eq!(
            validate_resident_range(0, 8, false, |_| panic!("null must precede query")),
            Err(EfiError::InvalidParameter)
        );
        assert_eq!(validate_resident_range(0x1000, 8, false, |_| Err(EfiError::NoMapping)), Err(EfiError::NoMapping));
    }

    #[test]
    fn runtime_event_requires_va_class_null_context_and_resident_callback() {
        let mut event = new_event(1usize << (usize::BITS - 1));
        event.event_type = efi::EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE;
        event.notify_tpl = efi::TPL_NOTIFY;
        assert_eq!(validate_event_contract(&event, |_| Ok(())), Ok(()));
        assert_eq!(validate_event_contract(&event, |_| Err(EfiError::AccessDenied)), Err(EfiError::AccessDenied));
        event.context = core::ptr::dangling_mut();
        assert_eq!(validate_event_contract(&event, |_| panic!("context must reject")), Err(EfiError::Unsupported));
        event.context = ptr::null_mut();
        event.event_type = efi::EVT_RUNTIME | efi::EVT_NOTIFY_SIGNAL;
        assert_eq!(validate_event_contract(&event, |_| panic!("event class must reject")), Err(EfiError::Unsupported));
        event.event_type = efi::EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE;
        event.notify_tpl = efi::TPL_HIGH_LEVEL;
        assert_eq!(validate_event_contract(&event, |_| panic!("TPL must reject")), Err(EfiError::Unsupported));
        event.notify_tpl = efi::TPL_CALLBACK;
        event.event = 1usize as efi::Event;
        assert_eq!(
            validate_event_contract(&event, |_| panic!("untagged handle must reject")),
            Err(EfiError::Unsupported)
        );
    }

    #[test]
    fn test_add_runtime_image_rejects_unsupported_relocation() {
        with_locked_state(|| {
            let block = RelocationBlock {
                block_header: crate::pecoff::relocation::BaseRelocationBlockHeader { page_rva: 0, block_size: 0 },
                relocations: alloc::vec![crate::pecoff::relocation::Relocation {
                    type_and_offset: 0x1 << 12,
                    value: 0
                }],
            };
            let result = add_runtime_image(ptr::null_mut(), 0, &[block], 0x1 as efi::Handle);
            assert!(matches!(result, Err(EfiError::Unsupported)), "unexpected result: {result:?}");
        });
    }

    #[test]
    fn test_image_list_consistency() {
        // Runtime tests require global synchronization due to shared static allocators
        // that use TPL locks, which cannot be acquired concurrently
        with_locked_state(|| {
            let mut data = setup_protocol_and_data();
            let link_offset = size_of::<u64>() * 4;

            // Add images
            for i in 0..10 {
                data.runtime_images.push_back(new_image(i));
            }
            data.update_protocol_lists();

            // SAFETY: Parsing a C-style linked list is inherently unsafe, but if the
            //         update_protocol_lists function is correct, this should be safe.
            unsafe {
                // Walk the linked list starting from the head and make sure all entries are present.
                let mut protocol_link = (*data.runtime_arch_ptr).image_head.forward_link;
                let mut count = 0;
                let mut prev = &raw const (*data.runtime_arch_ptr).image_head;
                while !core::ptr::eq(protocol_link, &raw mut (*data.runtime_arch_ptr).image_head) {
                    let entry = (protocol_link as *const u8)
                        .byte_sub(link_offset)
                        .cast::<runtime::ImageEntry>()
                        .as_ref()
                        .unwrap();
                    assert_eq!(entry.handle as usize, count);
                    assert_eq!(entry.link.back_link, prev.cast_mut());
                    count += 1;
                    protocol_link = entry.link.forward_link;
                    prev = &raw const entry.link;
                    assert!(count <= 10, "Too many entries in the image list.");
                }
                assert_eq!(count, 10, "Not all entries were found in the image list.");
            }

            // Remove all the odd images
            for i in (0..10).filter(|x| x % 2 == 1) {
                for _ in data.runtime_images.extract_if(|entry| entry.handle == i as efi::Handle) {}
            }
            data.update_protocol_lists();

            // SAFETY: Parsing a C-style linked list is inherently unsafe, but if the
            //         update_protocol_lists function is correct, this should be safe.
            unsafe {
                // Walk the linked list starting from the head and make sure all entries are present.
                let mut protocol_link = (*data.runtime_arch_ptr).image_head.forward_link;
                let mut count = 0;
                let mut prev = &raw const (*data.runtime_arch_ptr).image_head;
                while !core::ptr::eq(protocol_link, &raw mut (*data.runtime_arch_ptr).image_head) {
                    let entry = (protocol_link as *const u8)
                        .byte_sub(link_offset)
                        .cast::<runtime::ImageEntry>()
                        .as_ref()
                        .unwrap();
                    assert_eq!(entry.handle as usize, count * 2);
                    assert_eq!(entry.link.back_link, prev.cast_mut());
                    count += 1;
                    protocol_link = entry.link.forward_link;
                    prev = &raw const entry.link;
                    assert!(count <= 5, "Too many entries in the image list.");
                }
                assert_eq!(count, 5, "Not all entries were found in the image list.");
            }
        });
    }

    #[test]
    fn test_event_list_consistency() {
        // Runtime tests require global synchronization due to shared static allocators
        // that use TPL locks, which cannot be acquired concurrently
        with_locked_state(|| {
            let mut data = setup_protocol_and_data();
            let link_offset = size_of::<u64>() * 5;

            // Add events
            for i in 0..10 {
                data.runtime_events.push_back(new_event(i));
            }
            data.update_protocol_lists();

            // SAFETY: Parsing a C-style linked list is inherently unsafe, but if the
            //         update_protocol_lists function is correct, this should be safe.
            unsafe {
                // Walk the linked list starting from the head and make sure all entries are present.
                let mut protocol_link = (*data.runtime_arch_ptr).event_head.forward_link;
                let mut count = 0;
                let mut prev = &raw const (*data.runtime_arch_ptr).event_head;
                while !core::ptr::eq(protocol_link, &raw mut (*data.runtime_arch_ptr).event_head) {
                    let entry = (protocol_link as *const u8)
                        .byte_sub(link_offset)
                        .cast::<runtime::EventEntry>()
                        .as_ref()
                        .unwrap();
                    assert_eq!(entry.event as usize, count);
                    assert_eq!(entry.link.back_link, prev.cast_mut());
                    count += 1;
                    protocol_link = entry.link.forward_link;
                    prev = &raw const entry.link;
                    assert!(count <= 10, "Too many entries in the event list.");
                }
                assert_eq!(count, 10, "Not all entries were found in the event list.");
            }

            // Remove all the odd events
            for i in (0..10).filter(|x| x % 2 == 1) {
                for _ in data.runtime_events.extract_if(|entry| entry.event == i as efi::Event) {}
            }
            data.update_protocol_lists();

            // SAFETY: Parsing a C-style linked list is inherently unsafe, but if the
            //         update_protocol_lists function is correct, this should be safe.
            unsafe {
                // Walk the linked list starting from the head and make sure all entries are present.
                let mut protocol_link = (*data.runtime_arch_ptr).event_head.forward_link;
                let mut count = 0;
                let mut prev = &raw const (*data.runtime_arch_ptr).event_head;
                while !core::ptr::eq(protocol_link, &raw mut (*data.runtime_arch_ptr).event_head) {
                    let entry = (protocol_link as *const u8)
                        .byte_sub(link_offset)
                        .cast::<runtime::EventEntry>()
                        .as_ref()
                        .unwrap();
                    assert_eq!(entry.event as usize, count * 2);
                    assert_eq!(entry.link.back_link, prev.cast_mut());
                    count += 1;
                    protocol_link = entry.link.forward_link;
                    prev = &raw const entry.link;
                    assert!(count <= 5, "Too many entries in the event list.");
                }
                assert_eq!(count, 5, "Not all entries were found in the event list.");
            }
        });
    }
}
