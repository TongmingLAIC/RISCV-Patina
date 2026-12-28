//! Single-hart Sv39 identity paging for the attested QEMU platform.
//!
//! Sv39 PTEs follow the RISC-V privileged specification, Supervisor chapter (Sv39).
//! PBMT=0 preserves platform PMA: WB normal RAM and explicitly admitted UC device pages.
//! This is not cache programming, DMA support, SMP, or a general virtual-address allocator.
//!
//! SPDX-License-Identifier: Apache-2.0

extern crate alloc;

use super::{CacheAttributeSource, PagingError, PatinaPageTable};
use alloc::vec::Vec;
use core::{cell::Cell, mem::ManuallyDrop, ops::Range, ptr};
use patina_paging::{MemoryAttributes, page_allocator::PageAllocator};

const PAGE: u64 = 4096;
const ENTRIES: usize = 512;
const V: u64 = 1;
const R: u64 = 1 << 1;
const W: u64 = 1 << 2;
const X: u64 = 1 << 3;
const A: u64 = 1 << 6;
const D: u64 = 1 << 7;
const PPN: u64 = ((1 << 44) - 1) << 10;
// Sv39 root slot 511 is entirely reserved for this instance's private table-access window.
const WINDOW: u64 = 0xffff_ffff_c000_0000;
const CONTROL: u64 = WINDOW + PAGE;
// Bound metadata up front: no Rust heap growth while the GCD page-table lock is held.
const MAX_TABLES: usize = 1024;
const MAX_PROTECTED_RUNS: usize = 8192;
// QEMU 10.2.4 hw/riscv/virt.c: UART is 0x100 bytes; fw_cfg is 0x18 bytes;
// Goldfish RTC occupies the fixed 0x00101000 page.
// Sv39 requires whole pages. The remaining bytes are unimplemented device space, not RAM.
const UART_PAGE: Range<u64> = 0x1000_0000..0x1000_1000;
const FW_CFG_PAGE: Range<u64> = 0x1010_0000..0x1010_1000;
const RTC_PAGE: Range<u64> = 0x0010_1000..0x0010_2000;
// UART and fw_cfg are already required by the boot path. The RTC driver maps its
// independently admitted page later through GCD, before its first device access.
#[cfg(any(test, target_arch = "riscv64"))]
const BOOT_MMIO_PAGES: [Range<u64>; 2] = [UART_PAGE, FW_CFG_PAGE];
const MMIO_PAGES: [Range<u64>; 3] = [UART_PAGE, FW_CFG_PAGE, RTC_PAGE];

#[cfg(any(test, target_arch = "riscv64"))]
fn mmio_build_admitted(value: Option<&str>) -> bool {
    // This opt-in is a trusted launcher assertion, not guest-side emulator authentication.
    value == Some("bdc846e8df38f5e1b737c292807a26c672af3381289e7d8456d8ab822565fe12")
}

/// Owns its allocator and all allocated table pages for the lifetime of the firmware.
/// `PageAllocator` has no release operation: even failed constructions retain allocated pages.
/// No second active-table writer or arbitrary alias is exposed. Cell makes queries !Sync.
pub struct Sv39<A> {
    allocator: ManuallyDrop<A>,
    root: u64,
    window_table: u64,
    normal: Range<u64>,
    mmio: bool,
    active: Cell<bool>,
    pages: Vec<u64>,
    protected: Vec<(Range<u64>, u64)>,
    live: Vec<Range<u64>>,
    required: Vec<Range<u64>>,
    sealed: bool,
}

impl<A> Drop for Sv39<A> {
    fn drop(&mut self) {
        if !self.active.get() {
            // SAFETY: The allocator is dropped exactly once, only if hardware never used its tables.
            unsafe { ManuallyDrop::drop(&mut self.allocator) };
        }
        // Active pages cannot be reclaimed: the retained owner has no revocation/uninstall path.
        // In particular, dropping a handle must not run a caller allocator's page-release destructor.
    }
}

fn checked_range(address: u64, size: u64) -> Result<Range<u64>, PagingError> {
    if address & (PAGE - 1) != 0 {
        return Err(PagingError::UnalignedAddress);
    }
    if size == 0 || size & (PAGE - 1) != 0 {
        return Err(PagingError::UnalignedMemoryRange);
    }
    let end = address.checked_add(size).ok_or(PagingError::InvalidMemoryRange)?;
    // Deliberately identity-only, low canonical Sv39 VA. The private high window is not a public mapping.
    if end > 1 << 38 {
        return Err(PagingError::InvalidMemoryRange);
    }
    Ok(address..end)
}

fn leaf_flags(attributes: MemoryAttributes) -> Result<u64, PagingError> {
    let allowed = MemoryAttributes::Writeback
        | MemoryAttributes::ExecuteProtect
        | MemoryAttributes::ReadOnly
        | MemoryAttributes::Supervisor;
    if !(attributes & !allowed).is_empty() {
        return Err(PagingError::Unsupported);
    }
    let mut flags = V | R | A | D;
    if !attributes.contains(MemoryAttributes::ReadOnly) {
        flags |= W;
    }
    if !attributes.contains(MemoryAttributes::ExecuteProtect) {
        flags |= X;
    }
    if flags & (W | X) == W | X {
        return Err(PagingError::IncompatibleMemoryAttributes);
    }
    Ok(flags)
}

fn table_pte(address: u64) -> Result<u64, PagingError> {
    if address == 0 || address & (PAGE - 1) != 0 || address >> 56 != 0 {
        return Err(PagingError::InvalidParameter);
    }
    Ok((address >> 12) << 10 | V)
}

fn table_address(pte: u64) -> Result<Option<u64>, PagingError> {
    if pte == 0 {
        return Ok(None);
    }
    // No leaf, extension, reserved, U/G/A/D or software bits on intermediate entries.
    if pte & !PPN != V {
        return Err(PagingError::InternalError);
    }
    Ok(Some((pte & PPN) << 2))
}

fn attributes(pte: u64) -> Result<MemoryAttributes, PagingError> {
    if pte & (V | R) != V | R || pte & !(PPN | V | R | W | X | A | D) != 0 || pte & (W | X) == W | X {
        return Err(PagingError::InternalError);
    }
    let mut result = MemoryAttributes::Writeback;
    if pte & W == 0 {
        result |= MemoryAttributes::ReadOnly;
    }
    if pte & X == 0 {
        result |= MemoryAttributes::ExecuteProtect;
    }
    Ok(result)
}

impl<A: PageAllocator> Sv39<A> {
    fn cache_policy(&self, range: &Range<u64>) -> Result<MemoryAttributes, PagingError> {
        if self.mmio && MMIO_PAGES.iter().any(|device| device.start <= range.start && range.end <= device.end) {
            return Ok(MemoryAttributes::Uncached);
        }
        if self.normal.start <= range.start && range.end <= self.normal.end {
            return Ok(MemoryAttributes::Writeback);
        }
        Err(PagingError::Unsupported)
    }

    fn mapping_flags(&self, range: &Range<u64>, attrs: MemoryAttributes) -> Result<u64, PagingError> {
        if self.cache_policy(range)? == MemoryAttributes::Uncached {
            // Device PMA is fixed by the reviewed machine. No PBMT/cache-policy override,
            // executable device alias, read-only device mapping or RAM DMA grant is inferred.
            if attrs != MemoryAttributes::Uncached | MemoryAttributes::ExecuteProtect {
                return Err(PagingError::Unsupported);
            }
            return Ok(V | R | W | A | D);
        }
        leaf_flags(attrs)
    }

    fn new(allocator: A, normal: Range<u64>) -> Result<Self, PagingError> {
        let mut table = Self {
            allocator: ManuallyDrop::new(allocator),
            root: 0,
            window_table: 0,
            normal,
            mmio: false,
            active: Cell::new(false),
            pages: Vec::new(),
            protected: Vec::new(),
            live: Vec::new(),
            required: Vec::new(),
            sealed: false,
        };
        table.pages.try_reserve_exact(MAX_TABLES).map_err(|_| PagingError::OutOfResources)?;
        table.protected.try_reserve_exact(MAX_PROTECTED_RUNS).map_err(|_| PagingError::OutOfResources)?;
        table.root = table.allocate(true)?;
        let middle = table.allocate(false)?;
        let bottom = table.allocate(false)?;
        table.window_table = bottom;
        table.write(table.root, ENTRIES - 1, table_pte(middle)?);
        table.write(middle, 0, table_pte(bottom)?);
        // CONTROL permanently maps the leaf table itself. Its first PTE controls WINDOW.
        table.write(bottom, 1, (bottom >> 12) << 10 | V | R | W | A | D);
        Ok(table)
    }

    /// Adds live Core-owned HOB/allocator ranges before table construction is installed.
    /// This adds protection requirements only; it cannot issue a migration credential.
    pub fn protect_live_ranges(&mut self, ranges: &[Range<u64>]) -> Result<(), PagingError> {
        if self.sealed || self.active.get() {
            return Err(PagingError::AlreadyStarted);
        }
        for range in ranges {
            if range.start >= range.end || range.start < self.normal.start || range.end > self.normal.end {
                return Err(PagingError::InvalidMemoryRange);
            }
        }
        self.live.try_reserve(ranges.len()).map_err(|_| PagingError::OutOfResources)?;
        self.live.extend_from_slice(ranges);
        Ok(())
    }

    /// Adds live HOB objects: unlike unused allocator pages, every page must remain accessible.
    pub fn protect_required_ranges(&mut self, ranges: &[Range<u64>]) -> Result<(), PagingError> {
        self.protect_live_ranges(ranges)?;
        self.required.try_reserve(ranges.len()).map_err(|_| PagingError::OutOfResources)?;
        self.required.extend_from_slice(ranges);
        Ok(())
    }

    fn check_table_aliases(&self) -> Result<(), PagingError> {
        for page in &self.pages {
            let leaf = self.leaf(*page)?;
            if leaf != 0 && leaf & !PPN != V | R | W | A | D {
                return Err(PagingError::IncompatibleMemoryAttributes);
            }
        }
        Ok(())
    }

    fn allocate(&mut self, root: bool) -> Result<u64, PagingError> {
        if self.pages.len() == self.pages.capacity() {
            return Err(PagingError::OutOfResources);
        }
        let page = self.allocator.allocate_page(PAGE, PAGE, root).map_err(PagingError::from)?;
        table_pte(page)?;
        if page < self.normal.start
            || page.checked_add(PAGE).is_none_or(|end| end > self.normal.end)
            || self.pages.contains(&page)
        {
            return Err(PagingError::InvalidMemoryRange);
        }
        if self.root != 0 {
            let alias = self.leaf(page)?;
            if alias != 0 && alias & !PPN != V | R | W | A | D {
                return Err(PagingError::IncompatibleMemoryAttributes);
            }
        }
        // The allocator's unique page is now owned by this table. No raw PA access survives a rebind.
        self.pages.push(page);
        for index in 0..ENTRIES {
            self.write(page, index, 0);
        }
        Ok(page)
    }

    fn pointer(&self, table: u64, index: usize) -> *mut u64 {
        debug_assert!(index < ENTRIES && self.pages.contains(&table));
        let address = if self.active.get() {
            // SAFETY: The unique single-hart adapter owns CONTROL permanently, and Cell prevents Sync.
            // No window pointer/reference escapes the immediately following volatile PTE access.
            unsafe { ptr::write_volatile(CONTROL as *mut u64, (table >> 12) << 10 | V | R | W | A | D) };
            flush();
            WINDOW
        } else {
            // PageAllocator explicitly guarantees identity access before installation.
            table
        };
        (address as *mut u64).wrapping_add(index)
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        // SAFETY: All walks validate table ownership before arriving here. The aligned slot is in
        // one live allocated page, identity-accessible in Bare or accessible through the owned window.
        unsafe { ptr::read_volatile(self.pointer(table, index)) }
    }

    fn write(&self, table: u64, index: usize, value: u64) {
        // SAFETY: Same unique-page/window invariants as read; aligned 64-bit stores publish whole PTEs.
        unsafe { ptr::write_volatile(self.pointer(table, index), value) };
    }

    fn child(&self, pte: u64) -> Result<Option<u64>, PagingError> {
        let page = table_address(pte)?;
        if page.is_some_and(|page| !self.pages.contains(&page)) {
            return Err(PagingError::InternalError);
        }
        Ok(page)
    }

    fn bottom(&self, address: u64) -> Result<Option<u64>, PagingError> {
        let Some(middle) = self.child(self.read(self.root, ((address >> 30) & 511) as usize))? else {
            return Ok(None);
        };
        self.child(self.read(middle, ((address >> 21) & 511) as usize))
    }

    fn ensure_bottom(&mut self, address: u64) -> Result<u64, PagingError> {
        let mut parent = self.root;
        for shift in [30, 21] {
            let index = ((address >> shift) & 511) as usize;
            parent = if let Some(next) = self.child(self.read(parent, index))? {
                next
            } else {
                let page = self.allocate(false)?;
                self.write(parent, index, table_pte(page)?);
                page
            };
        }
        Ok(parent)
    }

    fn leaf(&self, address: u64) -> Result<u64, PagingError> {
        let Some(bottom) = self.bottom(address)? else { return Ok(0) };
        let leaf = self.read(bottom, ((address >> 12) & 511) as usize);
        if leaf != 0 {
            attributes(leaf)?;
            if (leaf & PPN) << 2 != address {
                return Err(PagingError::InternalError);
            }
        }
        Ok(leaf)
    }

    /// Inspect the managed live table, not GCD metadata or an assumed physical pointer alias.
    #[cfg(any(test, all(target_arch = "riscv64", feature = "alloc")))]
    fn verify_image_stack(&self, range: &Range<u64>) -> Result<(), PagingError> {
        checked_range(range.start, range.end.checked_sub(range.start).ok_or(PagingError::InvalidMemoryRange)?)?;
        if range.end - range.start < 2 * PAGE || range.start < self.normal.start || range.end > self.normal.end {
            return Err(PagingError::InvalidMemoryRange);
        }
        if self.protected.iter().any(|(pinned, _)| pinned.start < range.end && range.start < pinned.end)
            || self.pages.iter().any(|page| range.contains(page))
        {
            return Err(PagingError::Unsupported);
        }
        if self.leaf(range.start)? != 0 {
            return Err(PagingError::NoMapping);
        }
        for page in ((range.start + PAGE)..range.end).step_by(PAGE as usize) {
            if self.leaf(page)? & !PPN != V | R | W | A | D {
                return Err(PagingError::NoMapping);
            }
        }
        Ok(())
    }

    fn check_protection(&self, range: &Range<u64>, flags: u64) -> Result<(), PagingError> {
        #[cfg(target_arch = "riscv64")]
        if self.active.get() {
            use crate::interrupts::riscv64::trap::installation::{image_stack::StackAccess, runtime};
            let access = match flags {
                0 => StackAccess::Unmapped,
                value if value == V | R | W | A | D => StackAccess::ReadWriteNoExecute,
                _ => StackAccess::Other,
            };
            runtime::check_image_stack_update(range.start as usize..range.end as usize, access)
                .map_err(|_| PagingError::Unsupported)?;
        }
        for (protected, required) in &self.protected {
            if range.start < protected.end && protected.start < range.end && *required != flags {
                return Err(PagingError::Unsupported);
            }
        }
        {
            for page in &self.pages {
                if range.start <= *page && *page < range.end && flags != V | R | W | A | D {
                    // The window also accesses these pages; no conflicting executable alias is allowed.
                    return Err(PagingError::Unsupported);
                }
            }
        }
        Ok(())
    }

    fn validate_active(&self) -> Result<ActiveBoot, PagingError> {
        #[cfg(target_arch = "riscv64")]
        let owner = if self.active.get() {
            Some(
                crate::interrupts::riscv64::trap::installation::runtime::retained_for_paging()
                    .map_err(|_| PagingError::Unsupported)?,
            )
        } else {
            None
        };
        Ok(ActiveBoot {
            #[cfg(target_arch = "riscv64")]
            _owner: owner,
        })
    }

    fn sync(&self) {
        if self.active.get() {
            flush();
        }
    }

    fn require(&self, range: Range<u64>, flags: u64) -> Result<(), PagingError> {
        if range.start >= range.end {
            return Err(PagingError::InvalidMemoryRange);
        }
        for page in (range.start & !(PAGE - 1)..range.end).step_by(PAGE as usize) {
            let leaf = self.leaf(page)?;
            if leaf == 0 || leaf & flags != flags {
                return Err(PagingError::NoMapping);
            }
            if flags & X != 0 && leaf & W != 0 || flags & W != 0 && leaf & X != 0 {
                return Err(PagingError::IncompatibleMemoryAttributes);
            }
        }
        Ok(())
    }

    #[cfg(any(test, target_arch = "riscv64"))]
    fn require_boot_mmio(&self) -> Result<(), PagingError> {
        if self.mmio {
            for range in BOOT_MMIO_PAGES {
                self.require(range, R | W)?;
            }
        }
        Ok(())
    }

    // Capture exact permissions, including unmapped guards, rather than silently promoting any PTE.
    fn pin(&mut self, range: Range<u64>) -> Result<(), PagingError> {
        for page in (range.start & !(PAGE - 1)..range.end).step_by(PAGE as usize) {
            let flags = self.leaf(page)? & !PPN;
            if let Some((last, previous)) = self.protected.last_mut()
                && last.end == page
                && *previous == flags
            {
                last.end += PAGE;
                continue;
            }
            if self.protected.len() == self.protected.capacity() {
                return Err(PagingError::OutOfResources);
            }
            self.protected.push((page..page + PAGE, flags));
        }
        Ok(())
    }
}

fn flush() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: This adapter is restricted to the attested single S-mode hart, ASID=0, with sie=0.
    unsafe {
        core::arch::asm!("sfence.vma x0, x0", options(nostack))
    };
}

fn instruction_sync() {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: The fixed single-hart platform supplies Zifencei. Synchronize prior code stores
    // with instruction fetch; this grants no cache-maintenance or DMA capability.
    unsafe {
        core::arch::asm!("fence.i", options(nostack))
    };
}

// Keeps admission alive through the complete active page-table operation, never merely its preflight.
struct ActiveBoot {
    #[cfg(target_arch = "riscv64")]
    _owner: Option<crate::interrupts::riscv64::trap::installation::runtime::RetainedBoot>,
}

impl<A: PageAllocator> PatinaPageTable for Sv39<A> {
    #[cfg(all(target_arch = "riscv64", feature = "alloc"))]
    unsafe fn admit_image_stack(
        &self,
        allocation: &alloc::boxed::Box<[u8], patina::component::service::memory::PageFree>,
    ) -> Result<super::ImageStackLease, patina::error::EfiError> {
        use crate::interrupts::riscv64::trap::installation::runtime;
        use patina::error::EfiError;
        if !self.active.get() {
            return Err(EfiError::NotReady);
        }
        let start = allocation.as_ptr() as u64;
        let range = checked_range(start, allocation.len() as u64).map_err(|_| EfiError::InvalidParameter)?;
        let _boot = self.validate_active().map_err(|_| EfiError::AccessDenied)?;
        self.verify_image_stack(&range).map_err(|_| EfiError::NoMapping)?;
        // No table allocation, SDK call or mapping mutation occurs between proof and issuance.
        // The private window and permanent pins cannot overlap an admitted allocation.
        self.check_protection(&range, V | R | W | A | D).map_err(|_| EfiError::AccessDenied)?;
        runtime::retained_for_paging()?.lease_image_stack(range.start as usize..range.end as usize, self.root)
    }

    fn map_memory_region(&mut self, address: u64, size: u64, attrs: MemoryAttributes) -> Result<(), PagingError> {
        let _boot = self.validate_active()?;
        let range = checked_range(address, size)?;
        let flags = self.mapping_flags(&range, attrs)?;
        self.check_protection(&range, flags)?;
        // Validate the entire request before changing leaves. Allocation failure may retain empty
        // intermediate tables, but never partially changes the requested mappings/permissions.
        for page in range.clone().step_by(PAGE as usize) {
            self.leaf(page)?;
        }
        for page in range.clone().step_by(PAGE as usize) {
            self.ensure_bottom(page)?;
        }
        // Allocating intermediate tables can add pages inside the requested identity range.
        // Recheck before changing any leaf so no writable window/executable alias is introduced.
        self.check_protection(&range, flags)?;
        self.check_table_aliases()?;
        for page in range.step_by(PAGE as usize) {
            let bottom = self.bottom(page)?.ok_or(PagingError::InternalError)?;
            self.write(bottom, ((page >> 12) & 511) as usize, (page >> 12) << 10 | flags);
        }
        self.sync();
        if flags & X != 0 {
            instruction_sync();
        }
        Ok(())
    }

    fn map_aliased_memory_region(
        &mut self,
        va: u64,
        pa: u64,
        size: u64,
        attrs: MemoryAttributes,
    ) -> Result<(), PagingError> {
        if va != pa {
            return Err(PagingError::Unsupported);
        }
        self.map_memory_region(va, size, attrs)
    }

    fn unmap_memory_region(&mut self, address: u64, size: u64) -> Result<(), PagingError> {
        let _boot = self.validate_active()?;
        let range = checked_range(address, size)?;
        self.cache_policy(&range)?;
        self.check_protection(&range, 0)?;
        for page in range.clone().step_by(PAGE as usize) {
            self.leaf(page)?;
        }
        for page in range.step_by(PAGE as usize) {
            if let Some(bottom) = self.bottom(page)? {
                self.write(bottom, ((page >> 12) & 511) as usize, 0);
            }
        }
        self.sync();
        Ok(())
    }

    fn install_page_table(&mut self) -> Result<(), PagingError> {
        if self.sealed || self.active.get() {
            return Err(PagingError::AlreadyStarted);
        }
        #[cfg(target_arch = "riscv64")]
        {
            use crate::interrupts::riscv64::trap::installation::runtime;
            let owner = runtime::retained_for_paging().map_err(|_| PagingError::Unsupported)?;
            let resources = owner.paging_resources().map_err(|_| PagingError::Unsupported)?;
            self.check_table_aliases()?;
            self.require_boot_mmio()?;
            self.require(resources.image.clone(), R)?;
            for range in &self.required {
                self.require(range.clone(), R | W)?;
            }
            // The adapter and its metadata must already be in proved live RAM before satp changes.
            // GCD owns the boxed adapter; the allocator pool was allocated before the live snapshot.
            self.require(
                self as *const Self as u64..self as *const Self as u64 + core::mem::size_of::<Self>() as u64,
                R | W,
            )?;
            self.pin(self as *const Self as u64..self as *const Self as u64 + core::mem::size_of::<Self>() as u64)?;
            for (pointer, bytes) in [
                (self.pages.as_ptr() as u64, self.pages.capacity() * core::mem::size_of::<u64>()),
                (self.protected.as_ptr() as u64, self.protected.capacity() * core::mem::size_of::<(Range<u64>, u64)>()),
                (self.live.as_ptr() as u64, self.live.capacity() * core::mem::size_of::<Range<u64>>()),
                (self.required.as_ptr() as u64, self.required.capacity() * core::mem::size_of::<Range<u64>>()),
            ] {
                if bytes != 0 {
                    self.require(pointer..pointer + bytes as u64, R | W)?;
                    self.pin(pointer..pointer + bytes as u64)?;
                }
            }
            self.require(resources.resident_code.clone(), R | X)?;
            // The ordinary stack's first page is deliberately unmapped; resident data includes it.
            let guard = resources.stack.start..resources.stack.start + PAGE;
            if self.leaf(guard.start)? != 0 {
                return Err(PagingError::IncompatibleMemoryAttributes);
            }
            for region in [
                resources.resident_data.start..guard.start.min(resources.resident_data.end),
                guard.end.max(resources.resident_data.start)..resources.resident_data.end,
                guard.end..resources.stack.end,
                resources.trap_stack.clone(),
            ] {
                if region.start < region.end {
                    self.require(region, R | W)?;
                }
            }
            for code in resources.code {
                self.require(code..code + 2, R | X)?;
            }
            // Validate and pin every currently mapped heap/HOB page without making unused/guard
            // pages accessible. Initial heap mappings are retained for this bounded Core lifetime.
            for range in &self.live {
                for page in (range.start & !(PAGE - 1)..range.end).step_by(PAGE as usize) {
                    if self.leaf(page)? != 0 {
                        self.require(page..page + PAGE, R | W)?;
                    }
                }
            }
            let count = self.live.len();
            for i in 0..count {
                let range = self.live.get(i).ok_or(PagingError::InternalError)?.clone();
                for page in (range.start & !(PAGE - 1)..range.end).step_by(PAGE as usize) {
                    if self.leaf(page)? != 0 {
                        self.pin(page..page + PAGE)?;
                    }
                }
            }
            for range in [
                resources.image,
                resources.resident_code,
                resources.resident_data,
                resources.stack,
                resources.trap_stack,
            ] {
                self.pin(range)?;
            }
            // The high access window and its own control mapping must exactly match construction.
            let middle = self.child(self.read(self.root, ENTRIES - 1))?.ok_or(PagingError::InternalError)?;
            if self.child(self.read(middle, 0))? != Some(self.window_table)
                || self.read(self.window_table, 1) != (self.window_table >> 12) << 10 | V | R | W | A | D
            {
                return Err(PagingError::InternalError);
            }
            self.sealed = true;
            let proof = MigrationProof { owner: &owner, root: self.root, active: &self.active };
            owner.migrate_sv39(proof).map_err(|_| PagingError::Unsupported)?;
            return Ok(());
        }
        #[cfg(not(target_arch = "riscv64"))]
        Err(PagingError::Unsupported)
    }

    fn query_memory_region(
        &self,
        address: u64,
        size: u64,
    ) -> Result<MemoryAttributes, (PagingError, Option<MemoryAttributes>)> {
        let _boot = self.validate_active().map_err(|e| (e, None))?;
        let range = checked_range(address, size).map_err(|e| (e, None))?;
        let mut first = None;
        let mut mapped = false;
        let mut unmapped = false;
        let mut nonuniform = false;
        for page in range.step_by(PAGE as usize) {
            let leaf = self.leaf(page).map_err(|e| (e, None))?;
            if leaf == 0 {
                unmapped = true;
                continue;
            }
            mapped = true;
            let cache = self.cache_policy(&(page..page + PAGE)).map_err(|e| (e, None))?;
            let attrs = (attributes(leaf).map_err(|e| (e, None))? & !MemoryAttributes::Writeback) | cache;
            if first.is_some_and(|old| old != attrs) {
                nonuniform = true;
            }
            first.get_or_insert(attrs);
        }
        if !mapped {
            return Err((PagingError::NoMapping, None));
        }
        if unmapped {
            return Err((PagingError::InconsistentMappingAcrossRange, None));
        }
        if nonuniform {
            return Err((PagingError::NonUniformMemoryAttributes, None));
        }
        first.ok_or((PagingError::InternalError, None))
    }

    fn cache_attribute_source(&self) -> CacheAttributeSource {
        // PBMT=0 preserves fixed PMA. Queries combine PTE access bits with the admitted region's
        // immutable WB-RAM/UC-device policy; no cache-changing operation or AP event is supported.
        CacheAttributeSource::PageTable
    }

    fn dump_page_tables(&self, address: u64, size: u64) -> Result<(), PagingError> {
        let _boot = self.validate_active()?;
        for page in checked_range(address, size)?.step_by(PAGE as usize) {
            log::debug!("Sv39 {page:#x}: PTE {:#x}", self.leaf(page)?);
        }
        Ok(())
    }

    fn handle_cacheability_change(&self, _: u64, _: u64, _: MemoryAttributes, _: MemoryAttributes) {
        // No accepted operation changes the default PMA. Unsupported cache types fail before writes.
    }
}

/// Only this module can construct a proof, after final permission and table-window preflight.
#[cfg(target_arch = "riscv64")]
pub(crate) struct MigrationProof<'a> {
    owner: &'a crate::interrupts::riscv64::trap::installation::Installation,
    root: u64,
    active: &'a Cell<bool>,
}

#[cfg(target_arch = "riscv64")]
impl MigrationProof<'_> {
    pub(crate) fn owner(&self) -> &crate::interrupts::riscv64::trap::installation::Installation {
        self.owner
    }
    pub(crate) fn root(&self) -> u64 {
        self.root
    }
    pub(crate) fn activate(&self) {
        self.active.set(true);
    }
}

#[cfg(target_arch = "riscv64")]
pub fn create_cpu_riscv64_paging<A: PageAllocator + 'static>(
    allocator: A,
) -> Result<Sv39<A>, patina::standard::efi::Status> {
    let owner = crate::interrupts::riscv64::trap::installation::runtime::retained_for_paging()
        .map_err(|_| patina::standard::efi::Status::NOT_READY)?;
    let resources = owner.paging_resources().map_err(|_| patina::standard::efi::Status::NOT_READY)?;
    let mmio = mmio_build_admitted(option_env!("PATINA_QEMU_MMIO"));
    // The issuer must also use the already validated fixed normal-RAM platform. HOB bytes
    // cannot authorize devices. The launcher verifies the exact binary, DTB and no-hotplug argv;
    // device reservations last for the process lifetime. GCD owns map/unmap and reports UC.
    if mmio && resources.ram != (0x8000_0000..0xa000_0000) {
        return Err(patina::standard::efi::Status::UNSUPPORTED);
    }
    let mut table = Sv39::new(allocator, resources.ram).map_err(|_| patina::standard::efi::Status::OUT_OF_RESOURCES)?;
    table.mmio = mmio;
    Ok(table)
}

/// Opening another writer is unsupported: the active window belongs to the retained table.
///
/// # Safety
/// The caller must have S-mode page-table inspection authority. No memory/CSR is accessed on rejection.
#[cfg(target_arch = "riscv64")]
pub unsafe fn open_active_cpu_riscv64_paging<A: PageAllocator + 'static>(_: A) -> Result<Sv39<A>, PagingError> {
    // Opening a second writer would invalidate ownership of the single-hart window and pinned mappings.
    Err(PagingError::Unsupported)
}

/// Exact resident executable lifetime bounds for an explicit GCD RX update; read-only, not authority.
#[cfg(target_arch = "riscv64")]
pub fn retained_resident_code() -> Result<Range<u64>, patina::error::EfiError> {
    crate::interrupts::riscv64::trap::installation::runtime::retained_for_paging()?
        .paging_resources()
        .map(|resources| resources.resident_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::alloc::Layout;
    use patina_paging::PtError;
    use std::alloc::{alloc_zeroed, dealloc};

    struct Allocator {
        pages: Vec<*mut u8>,
        remaining: usize,
    }
    impl Allocator {
        fn new() -> Self {
            Self { pages: Vec::new(), remaining: usize::MAX }
        }
    }
    impl PageAllocator for Allocator {
        fn allocate_page(&mut self, align: u64, size: u64, _: bool) -> Result<u64, PtError> {
            assert_eq!((align, size), (PAGE, PAGE));
            if self.remaining == 0 {
                return Err(PtError::OutOfResources);
            }
            self.remaining -= 1;
            let layout = Layout::from_size_align(PAGE as usize, PAGE as usize).unwrap();
            // SAFETY: Nonzero aligned layout. Test allocator retains each unique page until drop.
            let page = unsafe { alloc_zeroed(layout) };
            if page.is_null() {
                return Err(PtError::OutOfResources);
            }
            self.pages.push(page);
            Ok(page as u64)
        }
    }
    impl Drop for Allocator {
        fn drop(&mut self) {
            let layout = Layout::from_size_align(PAGE as usize, PAGE as usize).unwrap();
            for page in &self.pages {
                // SAFETY: Pages were allocated by this allocator with the same layout, and the
                // host-only table is never installed or accessed after its allocator is dropped.
                unsafe { dealloc(*page, layout) };
            }
        }
    }
    fn table() -> Sv39<Allocator> {
        Sv39::new(Allocator::new(), 0..1 << 56).unwrap()
    }
    fn rw() -> MemoryAttributes {
        MemoryAttributes::Writeback | MemoryAttributes::ExecuteProtect
    }
    fn rx() -> MemoryAttributes {
        MemoryAttributes::Writeback | MemoryAttributes::ReadOnly
    }

    #[test]
    fn boot_mmio_remains_required_and_rtc_can_be_mapped_later() {
        let mut table = table();
        table.mmio = true;
        let uc = MemoryAttributes::Uncached | MemoryAttributes::ExecuteProtect;
        assert_eq!(table.require_boot_mmio(), Err(PagingError::NoMapping));
        table.map_memory_region(UART_PAGE.start, PAGE, uc).unwrap();
        assert_eq!(table.require_boot_mmio(), Err(PagingError::NoMapping));
        table.map_memory_region(FW_CFG_PAGE.start, PAGE, uc).unwrap();
        assert_eq!(table.require_boot_mmio(), Ok(()));
        assert_eq!(table.leaf(RTC_PAGE.start), Ok(0));
        table.map_memory_region(RTC_PAGE.start, PAGE, uc).unwrap();
        assert_eq!(table.require(RTC_PAGE, R | W), Ok(()));
        assert_eq!(table.query_memory_region(RTC_PAGE.start, PAGE), Ok(uc));
        assert_eq!(table.require_boot_mmio(), Ok(()));
    }

    #[test]
    fn mmio_requires_exact_platform_and_fixed_uc_rw_nx_pages() {
        assert!(!mmio_build_admitted(None));
        assert!(!mmio_build_admitted(Some("QEMU virt")));
        assert!(mmio_build_admitted(Some("bdc846e8df38f5e1b737c292807a26c672af3381289e7d8456d8ab822565fe12")));
        let mut table = table();
        // Test allocator pages are host addresses. Restrict policy only after creating the table.
        let normal = table.normal.clone();
        table.normal = 0x8000_0000..0xa000_0000;
        let uc = MemoryAttributes::Uncached | MemoryAttributes::ExecuteProtect;
        for device in MMIO_PAGES {
            assert_eq!(table.mapping_flags(&device, uc), Err(PagingError::Unsupported));
        }
        table.mmio = true;
        for device in MMIO_PAGES {
            assert_eq!(table.mapping_flags(&device, uc), Ok(V | R | W | A | D));
            for bad in [
                rw(),
                rx(),
                MemoryAttributes::Uncached,
                uc | MemoryAttributes::ReadOnly,
                uc | MemoryAttributes::Writeback,
                uc | MemoryAttributes::Supervisor,
            ] {
                assert!(table.mapping_flags(&device, bad).is_err());
            }
            assert!(table.mapping_flags(&(device.start..device.end + PAGE), uc).is_err());
        }
        for range in [
            0..PAGE,
            0x0010_0000..0x0010_1000,
            0x0010_2000..0x0010_3000,
            0x1000_1000..0x1000_2000,
            0x1000_0000..0x1010_1000,
            0x1000_0000..0x1000_0000 + PAGE * 2,
            0x2000_0000..0x2000_1000,
        ] {
            assert!(table.mapping_flags(&range, uc).is_err());
        }
        table.normal = normal;
        // Host simulation tests real PTE creation, duplicate mapping, rejection atomicity,
        // UC query semantics and revoke/remap; it does not execute device accesses or SFENCE.VMA.
        for device in MMIO_PAGES {
            table.map_memory_region(device.start, PAGE, uc).unwrap();
            let leaf = table.leaf(device.start).unwrap();
            assert_eq!(leaf & !PPN, V | R | W | A | D);
            assert_eq!((leaf & PPN) << 2, device.start);
            table.map_memory_region(device.start, PAGE, uc).unwrap();
            assert_eq!(table.query_memory_region(device.start, PAGE), Ok(uc));
            assert!(table.map_memory_region(device.start, PAGE, rw()).is_err());
            assert!(table.map_memory_region(device.start, PAGE * 2, uc).is_err());
            assert_eq!(table.leaf(device.start).unwrap(), leaf);
            table.unmap_memory_region(device.start, PAGE).unwrap();
            assert_eq!(table.query_memory_region(device.start, PAGE), Err((PagingError::NoMapping, None)));
            table.map_memory_region(device.start, PAGE, uc).unwrap();
        }
        assert!(checked_range(u64::MAX - PAGE + 1, PAGE).is_err());
        assert!(table.map_memory_region(0x1000_0001, PAGE, uc).is_err());
    }

    #[test]
    fn image_stack_proof_requires_exact_guard_body_and_no_permanent_alias() {
        let mut table = table();
        let stack = 0x1000..0x5000;
        assert!(table.verify_image_stack(&stack).is_err());
        table.map_memory_region(0x2000, PAGE * 3, rw()).unwrap();
        assert_eq!(table.verify_image_stack(&stack), Ok(()));
        table.map_memory_region(0x1000, PAGE, rw()).unwrap();
        assert!(table.verify_image_stack(&stack).is_err());
        table.unmap_memory_region(0x1000, PAGE).unwrap();
        table.map_memory_region(0x3000, PAGE, rx()).unwrap();
        assert!(table.verify_image_stack(&stack).is_err());
        table.map_memory_region(0x3000, PAGE, rw()).unwrap();
        table.unmap_memory_region(0x4000, PAGE).unwrap();
        assert!(table.verify_image_stack(&stack).is_err());
        table.map_memory_region(0x4000, PAGE, rw()).unwrap();
        table.protected.push((0x2000..0x3000, V | R | W | A | D));
        assert_eq!(table.verify_image_stack(&stack), Err(PagingError::Unsupported));
        assert!(table.verify_image_stack(&(0x1001..0x5000)).is_err());
        assert!(table.verify_image_stack(&(0x1000..0x2000)).is_err());
    }

    #[test]
    fn live_range_proof_checks_actual_permissions_and_bounds() {
        let mut table = table();
        assert_eq!(
            table.protect_live_ranges(core::slice::from_ref(&(0x1000..0x1000))),
            Err(PagingError::InvalidMemoryRange)
        );
        table.protect_live_ranges(core::slice::from_ref(&(0x1001..0x2fff))).unwrap();
        assert_eq!(table.live.len(), 1);
        assert_eq!(table.require(0x1001..0x2fff, R | W), Err(PagingError::NoMapping));
        table.map_memory_region(0x1000, PAGE * 2, rw()).unwrap();
        assert_eq!(table.require(0x1001..0x2fff, R | W), Ok(()));
        assert_eq!(table.require(0x1000..0x2000, R | X), Err(PagingError::NoMapping));
        table.sealed = true;
        assert_eq!(
            table.protect_live_ranges(core::slice::from_ref(&(0x1000..0x2000))),
            Err(PagingError::AlreadyStarted)
        );
    }

    #[test]
    fn pte_layout_alignment_and_permissions() {
        assert_eq!(table_pte(0), Err(PagingError::InvalidParameter));
        assert_eq!(table_pte(1 << 56), Err(PagingError::InvalidParameter));
        assert_eq!(table_pte(0x1001), Err(PagingError::InvalidParameter));
        assert_eq!(table_address(table_pte(0x1234_5000).unwrap()), Ok(Some(0x1234_5000)));
        for invalid in [V | W, V | A, V | R | W | X, V | R | (1 << 63), V | R | (1 << 61)] {
            assert!(attributes(invalid).is_err());
        }
        assert_eq!(attributes(leaf_flags(rw()).unwrap()), Ok(rw()));
        assert_eq!(attributes(leaf_flags(rx()).unwrap()), Ok(rx()));
        assert_eq!(leaf_flags(MemoryAttributes::Writeback), Err(PagingError::IncompatibleMemoryAttributes));
        for attr in [MemoryAttributes::Uncached, MemoryAttributes::WriteThrough, MemoryAttributes::WriteCombining] {
            assert_eq!(leaf_flags(attr | MemoryAttributes::ExecuteProtect), Err(PagingError::Unsupported));
        }
    }

    #[test]
    fn range_checks_reject_aliases_noncanonical_and_overflow() {
        let mut table = table();
        assert_eq!(checked_range(1, PAGE), Err(PagingError::UnalignedAddress));
        assert_eq!(checked_range(0, 0), Err(PagingError::UnalignedMemoryRange));
        assert_eq!(checked_range(0, 1), Err(PagingError::UnalignedMemoryRange));
        assert_eq!(checked_range((1 << 38) - PAGE, PAGE), Ok((1 << 38) - PAGE..1 << 38));
        for address in [1 << 38, WINDOW, u64::MAX - PAGE + 1] {
            assert!(checked_range(address, PAGE).is_err());
        }
        assert_eq!(table.map_aliased_memory_region(0x1000, 0x2000, PAGE, rw()), Err(PagingError::Unsupported));
        table.normal = 0x2000..0x4000;
        assert_eq!(table.map_memory_region(0x1000, PAGE, rw()), Err(PagingError::Unsupported));
    }

    #[test]
    fn mapping_replace_query_and_idempotent_gcd_read_protection() {
        let mut table = table();
        table.map_memory_region(0x1000, PAGE * 2, rw()).unwrap();
        assert_eq!(table.query_memory_region(0x1000, PAGE * 2), Ok(rw()));
        table.map_memory_region(0x2000, PAGE, rx()).unwrap();
        assert_eq!(table.query_memory_region(0x1000, PAGE * 2), Err((PagingError::NonUniformMemoryAttributes, None)));
        table.unmap_memory_region(0x1000, PAGE).unwrap();
        assert_eq!(
            table.query_memory_region(0x1000, PAGE * 2),
            Err((PagingError::InconsistentMappingAcrossRange, None))
        );
        table.unmap_memory_region(0x1000, PAGE * 2).unwrap();
        assert_eq!(table.query_memory_region(0x1000, PAGE * 2), Err((PagingError::NoMapping, None)));
        table.unmap_memory_region(0x1000, PAGE * 2).unwrap();
    }

    #[test]
    fn permission_and_allocation_failures_preserve_all_leaves() {
        let mut table = table();
        table.map_memory_region(0x1ff000, PAGE, rw()).unwrap();
        table.allocator.remaining = 0;
        assert_eq!(table.map_memory_region(0x1ff000, PAGE * 2, rx()), Err(PagingError::OutOfResources));
        assert_eq!(table.query_memory_region(0x1ff000, PAGE), Ok(rw()));
        assert_eq!(table.query_memory_region(0x200000, PAGE), Err((PagingError::NoMapping, None)));
        assert!(table.map_memory_region(0x1ff000, PAGE, MemoryAttributes::Writeback).is_err());
        assert_eq!(table.query_memory_region(0x1ff000, PAGE), Ok(rw()));
    }

    #[test]
    fn pinned_code_data_and_guard_cannot_be_revoked() {
        let mut table = table();
        table.map_memory_region(0x1000, PAGE, rx()).unwrap();
        table.map_memory_region(0x3000, PAGE, rw()).unwrap();
        table.pin(0x1000..0x4000).unwrap();
        assert_eq!(table.unmap_memory_region(0x1000, PAGE), Err(PagingError::Unsupported));
        assert_eq!(table.map_memory_region(0x1000, PAGE, rw()), Err(PagingError::Unsupported));
        assert_eq!(table.map_memory_region(0x2000, PAGE, rw()), Err(PagingError::Unsupported));
        assert_eq!(table.map_memory_region(0x3000, PAGE, rx()), Err(PagingError::Unsupported));
        table.map_memory_region(0x1000, PAGE, rx()).unwrap();
        table.map_memory_region(0x3000, PAGE, rw()).unwrap();
        assert_eq!(table.query_memory_region(0x2000, PAGE), Err((PagingError::NoMapping, None)));
    }

    #[test]
    fn window_layout_and_corrupt_walk_are_checked() {
        let mut table = table();
        let middle = table.child(table.read(table.root, 511)).unwrap().unwrap();
        assert_eq!(table.child(table.read(middle, 0)), Ok(Some(table.window_table)));
        assert_eq!(table.read(table.window_table, 0), 0);
        assert_eq!(table.read(table.window_table, 1), (table.window_table >> 12) << 10 | V | R | W | A | D);
        table.write(table.root, 0, table_pte(0x1234_5000).unwrap());
        assert_eq!(table.leaf(0x1000), Err(PagingError::InternalError));
        assert_eq!(table.install_page_table(), Err(PagingError::Unsupported));
        assert!(!table.active.get());
    }
    #[test]
    fn table_pages_reject_executable_aliases_before_install() {
        let table = table();
        let page = table.root;
        assert_eq!(
            table.check_protection(&(page..page + PAGE), leaf_flags(rx()).unwrap()),
            Err(PagingError::Unsupported)
        );
        table.check_protection(&(page..page + PAGE), leaf_flags(rw()).unwrap()).unwrap();
    }

    #[test]
    fn mandatory_hob_pages_cannot_use_optional_heap_holes() {
        let mut table = table();
        table.protect_required_ranges(core::slice::from_ref(&(0x1000..0x3000))).unwrap();
        table.map_memory_region(0x1000, PAGE, rw()).unwrap();
        assert_eq!(table.require(table.required.first().unwrap().clone(), R | W), Err(PagingError::NoMapping));
        table.map_memory_region(0x2000, PAGE, rw()).unwrap();
        table.require(table.required.first().unwrap().clone(), R | W).unwrap();
    }
}
