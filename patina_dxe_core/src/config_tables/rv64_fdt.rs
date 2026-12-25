//! RV64 FDT publication from a platform-described private source range.
//!
//! Structure, range and HOB consistency checks precede platform policy admission. Parsed
//! declarations never issue CPU, timer or DMA authority. Publication makes a checked immutable
//! ACPI-reclaim copy only after both generic and platform validation succeed.
//! SPDX-License-Identifier: Apache-2.0

use alloc::vec::Vec;
use core::ops::Range;
use patina::{BinaryGuid, error::EfiError, standard::efi};

/// Normalized, untrusted FDT declarations. These describe input, never hardware authority.
/// The parser currently supports root/reservation 2/2 cells and CPU 1/0 cells.
#[derive(Debug, Default)]
pub struct FdtInfo {
    /// Physical RAM banks, with checked nonempty disjoint ranges.
    pub memory: Vec<Range<u64>>,
    /// Reservation-map and reserved-memory declarations (duplicates across sources are allowed).
    pub reserved: Vec<Range<u64>>,
    /// Unique enabled CPU IDs; the header boot CPU must be present.
    pub hart_ids: Vec<u32>,
    /// FDT header boot CPU ID; this declaration does not select the firmware owner.
    pub boot_hart: u32,
    /// Nonzero declared counter frequency; not permission to read/program a timer.
    pub timebase_frequency: u32,
    /// Node absolute paths and their compatible string lists.
    pub compatible_nodes: Vec<(Vec<u8>, Vec<u8>)>,
    /// Optional NUL-terminated chosen stdout-path declaration.
    pub stdout_path: Option<Vec<u8>>,
}

fn range(address: u64, length: u64) -> Result<Range<u64>, EfiError> {
    let end = address.checked_add(length).ok_or(EfiError::InvalidParameter)?;
    if length == 0 {
        return Err(EfiError::InvalidParameter);
    }
    Ok(address..end)
}

fn overlaps(a: &Range<u64>, b: &Range<u64>) -> bool {
    a.start < b.end && b.start < a.end
}

fn covered(windows: &[Range<u64>], wanted: &Range<u64>) -> bool {
    let mut pos = wanted.start;
    // Accept adjacent/overlapping descriptions without depending on input ordering.
    while pos < wanted.end {
        let end = windows.iter().filter(|r| r.start <= pos && r.end > pos).map(|r| r.end).max();
        match end {
            Some(end) => pos = end,
            None => return false,
        }
    }
    wanted.start < wanted.end
}

/// Cross-check FDT RAM/reservations against the HOB resource map without opening any memory.
/// System RAM and reserved RAM must partition exactly the declared physical RAM banks.
/// Every FDT reservation must already be withheld from allocatable HOB system RAM.
pub fn validate_resources(info: &FdtInfo, system: &[Range<u64>], reserved: &[Range<u64>]) -> Result<(), EfiError> {
    let mut all = Vec::new();
    for r in system.iter().chain(reserved) {
        if r.start >= r.end || all.iter().any(|old| overlaps(old, r)) || !covered(&info.memory, r) {
            return Err(EfiError::InvalidParameter);
        }
        all.push(r.clone());
    }
    if info.memory.is_empty()
        || info.memory.iter().any(|r| !covered(&all, r))
        || info.reserved.iter().any(|r| !covered(reserved, r))
    {
        return Err(EfiError::InvalidParameter);
    }
    Ok(())
}

#[cfg(any(test, all(target_arch = "riscv64", target_os = "uefi")))]
const DTB_GUID: BinaryGuid = BinaryGuid::from_string("b1b621d5-f19c-41a5-830b-d9152c69aae0");
const HOB_GUID: BinaryGuid = BinaryGuid::from_string("16958446-19b7-480b-b047-7485ad3f716d");
const HEADER: usize = 40;
const PAGE: usize = 4096;

fn be32(bytes: &[u8], offset: usize) -> Result<u32, EfiError> {
    let raw = bytes
        .get(offset..offset.checked_add(4).ok_or(EfiError::InvalidParameter)?)
        .ok_or(EfiError::InvalidParameter)?;
    Ok(u32::from_be_bytes(raw.try_into().map_err(|_| EfiError::InvalidParameter)?))
}

fn be64(bytes: &[u8], offset: usize) -> Result<u64, EfiError> {
    let raw = bytes
        .get(offset..offset.checked_add(8).ok_or(EfiError::InvalidParameter)?)
        .ok_or(EfiError::InvalidParameter)?;
    Ok(u64::from_be_bytes(raw.try_into().map_err(|_| EfiError::InvalidParameter)?))
}

fn source_range(window: &core::ops::Range<u64>, address: u64, length: usize) -> Result<(), EfiError> {
    if window.start >= window.end
        || window.start & 7 != 0
        || window.end & 7 != 0
        || address == 0
        || address & 7 != 0
        || length < HEADER
        || length > isize::MAX as usize
        || address < window.start
        || address.checked_add(length as u64).is_none_or(|end| end > window.end)
    {
        return Err(EfiError::InvalidParameter);
    }
    Ok(())
}

fn total(bytes: &[u8]) -> Result<usize, EfiError> {
    if bytes.len() < HEADER
        || be32(bytes, 0)? != 0xd00d_feed
        || be32(bytes, 20)? != 17
        || be32(bytes, 24)? > 17
        || be32(bytes, 24)? < 16
    {
        return Err(EfiError::InvalidParameter);
    }
    let size = be32(bytes, 4)? as usize;
    if size < HEADER || size > isize::MAX as usize {
        return Err(EfiError::InvalidParameter);
    }
    Ok(size)
}

fn block(bytes: &[u8], start: usize, length: usize) -> Result<&[u8], EfiError> {
    if start < HEADER || length == 0 {
        return Err(EfiError::InvalidParameter);
    }
    bytes.get(start..start.checked_add(length).ok_or(EfiError::InvalidParameter)?).ok_or(EfiError::InvalidParameter)
}

fn cstr(bytes: &[u8]) -> Result<&[u8], EfiError> {
    let end = bytes.iter().position(|b| *b == 0).ok_or(EfiError::InvalidParameter)?;
    bytes.get(..end).ok_or(EfiError::InvalidParameter)
}

fn align4(value: usize) -> Result<usize, EfiError> {
    value.checked_add(3).map(|v| v & !3).ok_or(EfiError::InvalidParameter)
}

/// Parse structure and normalize resources without applying any board policy.
pub fn parse(bytes: &[u8]) -> Result<FdtInfo, EfiError> {
    let size = total(bytes)?;
    let bytes = bytes.get(..size).ok_or(EfiError::InvalidParameter)?;
    let structure_start = be32(bytes, 8)? as usize;
    let strings_start = be32(bytes, 12)? as usize;
    let reserve_start = be32(bytes, 16)? as usize;
    let structure = block(bytes, structure_start, be32(bytes, 36)? as usize)?;
    let strings = block(bytes, strings_start, be32(bytes, 32)? as usize)?;
    if structure_start & 3 != 0
        || reserve_start < HEADER
        || reserve_start & 7 != 0
        || reserve_start >= structure_start
        || structure_start + structure.len() > strings_start
    {
        return Err(EfiError::InvalidParameter);
    }
    let mut info = FdtInfo { boot_hart: be32(bytes, 28)?, ..FdtInfo::default() };
    let mut pos = reserve_start;
    loop {
        if pos.checked_add(16).is_none_or(|end| end > structure_start) {
            return Err(EfiError::InvalidParameter);
        }
        let (address, length) = (be64(bytes, pos)?, be64(bytes, pos + 8)?);
        pos += 16;
        if address == 0 && length == 0 {
            break;
        }
        info.reserved.push(range(address, length)?);
    }
    // A bounded depth stack permits structural validation without an allocator or libfdt dependency.
    let mut nodes: [&[u8]; 32] = [&[]; 32];
    let mut properties: [Vec<&[u8]>; 32] = core::array::from_fn(|_| Vec::new());
    let mut children = [false; 32];
    let mut paths: Vec<Vec<u8>> = Vec::new();
    let mut depth = 0usize;
    let mut offset = 0usize;
    let mut flags = 0u32;
    let mut reserved_reg = false;
    let mut reserved_no_map = false;
    let mut roots = 0usize;
    let mut cpu_reg = None;
    let mut cpu_type = false;
    let mut memory_reg = false;
    while offset < structure.len() {
        let token = be32(structure, offset)?;
        offset += 4;
        match token {
            1 => {
                let name = cstr(structure.get(offset..).ok_or(EfiError::InvalidParameter)?)?;
                if depth == 0 {
                    roots += 1;
                    if roots != 1 || !name.is_empty() {
                        return Err(EfiError::InvalidParameter);
                    }
                } else if name.is_empty() || name.contains(&b'/') {
                    return Err(EfiError::InvalidParameter);
                }
                if depth > 0 {
                    children[depth - 1] = true;
                }
                *nodes.get_mut(depth).ok_or(EfiError::InvalidParameter)? = name;
                properties[depth].clear();
                children[depth] = false;
                let mut path = Vec::new();
                path.push(b'/');
                for (i, component) in nodes[1..depth + 1].iter().enumerate() {
                    if i > 0 {
                        path.push(b'/');
                    }
                    path.extend_from_slice(component);
                }
                if paths.contains(&path) {
                    return Err(EfiError::InvalidParameter);
                }
                paths.push(path);
                depth += 1;
                if depth > 3 && nodes.get(1) == Some(&b"reserved-memory".as_slice()) {
                    return Err(EfiError::Unsupported);
                }
                offset = align4(offset.checked_add(name.len() + 1).ok_or(EfiError::InvalidParameter)?)?;
                if depth == 3 && nodes.get(1) == Some(&b"cpus".as_slice()) && name.starts_with(b"cpu@") {
                    cpu_reg = None;
                    cpu_type = false;
                }
                if depth == 2 && name.starts_with(b"memory@") {
                    memory_reg = false;
                }
                if depth == 3 && nodes.get(1) == Some(&b"reserved-memory".as_slice()) {
                    reserved_reg = false;
                    reserved_no_map = false;
                }
            }
            2 => {
                if depth == 0 {
                    return Err(EfiError::InvalidParameter);
                }
                if depth == 3
                    && nodes.get(1) == Some(&b"reserved-memory".as_slice())
                    && (!reserved_reg || !reserved_no_map)
                {
                    return Err(EfiError::Unsupported);
                }
                if depth == 3 && nodes[1] == b"cpus" && nodes[2].starts_with(b"cpu@") {
                    let id = cpu_reg.ok_or(EfiError::Unsupported)?;
                    let name = core::str::from_utf8(&nodes[2][4..]).map_err(|_| EfiError::Unsupported)?;
                    if u32::from_str_radix(name, 16).ok() != Some(id) || !cpu_type || info.hart_ids.contains(&id) {
                        return Err(EfiError::Unsupported);
                    }
                    info.hart_ids.push(id);
                }
                if depth == 2 && nodes[1] == b"reserved-memory" && flags & 7168 != 7168 {
                    return Err(EfiError::Unsupported);
                }
                if depth == 2 && nodes[1].starts_with(b"memory@") && !memory_reg {
                    return Err(EfiError::Unsupported);
                }
                depth -= 1;
            }
            3 => {
                if depth == 0 {
                    return Err(EfiError::InvalidParameter);
                }
                let length = be32(structure, offset)? as usize;
                let name_offset = be32(structure, offset + 4)? as usize;
                offset += 8;
                let value = structure
                    .get(offset..offset.checked_add(length).ok_or(EfiError::InvalidParameter)?)
                    .ok_or(EfiError::InvalidParameter)?;
                let name = cstr(strings.get(name_offset..).ok_or(EfiError::InvalidParameter)?)?;
                if name.is_empty() || children[depth - 1] || properties[depth - 1].contains(&name) {
                    return Err(EfiError::InvalidParameter);
                }
                properties[depth - 1].push(name);
                offset = align4(offset.checked_add(length).ok_or(EfiError::InvalidParameter)?)?;
                let node = *nodes.get(depth - 1).ok_or(EfiError::InvalidParameter)?;
                let parent = if depth > 1 { *nodes.get(depth - 2).ok_or(EfiError::InvalidParameter)? } else { &[] };
                let expected_cells = match (depth, node, name) {
                    (1, _, b"#address-cells" | b"#size-cells")
                    | (2, b"reserved-memory", b"#address-cells" | b"#size-cells") => Some(2u32),
                    (2, b"cpus", b"#address-cells") => Some(1),
                    (2, b"cpus", b"#size-cells") => Some(0),
                    _ => None,
                };
                if expected_cells.is_some_and(|expected| value != expected.to_be_bytes()) {
                    return Err(EfiError::Unsupported);
                }
                if depth == 1 {
                    match name {
                        b"#address-cells" if value == 2u32.to_be_bytes() => flags |= 1,
                        b"#size-cells" if value == 2u32.to_be_bytes() => flags |= 2,
                        _ => {}
                    }
                }
                if name == b"compatible" {
                    if value.is_empty() || value.last() != Some(&0) {
                        return Err(EfiError::InvalidParameter);
                    }
                    let mut path = Vec::new();
                    path.push(b'/');
                    for (i, component) in nodes[1..depth].iter().enumerate() {
                        if i > 0 {
                            path.push(b'/');
                        }
                        path.extend_from_slice(component);
                    }
                    if info.compatible_nodes.iter().any(|(old, _)| old == &path) {
                        return Err(EfiError::InvalidParameter);
                    }
                    info.compatible_nodes.push((path, value.to_vec()));
                }
                if depth == 2 && node.starts_with(b"memory@") && name == b"reg" {
                    if memory_reg || value.is_empty() || value.len() % 16 != 0 {
                        return Err(EfiError::InvalidParameter);
                    }
                    for pair in value.as_chunks::<16>().0 {
                        let r = range(be64(pair, 0)?, be64(pair, 8)?)?;
                        if info.memory.iter().any(|old| overlaps(old, &r)) {
                            return Err(EfiError::InvalidParameter);
                        }
                        info.memory.push(r);
                    }
                    memory_reg = true;
                    flags |= 8;
                }
                if depth == 2 && node == b"cpus" {
                    if name == b"#address-cells" && value == 1u32.to_be_bytes() {
                        flags |= 16;
                    }
                    if name == b"#size-cells" && value == 0u32.to_be_bytes() {
                        flags |= 32;
                    }
                    if name == b"timebase-frequency" {
                        if value.len() != 4 || info.timebase_frequency != 0 || be32(value, 0)? == 0 {
                            return Err(EfiError::InvalidParameter);
                        }
                        info.timebase_frequency = be32(value, 0)?;
                        flags |= 64;
                    }
                }
                if depth == 3 && parent == b"cpus" && node.starts_with(b"cpu@") && name == b"reg" {
                    if value.len() != 4 || cpu_reg.replace(be32(value, 0)?).is_some() {
                        return Err(EfiError::Unsupported);
                    }
                    flags |= 128;
                }
                if depth == 3 && parent == b"cpus" && node.starts_with(b"cpu@") {
                    if name == b"device_type" {
                        if cpu_type {
                            return Err(EfiError::InvalidParameter);
                        }
                        cpu_type = true;
                    }
                    if (name == b"status" && value != b"okay\0" && value != b"ok\0")
                        || (name == b"device_type" && value != b"cpu\0")
                    {
                        return Err(EfiError::Unsupported);
                    }
                }
                if depth == 2 && node == b"chosen" && name == b"stdout-path" {
                    if value.last() != Some(&0) || info.stdout_path.replace(value.to_vec()).is_some() {
                        return Err(EfiError::InvalidParameter);
                    }
                }
                if depth == 2 && node == b"reserved-memory" {
                    match name {
                        b"#address-cells" if value == 2u32.to_be_bytes() => flags |= 1024,
                        b"#size-cells" if value == 2u32.to_be_bytes() => flags |= 2048,
                        b"ranges" if value.is_empty() => flags |= 4096,
                        _ => {}
                    }
                }
                if depth == 3 && parent == b"reserved-memory" {
                    match name {
                        b"reg" => {
                            if reserved_reg || value.is_empty() || value.len() % 16 != 0 {
                                return Err(EfiError::InvalidParameter);
                            }
                            for pair in value.as_chunks::<16>().0 {
                                info.reserved.push(range(be64(pair, 0)?, be64(pair, 8)?)?);
                            }
                            reserved_reg = true;
                        }
                        b"no-map" if value.is_empty() => reserved_no_map = true,
                        // Reusable needs a separate EFI-map allocation policy, not an implicit release.
                        b"reusable" | b"size" => return Err(EfiError::Unsupported),
                        _ => {}
                    }
                }
            }
            4 => {}
            9 if depth == 0
                && roots == 1
                && offset == structure.len()
                && flags & 251 == 251
                && (flags & 7168 == 0 || flags & 7168 == 7168)
                && !info.hart_ids.is_empty()
                && info.hart_ids.contains(&info.boot_hart) =>
            {
                if info.reserved.iter().any(|r| !covered(&info.memory, r)) {
                    return Err(EfiError::InvalidParameter);
                }
                return Ok(info);
            }
            _ => return Err(EfiError::InvalidParameter),
        }
    }
    Err(EfiError::InvalidParameter)
}

trait Publication {
    fn allocate(&mut self, pages: usize) -> Result<(u64, efi::MemoryType), EfiError>;
    fn copy(&mut self, address: u64, pages: usize, source: &[u8]) -> Result<(), EfiError>;
    fn install(&mut self, address: u64) -> Result<(), EfiError>;
    fn free(&mut self, address: u64, pages: usize) -> Result<(), EfiError>;
}

fn publish(
    source: &[u8],
    ops: &mut impl Publication,
    admit: impl FnOnce(&FdtInfo) -> Result<(), EfiError>,
) -> Result<u64, EfiError> {
    let info = parse(source)?;
    admit(&info)?;
    let size = total(source)?;
    let source = source.get(..size).ok_or(EfiError::InvalidParameter)?;
    let pages = size.checked_add(PAGE - 1).ok_or(EfiError::InvalidParameter)? / PAGE;
    let (address, memory_type) = ops.allocate(pages)?;
    let result = if address == 0
        || address & (PAGE as u64 - 1) != 0
        || address.checked_add((pages * PAGE) as u64).is_none()
        || memory_type != efi::ACPI_RECLAIM_MEMORY
    {
        Err(EfiError::InvalidParameter)
    } else {
        ops.copy(address, pages, source).and_then(|()| ops.install(address))
    };
    if let Err(error) = result {
        ops.free(address, pages)?;
        return Err(error);
    }
    // No Rust reference or firmware-private consumer retains the public copy.
    Ok(address)
}

#[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
pub(crate) fn initialize(
    hobs: &patina::pi::hob::HobList<'_>,
    st: &mut crate::systemtables::EfiSystemTable,
    window: core::ops::Range<u64>,
    admit: fn(&FdtInfo) -> Result<(), EfiError>,
) -> Result<(), EfiError> {
    use crate::{GCD, allocator, config_tables};
    use patina::pi::hob::Hob;
    if config_tables::configuration_table_entry_ptr(st, &DTB_GUID.into_inner()).is_some() {
        return Err(EfiError::AlreadyStarted);
    }
    let mut address = None;
    for hob in hobs.iter() {
        if let Hob::GuidHob(header, data) = hob {
            if header.name == HOB_GUID {
                if address.is_some() || data.len() != 8 {
                    return Err(EfiError::InvalidParameter);
                }
                address = Some(u64::from_le_bytes((*data).try_into().map_err(|_| EfiError::InvalidParameter)?));
            }
        }
    }
    let address = address.ok_or(EfiError::NotFound)?;
    source_range(&window, address, HEADER)?;
    let allocation_end = hobs
        .iter()
        .find_map(|hob| {
            if let Hob::MemoryAllocation(hob) = hob {
                let d = &hob.alloc_descriptor;
                let end = d.memory_base_address.checked_add(d.memory_length)?;
                if d.memory_type == efi::BOOT_SERVICES_DATA
                    && d.memory_base_address <= address
                    && address.checked_add(HEADER as u64)? <= end
                    && window.start <= d.memory_base_address
                    && end <= window.end
                {
                    return Some(end);
                }
            }
            None
        })
        .ok_or(EfiError::InvalidParameter)?;
    GCD.check_fdt_mapping(address, HEADER, false)?;
    // SAFETY: Platform-retained RAM plus checked source window, HOB allocation and live identity mapping.
    // Single hart; no driver has run and no concurrent DTB writer exists.
    let header = unsafe { core::slice::from_raw_parts(address as *const u8, HEADER) };
    let size = total(header)?;
    source_range(&window, address, size)?;
    if address + size as u64 > allocation_end {
        return Err(EfiError::InvalidParameter);
    }
    GCD.check_fdt_mapping(address, size, false)?;
    // SAFETY: Entire object is bounded by admitted normal RAM, its HOB reservation and live mapping above.
    let source = unsafe { core::slice::from_raw_parts(address as *const u8, size) };
    struct CorePublication<'a>(&'a mut crate::systemtables::EfiSystemTable);
    impl Publication for CorePublication<'_> {
        fn allocate(&mut self, pages: usize) -> Result<(u64, efi::MemoryType), EfiError> {
            let address =
                allocator::core_allocate_pages(efi::ALLOCATE_ANY_PAGES, efi::ACPI_RECLAIM_MEMORY, pages, 0, None)?;
            Ok((address, efi::ACPI_RECLAIM_MEMORY))
        }
        fn copy(&mut self, address: u64, pages: usize, source: &[u8]) -> Result<(), EfiError> {
            // Pool expansion ranges do not include direct AllocatePages claims. Check the
            // actual GCD descriptor/allocator handle used by the EFI memory-map builder.
            let end = address.checked_add((pages * PAGE) as u64).ok_or(EfiError::InvalidParameter)?;
            let descriptor = GCD.get_memory_descriptor_for_address(address, |d, allocated| {
                allocated && d.image_handle == crate::protocol_db::EFI_ACPI_RECLAIM_MEMORY_ALLOCATOR_HANDLE
            })?;
            if descriptor.base_address > address
                || descriptor.base_address.checked_add(descriptor.length).is_none_or(|limit| end > limit)
                || allocator::memory_type_for_handle(descriptor.image_handle) != Some(efi::ACPI_RECLAIM_MEMORY)
            {
                return Err(EfiError::InvalidParameter);
            }
            GCD.check_fdt_mapping(address, pages * PAGE, true)?;
            // SAFETY: Newly allocated exclusive ACPI-reclaim pages, writable identity mapping verified;
            // allocator excludes reserved private DTB and all other live allocations. Zero page padding too.
            unsafe {
                let output = core::slice::from_raw_parts_mut(address as *mut u8, pages * PAGE);
                output.fill(0);
                output.get_mut(..source.len()).ok_or(EfiError::InvalidParameter)?.copy_from_slice(source);
                if output.get(..source.len()) != Some(source) {
                    return Err(EfiError::DeviceError);
                }
            }
            Ok(())
        }
        fn install(&mut self, address: u64) -> Result<(), EfiError> {
            config_tables::core_install_configuration_table(
                DTB_GUID.into_inner(),
                address as *mut core::ffi::c_void,
                self.0,
            )?;
            Ok(())
        }
        fn free(&mut self, address: u64, pages: usize) -> Result<(), EfiError> {
            // SAFETY: Exactly this still-owned allocation; failed install publishes no pointer.
            unsafe { allocator::core_free_pages(address, pages) }
        }
    }
    let mut system = Vec::new();
    let mut reserved = Vec::new();
    for hob in hobs.iter() {
        #[cfg(not(feature = "v1_resource_descriptor_support"))]
        let desc = match hob {
            Hob::ResourceDescriptorV2(d) => Some(d.v1),
            _ => None,
        };
        #[cfg(feature = "v1_resource_descriptor_support")]
        let desc = match hob {
            Hob::ResourceDescriptor(d) => Some(*d),
            _ => None,
        };
        if let Some(d) = desc {
            if d.resource_type == patina::pi::hob::EFI_RESOURCE_SYSTEM_MEMORY {
                system.push(range(d.physical_start, d.resource_length)?);
            } else if d.resource_type == patina::pi::hob::EFI_RESOURCE_MEMORY_RESERVED {
                reserved.push(range(d.physical_start, d.resource_length)?);
            }
        }
    }
    let public = publish(source, &mut CorePublication(st), |info| {
        validate_resources(info, &system, &reserved)?;
        admit(info)
    })?;
    log::info!("RV64 FDT published: private={address:#x}, public={public:#x}, bytes={size}, EfiACPIReclaimMemory");
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    fn fixture() -> Vec<u8> {
        fixture_cpus(&[0])
    }

    pub(crate) fn fixture_cpus(ids: &[u32]) -> Vec<u8> {
        struct Builder {
            structure: Vec<u8>,
            strings: Vec<u8>,
        }
        impl Builder {
            fn word(&mut self, n: u32) {
                self.structure.extend(n.to_be_bytes());
            }
            fn begin(&mut self, n: &[u8]) {
                self.word(1);
                self.structure.extend(n);
                self.structure.push(0);
                while !self.structure.len().is_multiple_of(4) {
                    self.structure.push(0);
                }
            }
            fn end(&mut self) {
                self.word(2);
            }
            fn prop(&mut self, name: &[u8], data: &[u8]) {
                let at = self.strings.len();
                self.strings.extend(name);
                self.strings.push(0);
                self.word(3);
                self.word(data.len() as u32);
                self.word(at as u32);
                self.structure.extend(data);
                while !self.structure.len().is_multiple_of(4) {
                    self.structure.push(0);
                }
            }
        }
        let mut b = Builder { structure: Vec::new(), strings: Vec::new() };
        b.begin(b"");
        b.prop(b"#address-cells", &2u32.to_be_bytes());
        b.prop(b"#size-cells", &2u32.to_be_bytes());
        b.prop(b"compatible", b"riscv-virtio\0");
        b.begin(b"memory@80000000");
        b.prop(b"reg", &[0x8000_0000u64.to_be_bytes(), 0x2000_0000u64.to_be_bytes()].concat());
        b.end();
        b.begin(b"cpus");
        b.prop(b"#address-cells", &1u32.to_be_bytes());
        b.prop(b"#size-cells", &0u32.to_be_bytes());
        b.prop(b"timebase-frequency", &10_000_000u32.to_be_bytes());
        for id in ids {
            let name = alloc::format!("cpu@{id:x}");
            b.begin(name.as_bytes());
            b.prop(b"device_type", b"cpu\0");
            b.prop(b"reg", &id.to_be_bytes());
            b.end();
        }
        b.end();
        b.begin(b"soc");
        b.begin(b"serial@10000000");
        b.prop(b"compatible", b"ns16550a\0");
        b.end();
        b.end();
        b.begin(b"chosen");
        b.prop(b"stdout-path", b"/soc/serial@10000000\0");
        b.end();
        b.begin(b"reserved-memory");
        b.prop(b"#address-cells", &2u32.to_be_bytes());
        b.prop(b"#size-cells", &2u32.to_be_bytes());
        b.prop(b"ranges", b"");
        b.begin(b"mmode_resv@80000000");
        b.prop(b"reg", &[0x8000_0000u64.to_be_bytes(), 0x50000u64.to_be_bytes()].concat());
        b.prop(b"no-map", b"");
        b.end();
        b.end();
        b.end();
        b.word(9);
        let mut v = vec![0u8; 56];
        let size = 56 + b.structure.len() + b.strings.len();
        for (i, n) in [
            0xd00d_feed,
            size as u32,
            56,
            (56 + b.structure.len()) as u32,
            40,
            17,
            16,
            0,
            b.strings.len() as u32,
            b.structure.len() as u32,
        ]
        .into_iter()
        .enumerate()
        {
            v.get_mut(i * 4..i * 4 + 4).unwrap().copy_from_slice(&n.to_be_bytes());
        }
        v[28..32].copy_from_slice(&ids.first().copied().unwrap_or(0).to_be_bytes());
        v.extend(b.structure);
        v.extend(b.strings);
        v
    }

    fn validate(bytes: &[u8]) -> Result<usize, EfiError> {
        parse(bytes).map(|_| bytes.len())
    }

    #[test]
    fn admits_supported_topologies_and_noncontiguous_hart_ids() {
        for ids in [
            &[0][..],
            &[7][..],
            &[0, 1][..],
            &[2, 7][..],
            &[0, 1, 2, 3][..],
            &[1, 3, 7, 127][..],
            &[0, 1, 2][..],
            &[0, 1, 2, 3, 128][..],
        ] {
            let v = fixture_cpus(ids);
            assert_eq!(validate(&v), Ok(v.len()));
        }
        for ids in [&[][..], &[0, 0][..]] {
            assert!(validate(&fixture_cpus(ids)).is_err());
        }
    }
    #[test]
    fn fixed_profile_header_and_guid() {
        let v = fixture();
        assert_eq!(validate(&v), Ok(v.len()));
        assert_eq!(DTB_GUID.to_string(), "B1B621D5-F19C-41A5-830B-D9152C69AAE0");
        assert_ne!(HOB_GUID, DTB_GUID);
    }
    #[test]
    fn rejects_magic_length_version_and_blocks() {
        for (offset, value) in [
            (0, 0u32),
            (4, u32::MAX),
            (4, 39),
            (8, u32::MAX),
            (12, 40),
            (16, 41),
            (20, 18),
            (24, 18),
            (28, 1),
            (32, u32::MAX),
            (36, u32::MAX),
        ] {
            let mut v = fixture();
            v.get_mut(offset..offset + 4).unwrap().copy_from_slice(&value.to_be_bytes());
            assert!(validate(&v).is_err(), "offset {offset} value {value}");
        }
        let v = fixture();
        for end in 0..v.len() {
            assert!(validate(v.get(..end).unwrap()).is_err());
        }
    }
    #[test]
    fn source_window_is_platform_input_and_rejects_invalid_ranges() {
        // Two independent layouts exercise the same bounds policy; neither is an implicit default.
        for window in [0x6000_0000..0x6001_0000, 0xb000_0000..0xb002_0000] {
            assert_eq!(source_range(&window, window.start, HEADER), Ok(()));
            assert_eq!(source_range(&window, window.start, (window.end - window.start) as usize), Ok(()));
            assert_eq!(source_range(&window, window.end - 40, HEADER), Ok(()));
            for address in [0, window.start - 8, window.start + 1, window.end - 32, window.end, u64::MAX - 7] {
                assert_eq!(source_range(&window, address, HEADER), Err(EfiError::InvalidParameter));
            }
            assert!(source_range(&window, window.start, usize::MAX).is_err());
            assert!(source_range(&window, window.start, 39).is_err());
        }
        for window in [8..8, 16..8, 1..4096, 0..4095, 0..4096] {
            assert!(source_range(&window, window.start, HEADER).is_err());
        }
    }
    #[test]
    fn rejects_unpreserved_reserved_memory_and_unterminated_map() {
        assert_eq!(range(0x8000_0000, 0x50000), Ok(0x8000_0000..0x8005_0000));
        for (address, length) in [(0, 0), (u64::MAX, 2)] {
            assert!(range(address, length).is_err());
        }
        let mut v = fixture();
        v.get_mut(40..48).unwrap().copy_from_slice(&0x9000_0000u64.to_be_bytes());
        v.get_mut(48..56).unwrap().copy_from_slice(&4096u64.to_be_bytes());
        assert!(validate(&v).is_err()); // No terminator remains before structure.
    }
    #[test]
    fn policy_and_resource_rejections_do_not_allocate_or_publish() {
        let mut m = Mock::default();
        assert_eq!(publish(&fixture(), &mut m, |_| Err(EfiError::Unsupported)), Err(EfiError::Unsupported));
        assert_eq!((m.allocated, m.freed, m.copied, m.installed), (0, 0, false, false));
        assert_eq!(
            publish(&fixture(), &mut m, |info| validate_resources(info, &[0x8000_0000..0xa000_0000], &[])),
            Err(EfiError::InvalidParameter)
        );
        assert_eq!((m.allocated, m.freed, m.copied, m.installed), (0, 0, false, false));
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Failure {
        WrongType,
        BadAddress,
        Copy,
        Install,
    }

    #[derive(Default)]
    struct Mock {
        allocated: usize,
        freed: usize,
        copied: bool,
        installed: bool,
        failure: Option<Failure>,
    }
    impl Publication for Mock {
        fn allocate(&mut self, _: usize) -> Result<(u64, efi::MemoryType), EfiError> {
            self.allocated += 1;
            Ok((
                if self.failure == Some(Failure::BadAddress) { 0 } else { 0x8100_0000 },
                if self.failure == Some(Failure::WrongType) {
                    efi::BOOT_SERVICES_DATA
                } else {
                    efi::ACPI_RECLAIM_MEMORY
                },
            ))
        }
        fn copy(&mut self, _: u64, _: usize, source: &[u8]) -> Result<(), EfiError> {
            self.copied = true;
            assert_eq!(validate(source), Ok(source.len()));
            if self.failure == Some(Failure::Copy) { Err(EfiError::NoMapping) } else { Ok(()) }
        }
        fn install(&mut self, _: u64) -> Result<(), EfiError> {
            if self.failure == Some(Failure::Install) || self.installed {
                return Err(EfiError::AlreadyStarted);
            }
            self.installed = true;
            Ok(())
        }
        fn free(&mut self, _: u64, _: usize) -> Result<(), EfiError> {
            self.freed += 1;
            Ok(())
        }
    }
    #[test]
    fn immutable_publication_transfers_only_successful_allocation() {
        let mut m = Mock::default();
        let source = fixture();
        let before = source.clone();
        assert_eq!(publish(&source, &mut m, |_| Ok(())), Ok(0x8100_0000));
        assert!(m.installed && m.copied);
        assert_eq!(m.freed, 0);
        assert_eq!(source, before);
        assert_eq!(publish(&source, &mut m, |_| Ok(())), Err(EfiError::AlreadyStarted));
        assert_eq!(m.freed, 1);
    }
    #[test]
    fn wrong_type_bad_address_copy_and_install_failures_rollback() {
        for mut m in [
            Mock { failure: Some(Failure::WrongType), ..Mock::default() },
            Mock { failure: Some(Failure::BadAddress), ..Mock::default() },
            Mock { failure: Some(Failure::Copy), ..Mock::default() },
            Mock { failure: Some(Failure::Install), ..Mock::default() },
        ] {
            assert!(publish(&fixture(), &mut m, |_| Ok(())).is_err());
            assert_eq!((m.allocated, m.freed, m.installed), (1, 1, false));
        }
        let mut m = Mock::default();
        assert!(publish(&[0; 40], &mut m, |_| Ok(())).is_err());
        assert_eq!(m.allocated, 0);
    }
}
