//! Read-only admission for retaining RV64 runtime image protections at EXIT.
//!
//! SPDX-License-Identifier: Apache-2.0

use crate::pecoff::{UefiPeInfo, relocation::RelocationBlock};
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE};
use patina::{UEFI_PAGE_SIZE, error::EfiError, standard::efi};

// This stores a typed, recomputed check, never a cached success/completion result.
// Register it from the actual generic dispatcher instead of casting a Core instance.
#[cfg(target_arch = "riscv64")]
static PRE_EXIT_CHECK: spin::Once<fn() -> Result<(), EfiError>> = spin::Once::new();

#[cfg(target_arch = "riscv64")]
pub(super) fn register(check: fn() -> Result<(), EfiError>) {
    PRE_EXIT_CHECK.call_once(|| check);
}

#[cfg(target_arch = "riscv64")]
pub(crate) fn precheck() -> Result<(), EfiError> {
    PRE_EXIT_CHECK.get().ok_or(EfiError::NotReady)?()
}

/// Proves that the loader's retained fixups can be applied without relaxing W^X.
/// This does not prove the runtime callbacks' dependency closure or authorize EBS.
/// The caller serializes image metadata and supplies actual, GCD-consistent page attributes.
pub(super) fn validate(
    info: &UefiPeInfo,
    image: &[u8],
    base: usize,
    blocks: &[RelocationBlock],
    mut page_attributes: impl FnMut(usize) -> Result<u64, EfiError>,
) -> Result<(), EfiError> {
    let size = info.size_of_image as usize;
    if size == 0
        || size != image.len()
        || !base.is_multiple_of(UEFI_PAGE_SIZE)
        || !size.is_multiple_of(UEFI_PAGE_SIZE)
        || info.section_alignment < UEFI_PAGE_SIZE as u32
        || !(info.section_alignment as usize).is_multiple_of(UEFI_PAGE_SIZE)
        || info.image_type != goblin::pe::subsystem::IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER
        || info.machine != crate::pecoff::IMAGE_MACHINE_TYPE_RISCV64
        || info.sections.is_empty()
    {
        return Err(EfiError::Unsupported);
    }
    base.checked_add(size).ok_or(EfiError::InvalidParameter)?;
    info.validate_sections().map_err(|_| EfiError::InvalidParameter)?;

    for offset in (0..size).step_by(UEFI_PAGE_SIZE) {
        let attributes = page_attributes(base + offset)?;
        if attributes & efi::MEMORY_RUNTIME == 0
            || attributes & efi::CACHE_ATTRIBUTE_MASK != efi::MEMORY_WB
            || attributes & efi::MEMORY_ACCESS_MASK & !(efi::MEMORY_RO | efi::MEMORY_XP) != 0
            || attributes & (efi::MEMORY_RO | efi::MEMORY_XP) == 0
        {
            return Err(EfiError::Unsupported);
        }
        let mut executable = false;
        let mut writable = false;
        for section in &info.sections {
            let start = section.virtual_address as usize;
            let end = start + section.virtual_size.max(section.size_of_raw_data) as usize;
            if start < offset + UEFI_PAGE_SIZE && offset < end {
                executable |= section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
                writable |= section.characteristics & IMAGE_SCN_MEM_WRITE != 0;
            }
        }
        if (executable && (writable || attributes & (efi::MEMORY_RO | efi::MEMORY_XP) != efi::MEMORY_RO))
            || (writable && attributes & (efi::MEMORY_RO | efi::MEMORY_XP) != efi::MEMORY_XP)
        {
            return Err(EfiError::Unsupported);
        }
    }

    let dir = info.reloc_dir.as_ref().filter(|dir| dir.size != 0).ok_or(EfiError::Unsupported)?;
    let start = dir.virtual_address as usize;
    let end = start.checked_add(dir.size as usize).ok_or(EfiError::InvalidParameter)?;
    let directory = image.get(start..end).ok_or(EfiError::InvalidParameter)?;
    if blocks.is_empty() {
        return Err(EfiError::Unsupported);
    }
    let mut cursor = 0usize;
    for block in blocks {
        let length = block.block_header.block_size as usize;
        let block_end = cursor.checked_add(length).ok_or(EfiError::InvalidParameter)?;
        let raw = directory.get(cursor..block_end).ok_or(EfiError::InvalidParameter)?;
        if !block.block_header.page_rva.is_multiple_of(UEFI_PAGE_SIZE as u32)
            || length < 8
            || !length.is_multiple_of(4)
            || block.relocations.len() != (length - 8) / 2
        {
            return Err(EfiError::InvalidParameter);
        }
        let read_u32 = |offset: usize| -> Result<u32, EfiError> {
            let bytes = raw.get(offset..offset + 4).ok_or(EfiError::InvalidParameter)?;
            Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| EfiError::InvalidParameter)?))
        };
        if read_u32(0)? != block.block_header.page_rva || read_u32(4)? != block.block_header.block_size {
            return Err(EfiError::InvalidParameter);
        }
        for (index, relocation) in block.relocations.iter().enumerate() {
            let offset = 8 + index * 2;
            let bytes = raw.get(offset..offset + 2).ok_or(EfiError::InvalidParameter)?;
            let encoded = u16::from_le_bytes(bytes.try_into().map_err(|_| EfiError::InvalidParameter)?);
            if encoded != relocation.type_and_offset {
                return Err(EfiError::InvalidParameter);
            }
            match encoded >> 12 {
                0 => continue,
                10 => {}
                _ => return Err(EfiError::Unsupported),
            }
            let target = (block.block_header.page_rva as usize)
                .checked_add((encoded & 0xfff) as usize)
                .ok_or(EfiError::InvalidParameter)?;
            let target_end = target.checked_add(size_of::<u64>()).ok_or(EfiError::InvalidParameter)?;
            if target_end > size || !target.is_multiple_of(size_of::<u64>()) {
                return Err(EfiError::InvalidParameter);
            }
            let mut sections = info.sections.iter().filter(|section| {
                let start = section.virtual_address as usize;
                let end = start + section.virtual_size.max(section.size_of_raw_data) as usize;
                start <= target && target_end <= end
            });
            let section = sections.next().ok_or(EfiError::Unsupported)?;
            if sections.next().is_some()
                || section.characteristics & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE) != IMAGE_SCN_MEM_WRITE
            {
                return Err(EfiError::Unsupported);
            }
            let attributes = page_attributes(base + (target & !(UEFI_PAGE_SIZE - 1)))?;
            if attributes & (efi::MEMORY_RO | efi::MEMORY_XP) != efi::MEMORY_XP {
                return Err(EfiError::Unsupported);
            }
        }
        cursor = block_end;
    }
    if cursor != directory.len() {
        return Err(EfiError::InvalidParameter);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
