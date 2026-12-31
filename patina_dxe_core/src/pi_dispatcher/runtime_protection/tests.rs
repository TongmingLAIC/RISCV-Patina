//! Runtime EXIT admission tests using the RV64 RO/XP permission interpretation.

use super::*;
use crate::pecoff::relocation::{BaseRelocationBlockHeader, Relocation};
use alloc::{vec, vec::Vec};
use goblin::pe::{data_directories::DataDirectory, section_table::SectionTable};

const BASE: usize = 0x8000_0000;
const RW_NX: u64 = efi::MEMORY_RUNTIME | efi::MEMORY_WB | efi::MEMORY_XP;
const RX: u64 = efi::MEMORY_RUNTIME | efi::MEMORY_WB | efi::MEMORY_RO;
const R_NX: u64 = RX | efi::MEMORY_XP;

fn fixture() -> (UefiPeInfo, Vec<u8>, Vec<RelocationBlock>) {
    let mut info = UefiPeInfo {
        size_of_image: 0x5000,
        section_alignment: 0x1000,
        image_type: goblin::pe::subsystem::IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER,
        machine: crate::pecoff::IMAGE_MACHINE_TYPE_RISCV64,
        reloc_dir: Some(DataDirectory { virtual_address: 0x4000, size: 12 }),
        ..Default::default()
    };
    for (rva, flags) in [(0x1000, IMAGE_SCN_MEM_EXECUTE), (0x2000, IMAGE_SCN_MEM_WRITE), (0x3000, 0), (0x4000, 0)] {
        info.sections.push(SectionTable {
            virtual_address: rva,
            virtual_size: 0x1000,
            size_of_raw_data: 0x1000,
            characteristics: flags,
            ..Default::default()
        });
    }
    let mut image = vec![0u8; 0x5000];
    image.get_mut(0x4000..0x4004).unwrap().copy_from_slice(&0x2000u32.to_le_bytes());
    image.get_mut(0x4004..0x4008).unwrap().copy_from_slice(&12u32.to_le_bytes());
    image.get_mut(0x4008..0x400a).unwrap().copy_from_slice(&0xa000u16.to_le_bytes());
    let blocks = vec![RelocationBlock {
        block_header: BaseRelocationBlockHeader { page_rva: 0x2000, block_size: 12 },
        relocations: vec![
            Relocation { type_and_offset: 0xa000, value: BASE as u64 },
            Relocation { type_and_offset: 0, value: 0 },
        ],
    }];
    (info, image, blocks)
}

fn attrs(page: usize) -> Result<u64, EfiError> {
    Ok(match page - BASE {
        0x1000 => RX,
        0x3000 | 0x4000 => R_NX,
        _ => RW_NX,
    })
}

#[test]
fn runtime_exit_retains_mixed_section_pages_and_cache_without_writes() {
    let (info, image, blocks) = fixture();
    let mut queried = Vec::new();
    assert_eq!(
        validate(&info, &image, BASE, &blocks, |page| {
            queried.push(page);
            attrs(page)
        }),
        Ok(())
    );
    assert_eq!(queried, vec![BASE, BASE + 0x1000, BASE + 0x2000, BASE + 0x3000, BASE + 0x4000, BASE + 0x2000]);
}

#[test]
fn runtime_exit_rejects_wb_only_on_original_rw_nx_page() {
    let (info, image, blocks) = fixture();
    assert_eq!(
        validate(&info, &image, BASE, &blocks, |p| if p == BASE + 0x2000 {
            Ok(efi::MEMORY_RUNTIME | efi::MEMORY_WB)
        } else {
            attrs(p)
        }),
        Err(EfiError::Unsupported)
    );
}

#[test]
fn runtime_exit_rejects_wb_only_on_original_rx_page() {
    let (info, image, blocks) = fixture();
    assert_eq!(
        validate(&info, &image, BASE, &blocks, |p| if p == BASE + 0x1000 {
            Ok(efi::MEMORY_RUNTIME | efi::MEMORY_WB)
        } else {
            attrs(p)
        }),
        Err(EfiError::Unsupported)
    );
}

#[test]
fn runtime_exit_rejects_non_wb_cache() {
    let (info, image, blocks) = fixture();
    assert_eq!(
        validate(&info, &image, BASE, &blocks, |p| Ok((attrs(p)? & !efi::MEMORY_WB) | efi::MEMORY_UC)),
        Err(EfiError::Unsupported)
    );
}

#[test]
fn runtime_exit_requires_runtime_residency_attribute() {
    let (info, image, blocks) = fixture();
    assert_eq!(
        validate(&info, &image, BASE, &blocks, |p| Ok(attrs(p)? & !efi::MEMORY_RUNTIME)),
        Err(EfiError::Unsupported)
    );
}

#[test]
fn runtime_exit_rejects_unaligned_or_overflowing_image() {
    let (info, image, blocks) = fixture();
    assert_eq!(validate(&info, &image, BASE + 1, &blocks, attrs), Err(EfiError::Unsupported));
    assert_eq!(validate(&info, &image, usize::MAX & !4095, &blocks, attrs), Err(EfiError::InvalidParameter));
}

#[test]
fn runtime_exit_rejects_relocation_into_rx_section() {
    let (info, mut image, mut blocks) = fixture();
    image.get_mut(0x4000..0x4004).unwrap().copy_from_slice(&0x1000u32.to_le_bytes());
    blocks.first_mut().unwrap().block_header.page_rva = 0x1000;
    assert_eq!(validate(&info, &image, BASE, &blocks, attrs), Err(EfiError::Unsupported));
}

#[test]
fn runtime_exit_rejects_write_protected_relocation_page() {
    let (info, image, blocks) = fixture();
    assert_eq!(
        validate(&info, &image, BASE, &blocks, |p| if p == BASE + 0x2000 { Ok(R_NX) } else { attrs(p) }),
        Err(EfiError::Unsupported)
    );
}

#[test]
fn runtime_exit_rejects_code_data_sharing_a_page() {
    let (mut info, image, blocks) = fixture();
    info.sections.get_mut(1).unwrap().virtual_address = 0x1800;
    assert_eq!(validate(&info, &image, BASE, &blocks, attrs), Err(EfiError::Unsupported));
}

#[test]
fn runtime_exit_rejects_unsupported_relocation_type() {
    let (info, mut image, mut blocks) = fixture();
    image.get_mut(0x4008..0x400a).unwrap().copy_from_slice(&0x3000u16.to_le_bytes());
    blocks.first_mut().unwrap().relocations.first_mut().unwrap().type_and_offset = 0x3000;
    assert_eq!(validate(&info, &image, BASE, &blocks, attrs), Err(EfiError::Unsupported));
}

#[test]
fn runtime_exit_rejects_missing_or_mismatched_metadata() {
    let (mut info, image, blocks) = fixture();
    assert_eq!(validate(&info, &image, BASE, &[], attrs), Err(EfiError::Unsupported));
    info.reloc_dir = None;
    assert_eq!(validate(&info, &image, BASE, &blocks, attrs), Err(EfiError::Unsupported));
}

#[test]
fn runtime_exit_checks_live_directory_against_retained_fixups() {
    let (info, mut image, blocks) = fixture();
    *image.get_mut(0x4008).unwrap() = 8;
    assert_eq!(validate(&info, &image, BASE, &blocks, attrs), Err(EfiError::InvalidParameter));
}

#[test]
fn runtime_exit_propagates_page_query_failure() {
    let (info, image, blocks) = fixture();
    assert_eq!(validate(&info, &image, BASE, &blocks, |_| Err(EfiError::NoMapping)), Err(EfiError::NoMapping));
}

#[test]
fn runtime_exit_rejects_truncated_or_out_of_bounds_directory() {
    let (mut info, image, blocks) = fixture();
    info.reloc_dir.as_mut().unwrap().virtual_address = 0x4ffc;
    assert_eq!(validate(&info, &image, BASE, &blocks, attrs), Err(EfiError::InvalidParameter));
}

#[test]
fn runtime_exit_rejects_out_of_bounds_relocation_target() {
    let (info, mut image, mut blocks) = fixture();
    image.get_mut(0x4000..0x4004).unwrap().copy_from_slice(&0x5000u32.to_le_bytes());
    blocks.first_mut().unwrap().block_header.page_rva = 0x5000;
    assert_eq!(validate(&info, &image, BASE, &blocks, attrs), Err(EfiError::InvalidParameter));
}

#[test]
fn runtime_exit_rejects_unaligned_relocation_target() {
    let (info, mut image, mut blocks) = fixture();
    image.get_mut(0x4008..0x400a).unwrap().copy_from_slice(&0xa001u16.to_le_bytes());
    blocks.first_mut().unwrap().relocations.first_mut().unwrap().type_and_offset = 0xa001;
    assert_eq!(validate(&info, &image, BASE, &blocks, attrs), Err(EfiError::InvalidParameter));
}
