//! Shared image admission, entry, and relocation tests.
//!
//! ## License
//!
//! Copyright (c) Microsoft Corporation.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
use super::*;
use alloc::vec;
use goblin::pe::section_table::{IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE};

fn test_info(machine: u16) -> UefiPeInfo {
    UefiPeInfo {
        machine,
        image_type: 11,
        size_of_image: 0x2000,
        section_alignment: 0x1000,
        entry_point_offset: 0x1000,
        sections: vec![goblin::pe::section_table::SectionTable {
            virtual_address: 0x1000,
            virtual_size: 0x100,
            size_of_raw_data: 0x80,
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE,
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn admission_is_machine_specific_for_all_supported_architectures() {
    assert_eq!(IMAGE_MACHINE_TYPE_RISCV64, 0x5064);
    let machines = [IMAGE_MACHINE_TYPE_RISCV64, IMAGE_MACHINE_TYPE_X64, IMAGE_MACHINE_TYPE_AARCH64];
    for expected in machines {
        for actual in machines.into_iter().chain([0xFFFF]) {
            let info = test_info(actual);
            assert_eq!(info.validate_for_machine(expected).is_ok(), expected == actual);
        }
    }
    let mut info = test_info(IMAGE_MACHINE_TYPE_RISCV64);
    for subsystem in [10, 11, 12] {
        info.image_type = subsystem;
        info.validate_for_machine(IMAGE_MACHINE_TYPE_RISCV64).unwrap();
    }
    info.image_type = 3;
    assert!(matches!(
        info.validate_for_machine(IMAGE_MACHINE_TYPE_RISCV64),
        Err(error::Error::UnsupportedSubsystem(3))
    ));
}

#[test]
fn entry_requires_file_backed_code_alignment_and_checked_address() {
    let mut info = test_info(IMAGE_MACHINE_TYPE_RISCV64);
    assert_eq!(info.entry_point_address(0x8022_0000).unwrap(), 0x8022_1000);
    for entry in [0, 0x1001, 0x1080, 0x2000, usize::MAX] {
        info.entry_point_offset = entry;
        assert!(info.entry_point_address(0).is_err());
    }
    info.entry_point_offset = 0x1000;
    assert!(matches!(info.entry_point_address(usize::MAX - 0x1000), Err(error::Error::AddressOverflow)));
    assert!(info.entry_point_address(1).is_err());
    info.sections[0].characteristics = IMAGE_SCN_CNT_CODE;
    assert!(matches!(info.entry_point_address(0), Err(error::Error::InvalidEntryPoint)));
    info.sections[0].characteristics = IMAGE_SCN_MEM_EXECUTE;
    assert!(info.entry_point_address(0).is_err());
    info = test_info(IMAGE_MACHINE_TYPE_AARCH64);
    info.entry_point_offset += 2;
    assert!(info.entry_point_address(0).is_err());
    info.machine = IMAGE_MACHINE_TYPE_X64;
    assert!(info.entry_point_address(0).is_ok());
}

fn relocation_fixture() -> (UefiPeInfo, Vec<u8>) {
    let mut info = test_info(IMAGE_MACHINE_TYPE_RISCV64);
    info.image_base_header_field_offset = 0x20;
    info.reloc_dir = Some(goblin::pe::data_directories::DataDirectory { virtual_address: 0x100, size: 12 });
    let mut image = vec![0; info.size_of_image as usize];
    image.pwrite_with(0x1000u32, 0x100, LE).unwrap();
    image.pwrite_with(12u32, 0x104, LE).unwrap();
    image.pwrite_with(0xA000u16, 0x108, LE).unwrap();
    image.pwrite_with(0x1234u64, 0x1000, LE).unwrap();
    (info, image)
}

#[test]
fn relocation_checks_blocks_types_bounds_and_missing_directory_before_writes() {
    let (info, image) = relocation_fixture();
    for size in [0u32, 6, 8, 10, 13, 16, u32::MAX] {
        let mut bad = image.clone();
        bad.pwrite_with(size, 0x104, LE).unwrap();
        let before = bad.clone();
        assert!(relocate_image(&info, 0x8000, &mut bad, &[]).is_err(), "block size {size}");
        assert_eq!(bad, before);
    }
    for kind in [1u16, 3, 5, 7, 8, 15] {
        let mut bad = image.clone();
        bad.pwrite_with(kind << 12, 0x108, LE).unwrap();
        let before = bad.clone();
        assert!(
            matches!(relocate_image(&info, 0x8000, &mut bad, &[]), Err(error::Error::UnsupportedRelocation(k)) if k == kind)
        );
        assert_eq!(bad, before);
    }
    let mut bad = image.clone();
    bad.pwrite_with(0xAFFCu16, 0x108, LE).unwrap();
    let before = bad.clone();
    // The eight-byte fixup straddles SizeOfImage even with extra allocation space.
    bad.extend_from_slice(&[0; 16]);
    assert!(relocate_image(&info, 0x8000, &mut bad, &[]).is_err());
    assert_eq!(&bad[..before.len()], before);
    let mut missing = info.clone();
    missing.reloc_dir = None;
    missing.relocations_stripped = true;
    let mut bad = image.clone();
    assert!(matches!(relocate_image(&missing, 0x8000, &mut bad, &[]), Err(error::Error::MissingRelocations)));
    assert_eq!(bad, image);
    assert!(relocate_image(&missing, 0, &mut bad, &[]).is_ok());
    assert!(matches!(relocate_image(&info, usize::MAX - 0x1000, &mut bad, &[]), Err(error::Error::AddressOverflow)));
}

#[test]
fn dir64_supports_signed_delta_absolute_padding_and_existing_highlow() {
    let (info, mut image) = relocation_fixture();
    let records = relocate_image(&info, 0x8000, &mut image, &[]).unwrap();
    assert_eq!(image.pread_with::<u64>(0x1000, LE).unwrap(), 0x9234);
    assert_eq!(image.pread_with::<u16>(0x10A, LE).unwrap(), 0); // ABSOLUTE padding
    let mut reverse = image.clone();
    relocate_image(&info, 0, &mut reverse, &records).unwrap();
    assert_eq!(reverse.pread_with::<u64>(0x1000, LE).unwrap(), 0x1234);
    for machine in [IMAGE_MACHINE_TYPE_X64, IMAGE_MACHINE_TYPE_AARCH64] {
        let (mut info, mut image) = relocation_fixture();
        info.machine = machine;
        image.pwrite_with(0x3000u16, 0x108, LE).unwrap();
        relocate_image(&info, 0x8000, &mut image, &[]).unwrap();
        assert_eq!(image.pread_with::<u32>(0x1000, LE).unwrap(), 0x9234);
    }
}

/// Requires an externally archived, real RV64 PE and a writable evidence directory.
/// No guest code or function pointer is executed by this host test.
#[test]
#[ignore = "Set PATINA_RV64_PE_FIXTURE and PATINA_RV64_PE_OUTPUT to archived experiment paths"]
fn real_rv64_pe_loader_matrix() {
    use std::{env, fs};
    let bytes = fs::read(env::var("PATINA_RV64_PE_FIXTURE").unwrap()).unwrap();
    let info = UefiPeInfo::parse(&bytes).unwrap();
    info.validate_for_machine(IMAGE_MACHINE_TYPE_RISCV64).unwrap();
    info.validate_sections().unwrap();
    let destination = 0x8022_0000;
    assert_eq!(info.entry_point_address(destination).unwrap(), destination + info.entry_point_offset);
    let mut loaded = vec![0; info.size_of_image as usize];
    load_image(&info, &bytes, &mut loaded).unwrap();
    let before = loaded.clone();
    let records = relocate_image(&info, destination, &mut loaded, &[]).unwrap();
    let fixups = records.iter().flat_map(|b| &b.relocations).filter(|r| r.type_and_offset >> 12 == 10).count();
    assert_eq!(fixups, 40);
    fs::write(env::var("PATINA_RV64_PE_OUTPUT").unwrap(), &loaded).unwrap();
    std::println!(
        "MATRIX real-rv64-pe PASS machine={:#x} subsystem={} size={} entry={:#x} dir64={fixups}",
        info.machine,
        info.image_type,
        info.size_of_image,
        info.entry_point_offset
    );

    // Each mutation goes through the same parser and admission checks used by core_load_pe_image.
    let pe = bytes.pread_with::<u32>(0x3C, LE).unwrap() as usize;
    let optional = pe + 24;
    for (name, offset, value) in [
        ("x64-machine", pe + 4, IMAGE_MACHINE_TYPE_X64),
        ("aarch64-machine", pe + 4, IMAGE_MACHINE_TYPE_AARCH64),
        ("unknown-machine", pe + 4, 0xFFFF),
        ("bad-pe-signature", pe, 0xDEAD),
        ("pe32-not-pe32plus", optional, 0x10B),
        ("unsupported-subsystem", optional + 68, 3),
    ] {
        let mut bad = bytes.clone();
        bad.pwrite_with(value, offset, LE).unwrap();
        let result = UefiPeInfo::parse(&bad).and_then(|i| i.validate_for_machine(IMAGE_MACHINE_TYPE_RISCV64));
        assert!(result.is_err(), "{name}");
        std::println!("MATRIX {name} PASS rejected={:?}", result.unwrap_err());
    }
    for entry in [info.size_of_image, 1] {
        let mut bad = bytes.clone();
        bad.pwrite_with(entry, optional + 16, LE).unwrap();
        let result = UefiPeInfo::parse(&bad).and_then(|i| i.entry_point_address(destination));
        assert!(result.is_err());
        std::println!("MATRIX invalid-entry-{entry:#x} PASS rejected={:?}", result.unwrap_err());
    }
    let mut bad = bytes.clone();
    let sections = optional + bytes.pread_with::<u16>(pe + 20, LE).unwrap() as usize;
    bad.pwrite_with(info.size_of_image, sections + 12, LE).unwrap();
    let result = UefiPeInfo::parse(&bad).and_then(|i| i.validate_sections());
    assert!(result.is_err());
    std::println!("MATRIX section-outside-image PASS rejected={:?}", result.unwrap_err());

    let dir = info.reloc_dir.unwrap().virtual_address as usize;
    // The first real block contains only ABSOLUTE entries. Find an actual DIR64 fixup block.
    let mut fixup_block = dir;
    loop {
        let size = before.pread_with::<u32>(fixup_block + 4, LE).unwrap() as usize;
        if (fixup_block + 8..fixup_block + size)
            .step_by(2)
            .any(|offset| before.pread_with::<u16>(offset, LE).unwrap() >> 12 == IMAGE_REL_BASED_DIR64)
        {
            break;
        }
        fixup_block += size;
        assert!(fixup_block < dir + info.reloc_dir.unwrap().size as usize);
    }
    for (name, offset, value) in
        [("malformed-block", dir + 4, 6u32), ("fixup-outside-image", fixup_block, info.size_of_image)]
    {
        let mut bad = before.clone();
        bad.pwrite_with(value, offset, LE).unwrap();
        let snapshot = bad.clone();
        let result = relocate_image(&info, destination, &mut bad, &[]);
        assert!(result.is_err(), "{name}");
        assert_eq!(bad, snapshot);
        std::println!("MATRIX {name} PASS rejected={:?}", result.unwrap_err());
    }
    let mut bad = before.clone();
    bad.pwrite_with(0xF000u16, dir + 8, LE).unwrap();
    let snapshot = bad.clone();
    let result = relocate_image(&info, destination, &mut bad, &[]);
    assert!(matches!(result, Err(error::Error::UnsupportedRelocation(15))));
    assert_eq!(bad, snapshot);
    std::println!("MATRIX unknown-relocation PASS");
    let mut missing = info.clone();
    missing.reloc_dir = None;
    missing.relocations_stripped = true;
    let mut bad = before.clone();
    assert!(matches!(relocate_image(&missing, destination, &mut bad, &[]), Err(error::Error::MissingRelocations)));
    assert_eq!(bad, before);
    std::println!("MATRIX missing-relocations PASS");
    assert!(matches!(
        info.entry_point_address(usize::MAX - info.entry_point_offset),
        Err(error::Error::AddressOverflow)
    ));
    std::println!("MATRIX address-overflow PASS");
}

#[test]
fn pic_without_fixups_relocates_but_stripped_or_malformed_images_reject() {
    let (mut info, image) = relocation_fixture();
    info.reloc_dir = None;
    let mut relocated = image.clone();
    assert!(relocate_image(&info, 0x8000, &mut relocated, &[]).unwrap().is_empty());
    assert_eq!(relocated.pread_with::<u64>(info.image_base_header_field_offset, LE).unwrap(), 0x8000);
    // Only the ImageBase metadata changes; there are no relocation targets to modify.
    relocated.pwrite_with(0u64, info.image_base_header_field_offset, LE).unwrap();
    assert_eq!(relocated, image);
    info.relocations_stripped = true;
    assert!(matches!(relocate_image(&info, 0x8000, &mut relocated, &[]), Err(error::Error::MissingRelocations)));
    assert_eq!(relocated, image);
    info.relocations_stripped = false;
    info.reloc_dir = Some(goblin::pe::data_directories::DataDirectory { virtual_address: 0x100, size: 0 });
    assert!(matches!(relocate_image(&info, 0x8000, &mut relocated, &[]), Err(error::Error::MissingRelocations)));
    assert_eq!(relocated, image);
    info.reloc_dir = None;
    info.image_type = goblin::pe::subsystem::IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER;
    assert!(matches!(relocate_image(&info, 0x8000, &mut relocated, &[]), Err(error::Error::MissingRelocations)));
}

/// Tests an immutable externally archived PIC EFI application through the production loader.
#[test]
#[ignore = "Set PATINA_PIC_PE_FIXTURE to the authenticated Linux EFI image"]
fn real_pic_efi_image_loads_without_fixups() {
    let image = std::fs::read(std::env::var("PATINA_PIC_PE_FIXTURE").unwrap()).unwrap();
    let info = UefiPeInfo::parse(&image).unwrap();
    assert_eq!(info.machine, IMAGE_MACHINE_TYPE_RISCV64);
    assert_eq!(info.image_type, goblin::pe::subsystem::IMAGE_SUBSYSTEM_EFI_APPLICATION);
    assert!(!info.relocations_stripped);
    assert!(info.reloc_dir.is_none());
    info.validate_sections().unwrap();
    info.validate_for_machine(IMAGE_MACHINE_TYPE_RISCV64).unwrap();
    let destination = 0x8400_0000;
    assert!(info.entry_point_address(destination).is_ok());
    let mut loaded = vec![0; info.size_of_image as usize];
    load_image(&info, &image, &mut loaded).unwrap();
    assert!(relocate_image(&info, destination, &mut loaded, &[]).unwrap().is_empty());
    assert_eq!(loaded.pread_with::<u64>(info.image_base_header_field_offset, LE).unwrap(), destination as u64);
    let mut stripped = info.clone();
    stripped.relocations_stripped = true;
    assert!(matches!(
        relocate_image(&stripped, destination + 0x200_000, &mut loaded, &[]),
        Err(error::Error::MissingRelocations)
    ));
}
