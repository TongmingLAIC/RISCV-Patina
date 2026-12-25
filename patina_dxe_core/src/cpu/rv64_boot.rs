//! RISC-V Boot Protocol: publish the retained platform's authentic boot hart.
//!
//! ABI reference: UefiCpuPkg/Include/Protocol/RiscVBootProtocol.h in the pinned EDK II tree.
//! This is a Boot Services protocol, not a Runtime or multi-hart capability.
//! SPDX-License-Identifier: Apache-2.0

use core::ptr;
use patina::{BinaryGuid, error::EfiError, standard::efi};

const PROTOCOL_GUID: BinaryGuid = BinaryGuid::from_string("ccd15fec-6f73-4eec-8395-3e69e4b940bf");
const REVISION: u64 = 0x0001_0000;

#[repr(C)]
struct BootProtocol {
    revision: u64,
    get_boot_hart_id: unsafe extern "efiapi" fn(*mut BootProtocol, *mut usize) -> efi::Status,
}

static PROTOCOL: BootProtocol = BootProtocol { revision: REVISION, get_boot_hart_id };

/// The caller provides writable UINTN storage whenever `output` is non-null.
unsafe fn get_with(
    this: *mut BootProtocol,
    output: *mut usize,
    resolve: impl FnOnce() -> Result<usize, EfiError>,
) -> efi::Status {
    if !ptr::eq(this.cast_const(), ptr::from_ref(&PROTOCOL)) || output.is_null() {
        return efi::Status::INVALID_PARAMETER;
    }
    match resolve() {
        Ok(hart) => {
            // SAFETY: The EFI caller supplies writable UINTN storage. Do not assume alignment.
            unsafe { output.write_unaligned(hart) };
            efi::Status::SUCCESS
        }
        Err(error) => error.into(),
    }
}

unsafe extern "efiapi" fn get_boot_hart_id(this: *mut BootProtocol, output: *mut usize) -> efi::Status {
    // Host tests exercise exactly the pointer/output path without inventing a native provider.
    #[cfg(not(all(target_arch = "riscv64", target_os = "uefi")))]
    let resolve = || Err(EfiError::Unsupported);
    #[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
    let resolve = patina_internal_cpu::interrupts::rv64_platform::boot_hart_id;
    // SAFETY: This EFI callback inherits the caller's writable output storage contract.
    unsafe { get_with(this, output, resolve) }
}

#[cfg(all(target_arch = "riscv64", target_os = "uefi"))]
pub(crate) fn initialize() -> Result<(), EfiError> {
    // Fail closed before publication if the trusted owner/CSR/hart validation is unavailable.
    patina_internal_cpu::interrupts::rv64_platform::boot_hart_id()?;
    crate::protocols::core_install_protocol_interface(
        None,
        PROTOCOL_GUID.into_inner(),
        ptr::from_ref(&PROTOCOL).cast_mut().cast::<core::ffi::c_void>(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn this() -> *mut BootProtocol {
        ptr::from_ref(&PROTOCOL).cast_mut()
    }

    #[test]
    fn edk_abi() {
        assert_eq!(REVISION, 0x10000);
        assert_eq!(PROTOCOL.revision, REVISION);
        assert_eq!(core::mem::offset_of!(BootProtocol, revision), 0);
        assert_eq!(core::mem::offset_of!(BootProtocol, get_boot_hart_id), 8);
        assert_eq!(core::mem::size_of::<BootProtocol>(), 8 + core::mem::size_of::<usize>());
        // The GUID is encoded in EFI's mixed-endian representation, not a string at runtime.
        let guid = PROTOCOL_GUID.into_inner();
        // SAFETY: EFI GUID is a fully initialized 16-byte C value.
        let bytes = unsafe { core::slice::from_raw_parts(ptr::from_ref(&guid).cast::<u8>(), 16) };
        assert_eq!(
            bytes,
            &[0xec, 0x5f, 0xd1, 0xcc, 0x73, 0x6f, 0xec, 0x4e, 0x83, 0x95, 0x3e, 0x69, 0xe4, 0xb9, 0x40, 0xbf]
        );
    }

    #[test]
    fn copies_actual_hart_including_nonzero() {
        for hart in [0, 7, usize::MAX] {
            let mut output = 123;
            // SAFETY: Valid protocol identity and local writable UINTN.
            assert_eq!(unsafe { get_with(this(), &raw mut output, || Ok(hart)) }, efi::Status::SUCCESS);
            assert_eq!(output, hart);
        }
    }

    #[test]
    fn rejects_bad_identity_or_null_output_before_resolving() {
        let mut output = 123;
        let mut other = BootProtocol { revision: REVISION, get_boot_hart_id };
        for invalid in [ptr::null_mut(), &raw mut other] {
            // SAFETY: Invalid identity is compared, never dereferenced; output is writable.
            let status = unsafe { get_with(invalid, &raw mut output, || panic!("resolver called")) };
            assert_eq!(status, efi::Status::INVALID_PARAMETER);
            assert_eq!(output, 123);
        }
        // SAFETY: Null output is rejected before any access or resolver call.
        let status = unsafe { get_with(this(), ptr::null_mut(), || panic!("resolver called")) };
        assert_eq!(status, efi::Status::INVALID_PARAMETER);
    }

    #[test]
    fn owner_error_preserves_output() {
        for error in [EfiError::NotReady, EfiError::Unsupported, EfiError::AccessDenied] {
            let mut output = 123;
            // SAFETY: Valid protocol identity and local writable UINTN.
            assert_eq!(unsafe { get_with(this(), &raw mut output, || Err(error)) }, efi::Status::from(error));
            assert_eq!(output, 123);
        }
    }

    #[test]
    fn supports_unaligned_output() {
        let mut bytes = [0u8; 2 * core::mem::size_of::<usize>()];
        let output = bytes.as_mut_ptr().wrapping_add(1).cast::<usize>();
        // SAFETY: The buffer contains enough writable bytes even at this offset.
        assert_eq!(unsafe { get_with(this(), output, || Ok(17)) }, efi::Status::SUCCESS);
        // SAFETY: Same initialized, possibly unaligned buffer.
        assert_eq!(unsafe { output.read_unaligned() }, 17);
    }
}
