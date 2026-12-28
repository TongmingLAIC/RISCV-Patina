//! Explicit lifecycle for the restricted synchronous entry, not a hardware-manager initializer.
//!
//! Platform attestation is unsafe: range checks and Bare addressing do not prove PMA/PMP permissions, CSR access,
//! privilege, hart identity or code validity. There is no safe conversion from a DTB into this authority.
//! All code, stacks, data and the old vector's matching scratch protocol must remain valid until uninstall.
//! The one static trap stack is claimed globally, even though only one participating hart is supported.
//!
//! Transitions first install a stackless terminal vector, then update FLEN and scratch, then the destination
//! vector. SIE=0 does not suppress synchronous faults: those delivered during the guarded interval terminate.
//! Before/after that interval, the old/new vector and scratch are paired. All instruction fetches and memory/CSR
//! accesses must already be permitted. Readback failures terminate, rather than return a partially rolled-back
//! installation. M-mode-intercepted faults/NMIs remain the platform's responsibility.
//!
//! ## License
//!
//! SPDX-License-Identifier: Apache-2.0

#[allow(dead_code, reason = "Private platform ownership candidate; not a complete SDK backend.")]
pub(crate) mod runtime;

mod address_space;
pub(crate) mod image_stack;
mod timer;

#[cfg(target_arch = "riscv64")]
pub use image_stack::ImageStackLease;

use super::{FORBIDDEN_STATUS, FS_DIRTY, FS_MASK, INTEGER_CODEGEN, STACK_SIZE};
use core::sync::atomic::AtomicBool;
use core::{marker::PhantomData, ops::Range};
use patina::error::EfiError;

#[cfg(target_arch = "riscv64")]
static CLAIMED: AtomicBool = AtomicBool::new(false);

/// Evidence for the optional, specifically FLEN=64 save profile; not runtime detection.
pub(crate) struct FloatingPoint {
    pub(crate) f: bool,
    pub(crate) d: bool,
    pub(crate) q: bool,
    pub(crate) flen: usize,
    pub(crate) isa_source: &'static str,
    pub(crate) access_source: Option<&'static str>,
}

/// Resident old-handler code and data; optionally also the legacy identity provider.
/// These are coverage bounds, not permission detection. They may overlap `image` for a single-image platform.
pub(crate) struct ResidentResources {
    pub(crate) code: Range<usize>,
    pub(crate) data: Range<usize>,
}

/// Ownership bounds for the identity provider, not an assertion of platform trust or permissions.
pub(crate) enum IdentityLocation {
    Resident,
    CpuImage,
}

/// Inputs to an explicit trusted-platform attestation. `None` only admits the FS=Off integer path.
pub(crate) struct PlatformDetails {
    pub(crate) hart_id: usize,
    pub(crate) current_hart: fn() -> usize,
    pub(crate) current_hart_location: IdentityLocation,
    /// Persistent provider read set in the selected ownership domain; `None` means stateless.
    /// Ordinary call-frame accesses use `stack`, not this range.
    pub(crate) current_hart_state: Option<Range<usize>>,
    /// Unsafe platform attestation of fixed QEMU RAM default-PMA/WB, not a cache capability.
    pub(crate) default_pma_wb: bool,
    pub(crate) ram: Range<usize>,
    pub(crate) resident: ResidentResources,
    /// The current CPU image, including its complete initialization code, static data and trap stack.
    pub(crate) image: Range<usize>,
    pub(crate) stack: Range<usize>,
    pub(crate) platform_source: &'static str,
    pub(crate) memory_source: &'static str,
    pub(crate) identity_source: &'static str,
    pub(crate) floating_point: Option<FloatingPoint>,
}

pub(crate) struct TrustedPlatform(PlatformDetails);

/// Actual addresses supplied by the hardware adapter; shared with policy tests without privileged operations.
struct CpuResources {
    entry: usize,
    code: [usize; 5],
    claim: usize,
    flen: usize,
    stack: Range<usize>,
}

/// Normal validation and non-attesting installation preflight use the same ownership policy.
pub(crate) fn validate_identity_provider(p: &PlatformDetails) -> Result<(), EfiError> {
    let (code, data) = match p.current_hart_location {
        IdentityLocation::Resident => (&p.resident.code, &p.resident.data),
        IdentityLocation::CpuImage => (&p.image, &p.image),
    };
    if p.current_hart as *const () as usize & 1 != 0 {
        return Err(EfiError::InvalidParameter);
    }
    if !contains(code, p.current_hart as *const () as usize, 2) {
        return Err(EfiError::NoMapping);
    }
    if let Some(state) = &p.current_hart_state {
        let size = state.end.checked_sub(state.start).filter(|size| *size != 0);
        if !size.is_some_and(|size| contains(data, state.start, size)) {
            return Err(EfiError::NoMapping);
        }
    }
    Ok(())
}

fn contains(range: &Range<usize>, start: usize, size: usize) -> bool {
    range.start < range.end && start >= range.start && start.checked_add(size).is_some_and(|end| end <= range.end)
}

impl TrustedPlatform {
    /// Records authority supplied by a reviewed platform initializer, not by unchecked external inputs.
    ///
    /// # Safety
    ///
    /// The sources must describe actual, stable proof: S-mode V=0, A/Zicsr, writable Direct stvec/sscratch, SRET
    /// permission, no CFI/double-trap features, and authentic resident `current_hart` without side effects.
    /// RAM must be permanent normal, S-mode-accessible memory with valid PMA/PMP permissions. The entire linked
    /// CPU initialization/callback code and static data reside in `image`; all normal stack use stays in `stack`.
    /// Old-handler code/dependencies reside in `resident.code` and its data in `resident.data`. Provider code
    /// and data reside in the selected Resident or CpuImage bounds; all transitive dependencies must be covered.
    /// The complete persistent identity-provider read set is `current_hart_state`,
    /// or the provider is stateless; its ordinary call frames use `stack`. No check can discover a function's
    /// transitive dependencies or authenticate its result.
    /// Source-string storage must actually remain resident in `resident.data` or `image`; a Rust static lifetime
    /// does not establish cross-image ownership. Ranges do not implicitly include gaps between images.
    /// The old Direct vector must be a valid handler (a fail-stop handler is sufficient), with its matching scratch
    /// protocol. All accesses/fetches must remain valid, including outside the guarded transition interval.
    /// For floating-point support, the evidence must establish F/D, no Q, FLEN=64 and actual S-mode access;
    /// neither FS=Dirty nor the DTB alone establishes that access. No ordinary S-mode `misa` read is performed here.
    /// These guarantees, valid mappings/permissions, trusted M-mode preservation and exclusive ownership without
    /// concurrent CSR/configuration changes must hold until explicit uninstall, even if the token is lost.
    /// A permanently published owner cannot uninstall; only its private, resource-proved, one-shot Sv39
    /// transaction may replace Bare addressing. This attestation alone is not authority to perform that switch
    /// or to infer a cache policy. Preparation preserves Bare admission; switching rejects ordinary services.
    /// After uninstall restores the old vector, the platform must still retain its code and matching data until
    /// that protocol is explicitly replaced. Installation success alone never permits reclaiming old resources.
    pub(crate) unsafe fn attest(details: PlatformDetails) -> Result<Self, EfiError> {
        let platform = Self(details);
        platform.validate_details()?;
        Ok(platform)
    }

    fn validate_details(&self) -> Result<(), EfiError> {
        let p = &self.0;
        for range in [&p.image, &p.resident.code, &p.resident.data, &p.stack] {
            let Some(size) = range.end.checked_sub(range.start).filter(|size| *size != 0) else {
                return Err(EfiError::InvalidParameter);
            };
            if !contains(&p.ram, range.start, size) {
                return Err(EfiError::InvalidParameter);
            }
        }
        if p.resident.code.start & 1 != 0
            || p.resident.code.end & 1 != 0
            || p.current_hart as *const () as usize & 1 != 0
            || p.stack.start & 15 != 0
            || p.stack.end & 15 != 0
            || [p.platform_source, p.memory_source, p.identity_source].iter().any(|source| source.is_empty())
        {
            return Err(EfiError::InvalidParameter);
        }
        validate_identity_provider(p)?;
        if let Some(fp) = &p.floating_point {
            if !fp.f || !fp.d || fp.q || fp.flen != 64 || fp.access_source.is_none() {
                return Err(EfiError::Unsupported);
            }
            if fp.isa_source.is_empty() || fp.access_source.is_some_and(str::is_empty) {
                return Err(EfiError::InvalidParameter);
            }
        }
        Ok(())
    }

    fn flen(&self) -> usize {
        if self.0.floating_point.is_some() { 64 } else { 0 }
    }

    fn validate_state(&self, state: Snapshot) -> Result<(), EfiError> {
        // SPIE/SPP here describe normal code's previous trap, not its current privilege. Trap hardware sets them.
        if state.satp != 0 {
            return Err(EfiError::Unsupported);
        }
        self.validate_execution(state)
    }

    fn validate_execution(&self, state: Snapshot) -> Result<(), EfiError> {
        if !INTEGER_CODEGEN || state.sie != 0 || state.status & FORBIDDEN_STATUS != 0 {
            return Err(EfiError::Unsupported);
        }
        match state.status & FS_MASK {
            0 => Ok(()),
            FS_DIRTY if self.flen() == 64 => Ok(()),
            _ => Err(EfiError::Unsupported),
        }
    }

    fn validate_resources(&self, state: Snapshot, cpu: &CpuResources) -> Result<(), EfiError> {
        let p = &self.0;
        if cpu.stack.end.checked_sub(cpu.stack.start) != Some(STACK_SIZE)
            || cpu.stack.start & 15 != 0
            || cpu.stack.end & 15 != 0
            || !contains(&p.image, cpu.stack.start, STACK_SIZE)
            || !contains(&p.stack, state.sp, 16)
            || p.stack.start < cpu.stack.end && cpu.stack.start < p.stack.end
            || state.vector & 3 != 0
            || state.vector == cpu.entry
            || cpu.entry & 3 != 0
        {
            return Err(EfiError::InvalidParameter);
        }
        if !contains(&p.resident.code, state.vector, 4) || !contains(&p.image, cpu.entry, 4) {
            return Err(EfiError::NoMapping);
        }
        for address in cpu.code {
            if address & 1 != 0 {
                return Err(EfiError::InvalidParameter);
            }
            if !contains(&p.image, address, 2) {
                return Err(EfiError::NoMapping);
            }
        }
        for (address, size, alignment) in [
            (cpu.claim, size_of::<AtomicBool>(), core::mem::align_of::<AtomicBool>()),
            (cpu.flen, size_of::<usize>(), core::mem::align_of::<usize>()),
        ] {
            if address % alignment != 0 {
                return Err(EfiError::InvalidParameter);
            }
            if !contains(&p.image, address, size) {
                return Err(EfiError::NoMapping);
            }
        }
        let fp_sources =
            p.floating_point.as_ref().map_or(["", ""], |fp| [fp.isa_source, fp.access_source.unwrap_or("")]);
        for source in [p.platform_source, p.memory_source, p.identity_source].into_iter().chain(fp_sources) {
            if !source.is_empty()
                && !contains(&p.resident.data, source.as_ptr() as usize, source.len())
                && !contains(&p.image, source.as_ptr() as usize, source.len())
            {
                return Err(EfiError::NoMapping);
            }
        }
        Ok(())
    }
}

/// Read-only lifetime bounds. These confer no permission to install an address space.
#[cfg(target_arch = "riscv64")]
pub(crate) struct PagingResources {
    pub(crate) ram: Range<u64>,
    pub(crate) image: Range<u64>,
    pub(crate) resident_code: Range<u64>,
    pub(crate) resident_data: Range<u64>,
    pub(crate) stack: Range<u64>,
    pub(crate) trap_stack: Range<u64>,
    pub(crate) code: [u64; 4],
}

#[derive(Clone, Copy)]
struct Snapshot {
    vector: usize,
    scratch: usize,
    flen: usize,
    status: u64,
    sie: u64,
    satp: u64,
    sp: usize,
}

/// No implicit uninstall: losing this token leaves CSRs and the global claim in place, never frees the stack.
#[must_use]
pub(crate) struct Installation {
    platform: TrustedPlatform,
    previous: Snapshot,
    active: bool,
    address_space: address_space::AddressSpace,
    stacks: image_stack::StackSet,
    timer: timer::Timer,
    // The owning hart must retain the token. It is neither Clone nor Send/Sync.
    _hart: PhantomData<*mut ()>,
}

impl Installation {
    // Shared with host policy tests. Only the hardware adapter can attest the live CSR snapshot.
    fn validate_service_state(&self, state: Snapshot) -> Result<(), EfiError> {
        self.address_space.validate(state.satp)?;
        self.platform.validate_execution(state)
    }
}

#[cfg(target_arch = "riscv64")]
mod hardware {
    use super::{CLAIMED, CpuResources, EfiError, Installation, Snapshot, TrustedPlatform, contains};
    use core::{arch::asm, marker::PhantomData, ptr, sync::atomic::Ordering};

    unsafe extern "C" {
        fn patina_riscv64_sync_trap_entry();
        fn patina_riscv64_trap_transition(vector: usize, scratch: usize, flen: usize);
        fn patina_riscv64_trap_transition_stop() -> !;
        static patina_riscv64_trap_stack_start: u8;
        static patina_riscv64_trap_stack_end: u8;
        static mut patina_riscv64_trap_flen: usize;
    }

    pub(super) fn top() -> usize {
        ptr::addr_of!(patina_riscv64_trap_stack_end) as usize
    }

    #[target_feature(enable = "zicsr")]
    pub(super) unsafe fn snapshot() -> Snapshot {
        let (vector, scratch, status, sie, satp, sp);
        // SAFETY: TrustedPlatform's caller guarantees S-mode CSR access and resident runtime state.
        unsafe {
            asm!("csrr {}, stvec", "csrr {}, sscratch", "csrr {}, sstatus", "csrr {}, sie", "csrr {}, satp", "mv {}, sp",
                out(reg) vector, out(reg) scratch, out(reg) status, out(reg) sie, out(reg) satp, out(reg) sp,
                options(nostack));
        }
        // SAFETY: The assembly-owned usize is aligned and resident; the trusted hart has exclusive access.
        let flen = unsafe { ptr::read_volatile(ptr::addr_of!(patina_riscv64_trap_flen)) };
        Snapshot { vector, scratch, flen, status, sie, satp, sp }
    }

    impl TrustedPlatform {
        fn validate_addresses(&self, state: Snapshot) -> Result<(), EfiError> {
            self.validate_resources(
                state,
                &CpuResources {
                    entry: patina_riscv64_sync_trap_entry as *const () as usize,
                    code: [
                        patina_riscv64_trap_transition as *const () as usize,
                        patina_riscv64_trap_transition_stop as *const () as usize,
                        Self::install as *const () as usize,
                        Installation::uninstall as *const () as usize,
                        snapshot as *const () as usize,
                    ],
                    claim: ptr::addr_of!(CLAIMED) as usize,
                    flen: ptr::addr_of!(patina_riscv64_trap_flen) as usize,
                    stack: ptr::addr_of!(patina_riscv64_trap_stack_start) as usize..top(),
                },
            )
        }

        /// Claims the one static trap stack and installs the explicitly attested environment.
        ///
        /// # Safety
        /// The attestation contract must hold now and until successful uninstall. No callback or other hart may
        /// race this operation or modify CSRs/configuration. This must run outside any active trap, on the normal
        /// stack. All IRQs must remain masked. The old vector/scratch protocol must be known, not guessed.
        pub(crate) unsafe fn install(self) -> Result<Installation, EfiError> {
            if (self.0.current_hart)() != self.0.hart_id {
                return Err(EfiError::AccessDenied);
            }
            CLAIMED
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| EfiError::AlreadyStarted)?;
            // SAFETY: The unsafe installer caller supplies the attested CSR permissions and resident memory.
            let previous = unsafe { snapshot() };
            let checks = self.validate_state(previous).and_then(|()| self.validate_addresses(previous));
            if let Err(error) = checks {
                CLAIMED.store(false, Ordering::Release);
                return Err(error);
            }
            // SAFETY: All preflight checks passed, and the attestation covers the entire bounded transition.
            // It switches through a scratch-independent terminal vector; any partial write/readback fault stops.
            unsafe {
                patina_riscv64_trap_transition(
                    patina_riscv64_sync_trap_entry as *const () as usize,
                    top(),
                    self.flen(),
                );
            }
            Ok(Installation {
                platform: self,
                previous,
                active: true,
                address_space: super::address_space::AddressSpace::new(),
                stacks: super::image_stack::StackSet::new(),
                timer: super::timer::Timer::new(),
                _hart: PhantomData,
            })
        }
    }

    impl Installation {
        /// Borrows the stack registry after native owner validation, preserving the caller's SIE.
        /// The timer validator reads the same registry, so no RefCell borrow may be preempted.
        pub(super) fn with_stacks<T>(
            &self,
            operation: impl FnOnce(&super::image_stack::StackSet) -> Result<T, EfiError>,
        ) -> Result<T, EfiError> {
            let status: u64;
            // SAFETY: Callers have validated this retained single-hart installation's CSR authority.
            // Clearing SIE prevents the owned timer from reentering a live registry borrow. The
            // compiler memory barrier also keeps the entire borrow inside this masked interval.
            unsafe {
                asm!("csrrci {}, sstatus, 2", out(reg) status, options(nostack));
            }
            let result = operation(&self.stacks);
            if status & 2 != 0 {
                // SAFETY: The borrow has ended. Restore only the caller's previously enabled SIE;
                // this does not enable a new source or change any other status field.
                unsafe {
                    asm!("csrsi sstatus, 2", options(nostack));
                }
            }
            result
        }

        /// Validates a live token for restricted SDK use with masked or explicitly authorized sources.
        /// The owner must remain permanently borrowed, on the issuing hart and outside Trap context.
        pub(in crate::interrupts::riscv64::trap) fn validate_services(&self) -> Result<(), EfiError> {
            self.address_space.admit_services()?;
            if !self.active
                || !CLAIMED.load(Ordering::Acquire)
                || (self.platform.0.current_hart)() != self.platform.0.hart_id
            {
                return Err(EfiError::AccessDenied);
            }
            // SAFETY: An active, permanently retained token preserves the attested CSR/read permissions.
            let current = unsafe { snapshot() };
            let sie =
                if current.sie == super::timer::STIE && self.timer.active(current.satp) { 0 } else { current.sie };
            self.validate_service_state(Snapshot { status: current.status & !(1 << 1), sie, ..current })?;
            if current.vector != patina_riscv64_sync_trap_entry as *const () as usize
                || current.scratch != top()
                || current.flen != self.platform.flen()
            {
                return Err(EfiError::AccessDenied);
            }
            if !contains(&self.platform.0.stack, current.sp, 16) {
                self.with_stacks(|stacks| {
                    stacks.admit(
                        super::image_stack::Identity { satp: current.satp, hart: self.platform.0.hart_id },
                        current.sp,
                    )
                })?;
            }
            Ok(())
        }

        /// A published owner's service validation must not authorize first publication in Sv39.
        /// The caller still owns the original exclusive, source-masked publication boundary.
        pub(in crate::interrupts::riscv64::trap) fn validate_publication(&self) -> Result<(), EfiError> {
            self.validate_services()?;
            // SAFETY: Successful live-token validation established the retained CSR/read authority.
            let current = unsafe { snapshot() };
            if current.status & (1 << 1) != 0 || current.sie != 0 {
                return Err(EfiError::Unsupported);
            }
            self.address_space.validate_publication(current.satp)
        }

        pub(crate) fn paging_resources(&self) -> Result<super::PagingResources, EfiError> {
            self.validate_services()?;
            let p = &self.platform.0;
            if !p.default_pma_wb {
                return Err(EfiError::Unsupported);
            }
            Ok(super::PagingResources {
                ram: p.ram.start as u64..p.ram.end as u64,
                image: p.image.start as u64..p.image.end as u64,
                resident_code: p.resident.code.start as u64..p.resident.code.end as u64,
                resident_data: p.resident.data.start as u64..p.resident.data.end as u64,
                stack: p.stack.start as u64..p.stack.end as u64,
                trap_stack: ptr::addr_of!(patina_riscv64_trap_stack_start) as u64..top() as u64,
                code: [
                    patina_riscv64_sync_trap_entry as *const () as u64,
                    patina_riscv64_trap_transition_stop as *const () as u64,
                    Self::migrate_sv39 as *const () as u64,
                    snapshot as *const () as u64,
                ],
            })
        }

        /// Consumes a private proof produced by the unique table's complete resource preflight.
        /// No SDK operation, allocation, logging or TPL restoration occurs while Switching.
        pub(crate) fn migrate_sv39(&self, proof: crate::paging::riscv64::MigrationProof<'_>) -> Result<(), EfiError> {
            // Check live trap pairing/hart/stack before preparing or changing any state.
            self.validate_services()?;
            // SAFETY: The validated retained token owns these S-mode CSR observations.
            let before = unsafe { snapshot() };
            if before.satp != 0 || before.sie != 0 || before.status & (1 << 1) != 0 {
                return Err(EfiError::AccessDenied);
            }
            if !core::ptr::eq(self, proof.owner()) {
                return Err(EfiError::AccessDenied);
            }
            let key = self.address_space.prepare(proof.root(), self.platform.0.hart_id)?;
            let expected = self.address_space.begin(&key, (self.platform.0.current_hart)())?;
            // SAFETY: The unforgeable proof checked the final identity mappings, retained code,
            // data, normal/trap stacks, guard, heap and table-access window. All sources are masked,
            // this is the sole hart and sole transition, and the proof retains the table exclusively.
            unsafe {
                asm!("sfence.vma x0, x0", "csrw satp, {0}", "sfence.vma x0, x0", "fence.i",
                    in(reg) expected, options(nostack));
            }
            // The table must use its managed access window from this point, even on readback failure.
            proof.activate();
            // SAFETY: The proved mappings preserve snapshot's code, globals and ordinary stack.
            let after = unsafe { snapshot() };
            if after.satp != expected
                || after.vector != before.vector
                || after.scratch != before.scratch
                || after.status != before.status
                || after.sie != before.sie
                || after.flen != before.flen
                || (self.platform.0.current_hart)() != self.platform.0.hart_id
            {
                // Address-space state is uncertain: never restore Bare service admission or unwind.
                // SAFETY: The permanent fail-stop entry is part of the proved executable Core image.
                unsafe { patina_riscv64_trap_transition_stop() }
            }
            if self.address_space.complete(&key, self.platform.0.hart_id, after.satp).is_err() {
                // SAFETY: Same permanent terminal entry; no fallible SDK calls are attempted.
                unsafe { patina_riscv64_trap_transition_stop() }
            }
            Ok(())
        }

        /// Restores the exact previous vector, scratch and FLEN declaration, then releases the stack claim.
        ///
        /// # Safety
        /// Memory/CSR access and the identity provider must remain valid even for a rejected call. Active traps,
        /// wrong identity and changed owned CSRs/configuration are checked and rejected without writing CSRs.
        /// If checks pass, the original transition guarantees and old handler/scratch protocol must still hold;
        /// no IRQ, concurrent mutation or mapping/permission changes are permitted during cleanup.
        pub(crate) unsafe fn uninstall(&mut self) -> Result<(), EfiError> {
            if !self.active {
                return Err(EfiError::NotStarted);
            }
            if (self.platform.0.current_hart)() != self.platform.0.hart_id {
                return Err(EfiError::AccessDenied);
            }
            if !CLAIMED.load(Ordering::Acquire) {
                return Err(EfiError::NotStarted);
            }
            // SAFETY: The caller maintains the original attested CSR/memory access contract.
            let current = unsafe { snapshot() };
            self.platform.validate_state(current)?;
            if current.scratch == 0 {
                return Err(EfiError::NotReady);
            }
            if current.vector != patina_riscv64_sync_trap_entry as *const () as usize
                || current.scratch != top()
                || current.flen != self.platform.flen()
            {
                return Err(EfiError::AccessDenied);
            }
            if !contains(&self.platform.0.stack, current.sp, 16) {
                return Err(EfiError::NoMapping);
            }
            // SAFETY: Exact ownership/state checks passed; the same guarded transition pairs the old protocol
            // before restoring its vector. A partial hardware failure never returns as successful cleanup.
            unsafe {
                patina_riscv64_trap_transition(self.previous.vector, self.previous.scratch, self.previous.flen);
            }
            self.active = false;
            CLAIMED.store(false, Ordering::Release);
            Ok(())
        }
    }

    core::arch::global_asm!(include_str!("installation.asm"));
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn platform() -> TrustedPlatform {
        // Policy-only data, never an attestation or a privileged host operation.
        let provider = test_hart as *const () as usize;
        let source = "test policy";
        TrustedPlatform(PlatformDetails {
            hart_id: 0,
            current_hart: test_hart,
            current_hart_location: IdentityLocation::Resident,
            current_hart_state: None,
            resident: ResidentResources {
                code: provider..provider + 2,
                data: source.as_ptr() as usize..source.as_ptr() as usize + source.len(),
            },
            default_pma_wb: false,
            ram: 0x1000..usize::MAX,
            image: 0x1000..0x10000,
            stack: 0x10000..0x14000,
            platform_source: source,
            memory_source: source,
            identity_source: source,
            floating_point: None,
        })
    }

    fn test_hart() -> usize {
        0
    }

    fn resources() -> CpuResources {
        CpuResources {
            entry: 0x1000,
            code: [0x1100, 0x1200, 0x1300, 0x1400, 0x1500],
            claim: 0x3000,
            flen: 0x3008,
            stack: 0x4000..0x8000,
        }
    }

    fn state(platform: &TrustedPlatform) -> Snapshot {
        Snapshot {
            vector: platform.0.resident.code.start,
            scratch: 0,
            flen: 0,
            status: 0,
            sie: 0,
            satp: 0,
            sp: platform.0.stack.start,
        }
    }

    fn address_policy() -> TrustedPlatform {
        let mut p = platform();
        let provider = p.0.resident.code.start & !3;
        p.0.resident.code = provider..provider + 16;
        p
    }

    #[test]
    fn test_separate_resident_resources() {
        let mut p = address_policy();
        let cpu = resources();
        assert_eq!(p.validate_details(), Ok(()));
        assert_eq!(p.validate_resources(state(&p), &cpu), Ok(()));
        assert!(!contains(&p.0.image, p.0.resident.code.start, 4));
        // The declared identity state is data, never an implicit dependency on the new CPU image.
        p.0.current_hart_state = Some(p.0.resident.data.clone());
        assert_eq!(p.validate_details(), Ok(()));
        p.0.current_hart_state = Some(0x3000..0x3008);
        assert_eq!(p.validate_details(), Err(EfiError::NoMapping));
        p.0.current_hart_state = Some(8..8);
        assert_eq!(p.validate_details(), Err(EfiError::NoMapping));
        p.0.current_hart_state = Some(Range { start: usize::MAX, end: 0 });
        assert_eq!(p.validate_details(), Err(EfiError::NoMapping));
    }

    #[test]
    fn test_single_image_resources() {
        let mut p = address_policy();
        // Synthetic coverage of one linked image; these tests never attest executable host memory.
        let base = p.0.resident.code.start.min(p.0.resident.data.start) & !15;
        let end = (p.0.resident.code.end.max(p.0.resident.data.end) + 0x10000) & !15;
        p.0.image = base..end;
        p.0.resident.code = p.0.image.clone();
        p.0.resident.data = p.0.image.clone();
        p.0.stack = end..end + STACK_SIZE;
        let cpu = CpuResources {
            entry: end - 0x100,
            code: [end - 0x80; 5],
            claim: end - 16,
            flen: end - 8,
            stack: end - 0x8000..end - 0x4000,
        };
        assert_eq!(p.validate_details(), Ok(()));
        assert_eq!(p.validate_resources(state(&p), &cpu), Ok(()));
    }

    #[test]
    fn test_code_and_data_ownership() {
        let p = address_policy();
        let saved = state(&p);
        assert_eq!(
            p.validate_resources(Snapshot { vector: resources().entry, ..saved }, &resources()),
            Err(EfiError::InvalidParameter)
        );
        assert_eq!(p.validate_resources(Snapshot { vector: 0x2000, ..saved }, &resources()), Err(EfiError::NoMapping));
        let mut bad = address_policy();
        bad.0.resident.code = bad.0.image.clone();
        assert_eq!(bad.validate_details(), Err(EfiError::NoMapping));
        for index in 0..5 {
            let mut cpu = resources();
            *cpu.code.get_mut(index).expect("test code index") = saved.vector;
            assert_eq!(p.validate_resources(saved, &cpu), Err(EfiError::NoMapping));
        }
        let mut cpu = resources();
        cpu.entry = saved.vector;
        assert_eq!(
            p.validate_resources(Snapshot { vector: saved.vector + 4, ..saved }, &cpu),
            Err(EfiError::NoMapping)
        );
        for field in [0, 1] {
            let mut cpu = resources();
            if field == 0 {
                cpu.claim = saved.vector;
            } else {
                cpu.flen = saved.vector & !7;
            }
            assert_eq!(p.validate_resources(saved, &cpu), Err(EfiError::NoMapping));
        }
        let mut cpu = resources();
        cpu.stack = p.0.resident.code.start..p.0.resident.code.start + STACK_SIZE;
        assert_eq!(p.validate_resources(saved, &cpu), Err(EfiError::InvalidParameter));
        // Both regions remain valid, but exchanging their roles does not authorize the old provider.
        let mut swapped = address_policy();
        core::mem::swap(&mut swapped.0.image, &mut swapped.0.resident.code);
        assert_eq!(swapped.validate_details(), Err(EfiError::NoMapping));
    }

    #[test]
    fn test_resource_bounds_and_alignment() {
        for which in 0..4 {
            let mut p = address_policy();
            let range = match which {
                0 => &mut p.0.image,
                1 => &mut p.0.resident.code,
                2 => &mut p.0.resident.data,
                _ => &mut p.0.stack,
            };
            range.end = range.start;
            assert_eq!(p.validate_details(), Err(EfiError::InvalidParameter));
        }
        let mut p = address_policy();
        p.0.resident.code.start += 1;
        assert_eq!(p.validate_details(), Err(EfiError::InvalidParameter));
        let mut p = address_policy();
        p.0.stack.end += 1;
        assert_eq!(p.validate_details(), Err(EfiError::InvalidParameter));
        let mut p = address_policy();
        p.0.image = Range { start: usize::MAX, end: 0 };
        assert_eq!(p.validate_details(), Err(EfiError::InvalidParameter));
        let p = address_policy();
        let saved = state(&p);
        assert_eq!(
            p.validate_resources(Snapshot { vector: saved.vector + 2, ..saved }, &resources()),
            Err(EfiError::InvalidParameter)
        );
        assert_eq!(
            p.validate_resources(Snapshot { sp: usize::MAX - 7, ..saved }, &resources()),
            Err(EfiError::InvalidParameter)
        );
        for field in 0..4 {
            let mut cpu = resources();
            match field {
                0 => cpu.entry = usize::MAX - 3,
                1 => cpu.code = [usize::MAX - 1; 5],
                2 => cpu.flen = usize::MAX - 7,
                _ => cpu.stack = Range { start: usize::MAX - 15, end: 0 },
            }
            assert!(p.validate_resources(saved, &cpu).is_err());
        }
        let mut cpu = resources();
        cpu.flen += 1;
        assert_eq!(p.validate_resources(saved, &cpu), Err(EfiError::InvalidParameter));
        let mut cpu = resources();
        cpu.stack = 0x4001..0x8001;
        assert_eq!(p.validate_resources(saved, &cpu), Err(EfiError::InvalidParameter));
    }

    #[test]
    fn test_sources_cannot_bridge_unowned_gaps() {
        let mut p = address_policy();
        p.0.resident.data.end -= 1;
        assert_eq!(p.validate_details(), Ok(()));
        assert_eq!(p.validate_resources(state(&p), &resources()), Err(EfiError::NoMapping));
        let mut p = address_policy();
        p.0.floating_point = Some(FloatingPoint {
            f: true,
            d: true,
            q: false,
            flen: 64,
            isa_source: "different unowned ISA source",
            access_source: Some("different unowned permission source"),
        });
        assert_eq!(p.validate_details(), Ok(()));
        assert_eq!(p.validate_resources(state(&p), &resources()), Err(EfiError::NoMapping));
    }

    #[test]
    fn test_attestation_policy() {
        let mut platform = platform();
        assert_eq!(platform.validate_details(), Ok(()));
        platform.0.platform_source = "";
        assert_eq!(platform.validate_details(), Err(EfiError::InvalidParameter));
        platform.0.platform_source = "test policy";
        platform.0.floating_point = Some(FloatingPoint {
            f: true,
            d: true,
            q: false,
            flen: 64,

            isa_source: "test ISA",
            access_source: Some("test permission"),
        });
        assert_eq!(platform.validate_details(), Ok(()));
        if let Some(fp) = &mut platform.0.floating_point {
            fp.q = true;
        }
        assert_eq!(platform.validate_details(), Err(EfiError::Unsupported));
        if let Some(fp) = &mut platform.0.floating_point {
            fp.q = false;
            fp.access_source = None;
        }
        assert_eq!(platform.validate_details(), Err(EfiError::Unsupported));
    }

    #[test]
    fn test_service_address_policy_does_not_relax_bare_execution() {
        let platform = platform();
        let state = state(&platform);
        // Policy-only construction: no host CSR operation, retention or real installation is asserted.
        let owner = Installation {
            platform,
            previous: state,
            active: true,
            address_space: address_space::AddressSpace::new(),
            stacks: image_stack::StackSet::new(),
            timer: timer::Timer::new(),
            _hart: PhantomData,
        };
        assert_eq!(owner.validate_service_state(state), Ok(()));
        assert_eq!(owner.validate_service_state(Snapshot { satp: 1, ..state }), Err(EfiError::AccessDenied));
        let preparation = owner.address_space.prepare(0x2000, owner.platform.0.hart_id).unwrap();
        assert_eq!(owner.validate_service_state(state), Ok(()));
        for status in [1 << 1, 1 << 9, 1 << 15, 1 << 24, 1 << 13, 2 << 13, FS_DIRTY] {
            assert_eq!(owner.validate_service_state(Snapshot { status, ..state }), Err(EfiError::Unsupported));
        }
        assert_eq!(owner.validate_service_state(Snapshot { sie: 1, ..state }), Err(EfiError::Unsupported));
        let expected = owner.address_space.begin(&preparation, owner.platform.0.hart_id).unwrap();
        assert_eq!(owner.validate_service_state(state), Err(EfiError::NotReady));
        assert_eq!(owner.validate_service_state(Snapshot { satp: expected, ..state }), Err(EfiError::NotReady));
        owner.address_space.complete(&preparation, owner.platform.0.hart_id, expected).unwrap();
        assert_eq!(owner.validate_service_state(Snapshot { satp: expected, ..state }), Ok(()));
        assert_eq!(
            owner.validate_service_state(Snapshot { satp: expected, sie: 1, ..state }),
            Err(EfiError::Unsupported)
        );
        // The original platform admission is still Bare-only, including after policy-model completion.
        assert_eq!(owner.platform.validate_state(Snapshot { satp: expected, ..state }), Err(EfiError::Unsupported));
    }

    #[test]
    fn test_bounds_and_operating_policy() {
        assert!(!contains(&(1..usize::MAX), usize::MAX - 1, 8));
        assert!(!contains(&(0x1000..0x2000), 0xfff, 1));
        let p = platform();
        let state = Snapshot { vector: 0, scratch: 0, flen: 0, status: 0, sie: 0, satp: 0, sp: 0 };
        assert_eq!(p.validate_state(state), Ok(()));
        for status in [1 << 1, 1 << 9, 1 << 15, 1 << 24, 1 << 13, 2 << 13, FS_DIRTY] {
            assert_eq!(p.validate_state(Snapshot { status, ..state }), Err(EfiError::Unsupported));
        }
        assert_eq!(p.validate_state(Snapshot { sie: 1, ..state }), Err(EfiError::Unsupported));
        assert_eq!(p.validate_state(Snapshot { satp: 1, ..state }), Err(EfiError::Unsupported));
        assert_eq!(p.validate_state(Snapshot { status: 1 << 5, ..state }), Ok(()));
    }
}
