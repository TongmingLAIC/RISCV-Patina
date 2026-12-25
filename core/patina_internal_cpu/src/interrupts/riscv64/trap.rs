//! Controlled RV64 supervisor synchronous traps; not an `InterruptManager` backend.
//!
//! # Entry contract
//!
//! Only an explicit platform/test initializer may install `patina_riscv64_sync_trap_entry` in direct `stvec` mode.
//! It owns the old `stvec` and `sscratch` values and must restore them before releasing this environment. No code
//! automatically installs the entry; the private `installation` API requires explicit platform attestation.
//! The single participating hart must run in S-mode, V=0, with breakpoint delegation,
//! CSR access and SRET permitted by its execution environment. CFI/double-trap extensions are not supported.
//!
//! The initializer must exclusively reserve the 16 KiB, 16-byte-aligned stack between the linker symbols
//! `patina_riscv64_trap_stack_start` and `patina_riscv64_trap_stack_end`, map it and the complete callback path, and
//! set `sscratch` to its end. The first store trusts that mapping. There is no guard page or overflow recovery;
//! callers must bound callback stack usage. `sscratch=0` marks an active handler; a nested trap stops without
//! touching memory. Only the final, mapped restore sequence rearms the stack. No heap allocation is required.
//!
//! # Supported state
//!
//! Interrupted code and callbacks must use the same RV64 LP64 integer-only runtime, including valid `gp`/`tp`.
//! All Rust on this path must be compiled without floating-point/vector code generation. SIE, `sie`, VS
//! and XS must be zero at trap entry, and SPP must indicate S-mode. FS may be Off or Dirty; Initial/Clean and
//! active vector state are rejected before Rust. An explicit initializer must declare FLEN=64 by writing 64 to
//! `patina_riscv64_trap_flen` only after trusted platform information establishes F/D support, no Q, and permitted
//! S-mode floating-point access. It must keep this declaration unchanged while installed; Dirty alone proves
//! neither D support nor FLEN. The declaration defaults to zero, which rejects Dirty before any D instruction.
//!
//! For Dirty, all 32 FPRs and the complete `fcsr` are captured before Rust. EFI's u128 FPR fields contain valid
//! low 64 bits and zero high 64 bits, not captured Q state. For Off, storage is initialized but not captured or
//! restored, and no floating-point instruction or CSR is accessed. Only assembly locally enables D codegen.
//! A fault during incomplete capture stops through the nested-entry guard if delegated to S-mode; faults
//! intercepted by M-mode remain the platform's responsibility. Stack accesses and extension permissions must
//! already be valid. This is not a general loader backend, including for unverified FS=Dirty environments.
//!
//! Registered callbacks may change `sepc` and GPRs other than immutable x0. They must provide valid resume
//! addresses, an aligned stack and valid runtime `gp`/`tp`. For captured Dirty state, low 64-bit FPR edits are
//! restored; any nonzero high half is rejected. Off-state
//! FPR edits are rejected. The private captured `fcsr` is restored without a callback editing interface. Callbacks
//! must not edit the other CSRs, enable extension state or interrupts, change mappings, unwind or exceed the
//! trap stack. Known unsupported/invalid states stop; this is
//! not a general recovery mechanism for callback bugs. Instruction length is the callback's responsibility.
//! SPIE records the interrupted SIE and may be zero or one. Callbacks must preserve it in both the frame and live CSR.
//! SRET restores SIE from that SPIE, sets SPIE and clears SPP; post-return `sstatus` is not the entry value.
//!
//! ## License
//!
//! SPDX-License-Identifier: Apache-2.0

#[allow(dead_code, reason = "The private lifecycle is not selected by InterruptManager yet.")]
pub(crate) mod installation;

#[cfg(test)]
mod timer_irq_policy;

use super::ExceptionContextRiscV64;
use crate::interrupts::ExceptionContext;
use core::mem::{align_of, offset_of, size_of};

// RISC-V Privileged ISA, sstatus: SIE[1], SPIE[5], SPP[8], VS[10:9], FS[14:13], XS[16:15], SDT[24].
#[cfg(test)]
const SPIE: u64 = 1 << 5;
const SPP: u64 = 1 << 8;
const FS_MASK: u64 = 3 << 13;
const FS_DIRTY: u64 = 3 << 13;
const FLEN64: u64 = 64;
const FORBIDDEN_STATUS: u64 = (1 << 1) | (3 << 9) | (3 << 15) | (1 << 24);
const STACK_SIZE: usize = 16 * 1024;
const INTEGER_CODEGEN: bool =
    !cfg!(any(target_feature = "f", target_feature = "d", target_feature = "v", target_feature = "zve32x"));

/// Private assembly storage. `extension_state=0` means no valid/restorable FPR or vector record.
/// `extension_state=64` is committed only after all FLEN=64 FPRs and the zero-extended 32-bit `fcsr` are saved.
#[repr(C, align(16))]
struct TrapFrame {
    context: ExceptionContext<ExceptionContextRiscV64>,
    sscratch: u64,
    entry_sstatus: u64,
    extension_state: u64,
    fcsr: u64,
}

const _: () = {
    assert!(size_of::<TrapFrame>() == 832);
    assert!(align_of::<TrapFrame>() == 16);
    assert!(offset_of!(TrapFrame, context) == 0);
    assert!(offset_of!(TrapFrame, sscratch) == 800);
    assert!(offset_of!(TrapFrame, entry_sstatus) == 808);
    assert!(offset_of!(TrapFrame, extension_state) == 816);
    assert!(offset_of!(TrapFrame, fcsr) == 824);
};

fn valid_floating_point_state(frame: &TrapFrame) -> bool {
    let dirty = match frame.entry_sstatus & FS_MASK {
        0 => false,
        FS_DIRTY => true,
        _ => return false,
    };
    if frame.extension_state != if dirty { FLEN64 } else { 0 }
        || frame.fcsr > u64::from(u32::MAX)
        || (!dirty && frame.fcsr != 0)
    {
        return false;
    }
    let context = &frame.context.system_context;
    macro_rules! valid_registers {
        ($($field:ident),+ $(,)?) => {
            $(context.$field >> 64 == 0 && (dirty || context.$field == 0))&&+
        };
    }
    valid_registers!(
        ft0, ft1, ft2, ft3, ft4, ft5, ft6, ft7, fs0, fs1, fa0, fa1, fa2, fa3, fa4, fa5, fa6, fa7, fs2, fs3, fs4, fs5,
        fs6, fs7, fs8, fs9, fs10, fs11, ft8, ft9, ft10, ft11
    )
}

fn valid_return_with_sie(frame: &TrapFrame, status: u64, sie: u64, scause: u64, stval: u64, expected_sie: u64) -> bool {
    INTEGER_CODEGEN
        && valid_floating_point_state(frame)
        && status == frame.entry_sstatus
        && frame.context.sstatus == frame.entry_sstatus
        && frame.entry_sstatus & (FORBIDDEN_STATUS | SPP) == SPP
        && status & FORBIDDEN_STATUS == 0
        && sie == expected_sie
        && frame.context.scause == scause
        && frame.context.stval == stval
        && frame.context.system_context.zero == 0
        && frame.context.sepc & 1 == 0
        && frame.context.system_context.sp & 15 == 0
}

#[cfg(test)]
fn valid_return(frame: &TrapFrame, status: u64, sie: u64, scause: u64, stval: u64) -> bool {
    valid_return_with_sie(frame, status, sie, scause, stval, 0)
}

/// Diagnostic-only, bounded stores before the terminal transition path. No callback can read this
/// as a grant to use Boot SDK or resume a fault. Release publication occurs after all field stores.
#[cfg(any(target_arch = "riscv64", test))]
#[repr(C)]
struct TransitionTrapRecord {
    epoch: core::sync::atomic::AtomicUsize,
    cause: core::sync::atomic::AtomicUsize,
    pc: core::sync::atomic::AtomicUsize,
    sp: core::sync::atomic::AtomicUsize,
    published: core::sync::atomic::AtomicUsize,
}

#[cfg(any(target_arch = "riscv64", test))]
impl TransitionTrapRecord {
    fn publish(&self, epoch: usize, frame: &TrapFrame) {
        use core::sync::atomic::Ordering;
        self.epoch.store(epoch, Ordering::Relaxed);
        self.cause.store(frame.context.scause as usize, Ordering::Relaxed);
        self.pc.store(frame.context.sepc as usize, Ordering::Relaxed);
        self.sp.store(frame.context.system_context.sp as usize, Ordering::Relaxed);
        self.published.store(1, Ordering::Release);
    }
}

// Keep the terminal diagnostic externally observable even though firmware never resumes to read it.
// A private, unread atomic static can otherwise be removed by whole-program optimization.
// The symbol exports data only, not a callable service or any Boot admission authority.
#[cfg(target_arch = "riscv64")]
#[used]
#[unsafe(no_mangle)]
static PATINA_RV64_TRANSITION_TRAP_RECORD: TransitionTrapRecord = TransitionTrapRecord {
    epoch: core::sync::atomic::AtomicUsize::new(0),
    cause: core::sync::atomic::AtomicUsize::new(0),
    pc: core::sync::atomic::AtomicUsize::new(0),
    sp: core::sync::atomic::AtomicUsize::new(0),
    published: core::sync::atomic::AtomicUsize::new(0),
};

#[cfg(target_arch = "riscv64")]
#[target_feature(enable = "zicsr")]
unsafe extern "efiapi" fn synchronous_trap_bridge(frame: &mut TrapFrame) {
    use core::arch::asm;

    unsafe extern "C" {
        fn patina_riscv64_trap_halt() -> !;
    }

    if let Some(epoch) = installation::runtime::transition_trap_epoch() {
        // No BootGuard, normal owner validation, allocation, lock or exception callback is permitted
        // here. In particular SIE=0 does not prevent this synchronous path from being entered.
        PATINA_RV64_TRANSITION_TRAP_RECORD.publish(epoch, frame);
        // SAFETY: All old trap resources remain resident; this stackless terminal path never releases
        // them or returns through a Boot-only callback. Unexpected IRQs after closure are terminal too.
        unsafe { patina_riscv64_trap_halt() }
    }

    let _boot = match installation::runtime::retained_token() {
        Ok(guard) => guard,
        // SAFETY: Closed or absent Boot admission cannot resume on possibly retiring trap resources.
        Err(_) => unsafe { patina_riscv64_trap_halt() },
    };

    let entry_sie: u64;
    // SAFETY: Formal S-mode entry masks SIE; capture the allowed source set before Rust dispatch.
    unsafe {
        asm!("csrr {}, sie", out(reg) entry_sie, options(nostack));
    }
    let irq = super::cause::classify_scause(frame.context.scause) == super::cause::TrapClass::SupervisorTimerInterrupt;
    if irq {
        if installation::runtime::retained_token().and_then(|token| token.timer_interrupt(frame)).is_err() {
            // SAFETY: An unowned or invalid source cannot safely resume.
            unsafe { patina_riscv64_trap_halt() }
        }
    } else {
        let sources: u64;
        // SAFETY: Read-only CSR observation under the formal installed entry contract.
        unsafe {
            asm!("csrr {}, sie", out(reg) sources, options(nostack));
        }
        if sources != 0
            && installation::runtime::retained_token().and_then(|token| token.validate_timer_frame(frame)).is_err()
        {
            // SAFETY: Only the exact production timer lease may coexist with a synchronous trap.
            unsafe { patina_riscv64_trap_halt() }
        }
        if super::cause::synchronous_exception_slot(frame.context.scause as usize).is_err() {
            // SAFETY: Unsupported causes cannot resume through the synchronous callback path.
            unsafe { patina_riscv64_trap_halt() }
        }
        super::super::exception_handling::exception_handler(frame.context.scause as usize, &mut frame.context);
    }

    let (status, sie, scause, stval, scratch): (u64, u64, u64, u64, u64);
    // SAFETY: The entry contract guarantees S-mode CSR access. These reads do not modify any CSR.
    unsafe {
        asm!("csrr {}, sstatus", "csrr {}, sie", "csrr {}, scause", "csrr {}, stval", "csrr {}, sscratch",
            out(reg) status, out(reg) sie, out(reg) scause, out(reg) stval, out(reg) scratch, options(nostack));
    }
    if scratch != 0 || !valid_return_with_sie(frame, status, sie, scause, stval, entry_sie) {
        // SAFETY: Invalid return policy must terminate rather than restore an unsupported context.
        unsafe { patina_riscv64_trap_halt() }
    }
}

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    include_str!("synchronous_trap.asm"),
    stack_size = const STACK_SIZE,
    frame_size = const size_of::<TrapFrame>(),
    scratch = const offset_of!(TrapFrame, sscratch),
    entry_sstatus = const offset_of!(TrapFrame, entry_sstatus),
    extension_state = const offset_of!(TrapFrame, extension_state),
    fcsr = const offset_of!(TrapFrame, fcsr),
    integer_codegen = const INTEGER_CODEGEN as usize,
    forbidden_status = const FORBIDDEN_STATUS,
    spp = const SPP,
    fs_mask = const FS_MASK,
    fs_dirty = const FS_DIRTY,
    flen64 = const FLEN64,
    bridge = sym synchronous_trap_bridge,
    sepc = const offset_of!(ExceptionContextRiscV64, sepc),
    sstatus = const offset_of!(ExceptionContextRiscV64, sstatus),
    scause = const offset_of!(ExceptionContextRiscV64, scause),
    stval = const offset_of!(ExceptionContextRiscV64, stval),
    ft0 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft0),
    ft1 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft1),
    ft2 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft2),
    ft3 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft3),
    ft4 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft4),
    ft5 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft5),
    ft6 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft6),
    ft7 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft7),
    fs0 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs0),
    fs1 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs1),
    fa0 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fa0),
    fa1 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fa1),
    fa2 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fa2),
    fa3 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fa3),
    fa4 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fa4),
    fa5 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fa5),
    fa6 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fa6),
    fa7 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fa7),
    fs2 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs2),
    fs3 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs3),
    fs4 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs4),
    fs5 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs5),
    fs6 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs6),
    fs7 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs7),
    fs8 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs8),
    fs9 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs9),
    fs10 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs10),
    fs11 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, fs11),
    ft8 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft8),
    ft9 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft9),
    ft10 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft10),
    ft11 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft11),
    fp_begin = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft0),
    fp_words = const (size_of::<patina::standard::efi::protocols::debug_support::SystemContextRiscV64>()
        - offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ft0)) / size_of::<u64>(),
    zero = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, zero),
    ra = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, ra),
    sp = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, sp),
    gp = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, gp),
    tp = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, tp),
    t0 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, t0),
    t1 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, t1),
    t2 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, t2),
    s0 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s0fp),
    s1 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s1),
    a0 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, a0),
    a1 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, a1),
    a2 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, a2),
    a3 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, a3),
    a4 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, a4),
    a5 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, a5),
    a6 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, a6),
    a7 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, a7),
    s2 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s2),
    s3 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s3),
    s4 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s4),
    s5 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s5),
    s6 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s6),
    s7 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s7),
    s8 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s8),
    s9 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s9),
    s10 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s10),
    s11 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, s11),
    t3 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, t3),
    t4 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, t4),
    t5 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, t5),
    t6 = const offset_of!(patina::standard::efi::protocols::debug_support::SystemContextRiscV64, t6),
);

#[cfg(test)]
mod tests {
    use super::*;

    fn frame() -> TrapFrame {
        // SAFETY: Every field of the real frame/context is an integer; zero is valid test storage for each one.
        let mut frame: TrapFrame = unsafe { core::mem::zeroed() };
        frame.entry_sstatus = SPP;
        frame.context.sstatus = SPP;
        frame.context.sepc = 0x1002;
        frame.context.system_context.sp = 0x2000;
        frame
    }

    #[test]
    fn transition_record_only_observes_the_frame_and_never_changes_the_return_context() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        let record = TransitionTrapRecord {
            epoch: AtomicUsize::new(0),
            cause: AtomicUsize::new(0),
            pc: AtomicUsize::new(0),
            sp: AtomicUsize::new(0),
            published: AtomicUsize::new(0),
        };
        let mut frame = frame();
        frame.context.scause = 3;
        record.publish(7, &frame);
        assert_eq!(record.published.load(Ordering::Acquire), 1);
        assert_eq!(record.epoch.load(Ordering::Relaxed), 7);
        assert_eq!(record.cause.load(Ordering::Relaxed), 3);
        assert_eq!(record.pc.load(Ordering::Relaxed), frame.context.sepc as usize);
        assert_eq!(record.sp.load(Ordering::Relaxed), frame.context.system_context.sp as usize);
        assert_eq!(frame.context.sepc, 0x1002);
        assert_eq!(frame.context.scause, 3);
    }

    #[test]
    fn test_frame_layout() {
        assert_eq!(size_of::<TrapFrame>(), 832);
        assert_eq!(align_of::<TrapFrame>(), 16);
        assert_eq!(size_of::<ExceptionContext<ExceptionContextRiscV64>>(), 800);
        assert_eq!(STACK_SIZE % align_of::<TrapFrame>(), 0);
        assert!(STACK_SIZE > size_of::<TrapFrame>());
    }

    #[test]
    fn test_restricted_return_policy() {
        let mut frame = frame();
        assert!(valid_return(&frame, SPP, 0, 0, 0));
        for mask in [1 << 1, 1 << 9, 1 << 13, 1 << 15, 1 << 24] {
            assert!(!valid_return(&frame, SPP | mask, 0, 0, 0));
        }
        assert!(!valid_return(&frame, SPP, 1, 0, 0));
        assert!(!valid_return(&frame, SPP, 0, 1, 0));
        assert!(!valid_return(&frame, SPP, 0, 0, 1));
        frame.context.system_context.zero = 1;
        assert!(!valid_return(&frame, SPP, 0, 0, 0));
        frame.context.system_context.zero = 0;
        frame.context.sstatus = 0;
        assert!(!valid_return(&frame, SPP, 0, 0, 0));
        frame.context.sstatus = SPP;
        frame.context.sepc |= 1;
        assert!(!valid_return(&frame, SPP, 0, 0, 0));
        frame.context.sepc &= !1;
        frame.context.system_context.sp += 1;
        assert!(!valid_return(&frame, SPP, 0, 0, 0));
    }

    #[test]
    fn test_spie_is_preserved_but_does_not_enable_handler_interrupts() {
        for spie in [0, SPIE] {
            let mut frame = frame();
            frame.entry_sstatus |= spie;
            frame.context.sstatus |= spie;
            let status = SPP | spie;
            assert!(valid_return(&frame, status, 0, 0, 0));
            assert!(!valid_return(&frame, status ^ SPIE, 0, 0, 0));
            assert!(!valid_return(&frame, status | 2, 0, 0, 0));
            assert!(!valid_return(&frame, status, 1, 0, 0));
            assert!(!valid_return(&frame, status & !SPP, 0, 0, 0));
            frame.context.sstatus ^= SPIE;
            assert!(!valid_return(&frame, status, 0, 0, 0));
        }
    }

    #[test]
    fn test_dirty_floating_point_return_policy() {
        let mut frame = frame();
        let status = SPP | FS_DIRTY;
        frame.entry_sstatus = status;
        frame.context.sstatus = status;
        assert!(!valid_return(&frame, status, 0, 0, 0));
        frame.extension_state = FLEN64;
        frame.fcsr = 0x7f;
        assert!(valid_return(&frame, status, 0, 0, 0));
        assert!(!valid_return(&frame, SPP, 0, 0, 0));
        macro_rules! check_registers {
            ($($field:ident),+ $(,)?) => {
                $(
                    frame.context.system_context.$field = u128::from(u64::MAX);
                    assert!(valid_return(&frame, status, 0, 0, 0));
                    frame.context.system_context.$field |= 1 << 64;
                    assert!(!valid_return(&frame, status, 0, 0, 0));
                    frame.context.system_context.$field = 0;
                )+
            };
        }
        check_registers!(
            ft0, ft1, ft2, ft3, ft4, ft5, ft6, ft7, fs0, fs1, fa0, fa1, fa2, fa3, fa4, fa5, fa6, fa7, fs2, fs3, fs4,
            fs5, fs6, fs7, fs8, fs9, fs10, fs11, ft8, ft9, ft10, ft11
        );
        frame.fcsr = 1 << 32;
        assert!(!valid_return(&frame, status, 0, 0, 0));
        frame.fcsr = 0;
        frame.extension_state = 128;
        assert!(!valid_return(&frame, status, 0, 0, 0));
    }

    #[test]
    fn test_uncaptured_extension_state_is_rejected() {
        let mut frame = frame();
        for fs in [1 << 13, 2 << 13] {
            frame.entry_sstatus = SPP | fs;
            frame.context.sstatus = frame.entry_sstatus;
            assert!(!valid_return(&frame, frame.entry_sstatus, 0, 0, 0));
        }
        frame.entry_sstatus = SPP;
        frame.context.sstatus = SPP;
        frame.context.system_context.fa0 = 1;
        assert!(!valid_return(&frame, SPP, 0, 0, 0));
        frame.context.system_context.fa0 = 0;
        frame.fcsr = 1;
        assert!(!valid_return(&frame, SPP, 0, 0, 0));
        frame.fcsr = 0;
        frame.extension_state = FLEN64;
        assert!(!valid_return(&frame, SPP, 0, 0, 0));
    }
}
