# SPDX-License-Identifier: Apache-2.0
# Controlled single-hart S-mode entry. The full contract is in trap.rs.
# All offsets come from the real Rust context and frame types.
.option push
.option arch, +zicsr
.option norelax
.section .bss.patina_riscv64_trap_stack,"aw",@nobits
.balign 16
.global patina_riscv64_trap_stack_start
patina_riscv64_trap_stack_start:
.space {stack_size}
.global patina_riscv64_trap_stack_end
patina_riscv64_trap_stack_end:

# Trusted installation-time FLEN declaration, not a runtime capability probe.
.section .bss.patina_riscv64_trap_flen,"aw",@nobits
.balign 8
.global patina_riscv64_trap_flen
patina_riscv64_trap_flen:
.zero 8

.section .text.patina_riscv64_sync_trap_entry,"ax"
.balign 4
.global patina_riscv64_sync_trap_entry
.type patina_riscv64_sync_trap_entry, @function
patina_riscv64_sync_trap_entry:
    csrrw sp, sscratch, sp
    beqz sp, patina_riscv64_trap_halt
    addi sp, sp, -{frame_size}
    # The first store requires the installer's trusted, mapped trap stack.
    sd t0, {t0}(sp)
    csrrw t0, sscratch, zero
    sd t0, {sp}(sp)
    sd zero, {zero}(sp)
    sd ra, {ra}(sp)
    sd gp, {gp}(sp)
    sd tp, {tp}(sp)
    sd t1, {t1}(sp)
    sd t2, {t2}(sp)
    sd s0, {s0}(sp)
    sd s1, {s1}(sp)
    sd a0, {a0}(sp)
    sd a1, {a1}(sp)
    sd a2, {a2}(sp)
    sd a3, {a3}(sp)
    sd a4, {a4}(sp)
    sd a5, {a5}(sp)
    sd a6, {a6}(sp)
    sd a7, {a7}(sp)
    sd s2, {s2}(sp)
    sd s3, {s3}(sp)
    sd s4, {s4}(sp)
    sd s5, {s5}(sp)
    sd s6, {s6}(sp)
    sd s7, {s7}(sp)
    sd s8, {s8}(sp)
    sd s9, {s9}(sp)
    sd s10, {s10}(sp)
    sd s11, {s11}(sp)
    sd t3, {t3}(sp)
    sd t4, {t4}(sp)
    sd t5, {t5}(sp)
    sd t6, {t6}(sp)
    csrr t0, sepc
    sd t0, {sepc}(sp)
    csrr t0, sstatus
    sd t0, {sstatus}(sp)
    sd t0, {entry_sstatus}(sp)
    csrr t0, scause
    sd t0, {scause}(sp)
    csrr t0, stval
    sd t0, {stval}(sp)
    la t0, patina_riscv64_trap_stack_end
    sd t0, {scratch}(sp)
    addi t0, t0, -{frame_size}
    bne sp, t0, patina_riscv64_trap_halt
    sd zero, {extension_state}(sp)
    sd zero, {fcsr}(sp)

    # Reject unsupported code generation and entry policy BEFORE Rust.
    li t0, {integer_codegen}
    beqz t0, patina_riscv64_trap_halt
    ld t0, {sstatus}(sp)
    li t1, {forbidden_status}
    and t1, t0, t1
    bnez t1, patina_riscv64_trap_halt
    andi t0, t0, {spp}
    beqz t0, patina_riscv64_trap_halt
    csrr t0, sie
    ld t1, {scause}(sp)
    beqz t0, 1f
    # Only STIE may coexist with traps. Rust verifies the exact retained source lease.
    # Synchronous traps remain supported while that lease is active.
    li t2, 32
    bne t0, t2, patina_riscv64_trap_halt
    bgez t1, 2f
    li t2, 1
    slli t2, t2, 63
    addi t2, t2, 5
    bne t1, t2, patina_riscv64_trap_halt
    j 2f
1:  bltz t1, patina_riscv64_trap_halt
2:

    # Initialize all EFI FPR storage, including the unsupported Q high halves.
.set fp_offset, {fp_begin}
.rept {fp_words}
    sd zero, fp_offset(sp)
.set fp_offset, fp_offset + 8
.endr
    ld t0, {sstatus}(sp)
    li t1, {fs_mask}
    and t0, t0, t1
    beqz t0, patina_riscv64_context_saved
    li t1, {fs_dirty}
    bne t0, t1, patina_riscv64_trap_halt
    la t0, patina_riscv64_trap_flen
    ld t0, 0(t0)
    li t1, {flen64}
    bne t0, t1, patina_riscv64_trap_halt

    # Only trusted F/D, FLEN=64 installations can reach these instructions.
.option push
.option arch, +d
patina_riscv64_fp_save:
    fsd f0, {ft0}(sp)
patina_riscv64_fp_save_started:
    fsd f1, {ft1}(sp)
    fsd f2, {ft2}(sp)
    fsd f3, {ft3}(sp)
    fsd f4, {ft4}(sp)
    fsd f5, {ft5}(sp)
    fsd f6, {ft6}(sp)
    fsd f7, {ft7}(sp)
    fsd f8, {fs0}(sp)
    fsd f9, {fs1}(sp)
    fsd f10, {fa0}(sp)
    fsd f11, {fa1}(sp)
    fsd f12, {fa2}(sp)
    fsd f13, {fa3}(sp)
    fsd f14, {fa4}(sp)
    fsd f15, {fa5}(sp)
    fsd f16, {fa6}(sp)
    fsd f17, {fa7}(sp)
    fsd f18, {fs2}(sp)
    fsd f19, {fs3}(sp)
    fsd f20, {fs4}(sp)
    fsd f21, {fs5}(sp)
    fsd f22, {fs6}(sp)
    fsd f23, {fs7}(sp)
    fsd f24, {fs8}(sp)
    fsd f25, {fs9}(sp)
    fsd f26, {fs10}(sp)
    fsd f27, {fs11}(sp)
    fsd f28, {ft8}(sp)
    fsd f29, {ft9}(sp)
    fsd f30, {ft10}(sp)
    fsd f31, {ft11}(sp)
    csrr t0, fcsr
    sd t0, {fcsr}(sp)
.option pop
    # Commit validity only after the entire record is captured.
    li t0, {flen64}
    sd t0, {extension_state}(sp)
patina_riscv64_context_saved:
    mv a0, sp
    call {bridge}

    # A valid return preserves hardware SPIE and keeps SPP=1, SIE=0 until SRET.
patina_riscv64_context_restore:
    ld t0, {extension_state}(sp)
    beqz t0, patina_riscv64_fp_restored
.option push
.option arch, +d
patina_riscv64_fp_restore:
    fld f0, {ft0}(sp)
    fld f1, {ft1}(sp)
    fld f2, {ft2}(sp)
    fld f3, {ft3}(sp)
    fld f4, {ft4}(sp)
    fld f5, {ft5}(sp)
    fld f6, {ft6}(sp)
    fld f7, {ft7}(sp)
    fld f8, {fs0}(sp)
    fld f9, {fs1}(sp)
    fld f10, {fa0}(sp)
    fld f11, {fa1}(sp)
    fld f12, {fa2}(sp)
    fld f13, {fa3}(sp)
    fld f14, {fa4}(sp)
    fld f15, {fa5}(sp)
    fld f16, {fa6}(sp)
    fld f17, {fa7}(sp)
    fld f18, {fs2}(sp)
    fld f19, {fs3}(sp)
    fld f20, {fs4}(sp)
    fld f21, {fs5}(sp)
    fld f22, {fs6}(sp)
    fld f23, {fs7}(sp)
    fld f24, {fs8}(sp)
    fld f25, {fs9}(sp)
    fld f26, {fs10}(sp)
    fld f27, {fs11}(sp)
    fld f28, {ft8}(sp)
    fld f29, {ft9}(sp)
    fld f30, {ft10}(sp)
    fld f31, {ft11}(sp)
    ld t0, {fcsr}(sp)
    csrw fcsr, t0
.option pop
patina_riscv64_fp_restored:
    # Restore status AFTER the last FP write, which may mark FS Dirty.
    ld t0, {sstatus}(sp)
    csrw sstatus, t0
    ld t0, {sepc}(sp)
    csrw sepc, t0
    ld t0, {scause}(sp)
    csrw scause, t0
    ld t0, {stval}(sp)
    csrw stval, t0
    ld t0, {scratch}(sp)
    la t1, patina_riscv64_trap_stack_end
    bne t0, t1, patina_riscv64_trap_halt
    csrw sscratch, t0
    ld ra, {ra}(sp)
    ld gp, {gp}(sp)
    ld tp, {tp}(sp)
    ld t1, {t1}(sp)
    ld t2, {t2}(sp)
    ld s0, {s0}(sp)
    ld s1, {s1}(sp)
    ld a0, {a0}(sp)
    ld a1, {a1}(sp)
    ld a2, {a2}(sp)
    ld a3, {a3}(sp)
    ld a4, {a4}(sp)
    ld a5, {a5}(sp)
    ld a6, {a6}(sp)
    ld a7, {a7}(sp)
    ld s2, {s2}(sp)
    ld s3, {s3}(sp)
    ld s4, {s4}(sp)
    ld s5, {s5}(sp)
    ld s6, {s6}(sp)
    ld s7, {s7}(sp)
    ld s8, {s8}(sp)
    ld s9, {s9}(sp)
    ld s10, {s10}(sp)
    ld s11, {s11}(sp)
    ld t3, {t3}(sp)
    ld t4, {t4}(sp)
    ld t5, {t5}(sp)
    ld t6, {t6}(sp)
    ld t0, {t0}(sp)
    ld sp, {sp}(sp)
patina_riscv64_context_sret:
    sret
.size patina_riscv64_sync_trap_entry, .-patina_riscv64_sync_trap_entry

# No stack, logging, Rust, WFI or attempt to resume an unsupported state.
.global patina_riscv64_trap_halt
.type patina_riscv64_trap_halt, @function
patina_riscv64_trap_halt:
    csrci sstatus, 2
1:  j 1b
.size patina_riscv64_trap_halt, .-patina_riscv64_trap_halt
.option pop
