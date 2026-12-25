# SPDX-License-Identifier: Apache-2.0
# Bounded transition under the trusted resident-memory/CSR contract in installation.rs.
.option push
.option arch, +zicsr
.option norelax
.section .text.patina_riscv64_trap_transition,"ax"
.balign 4
.global patina_riscv64_trap_transition
.type patina_riscv64_trap_transition, @function
patina_riscv64_trap_transition:
    # C ABI: a0=destination stvec, a1=destination sscratch, a2=destination FLEN.
    la t0, patina_riscv64_trap_transition_stop
patina_riscv64_transition_begin:
    csrw stvec, t0
patina_riscv64_transition_guarded:
    csrr t1, stvec
    bne t0, t1, patina_riscv64_trap_transition_stop
    la t0, patina_riscv64_trap_flen
    sd a2, 0(t0)
patina_riscv64_transition_configured:
    ld t1, 0(t0)
    bne t1, a2, patina_riscv64_trap_transition_stop
    csrw sscratch, a1
patina_riscv64_transition_stacked:
    csrr t0, sscratch
    bne t0, a1, patina_riscv64_trap_transition_stop
    csrw stvec, a0
patina_riscv64_transition_committed:
    csrr t0, stvec
    bne t0, a0, patina_riscv64_trap_transition_stop
    ret
.size patina_riscv64_trap_transition, .-patina_riscv64_trap_transition

# May be entered with ANY sscratch or incomplete configuration. Never resumes.
.balign 4
.global patina_riscv64_trap_transition_stop
.type patina_riscv64_trap_transition_stop, @function
patina_riscv64_trap_transition_stop:
    csrci sstatus, 2
1:  j 1b
.size patina_riscv64_trap_transition_stop, .-patina_riscv64_trap_transition_stop
.option pop
