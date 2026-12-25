#!/usr/bin/env python3
"""Translate Rust's UEFI linker spelling to the GNU RV64 ELF linker."""
from __future__ import annotations

import os
import sys

args = ["-Wl,-z,noexecstack" if arg == "-Wl,--nxcompat" else arg for arg in sys.argv[1:]]
os.execvp("riscv64-linux-gnu-gcc", ["riscv64-linux-gnu-gcc", *args])
