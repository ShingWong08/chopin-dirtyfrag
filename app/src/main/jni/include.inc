/* AArch64 Linux syscall numbers and constants for shellcode.
 * Copyright (c) 2018 Odzhan — BSD-3-Clause (see NOTICE). */

  .equ SIGCHLD,              17
  .equ CLONE_CHILD_SETTID,   0x01000000
  .equ CLONE_CHILD_CLEARTID, 0x00200000

  .equ O_RDONLY,  00000000
  .equ O_WRONLY,  00000001
  .equ O_CREAT,   00000100
  .equ O_EXCL,    00000200
  .equ O_CLOEXEC, 02000000

  .equ SYS_openat,          56
  .equ SYS_close,           57
  .equ SYS_read,            63
  .equ SYS_write,           64
  .equ SYS_exit,            93
  .equ SYS_clone,          220
  .equ SYS_execve,         221
  .equ SYS_getuid,         174
  .equ SYS_gettid,         178
  .equ SYS_lseek,           62

  .macro movl Wn, imm
      movz    \Wn,  \imm & 0xFFFF
      movk    \Wn, (\imm >> 16) & 0xFFFF, lsl 16
  .endm
