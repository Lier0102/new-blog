---
title: "[STUDY] Stack Pivot"
published: 2026-09-07
description: A review of stack pivoting with the pivot binary and libpivot.so.
category: STUDY
tags: [stack]
draft: false
---

# Stack Pivoting
When I returned to Dreamhack after a long break, I realized while solving `validator_revenge` that I had forgotten how to pivot the stack.

This exercise reviews **stack pivoting**.

# Binary Information
```bash
$ file pivot
pivot: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=0e9fb878206e1858b042597fd36c51aa07497121, not stripped

$ ldd pivot
        linux-vdso.so.1 (0x00007ced990c9000)
        libpivot.so => ./libpivot.so (0x00007ced98e00000)
        libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007ced98a00000)
        /lib64/ld-linux-x86-64.so.2 (0x00007ced990cb000)

$ file libpivot.so
libpivot.so: ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), dynamically linked, BuildID[sha1]=b2d29bbead6e28b2470556f695dcde5536952075, not stripped

$ checksec --file=./pivot
[*] '/home/bankai/study/stack-pivoting/pivot'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      No canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    RUNPATH:    b'.'
    Stripped:   No
```

The challenge description includes the following note:
> Important!
This challenge imports a function named foothold_function() from a library that also contains a ret2win() function.

I examined the binary in IDA.
<a href="https://ibb.co/LzwXnLHd"><img src="https://i.ibb.co/7Jcd2wLt/Screenshot-2026-09-07-at-9-26-10-AM.png" alt="IDA view of the challenge binary during function analysis" border="0"></a>

<a href="https://ibb.co/B2M9MZyC"><img src="https://i.ibb.co/4RrHrT8V/Screenshot-2026-09-07-at-9-28-18-AM.png" alt="Second IDA view of the functions called during normal execution" border="0"></a>

The screenshots show `main()` and `pwnme()`, the only two functions called during normal execution.

<a href="https://ibb.co/XfWSJyG9"><img src="https://i.ibb.co/vCcZzsMb/Screenshot-2026-09-07-at-9-29-45-AM.png" alt="Imports view showing foothold_function()" border="0"></a>

The `Imports` view lists `foothold_function()`, as the challenge description indicates.

<a href="https://ibb.co/yc4kfFX6"><img src="https://i.ibb.co/YF0dRB3c/Screenshot-2026-09-07-at-9-33-22-AM.png" alt="Library analysis showing ret2win()" border="0"></a>

The library also contains `ret2win()`.

The program has not yet called `foothold_function()`. The first call allows the dynamic linker to resolve its `.got.plt` entry. I could then read the address of `foothold_function()` from that entry, add the offset to `ret2win()`, and redirect execution to the resulting address.

<a href="https://ibb.co/ns92wFCw"><img src="https://i.ibb.co/TB6XwsLw/Screenshot-2026-09-07-at-10-13-40-AM.png" alt="Analysis of the input and pivot address" border="0"></a>

The program prints the pivot address and stores the first input there. During the buffer overflow, the `pop rax` and `xchg` gadgets allow that address to be loaded into `rsp`.

After the break, I needed several revisions to complete the exploit. I was also struck by how much the capabilities of large language models had improved.
