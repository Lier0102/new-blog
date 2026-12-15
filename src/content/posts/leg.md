---
title: "[pwnable.kr] leg"
published: 2026-09-28
description: Calculating the return values of three ARM32 functions in the pwnable.kr leg challenge.
category: CTF
tags: [pwnable.kr, study]
draft: false
---

# ARM32 Register Conventions
While working through this challenge, I revisited the differences between `arm32` and `arm64` assembly. My understanding is that 32-bit ARM uses the `r` series of registers, whereas 64-bit ARM uses the `x` series. I have not independently verified that distinction.

# Solution

### Assembly
The program adds the return values of `key1()`, `key2()`, and `key3()` and displays the flag only if the sum matches the input. I used the supplied `leg.asm` file to calculate that sum.

The input must be a decimal integer.  

```asm
...
Dump of assembler code for function main:
...
   0x00008d68 <+44>:	bl	0x8cd4 <key1>
   0x00008d6c <+48>:	mov	r4, r0
   0x00008d70 <+52>:	bl	0x8cf0 <key2>
   0x00008d74 <+56>:	mov	r3, r0
   0x00008d78 <+60>:	add	r4, r4, r3
   0x00008d7c <+64>:	bl	0x8d20 <key3>
   0x00008d80 <+68>:	mov	r3, r0
   0x00008d84 <+72>:	add	r2, r4, r3
   0x00008d88 <+76>:	ldr	r3, [r11, #-16]
   0x00008d8c <+80>:	cmp	r2, r3
   0x00008d90 <+84>:	bne	0x8da8 <main+108>
...
End of assembler dump.
--------------------------------------------------------------------------------
Dump of assembler code for function key1:
...
   0x00008cdc <+8>:	mov	r3, pc
   0x00008ce0 <+12>:	mov	r0, r3
...
End of assembler dump.
--------------------------------------------------------------------------------
(gdb) disass key2
Dump of assembler code for function key2:
...
   0x00008d04 <+20>:	mov	r3, pc
   0x00008d06 <+22>:	adds	r3, #4
   0x00008d08 <+24>:	push	{r3}
   0x00008d0a <+26>:	pop	{pc}
   0x00008d0c <+28>:	pop	{r6}		; (ldr r6, [sp], #4)
   0x00008d10 <+32>:	mov	r0, r3
...
End of assembler dump.
--------------------------------------------------------------------------------
(gdb) disass key3
Dump of assembler code for function key3:
...
   0x00008d28 <+8>:	mov	r3, lr
   0x00008d2c <+12>:	mov	r0, r3
...
End of assembler dump.
```

The excerpts above show the relevant `arm32` instructions. Three registers are central to this calculation: `lr`, `r0`, and `pc`.

- `lr` stores the return address.
- `r0` holds the return value, much like `rax`.
- `pc` is the program counter. On ARM, reading it does not necessarily yield the address of the next instruction.

The following Stack Overflow discussion explains how ARM handles reads of `pc`:
[A Stack Overflow explanation](https://stackoverflow.com/questions/24091566/why-does-the-arm-pc-register-point-to-the-instruction-after-the-next-one-to-be-e)

### Calculating the Input
Using the register behavior described above, I obtained `0x00008ce4` for `key1()`, `0x00008d0c` for `key2()`, and `0x00008d80` for `key3()`.

This turned out to be a better review exercise than I expected.

I calculated the decimal sum with the following command:
```py
python3 -c "a='0x00008ce4';b='0x00008d0c';c='0x00008d80';a=int(a,16);b=int(b,16);c=int(c,16);print(a+b+c)"
108400
```

The following image captures my habit of recording observations as they occur:
<a href="https://ibb.co/pv22DkNM"><img src="https://i.ibb.co/4ZWWy0CX/memeforpost.webp" alt="A humorous illustration of my note-taking habits" border="0"></a>
