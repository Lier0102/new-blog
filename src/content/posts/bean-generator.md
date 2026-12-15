---
title: "[CODEGATE 2026 Junior Qualifiers] bean-generator Write-Up"
published: 2026-03-29
description: Reverse engineering the image encryption scheme in the CODEGATE 2026 Junior bean-generator challenge.
category: CTF
tags: [CTF, writeup, codegate2026]
draft: false
---

# Bean Generator
> New Bean Generator is here! Can you reverse it to get the flag?

## Problem Overview
- **Category**: Rev
- **Topic**: Cryptographic transformations

<!--more-->
---

Because the program is large, the discussion abstracts away components that do not affect the result. The analysis also records several unsuccessful hypotheses because they clarify how the final model was obtained.

Following the entry point to `main` in Ghidra reveals a short argument-handling routine.

---
## Static analysis
```bash
file prob
# roughly prob: ELF 64-bit LSB pie executable, x86-64
```

The following excerpt shows part of `main()`.
```c
  if (param_1 == 2) {
    FUN_00103360(local_48,param_2[1],&local_49);
                    /* try { // try from 00102554 to 00102558 has its CatchHandler @ 00102570 */
    uVar1 = FUN_00102670(local_48);
    iVar3 = ((uVar1 ^ 1) & 0xff) * 2;
    std::__cxx11::string::_M_dispose();
  }
  else {
    poVar2 = std::operator<<((ostream *)std::cerr,"Usage: ");
    pcVar4 = "./prob";
    if (0 < param_1) {
      pcVar4 = (char *)*param_2;
    }
    poVar2 = std::operator<<(poVar2,pcVar4);
    iVar3 = 1;
    std::operator<<(poVar2," <image.png>\n");
  }
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return iVar3;
  }
```

C++-specific compiler artifacts initially made the decompilation difficult to interpret.
After examining the large codebase manually, I delegated part of the static analysis to a large language model (LLM).

This approach reduces the amount of code I write during a competition, but it also limits my implementation practice. When preparing a write-up, I therefore reconstruct the solution and review the generated code myself.

The program accepts a `PNG` file as input. Two functions called from `main` are central to the analysis:

1. FUN_00103360
2. FUN_00102670

I examined the shorter function, `FUN_00103360`, while a colleague analyzed the remaining functions.

---
### Function analysis
#### `FUN_00102670`
- Output header: the four bytes of "BEAN" followed by the version byte `0x01`, for a total of five bytes
- Encryption key: a constant in `.rodata` at `0x104280`
- Random seed: three bytes read from `/dev/urandom`, split between `local_5c` (two bytes) and `local_5a` (one byte)

<a href="https://ibb.co/kd5SZqc"><img src="https://i.ibb.co/pmbLq4X/2026-03-29-195423.png" alt="Analysis of FUN_00102670" border="0"></a>

The function uses AES-128 in counter mode (CTR). The assignment `*puVar15 = 0x4e414542;` writes the string "BEAN".

```c
      std::ifstream::~ifstream((ifstream *)&local_268);
LAB_0010278f:
                    /* try { // try from 001027a3 to 001027a7 has its CatchHandler @ 0010330e */
      std::ifstream::ifstream((ifstream *)&local_268,"/dev/urandom",4);
                    /* try { // try from 001027c5 to 001027c9 has its CatchHandler @ 001032f6 */
      if (((local_148 & 5)!= 0) ||
         (std::istream::read((char *)&local_268,(long)&local_5c), local_148!= 0)) {
        tVar13 = time((time_t *)0x0);
        uVar14 = tVar13 * -0x61c8864680b583eb ^ (ulong)&local_5c;
        uVar14 = uVar14 ^ uVar14 >> 0x21;
        local_5c = (undefined2)uVar14;
        local_5a = (byte)(uVar14 >> 0x10);
```
The code determines the **lower two bytes** and **upper byte** of the seed. The output file does not store the seed separately.

An eight-byte assignment suggested that the constant might be key material. At this stage, I recognized the little-endian representation of "BEAN" and the seed generation routine, but had not yet identified the algorithm or the role of the seed.
```c
      local_318 = 0x9f2b5c7de8a9f1c4; // The decompiler presents this value with misleading endianness.
      uStack_310 = 0xde9312bba0d4e861;
```

The following listing shows the underlying bytes, beginning with the low four bytes of the first value.
```h
                             DAT_00104280                                    XREF[1]:     encrypt_to_bean:00102828 (R)   
        00104280 c4??         C4h
        00104281 f1??         F1h
        00104282 a9??         A9h
        00104283 e8??         E8h
        00104284 7d??         7Dh    }
        00104285 5c??         5Ch    \
        00104286 2b??         2Bh    +
        00104287 9f??         9Fh
        00104288 61??         61h    a
        00104289 e8??         E8h
        0010428a d4??         D4h
        0010428b a0??         A0h
        0010428c bb??         BBh
        0010428d 12??         12h
        0010428e 93??         93h
        0010428f de??         DEh
```


Rather than reconstruct every branch of the control flow, I focused on the following loop.
```c
      do {
        uVar10 = *(uint *)((long)puVar23 + 0xc); 
        // The logic is difficult to read, but it operates on 16-byte units.
        // The 0x10 stride and 0xc mask indicate a table-driven transformation; the exact derivation remains to be verified.
        if (((0x10 - (int)&local_318) + (int)puVar23 & 0xcU) == 0) {
          lVar12 = (long)iVar29; // today
          iVar29 = iVar29 + 1; // next
          // table based
          uVar10 = CONCAT31(CONCAT21(CONCAT11((&DAT_00104180)[uVar10 & 0xff],
                                              (&DAT_00104180)[uVar10 >> 0x18]),
                                     (&DAT_00104180)[uVar10 >> 0x10 & 0xff]),
                            (&DAT_00104180)[uVar10 >> 8 & 0xff] ^ (&DAT_00104168)[lVar12]);
        }
        puVar24 = (ulong *)((long)puVar23 + 4); // count increase
        *(uint *)(puVar23 + 2) = uVar10 ^ (uint)*puVar23;
        puVar23 = puVar24;
      } while (puVar24!= &local_278); // local_318 ~ local 278? = 40, 0x0a0, 160, 4increase by, 40th.
```
The encryption routine follows this loop. I was working on the challenge during class and sent the code to a colleague for analysis shortly before my instructor checked my homework. I then returned to the document I was writing in Hangul. The instructor watched for about ten seconds, which I found particularly uncomfortable.

`uVar10` produces a 4-byte result.
My initial attempt to follow the nested operations from the innermost **CONCAT11()** proceeded as follows:

- Combine the bytes obtained from `DAT_00104180` using the low and high bytes as indices.
- Append the next lookup result.
- Continue through the remaining concatenation.

This interpretation did not explain the purpose of the lookups. I initially assumed that the array accesses selected random table entries because I associated cryptography with randomness. I eventually described the operation as a sequence of substitutions:

- Substitute the least significant byte.
- Substitute the most significant (first) byte.
- Substitute the second byte.
- Substitute the third byte and apply XOR with the key.

The following expression summarizes the operation:
```c
uVar10 = SubBytes(RotWord(uVar10)) ^ rcon[round];
```

The next step constructs the counter block:

```c
local_58 = ((ulong)CONCAT12(local_5a, local_5c) | 0x764e414542000000) ^ local_318;
uStack_50 = ((ulong)(byteswap32(n) << 0x20 | 0x31)) ^ uStack_310;
```
The program repeats these operations for each block `n`.

`0x764e414542000000 = "BEANv"`  

The 16-byte counter block has the following layout:
`3-byte seed + "BEANv" + 31 00 00 00 + n (block number)`

The program then performs the standard **AES-128 rounds** and computes the output as follows:
```c
for (uVar33 = uVar32; uVar33 < uVar25; uVar33++) {
    pcVar16[uVar33] = encrypted_byte[uVar33 - uVar32] ^ plaintext[uVar33];
}
```

Once I recognized AES-128, I could summarize the parameters as follows:

```
AES-128 CTR
  key:        c4f1a9e87d5c2b9f61e8d4a0bb1293de  (hard coding)
  bar nonce: [seed0][seed1][seed2][BEANv]
  bar:       [0x31][0x00][0x00][0x00][block_num 4byte]
  seed:         /dev/urandom 3byte
```

Although the LLM performed much of the analysis, reconstructing the solution exposed gaps in my understanding of cryptography.


#### `FUN_00103360`
I initially interpreted `param1` as a custom structure, with a data pointer at index 0 and the string length at index 1. I began investigating the next field before recognizing the C++ `std::string` constructor and its small string optimization (SSO). Familiarity with that representation would have saved considerable analysis time.

---
## Exploit

After the **header** of `flag.bean`, the **first** ciphertext block is `a55480c481daba941cc3acee8505bd23`.

The seed is missing from the file. Because the input is a PNG image, its signature provides known plaintext.

PNG signature:
```hex
89 50 4e 47 0d 0a 1a 0a
```
The `IHDR` chunk has a data length of 13 bytes. In this challenge, the eight fixed bytes following the signature complete the first block of known plaintext.

The corresponding keystream is `2c04ce838cd0a09e1cc3ace3cc4df971`.

The relationship between the ciphertext, plaintext, and keystream is:
```txt
keystream[0:16] = ciphertext[0:16] XOR plaintext[0:16]
```
Because `keystream[0:16]` equals `AES_encrypt(key, counter_block_0)`, the inverse relationship is `counter_block_0 = AES_decrypt(key, keystream[0:16])`. The known key and keystream therefore allow recovery of the seed.

```py
from Crypto.Cipher import AES

key = bytes.fromhex('c4f1a9e87d5c2b9f61e8d4a0bb1293de')
cipher = AES.new(key, AES.MODE_ECB)
counter_block_0 = cipher.decrypt(keystream_block0)
print(counter_block_0.hex())
```
With the counter block recovered, I had the parameters needed for decryption. At this point, I understood why the challenge included `flag.bean`. Approximately 30 minutes had elapsed since the competition began, and one minute remained in class.

<a href="https://ibb.co/mV2FbNwj"><img src="https://i.ibb.co/fzyGqD5g/2026-03-30-003317.png" alt="Bean Generator decryption result" border="0"></a>

--- 

# solver.py
```py
from Crypto.Cipher import AES

key = bytes.fromhex('c4f1a9e87d5c2b9f61e8d4a0bb1293de')
seed = bytes.fromhex('5ba98d')  # b0, b1, b2

bean_data = open('./flag.bean', 'rb').read()
ciphertext = bean_data[5:]

plaintext = bytearray()
for i in range(0, len(ciphertext), 16):
    n = i // 16  # block counter
    counter_block = bytes([
        seed[0], seed[1], seed[2],
        0x42, 0x45, 0x41, 0x4e, 0x76,  # "BEANv"
        0x31, 0x00, 0x00, 0x00,
        (n >> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff
    ])
    cipher = AES.new(key, AES.MODE_ECB)
    ks = cipher.encrypt(counter_block)
    
    block = ciphertext[i:i+16]
    pt_block = bytes(c ^ k for c, k in zip(block, ks[:len(block)]))
    plaintext.extend(pt_block)

output_path = 'flag.png'
with open(output_path, 'wb') as f:
    f.write(bytes(plaintext))

print(f'Decrypted {len(plaintext)} bytes')
print(f'First 16 bytes: {bytes(plaintext[:16]).hex()}')
print(f'PNG magic ok: {plaintext[:8] == bytes([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a])}')
print(f'Saved to {output_path}')
```
---
This challenge highlighted the need for further study of cryptographic algorithms and C++ implementation details.
