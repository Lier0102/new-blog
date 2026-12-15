---
title: "[Heap] Fastbin Dup in a Note Management Challenge"
published: 2026-04-13
description: An experimental study of fastbin duplication and allocator state transitions in a lab challenge.
category: HEAP
tags: [study, heap]
draft: false
---

# Fastbin Duplication
This study examines the allocator state transitions on which the fastbin duplication technique depends.

The discussion concerns `glibc 2.31+`.
It focuses on the primitive and its constraints. Earlier allocator versions require separate analysis.

While organizing material for a book, I found that I needed to revisit this concept. This post records that review.

---

When a challenge uses `calloc()`, the relevant allocator paths and bin states still require careful review.

At a high level, the challenge follows four steps:

1. Fill the tcache bin for the relevant size class.
2. Free an additional chunk of that size so it enters the fastbin.
3. Inspect the fastbin forward pointer (`fd`) and derive the mask used in the exploit.
4. Use the resulting chunk state to perform the intended write.

The exact details of the final step depend on the challenge's allocation and update operations, but the overall sequence remains the same.

---

The review challenge provided four operations:

- Create
- Read
- Update
- Delete

These operations formed a conventional `note` management interface.
The vulnerabilities were readily apparent, and the challenge primarily tested knowledge of the underlying theory.

The absence of `PIE` further simplified the exercise.

During chunk manipulation, the challenge's `update` operation provides a way to write a value to the relevant address.


---
```c
struct note {
    size_t size;
    char *ptr;
};
```

I reconstructed the structure above from the challenge code.
It represents a single note.

The first eight bytes store the size, and the next eight store the chunk address.
The pointer therefore identifies a memory region of `size` bytes.

The code defines ten note entries.

The program also contains an internal `get_shell` function.

The `delete` operation calls `free()` without resetting the stored pointer.

---

# Challenge Analysis

The solution follows this sequence:

1. Create the initial chunk at note index 0.
2. Free the chunks at indices 1 through 7 to fill the tcache bin.
3. Free the chunk at index 8 so that it enters the fastbin, then read its `fd` value to derive the mask.

The fake chunk is placed immediately before the note structure in `.bss`. Because it overlaps the area preceding note index 0, an allocation from this location covers `note[0].ptr` and `note[1].size`.

The initial chunk has a size of `0x20`, and `note[0].size` must retain that value. The subsequent steps do not depend on the original value of `note[1].size`.

The write targets **`puts@GOT`**, which is later changed to **`get_shell()`**. The menu invokes the relevant function when it is displayed, so the replacement redirects that call. The `0x20` size also determines the required padding.

The following excerpts are from the challenge solution.

---

# Code Excerpts
```py
create(0, 0x20, b"A" * 0x20)
for i in range(1, 9):
    create(i, 0x10, bytes([0x40 + i]) * 0x10)
```

```py
for i in range(1, 8):
    delete(i)
delete(8)

mask = u64(read_note(8).ljust(8, b"\x00"))
```

```py
update(8, p64(fake_chunk ^ mask) + b"P" * 8)
```

```py
create(1, 0x10, b"B" * 0x10)
create(2, 0x10, p64(puts_got) + p64(0))
```

```py
update(0, p64(get_shell).ljust(0x20, b"Q"))
```
