---
title: "[pwnable.kr] collision"
published: 2026-09-23
description: Deriving an input for the additive hash in the pwnable.kr collision challenge.
category: CTF
tags: [pwnable.kr, study]
draft: false
---

# Hash Collision
A hash collision occurs when two different inputs—whether by accident or design—produce the same hash.  
The `collision` challenge illustrates this property with an additive hash.

# Solution

The objective is to find an input for which `check_password` returns `0x21DD09EC`. The function reinterprets the `const char *` buffer as an `int *` and stores the sum of five integers in `res`. Several inputs may satisfy this condition. I derived one by working backward from the target sum.
```c
// check_password
unsigned long hashcode = 0x21DD09EC;
unsigned long check_password(const char* p){
	int* ip = (int*)p;
	int i;
	int res=0;
	// Five 4-byte chunks
	for(i=0; i<5; i++){
		res += ip[i];
	}
	return res;
}
```

I first checked whether five equal integers could sum to the target:
```py
✗ python3
Python 3.14.7 (main, Aug  5 2026, 10:29:49) [Clang 21.0.0 (clang-2100.1.1.101)] on darwin
Type "help", "copyright", "credits" or "license" for more information.
>>> a=0x21DD09EC
>>> print(a/5)
113626824.8
>>> print(a%5)
4
>>>
```

Division by five leaves a remainder of four. I used `0x21DD09EC // 0x5` for the first four values and `0x21DD09EC // 0x5 + 0x21DD09EC % 0x5` for the fifth.

I used the following program to verify the resulting values:
```c
// solve.c
#include <stdio.h>
#include <string.h>

unsigned long check_password(unsigned long target, char* out) {
    int *ip = (int *)out;

    int quot = (int)target / 5;
    int remain = (int)target % 5;

    for (int i = 0; i < 4; i++) {
        ip[i] = quot;
    }
    ip[4] = quot + remain;
}

int main(int *argc, char **argv) {
    unsigned long hashcode = 0x21DD09EC;
    char ans[21] = {'\0'};
    check_password(hashcode, ans);

    int *ip = (int *)ans;
    
    for (int i = 0; i < 5; i++) {
        printf("ip[%d] : 0x%08x (%d)", i, ip[i], ip[i]);
    }

    return 0;
}
```

At the time of writing, I connected to the challenge server with `nc pwnable.kr 10002` and ran the following command:
```py
./col "$(python3 -c 'import struct, sys; q, r = divmod(0x21DD09EC, 5); sys.stdout.buffer.write(struct.pack("<I", q) * 4 + struct.pack("<I", q + r))')"
```

I particularly enjoyed the arithmetic aspect of this challenge.
