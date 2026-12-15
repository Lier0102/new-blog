---
title: "[pwnable.kr] coin1"
published: 2026-10-05
description: Automating the identification of counterfeit coins with binary search in the pwnable.kr coin1 challenge.
category: CTF
tags: [pwnable.kr, study]
draft: false
---

# [pwnable.kr] coin1
I returned to the challenge series after spending the holiday playing games. I found that I preferred playing on a console such as the PS4 to playing on a phone or PC.

The central task in `coin1` is **automation**. The server presents 100 consecutive puzzles, each of which requires identifying a counterfeit coin.

The server provides the following rules:
```bash

        ---------------------------------------------------
        -              Shall we play a game?              -
        ---------------------------------------------------

        You have given some gold coins in your hand
        however, there is one counterfeit coin among them
        counterfeit coin looks exactly same as real coin
        however, its weight is different from real one
        real coin weighs 10, counterfeit coin weighes 9
        help me to find the counterfeit coin with a scale
        if you find 100 counterfeit coins, you will get reward :)
        FYI, you have 500 seconds.

        - How to play -
        1. you get a number of coins (N) and number of chances (C)
        2. then you specify a set of index numbers of coins to be weighed
        3. you get the weight information
        4. 2~3 repeats C time, then you give the answer

        - Example -
        [Server] N=4 C=2        # find counterfeit among 4 coins with 2 trial
        [Client] 0 1            # weigh first and second coin
        [Server] 20             # scale result : 20
        [Client] 3              # weigh fourth coin
        [Server] 10             # scale result : 10
        [Client] 2              # counterfeit coin is third!
        [Server] Correct!

        - Ready? starting in 3 sec... -
        
```

Each round contains one counterfeit coin. The example suggests a binary search: a single weighing distinguishes which half of the candidate set contains the lighter coin.

**[GeeksForGeeks - Binary Search](https://www.geeksforgeeks.org/dsa/binary-search/)**  

In my initial implementation with `pwntools`, the input repeatedly became garbled partway through a session. I therefore switched to Python sockets for the implementation below.

```python
#!/usr/bin/env python3
import re
import socket

HOST = "pwnable.kr"
PORT = 10009
ROUND_RE = re.compile(rb"^N=(\d+) C=(\d+)")

def main() -> None:
    with socket.create_connection((HOST, PORT)) as sock:
        stream = sock.makefile("rwb", buffering=0)
        transcript = bytearray()

        for round_number in range(1, 101):
            match = None
            while match is None:
                header = stream.readline()
                if not header:
                    raise EOFError(transcript.decode(errors="replace"))
                transcript.extend(header)
                match = ROUND_RE.search(header)

            n, chances = map(int, match.groups())
            candidates = list(range(n))

            for _ in range(chances):
                if len(candidates) > 1:
                    weighed = candidates[: len(candidates) // 2]
                else:
                    # The server still expects exactly C weighings.
                    weighed = candidates

                query = " ".join(map(str, weighed)).encode() + b"\n"
                stream.write(query)
                response = stream.readline()
                if not response:
                    raise EOFError(transcript.decode(errors="replace"))
                transcript.extend(response)
                weight = int(response.strip())

                if len(candidates) > 1:
                    if weight == 10 * len(weighed) - 1:
                        candidates = weighed
                    else:
                        candidates = candidates[len(weighed) :]

            stream.write(f"{candidates[0]}\n".encode())
            verdict = stream.readline()
            if not verdict:
                raise EOFError(transcript.decode(errors="replace"))
            transcript.extend(verdict)
            if b"Correct" not in verdict:
                raise RuntimeError(verdict.decode(errors="replace").strip())
            print(f"[{round_number:3}/100] Correct", flush=True)

        sock.settimeout(2)
        try:
            while True:
                line = stream.readline()
                if not line:
                    break
                transcript.extend(line)
        except (TimeoutError, socket.timeout):
            pass

        tail = transcript.decode(errors="replace")
        marker = tail.rfind("Correct")
        print(tail[marker + len("Correct") :].strip())


if __name__ == "__main__":
    main()
```

### Personal note
During the holiday, I also tried *The Last of Us Remastered*. I enjoyed it more than I expected and look forward to continuing it.
