---
title: "[STUDY] Server-Side Template Injection in Jinja2"
published: 2026-08-29
description: A study of how a web application firewall and a Jinja2 application interpret HTTP request bodies.
category: STUDY
tags: [dreamhack, SSTI, web]
draft: false
---

# Server-Side Template Injection
I recently developed an interest in web security. After a little over a month away from wargames, I returned to a challenge that I particularly enjoyed. I have chosen not to identify its source.

# Summary
External user -> WAF -> Flask application

The challenge concerns server-side template injection (SSTI) in Jinja2. The following diagram shows the request path in more detail:
```
client
  │ TCP/8080
  ▼
waf_guard
  │ TCP/18080
  ▼
aiohttp /preview
  │
  ▼
Jinja2 template rendering
```

The vulnerable code was in `app.py`. The `WAF` checked only a small set of patterns, so the challenge was to construct a payload that matched none of them.

# Exploit Details
### 1. Template Rendering and Request Inspection

The relevant logic in `app.py` was:
```py
source = body.decode("utf-8")
rendered = jinja_env.from_string(source).render()
```
The original code included `try`/`except` handling. The excerpt omits that handling but retains the rendering logic.

The `Dockerfile` specified the location of the flag:
```Dockerfile
COPY flag /flag
RUN chmod 444 /flag
```

During my initial static analysis of `waf_guard`, I followed the **cross-references** to `recv` in IDA.

The output of `strings` included the following names:
```bash
socket, bind, listen, accept, connect
poll, recv, send, close
fork, waitpid
memcpy, strtol
```

These names, the `Dockerfile`, and the **provided POSIX shell script** suggested that the code surrounding `recv` was the most relevant part of the `WAF`. I deferred examination of `bind`, `listen`, and `accept`.

### 2. Filter Structure
I identified the following functions in `IDA`:

| Address | Role |
|---|---|
| `0x1289` | Compare the input against one encoded blacklist pattern |
| `0x12C6` | Search for all 12 blacklist patterns at every input position |
| `0x13E4` | Create the listening socket |
| `0x1545` | Connect to the upstream server |
| `0x15F5` | Perform streaming WAF inspection and preserve the previous 15 bytes |
| `0x173E` | `send_all` |
| `0x17B2` | `poll()`-based bidirectional relay |
| `0x18FE` | `main` |

I received help with this part of the analysis. The comparison uses an `XOR` operation to check the **input buffer** against the **blacklist**.

The `blacklist` is a table extending from `0x20e0` to `0x21ac`, with a `stride` of 17 bytes per entry. Each entry contains a length, the data, and padding, in that order.

The following **C structure** represents an entry:
```c
struct pattern_entry {
    uint8_t length;
    uint8_t encoded[16];
};
```
The `LLM` apparently used `IDAPython` to decode the table. I would like to learn to use it more effectively. Although I can adapt existing examples, I do not yet feel confident using it independently.

I have omitted the full results. Both `{{` and `}}` appeared among the filtered patterns.

### 3. HTTP Chunk Framing
As noted in Section 2, the filter blocked most conventional `SSTI` syntax. I considered splitting the `TCP` payload across multiple sends. However, the `WAF` combines each new segment with the preceding 15 bytes before forwarding it, so splitting the data did not prevent detection.

The challenge title pointed to a difference in how the two components interpret the request. The `WAF` inspects the raw `wire bytes`, whereas `app.py` uses `aiohttp`, which removes the `HTTP chunk framing` before passing the `body` to the application.

The following example illustrates the distinction:
```text
1\r\n{\r\n
1\r\n{\r\n
0\r\n\r\n
```
The `WAF` sees the raw framing and does not encounter a contiguous `{{` or `}}` pattern. After **dechunking**, `aiohttp` can present these delimiters to the application.

This difference allowed the request to avoid the `WAF` blacklist. I considered encapsulating the formatting in the following function for future use:

```python
def one_byte_chunks(data: bytes) -> bytes:
    return b"".join(
        b"1\r\n" + bytes([byte]) + b"\r\n"
        for byte in data
    ) + b"0\r\n\r\n"
```

The `HTTP` request cannot rely on `Content-Length` alone. I used the following headers:
```http
Content-Type: text/plain
Transfer-Encoding: chunked
Connection: close
```

### 4. Result
I have omitted the exploit code and a more detailed summary to avoid identifying the original challenge. The server returned the following response:
```text
HTTP/1.1 200 OK
Content-Type: text/plain; charset=utf-8
Content-Length: 53
Server: Python/3.11 aiohttp/3.9.5

FLAG{I put out the fire in Woodion}
```
The request succeeded. I replaced the flag text with a line from a comic I enjoy.


### 5. Personal Reflections
I have found closing reflections difficult to write since at least elementary school.

On a separate note, I enjoyed the multiplayer mode in Modern Warfare 4 more than I expected. The campaign appeared unlikely to be complete until later, so I decided to leave it aside during the open beta.
