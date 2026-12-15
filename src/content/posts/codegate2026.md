---
title: "[CODEGATE 2026 Junior Qualifiers] A Retrospective"
published: 2026-03-29
description: How preparation, scheduling, and challenge selection shaped my 26th-place finish in the CODEGATE 2026 Junior qualifiers.
category: CTF
tags: [CTF, writeup, codegate2026]
draft: false
---

# CODEGATE 2026 Junior Qualifiers: A Retrospective

I finished the preliminary round in **26th place**, one position short of qualifying. The narrow margin prompted me to examine how I had prepared, allocated my time, and selected challenges.

<!--more-->

## Initial conditions

The competition began at 09:00 KST on Sunday. A mandatory school lecture ran from 09:00 to 12:30, limiting my time in the opening hours. I began working during a break and completed my first challenge near the end of the first class period. I ranked around 50th at that point.

This was my first year of regular CTF participation. I had generally finished outside the top 200, so I had not expected to place in the top 30. Missing qualification was disappointing, but 26th place represented a clear improvement.

## Challenge selection

I concentrated on reverse engineering and binary exploitation, the categories in which I could assess program behavior most efficiently. The early `rev` and `pwn` challenges had concise implementations and relatively clear solution paths. I had solved four challenges by the time I captured the first screenshot.

<a href="https://ibb.co/WNqB2h1k"><img src="https://i.ibb.co/9mzyrDjb/Screenshot-2026-03-30-at-9-17-43-AM.png" alt="Codegate scoreboard during the preliminary round" border="0"></a>

My main strategic error was how I allocated my time. I skipped lunch and then investigated `welcomeflag`, a `misc` challenge whose title suggested a quick solution. I made little progress. In retrospect, I should have set a time limit and returned to a more familiar category when that time elapsed.

Later that afternoon, I used a large language model (LLM) to assist with web challenges while I continued analyzing `rev` and `pwn` tasks. This division of work helped, but the solve count alone obscures how much time I spent providing context and verifying the model’s hypotheses.

<a href="https://ibb.co/VWhyWVwC"><img src="https://i.ibb.co/RpMnp2j6/Screenshot-2026-03-30-at-9-19-20-AM.png" alt="Codegate scoreboard after lunch" border="0"></a>

## Late-stage performance

At approximately 16:00, I completed several challenges in quick succession. After solving `greybox`, I should have continued with `pwn`. Instead, I spent roughly four hours switching among cryptography, web, `misc`, and `pwn`, leaving less time for sustained analysis in each category.

In the final phase, I returned to `cobweb`, a `pwn` challenge I had nearly completed earlier. A collaborator solved a web challenge during the same period. I recorded another `pwn` solve at 23:58, two minutes before the contest ended.

<a href="https://ibb.co/NgJZsYDs"><img src="https://i.ibb.co/hx4Dy8Qy/Screenshot-2026-03-30-at-9-20-44-AM.png" alt="Codegate scoreboard during the final phase" border="0"></a>

My projected score was close to the qualifying threshold, but the participant in 25th place had also solved another challenge. With only two minutes left, I had no realistic prospect of validating and submitting another solution. I finished 26th.

## Lessons learned

Three observations follow from this attempt:

1. Cryptography was the largest gap in my preparation. Even modest prior practice might have helped me solve one more challenge.
2. Context switching was more costly than the difficulty of any single challenge. A category should be abandoned only after recording the current hypothesis and setting an explicit condition for returning.
3. LLM output should be treated as untrusted experimental input. It can widen the search space, but every claim still requires local verification.

The school schedule and the narrow qualifying margin affected the result, but neither was within my control. Practicing cryptography and setting firmer time limits for each challenge would likely have made the greatest difference.
