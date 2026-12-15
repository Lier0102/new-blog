---
title: "[RAT] Even Grandma and Grandpa are dancing~"
published: 2026-11-17
description: Persistence, disguise, and TCC friction in the macOS RAT project — days two and three.
category: Viruses
tags: [RAT]
lang: en
draft: false
---

# The Last Few Days
I have been working on this, but I did not want to spend that time writing a post. Now feels like a good time to catch up.  
Once I had built it, I began to wonder: how would it stick around?  
And why would someone mistake it for something else and install it in the first place?  

I figured the whole experience, from installation to everyday use, would have to be boring enough that nobody would give it a second thought.  
I am fairly sure of that. Less sure I have the skills to pull it off.  

In the end, the hardest part was the disguise. What was this thing supposed to look like?  
That is a long way from where I started. I have honestly lost the thread a little.  

I do not think I can share the code, but I do want to write down what I ran into.  
It might as well be useful to somebody, right?  

# Day 2  
By then I had the structure sketched out. I thought it over a bit and started writing code.  
The part acting as the C2 server would be `Python`,  
the functional implementation (the implant) would have its basic loop in C and ObjC,  
and then the dropper/loader and so on — if that was the plan,

the modules would include keylogging (`CGEventTap`) and persistence through a **LaunchAgent**.  
The LaunchAgent in particular is the thing that replaces cron; it looked difficult to establish persistence without going through it.  

The C2 server, `c2.py`, call it whatever — that component.  
I decided to use `Flask`, but in an `API-less` form, satisfying the requirement with the `stdlib`:  
`http.server` including TLS, a task queue, and roughly that.  

I would create `persist.m` to prepare the `plist` template to feed the `LaunchAgent`,  
and put the `CGEventTap` into `keylog.m`.  
Screen recording and camera recording did not come to mind; screen capture was  
a matter of `screenshot.m`, `CGWindowListCreateImage`, or simply using the built-in screenshot functionality.  

The `C2` server would use a self-signed certificate, and I needed a reasonably standardized `API` structure.  
Instead, the shape of a `Response` had to be easy to parse and use immediately on the receiving side (installed inside the victim's device), so I settled on  
```json
{tasks: [...]}
```

In other words, I fixed the communication format as something simple: `JSON`, or a `blob` form.  
The reason I considered blobs is that I do not only need files of small size.  
Say, a backup the victim has, or some compressed archive — that kind of thing?  

Back to the point: what makes screenshots a problem is, of course, **TCC**. It just keeps coming up.  
The flow is: call the screenshot function → convert → base64, send, decode the base64, the attacker views it.  
That is the natural flow. It simply is, honestly..  

But it is not as if there is no way to satisfy TCC while melting past it.  
I am not talking about something like `/usr/sbin/screencapture -x /tmp/x.png`.  

A raw `cli` binary inherits the `TCC` grants of its parent, which means one can smuggle it in under an already-approved parent. That is the point.  
So I thought I could build a .app bundle and supply a .plist.  

Screenshots, keystrokes... whatever I looked at, there it was again. TCC. TCC. tCc??!?!?!?  

This keylogger also needs run-at-startup persistence above all, so it has to go into the `LaunchAgent` as well.  
How???? For now, I brainstormed the approaches below.  

1. Put in a `plist`. Just `~/Library/LaunchAgents/$UID` like that. Setting `RunAtLoad` and `KeepAlive` is enough.  
Loading can be done with `launchctl bootstrap gui/$UI`.  

2. Put it somewhere less likely to be caught, like `~/Library/Application Support/...`. `chflags hidden [whatever]`  

3. `osascript` — but this likewise triggers TCC. It seemed to be the kind of thing that triggers TCC no matter what you do with it. Excluded.  

4. Injection into a shell profile, something like `~/.zshrc`  

5. A Chrome extension?? << but that leaves the chain  

But if it is TCC, TCC all the time — could one not simply phish the prompt (the warning dialog)? Act as if Chrome is asking for something, and then have the RAT take it. In that style, could the keychain and everything else not all be taken? That is what I wondered.  

Fortunately, the clipboard did not require TCC — no, wait: from 15.4 onward, everything running in the background requires confirmation.  

And there went another day of scratching my head. I did have a life outside this thing, too.  

# Day 3  
So what would it take to become free of antivirus and analysis tools?  
It seemed possible to detect being debugged fairly simply using `ptrace`, `sysctl`, and the like,  
and `sysctl` can also be used to inspect and check the `VM` state.  
As for other strange tools, I do not know many, so this remains an open question.  
For string encryption, **XOR/RC4**, decrypted at runtime, should do,  
and for obfuscation, beyond jitter,, I do not know much.  
Ad-hoc signing should make it run, I think,,  
ah, but Gatekeeper would probably block that.  

Hmm.. let me define the endpoints first, then:  
```텍스트임
POST /api/v1/beacon - implant check-in; returns results and tasks
GET /api/v1/task/<id>/file - download exfiltrated data
POST /api/v1/upload/<id> - sends data to the implant
```

And that is day three. A lot of things to get stuck on...
