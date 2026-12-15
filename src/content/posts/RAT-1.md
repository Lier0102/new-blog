---
title: "[RAT] Been eating okay?"
published: 2026-11-12
description: Resuming this blog with a macOS RAT development project — motivation, architecture, and the initial design.
category: Viruses
tags: [RAT]
lang: en
draft: false
---

It has been a while. This post is somewhat unpolished, written to ease myself back into the habit of writing. I will make time to organize the structure properly soon.  
In the meantime, feel free to use these notes as a reference.

# RAT?
What is a RAT?
RAT is short for Remote Access Trojan.  
> A RAT can spy on people through their webcams, record keystrokes, steal files, and take control of a system.  

The one everybody knows is **njRAT**. It is probably harder to find someone who has not heard of it.  
That brings back memories. Especially the Discord part...  

So that is my project for the next hundred days. There, I have decided.  
I had never tried anything like this on macOS, and I had heard it was hard. That is why I picked it.  

Everything from here on out is for educational purposes. I am not taking responsibility for what anyone does with it.  
Here goes.  

# Questions  
I will inevitably get bored and quit. How do I keep going? → Use AI.  
How do I use AI? → Use it well.  

## Architecture and Tech Stack
There are TCC permissions, SIP bypasses, and various other considerations, plus M-series and Intel chips to account for.  
I considered Objective-C/C and Swift.  

I am on an M-series Mac, so that settles that one.  
Do I really need a SIP bypass?  
Swift? I have never written a line of it. Moving on.  
In the end, because the goals were TCC permissions and simply getting the program to run first, I started development in ObjC/C.  
I usually hand-code in Python out of habit, so after weighing where it would fit, I decided to place it on the functional side.  

The resulting architecture looks like this:  
I like multi-stage designs. A lot!!!!
Dropper → implant with a beacon → modules.  

I chose it because it is the most modern structure.  

The module side covers spawning a shell, exfiltrating files, screen capture, keylogging, microphone/camera access, maintaining persistence, TCC prompt handling (the warning dialog macOS shows when sensitive data is accessed), keychain extraction, and more.  

Anyone who has used a Mac knows the biggest problem is TCC consent. Can it not be bypassed without showing the prompt at all?  
It can. Full Disk Access, or root with SIP disabled, or some zero-day I do not know about would do it — but that zero-day is, at least, not one I know.  

Code signing alone? There is no way that is enough; Gatekeeper blocks it outright.  

I started out assuming I had somehow solved all of that. In hindsight, I got ahead of myself.  

The C2 server is implemented in Python 3, using HTTPS with a DNS fallback.  
Its role is to wait, enqueue tasks, and export stored data — roughly that much?  

The implant is the main component, implemented in C/ObjC: the beacon loop, TCC detection, and so on. Um... yes, that.  

The dropper and loader are responsible for making the initial installation persist.  

The second dropper (more precisely, what is usually called a stager)  
is a curl/bash or osascript one-liner for initial execution.  

The initial layout is as follows:  
```bash
macrat/
├── server/
│   ├── c2.py            # C2 server
│   └── certs/gen.sh     # self-signed cert gen
├── implant/
│   ├── implant.m        # main (ObjC for the good APIs)
│   ├── keylog.m         # CGEventTap
│   ├── persist.m        # LaunchAgent
│   ├── crypto.m         # AES-GCM wrapper
│   └── build.sh
├── loader/
│   └── stage1.sh        # curl|bash stager
└── README.md            # build + op notes
```

That is it for today. Building this is more fun than writing it up. I will come back tomorrow and finish the post.

## Core Features

## Payloads and Modules

## AV Bypass & Obfuscation

## Build + Deployment

