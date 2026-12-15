---
title: "[RAT] Even Grandma and Grandpa are dancing~"
published: 2026-11-17
description: I love playing with a RAT
category: Viruses
tags: [RAT]
lang: ko
draft: false
---

# The last few days...
I've been working on this, but I didn't want to spend that time writing a post. Now feels like a good time to catch up.  
Once I'd built it, I got to wondering: how would it stick around?  
And why would someone mistake it for something else and install it in the first place?  

I figured the whole experience, from installation to everyday use, would have to be boring enough that nobody would give it a second thought.  
I'm pretty sure of that. Less sure I've got the skills to pull it off.  

In the end, the hardest part was the disguise. What was this thing supposed to look like?  
That's a long way from where I started. I've honestly lost the thread a bit.  

I don't think I can share the code, but I do want to write down what I ran into.  
Might as well make this useful to somebody, right?  

# Day 2  
By then I had the structure sketched out. I thought it over a bit and started writing code.  
C2 Server 역할을 하는 부분은 `Python`으로,  
기능 구현은(임플란트) C, ObjC로 기본 루프짜고,  
드로퍼/로더 등등, 이런 계획이 있었다면,  

모듈에 넣을 키로깅(CGEventTap), **LaunchAgent**를 이용해 지속성 확보.  
특히 런치에이전트가 cron을 대체하는 친구다. 얘를 거치지 않고 지속성을 두긴 어려워 보였다.  

C2서버, `c2.py`, 뭐 아무거나, 이 친구.  
`flask`를 쓰기로 했다. 그런데 `API-less` 형태로, 그리고 `stdlib`을 만족하는  
TLS를 포함한 `http.server`, 작업 큐, 정도.  

`persist.m` 을 만들어 `LaunchAgent`에게 먹일 `plist` 템플릿을 준비하고  
`keylog.m` 에 `CGEventTap`을 넣는다.  
화면 녹화, 카메라 녹화는 생각이 나지 않았고, 화면 캡쳐는  
`screenshot.m`, `CGWindowListCreateImage`, 또는 그냥 스크린캡쳐 기능을 쓰면 되는 일.  

`C2`서버에는 자체 서명 인증서를 쓰고, 적당히 규격화된 `API` 구조를 생각할 필요가 있었다.  
대신 `Response`의 형태는 받는 쪽(피해자 장치 내에 설치된)에서 바로바로 쉽게 파싱해 써야 하기 때문에,  
```json
{tasks: [...]}
```
로 갔다.  

즉, 통신 형태는 쉽게, `JSON` 또는 `덩어리` 형태라는 것을 확정했다.  
덩어리를 고려한 이유는, 크기가 작은 파일만을 내가 필요로 하지 않기 때문이다.  
가령 피해자가 가진 백업이라던가, 어떤 압축파일이라던가, 이런 거?  

다시 돌아와서, 스샷이 문제가 되는 것, 바로 **TCC**다. 계속 나옴 그냥.  
흐름은 사진 찍는 거 호출 -> 변환 -> base64, 전송, base64 디코딩, 공격자가 보기.  
이게 자연스럽다. 그냥 그렇다고 ㅉㅉ..  

그런데, TCC를 만족시키면서 녹여내리는 방법이 없는 건 또 아니다.  
`/usr/sbin/screencapture -x /tmp/x.png` 같은 얘길 하는 게 아니다.  

날 것의, `cli` 바이너리는 그 위 부모의 `TCC`를 물려받는데, 이 뜻은 밀입국을 하면 된다, 그 얘기이다.  
그래서 나는 .app 번들을 만들고, .plist를 넣어주면 될 거라고 생각했다.  

Screenshots, keystrokes... whatever I looked at, there it was again. TCC. TCC. tCc??!?!?!?  

또 이 키로거는 시작 시 실행되어야 하는 지속성이 무엇보다 중요해서, `LaunchAgent`한테도 넣어야 한다.  
어떻게???? 일단 방법은 아래와 같이 생각해봤다.  

1. `plist`를 넣어. 걍 `~/Library/LaunchAgents/$UID` 이렇게. `RunAtLoad`랑 `KeepAlive` 두면 된다.  
로딩은 `launchctl bootstrap gui/$UI`로 하면 된다.  

2. `~/Library/Application Support/...` 처럼 좀 안 걸릴 만한 곳에 넣는다. `chflags hidden [어쩌고]`  

3. `osascript` < 근데 이건 마찬가지로 TCC 유발함. 그냥 별짓을 다하면서 TCC 유발하는 놈이라 봄. 제외.  

4. 쉘 프로필에 주입(`~/.zshrc`) 같은 거  

5. 크롬 확장프로그램?? << 근데 이건 체인에서 벗어남  

근데 TCC, TCC하는데 걍 프롬프트(경고창) 피싱하면 되는 거 아님? 막 크롬에서 요구하는 것처럼 한 다음  
RAT이 가져가는 거지. 이런 식이면 키체인이고 뭐고 다 딸 수 있는 거 아닌가, 싶었음.  

다행히 클립보드 쪽은 TCC가 필요 없었는데, 아니 15.4부터는 백그라운드에서 돌아가는 모든 애들이 확인을 요구함.  

And there went another day of scratching my head. I did have a life outside this thing, too.  

# Day 3
그럼 백신이나 분석하는 애들, 에게서 자유로워 지려면 뭘 해야 할까.  
간단하게 `ptrace`, `sysctl`, 등을 활용해 디버깅 당하는 지 볼 수 있을 것 같고,  
`sysctl`로 `VM` 보고 확인도 가능하고  
뭐 다른 이상한 도구, 좀 많이 몰라서 이건 미지수.  
문자열 암호화, **XOR/RC4**, 런타임에 복호화하면 될 듯,  
난독화는 지터,, 말곤 모름.  
에드혹 싸인 넣어서 실행되게 만들면 될 것 같고,,  
아 근데 게이트키퍼한테 막힐듯  

음.. 엔드포인트부터 정하겠다, 해서  
```텍스트임
POST /api/v1/beacon - 임플란트 체크인, 결과 및 할 일 반환
GET /api/v1/task/<id>/file - 유출된 거 다운
POST /api/v1/upload/<id> - 임플란트에게 보내는 역할
```

And that's day three. A lot of things to get stuck on...
