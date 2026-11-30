# Bankai Blog

기존 Markdown과 글 주소를 사용하는 정적 Astro 블로그입니다. BOARD는 발행일순 전체 글, WORKS는 선별한 작업, ABOUT은 프로필입니다.

## 로컬에서 보기

저장소 루트에서 `pnpm install --frozen-lockfile` 후 `pnpm dev`를 실행합니다. `pnpm build`는 사이트와 본문 검색용 Pagefind 색인을 만들고, `pnpm preview`는 그 결과를 로컬에서 엽니다. 이 명령들로는 배포되지 않습니다.

이미 빌드된 `dist/`가 있다면 의존성 설치 없이 `python3 -m http.server 4321 --bind 127.0.0.1 --directory dist`로도 볼 수 있습니다. 브라우저에서 `http://127.0.0.1:4321/`를 열고, 끝나면 `Ctrl+C`로 종료하세요.

## 홈 사진 교체

- 현재 로컬 시안은 [Pinterest 후보 01 · Lain / Layer 04](https://kr.pinterest.com/pin/13721973859375009/)입니다. [후보 갤러리](design-references/pinterest-board/index.html)에 10개의 개별 이미지와 핀 출처가 있습니다. 핀의 공개 여부는 외부 블로그 게재 허가가 아닙니다. 이 시안으로 배포하기 전에는 권리자의 허락을 확인하거나 사용 가능한 이미지로 교체하세요.
- **데스크톱 전단**: 현재 [세로 이미지](public/bankai/lain-layer04.webp)는 736 × 998px입니다. 새 사진을 준비한다면 1200 × 1800px 정도를 권장합니다.
- **모바일 배너**: 현재 [가로 크롭](public/bankai/lain-layer04-strip.webp)은 같은 그림에서 두 눈을 중심으로 자른 610 × 111px입니다. 새 사진은 1200 × 250px 정도를 권장하며, 390px 화면에서 사진 띠는 약 70px입니다.
- **이전 전단으로 복원**: [설정](src/config.ts)의 `boardArt.desktop`과 `mobile`을 각각 `/bankai/flyer.webp`, `/bankai/flyer-strip.webp`로, `desktopPosition`과 `mobilePosition`을 `50% 30%`, `50% 22%`로 바꾸세요. 이전 이미지 두 장은 그대로 보존했습니다.
- 파일명이나 포맷을 바꾸거나 초점을 옮기려면 `src/config.ts`의 `boardArt`를 수정하세요. `desktop`과 `mobile`은 `public`을 뺀 경로입니다. `mobile: ""`로 두면 사진 한 장을 함께 쓰며 `mobilePosition`으로 잘라낼 위치를 정할 수 있습니다. 정보성 사진은 `alt`도 채워 주세요.
- 사진만 교체해도 타이포, 체크무늬, 내비게이션과 글 목록은 그대로 유지됩니다. WORKS의 디자인 기록 이미지는 홈 사진과 독립적입니다.

## 콘텐츠

`src/content/posts/`의 Markdown, 발행일과 slug가 게시판·검색·RSS의 원본입니다. `src/utils/bankai.ts`는 일부 글의 표지 제목만 정리하며 URL을 바꾸지 않습니다. 게시판은 페이지당 8개를 표시하므로 시안의 예시 글 순서와 다를 수 있습니다. 초안을 로컬에서만 확인하려면 `SHOW_DRAFTS=true pnpm dev`를 사용하세요. 글 페이지에서는 코드 상자 안에서만 가로로 스크롤할 수 있습니다. 코드가 화면보다 넓을 때만 상단에 `↔ Scroll`이 표시됩니다.

사이트의 기본 문서 언어는 영어(`en`)입니다. 한국어가 주된 글은 Markdown 맨 위의 frontmatter에 `lang: ko`를 지정하세요. 이 값이 글의 HTML `lang`과 구조화 데이터의 `inLanguage`에 함께 적용됩니다.

코드 렌더링 플러그인을 바꾼 뒤에도 예전 코드 라벨이 보인다면 `pnpm exec astro sync --force`로 Markdown 캐시를 갱신하고 다시 빌드하세요.
