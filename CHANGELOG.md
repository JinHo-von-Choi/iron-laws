# 변경 이력

형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/)를 따르고, 버전은 [유의적 버전](https://semver.org/lang/ko/)을 따릅니다.
보고서 JSON의 `schema_version`은 도구 버전과 별개로 [docs/REPORT_FORMATS.md](docs/REPORT_FORMATS.md)의 호환 정책을 따릅니다.

## [Unreleased]

## [1.16.0] - 2026-12-29

### Changed

- `stage`를 정하지 않은 프로젝트에서 `확인 필요` 지적이 더는 통과를 막지 않는다. `fail_on` 이상의 확정 지적만 막고, 막지 않은 `확인 필요` 지적은 건수를 알린다. 이전처럼 막으려면 설정에 `block_review: true`를 적는다. `확인 필요` 지적 때문에 실패하던 CI는 통과로 바뀔 수 있다.
- 에이전트 편집 훅도 같은 기준으로 막는다. Claude Code에는 막지 않은 `확인 필요` 지적을 세션에서 한 번씩 알린다.
- 기준선이 없는 git 저장소에서 편집 훅은 세션이 시작한 커밋에 없던 지적만 막는다. 원래 있던 지적은 막지 않고 건수만 한 번 알린다. git 저장소가 아니면 이전처럼 모든 지적을 본다.
- 기준선 없이 `check`가 실패하면 먼저 고칠 CRITICAL 확정 지적, 기준선을 만드는 명령, `.gitignore`에 걸리는 파일을 점검했는지를 알려 준다.
- 보고서 형식 1.11: `metadata.stage_policy`와 `metadata.stage_advisory_count`를 `stage`가 없는 보고서에도 적는다. 독립 검증기는 이 항목이 없는 이전 보고서를 이전 기준으로 검증한다.
- `check`(MCP)의 응답에 `not_blocking`을 더한다. 통과를 막지 않은 지적의 안내이며 없으면 빈 글이다.
- 예외를 넘기는 코드(IL-301)의 등급을 나눈다. 구체적인 예외 이름을 적고 기본값을 돌려주는 코드, 한두 줄의 `JSON.parse`·`new URL`·파일 조회를 감싼 catch, Rust의 `NotFound` 갈래는 `확인 필요`로 낸다. 모든 예외를 잡아 흔적 없이 넘기는 코드는 확정으로 남고, Go에서 error를 돌려주는 함수가 오류를 받고 `nil`을 돌려주는 코드도 확정한다.
- 경로를 이어 붙이거나 객체로 만들기만 하는 호출(`path.join`, `os.path.join`, `Path`, `filepath.Join` 등)은 `확인 필요`로 내고, 그 경로로 파일을 여는 호출에서 확정한다(IL-502). Java의 `new URI`와 C#의 `new Uri`도 같은 함수에서 요청을 보내지 않으면 `확인 필요`로 낸다(IL-506).
- 취약한 해시(IL-102)가 비밀번호나 서명을 다루는 자리가 아니거나 TOTP, HMAC-SHA1처럼 규격이 알고리즘을 정한 자리면 `확인 필요`로 낸다.
- 시험 코드와 CI 서비스의 비밀번호(IL-101), CI 작업 안의 권한 변경(IL-114), 조건과 이유를 적은 시험 건너뛰기(IL-302)는 `확인 필요`로 낸다.
- 개발·시험·예시용 파일에 적은 비밀번호와 기본값(IL-101, IL-111, AI-102, AI-104), 같은 컴퓨터에만 접속하는 주소의 비밀번호, 가짜라고 적힌 값, 본문이 실제 키보다 짧은 개인키, 끝의 검사값이 맞지 않는 GitHub 토큰은 `확인 필요`로 낸다.
- Rust의 `#[cfg(test)]` 모듈에서 나온 확정 지적은 `확인 필요`로 낸다. 시험 파일을 함께 보는 규칙은 그대로다.
- `App.Core.Test`, `App.IntegrationTests` 같은 C# 시험 프로젝트 폴더와 `e2e`, `cypress`, `playwright` 폴더를 `tests` 폴더와 같은 시험 코드로 본다.
- 조건을 켜야만 인증서 검증을 끄는 코드(IL-106), 고를 수 있는 암호의 이름만 정하는 상수(IL-102), 경로를 검사하는 함수를 거친 값(IL-502), 다른 명령이나 파일로 넘기는 CI 비밀값의 `echo`(AI-110)는 `확인 필요`로 낸다.
- 다음 규칙은 판정이 바뀌어 판 번호가 올랐다. 기준선에 든 이 규칙들의 항목은 `확인 필요` 상태로 바뀌므로, 살펴본 뒤 기준선을 갱신한다: IL-101, IL-102, IL-104, IL-106, IL-108, IL-111, IL-114, IL-301, IL-302, IL-303, IL-501, IL-502, IL-503, IL-504, IL-505, IL-506, IL-507, IL-508, IL-511, IL-512, IL-513, IL-515, IL-520, IL-527, IL-533, IL-535, IL-536, AI-101, AI-102, AI-103, AI-104, AI-110, AI-112, AI-113, AI-124, AI-125, AIA-102, AIA-104.

### Added

- `check --format json`은 통과 여부를 종료코드로 알리면서 보고서를 JSON으로 출력한다.
- `check --only IL-501,IL-504`는 고른 규칙의 지적만 보여 준다. 통과 여부는 전체 지적으로 정한다.
- `iron-laws --version`
- 오철칙 자체의 취약점을 비공개로 알리는 방법을 `SECURITY.md`에 적는다. 이슈 양식은 오탐 제보와 미탐 제보로 나눈다.
- 새 규칙 네 개. 모두 `확인 필요`로 내므로 통과를 막지 않는다.
  - AI-130: 요청 본문, 업로드, 요청이 정한 서버의 응답, 압축을 크기 상한 없이 메모리에 읽는 코드
  - AI-131: 비밀번호나 토큰을 `curl`, `mysql` 같은 외부 명령의 인자로 넘기는 코드. 실행되는 동안 프로세스 목록에 보인다
  - AI-132: 서버에 키를 설정하지 않았을 때 빈 값끼리 비교되어 통과되는 인증 코드
  - AIA-112: 모델이 만든 코드, 코딩 에이전트, MCP 서버를 실행하면서 환경 변수를 모두 물려주는 코드
- SQL 삽입(IL-501)이 Laravel의 `DB::select`·`DB::statement`·`DB::raw`와 `whereRaw`·`orderByRaw` 계열을 찾고, `$request->input()` 같은 Laravel·Symfony 요청 값을 외부 입력으로 추적한다.
- 경로 조작(IL-502)이 gin의 `c.File`·`c.FileAttachment`·`c.SaveUploadedFile`을 찾는다.
- `.ini`와 `.cfg`를 점검한다. 접속 문자열의 비밀번호(IL-101)는 `postgresql+asyncpg://`처럼 드라이버 이름이 붙은 주소와 JDBC 주소의 `password=`에서도 찾는다.
- 라우트 함수가 매개변수로 받는 외부 입력을 추적한다. FastAPI의 라우트 매개변수와 Pydantic 모델 필드, Flask 경로 변수, Django 뷰의 경로 변수와 `self.kwargs`, NestJS의 `@Query`·`@Param`·`@Body`·`@Headers`가 대상이다. 정수·UUID·Enum·`Literal`처럼 프레임워크가 형식을 검사하는 값과 `Depends`는 뺀다. 이 프레임워크를 쓰는 프로젝트는 SQL, 명령, 경로, SSRF 등의 확정 지적이 늘 수 있다.
- SSRF(IL-506)가 `httpx`, `aiohttp`, `requests`의 클라이언트 객체로 보낸 요청을 변수 이름과 관계없이 찾는다. `client`나 `session`이라는 이름의 Redis 클라이언트나 ORM 세션은 더는 지적하지 않는다.
- 명령 실행(IL-504)이 `import { exec as run }`처럼 이름을 바꿔 가져온 함수와 `promisify(exec)`로 만든 함수를 찾는다. 어디서 온 함수인지 알 수 없는 `exec()`는 `확인 필요`로 낸다.

### Fixed

- 호스트를 코드가 정한 주소에 외부 입력이 경로나 쿼리로만 들어가면 SSRF(IL-506)와 리다이렉트(IL-507)를 확정이 아니라 `확인 필요`로 낸다(Python·JavaScript).
- 허용 목록으로 걸러낸 값을 삽입으로 지적하던 문제를 고친다. JavaScript의 `includes`·`Set.has`, Java·Kotlin·C#의 `contains`, PHP의 `in_array`, Go의 `slices.Contains`로 확인하고 벗어난 값을 돌려보내면 지적하지 않는다. 상수만 담은 표에서 꺼낸 값과 두 갈래가 모두 상수인 조건식도 같다.
- 함수가 SQL 문자열과 바인딩 값을 함께 돌려줄 때 문자열까지 외부 입력으로 보던 문제를 고친다.
- 정규식의 `exec()`를 명령 실행으로(IL-504), `Promise.all`을 SQL 실행으로(IL-501) 지적하던 문제를 고친다.
- JSON이나 일반 글로 보내는 응답을 XSS(IL-505)로 지적하던 문제를 고친다. SVG·XML 응답과 외부 라이브러리가 만든 HTML은 `확인 필요`로 낸다.
- 외부 입력이 고정된 주소의 `?` 뒤에만 들어가는 요청과 브라우저 화면 코드의 요청을 SSRF(IL-506)로 지적하지 않는다.
- 하드코딩된 비밀(IL-101)이 번역 파일의 문구, 화면 라벨, 자리표시자, 파일 경로를 비밀번호로 지적하던 문제를 고친다. `typeof password !== "string"` 같은 형식 비교(IL-108), 값을 담지 않은 이름(IL-111), 토큰 개수나 파일 경로의 기록(AI-112), 다른 설정값을 참조하는 MCP 설정(AIA-102)도 지적하지 않는다.
- 하드코딩된 비밀(IL-101)이 패키지 잠금 파일의 버전 범위, 입력 검사 규칙, 화면 주소, 클래스 이름, 이름을 되풀이한 상수를 비밀번호로 지적하던 문제를 고친다.
- 예측 가능한 난수(IL-104)는 토큰이나 비밀번호를 만드는 자리에서만 확정한다. 켜고 끄는 설정의 이름(AI-103), `/home/`으로 시작하는 화면 주소(AI-101), 값을 가리거나 비교한 결과의 기록(AI-112), SQL의 `AllUsers`라는 이름(IL-114)은 지적하지 않는다.
- 클래스로 묶은 FastAPI 라우트의 `self`를 외부 입력으로 보던 문제를 고친다. 설정에서 읽은 폴더를 다루는 코드가 경로 조작(IL-502)으로 나오던 원인이다.
- 한 조건식의 앞쪽에서 기준 폴더 안인지 검사한 경로를 뒤쪽에서 쓰는 코드와, 검사한 경로의 상위 폴더를 쓰는 코드를 경로 조작(IL-502)으로 지적하던 문제를 고친다(Java 등).
- SQLAlchemy의 `select(모델)` 계열 질의를 SQL 삽입(IL-501)으로, 함수를 감싸 넘긴 `setTimeout`을 코드 실행(IL-503)으로 지적하던 문제를 고친다.
- 인증 함수가 비어 있다는 지적(IL-303)이 생성자, `Protocol`의 선언, 추상 메서드에 나오던 문제를 고친다. 오류를 기록한 뒤 버리는 Rust의 `.inspect_err(...).ok()`는 예외를 삼킨 코드(IL-301)로 지적하지 않는다.
- 로그인과 관계없는 `reset()` 호출을 실패 기록 초기화(IL-535)로 보던 문제와, `allUsers`라는 이름의 변수나 설명글에 나온 낱말을 공개 저장소 설정(IL-114)으로 보던 문제를 고친다.
- 이 저장소를 Claude Code로 직접 열면 MCP 서버가 뜨지 않던 문제를 고친다. 플러그인으로 설치했을 때의 설정은 `.claude-plugin/mcp.json`으로 나눈다.
- 문자열이나 주석에 NUL 글자가 든 원본 코드를 이진 파일로 보고 점검하지 못하던 문제를 고친다.
- Flask `send_from_directory`에 넘긴 파일 이름을 경로 조작(IL-502)으로 지적하던 문제를 고친다. Flask가 폴더 밖으로 나가지 못하게 막는다. 폴더 인자에 외부 입력이 들어가면 그대로 지적한다.
- `url_for`와 Django `reverse`로 만든 주소로 이동하는 코드를 리다이렉트(IL-507)로 지적하던 문제를 고친다.
- LDAP(IL-508)이 `search(...)`에 넘긴 키워드 인자를 LDAP 필터로 잘못 읽던 문제를 고친다.
- 한 조건식에 저장된 역할의 비교와 요청 값의 비교가 따로 있을 때, 요청 값으로 권한을 정한다고 지적하던 문제(IL-512)를 고친다.
- 패키지 잠금 파일에 같은 패키지가 여러 버전으로 있으면 버전마다 취약점 권고와 대조한다. 전에는 마지막 버전만 확인했다(`uv.lock`, `poetry.lock`, `requirements*.txt`).
- 권고의 영향 범위에 해석할 수 없는 버전이 있으면 `영향 없음` 대신 `판정 불가`로 알린다.
- Maven 의존성을 다음 주 버전으로 올려야 할 때도 같은 주 버전 안의 수정이라고 안내하던 문제를 고친다.
- 폼피드나 U+2028 문자가 있는 파일에서 지적의 줄 번호가 뒤로 밀리던 문제를 고친다. 이런 문자가 든 기록 파일의 해시 사슬을 손상으로 판정하던 문제도 함께 고친다.
- patch가 `-- `로 시작하는 줄(SQL 주석 등)을 지우거나 더할 때 그 줄을 파일 머리줄로 읽어 검증을 거부하던 문제를 고친다.
- 에이전트 종료 직전 점검이 다시 편집한 파일을 빠뜨릴 수 있던 문제를 고친다. 파일이 상한보다 많으면 가장 최근에 편집한 파일부터 본다.
- 줄바꿈이 CRLF인 파일에서 지적의 등급과 기준선 지문이 LF일 때와 달라지던 문제를 고친다. Windows에서 git 기본 설정으로 받은 저장소도 Linux·macOS와 같은 결과가 나온다.
- Windows에서 한글처럼 ASCII가 아닌 글자가 든 경로를 에이전트 훅이 점검하지 못하던 문제를 고친다. 편집 훅은 지적 없이 통과했고, 세션 시작 훅은 오류로 끝났다.
- Windows에서 `Latest.java`처럼 이름이 `test`로 끝나는 파일을 시험 파일로 보던 문제를 고친다.
- `dockerfile`처럼 소문자로 쓴 특수 파일도 점검한다. 전에는 Windows에서만 점검했다.
- 여러 단계로 나눈 Dockerfile에서 앞 단계의 이름을 쓴 `FROM`을 버전을 고정하지 않은 이미지(AI-110)로 지적하던 문제를 고친다.
- 폴더를 열지 못하면 점검을 끝내지 못한 것으로 보고 종료코드 2로 끝낸다. 전에는 그 안의 파일을 빠뜨린 채 통과했다. 권한이 없는 폴더와, 긴 경로 지원을 켜지 않은 Windows에서 경로가 260자를 넘는 폴더가 해당한다. `.gitignore`에 걸리는 폴더는 경고만 남긴다. 점검할 폴더가 아니면 `excludes`에 적는다.
- `verify-patch`가 CRLF로 받은 저장소에 `git diff`로 만든 패치를 적용하지 못하던 문제를 고친다. git이 없으면 검증 실패가 아니라 입력 오류(종료코드 2)로 알린다.
- `--trusted-ref`가 줄바꿈만 다른 정책 파일과 `.gitignore`를 바뀐 파일로 알리던 문제를 고친다. 분석 계약, 사용자 명세, 지원 종료 자료의 해시도 줄바꿈과 관계없이 같다.
- Windows에서 승인 기록과 검증 기록의 서명이 끝나지 않던 문제를 고친다. Git for Windows가 있으면 거기에 든 `ssh-keygen`을 쓴다.
- Windows에서 `--triage-model`과 `spec draft --llm-cmd`가 역슬래시가 든 경로와 npm으로 설치한 명령을 실행하지 못하던 문제를 고친다. 지시문과 응답은 UTF-8로 주고받는다.

### Security

- Windows에서 점검 대상 폴더에 `git.exe`나 `ssh-keygen.exe`가 있으면, 그 폴더에서 `--changed-since`, `--trusted-ref` 등을 실행할 때 설치된 프로그램 대신 실행되던 문제를 고친다. 이제 외부 프로그램을 현재 폴더에서 찾지 않는다.
- 점검 대상 저장소에 장치 파일을 가리키는 링크나 FIFO가 있을 때 점검이 메모리를 계속 쓰거나 멈추던 문제를 고친다. 일반 파일이 아니면 읽지 않고 건너뛴 파일로 알린다. 설정 파일도 같다.
- `habits`의 기록 파일이나 승인 기록 자리에 심볼릭 링크가 있으면 링크가 가리키는 파일을 덮어쓰던 문제를 고친다. 링크면 쓰지 않고 종료코드 2로 끝낸다.
- `approvals prune`이 중간에 멈춰도 원래 승인 기록이 남는다.
- 에이전트 훅이 임시 폴더의 상태 폴더를 쓰기 전에 소유자와 권한을 확인한다. 다른 사용자의 폴더이거나 링크면 저장하지 않고 세션 시작 때 이유를 알린다. 7일 넘게 쓰지 않은 상태 파일은 지운다.
- MCP 서버로 점검할 때 `policies.custom_spec`, `package_index`, `eol_db`가 기준 폴더 밖을 가리키면 점검하지 않는다. 명세를 읽지 못했을 때의 오류 문구에 파일 내용을 넣지 않는다.
- 회귀 시험의 bwrap 실행기에 메모리, CPU 시간, 프로세스 수, 임시 폴더 크기 상한을 건다. 상한을 넘으면 `resource_limit`으로 판정한다.
- 회귀 시험을 돌릴 때마다 임시 폴더에 빈 파일이 남던 문제를 고친다.

## [1.15.2] - 2026-12-18

### Changed

- 큰 저장소의 점검이 빨라진다. 파일 규칙, 프로젝트 규칙, 근거 장부를 작업 프로세스로 함께 나눠 처리하고, 규칙이 쓰지 않는 파일은 구문 분석하지 않으며, 같은 함수의 값 흐름 분석을 여러 규칙이 나눠 쓴다. 지적과 판정 기준은 그대로다.
- 보고서의 `execution.cost.phase_seconds`에서 `file_rules`와 `project_rules`는 병렬로 처리할 때 시간이 겹친다. 두 값을 더하면 전체 시간보다 클 수 있다.

### Fixed

- 앞부분이나 뒷부분이 겹치는 비밀 값이 여러 개일 때 보고서에 일부 글자가 가려지지 않고 남을 수 있던 문제를 고친다. 같은 코드의 가림 결과도 실행마다 같다.
- 근거 장부가 먼저 처리한 파일에 정의된 함수의 호출하는 곳을 찾지 못해, 파일 이름의 순서에 따라 같은 호출의 판정이 달라지던 문제를 고친다.
- `--trusted-ref`를 줘도 사용자 명세, 패키지 색인, 지원 종료 자료는 작업 폴더의 것을 쓰던 문제를 고친다. 저장소 안에 있으면 기준 ref의 내용을 읽고, 기준 ref에 없으면 읽기 오류로 알린다. 에이전트 훅은 사용자 명세 파일의 편집도 알리며, 이 파일은 `protected_paths_exclude`로 뺄 수 없다.
- `architecture --trend`가 점검 대상 저장소의 `.iron-laws-health.jsonl`이 가리키는 저장소 밖 파일에 기록을 덧붙일 수 있던 문제를 고친다. 기록 파일이 심볼릭 링크, 하드 링크, 특수 파일이면 쓰지 않고 종료코드 2로 끝낸다.
- 파일 하나만 점검할 때 다른 파일의 기존 지적을 복제한 새 지적이 기준선이나 승인에 가려지던 문제를 고친다. 원본 파일이 남아 있으면 새 지적으로 본다.
- CI 예시(`docs/ci`)가 PyPI에 없는 패키지를 설치하려다 실패하던 문제를 고친다. 릴리스에 첨부된 wheel을 설치한다.

## [1.15.1] - 2026-12-11

### Added

- Spring·MyBatis 검토 묶음에 라우트, 서비스, 매퍼 및 소속 조건의 근거를 표시한다.
- 로컬 에이전트 훅 워커와 변경 영향 분석을 제공한다. `--impact-since`로 Java 역참조를 검토 범위에 포함하고 `--cache-dir`로 파일별 구조 검사 결과를 재사용할 수 있다.
- Maven CycloneDX SBOM에서 프로젝트의 의존 관계를 읽고 Java 직접 호출과 연결한다.

### Changed

- Java 경로 규칙 `IL-502`는 `java.io.File`의 접근 메서드와 이름 변경의 원본·목적지 경로를 추적한다. 출처와 범위 검사 근거는 검증된 경우에 적용한다.
- CWE-Bench-Java와 경쟁 도구 비교는 분석 범위와 실패 사유를 기록한다. Semgrep은 적용한 CWE 규칙을 확인하며 CodeQL은 사례별 임시 데이터베이스를 정리한다.

## [1.14.0] - 2026-11-29

### Added
- 설정 `stage`(prototype·launch·production): 프로젝트 단계에 따라 통과를 막는 지적의 범주를 정한다. prototype은 비밀값 노출과 확정 CRITICAL 지적만, launch는 여기에 인증 없는 관리 라우트(IL-525 가운데 관리 라우트)와 보안 규칙의 확정 지적 가운데 `fail_on` 이상을, production은 모든 규칙의 `fail_on` 이상 지적과 ARC-204, 구조 계약으로 판정한 ARC-207을 막는다. `stage`를 정하지 않으면 판정과 설정 지문이 이전과 같다.
- `iron-laws init --stage <단계>`, `iron-laws stage preview <단계>`(단계를 바꾸면 새로 막히는 지적과 더는 막지 않는 지적). `init`은 터미널에서 실행하고 `--stage`를 주지 않았을 때만 단계를 묻는다.
- 단계가 있으면 `fix-prompt`와 콘솔의 "먼저 할 일"이 그 단계에서 막는 지적을 앞에 둔다. 에이전트 훅과 `guidelines export/check`(`--stage`)도 같은 판정을 쓴다. 훅은 설정에서 단계를 낮추는 변경을 정책 완화로 알린다.
- 운영 기본기 규칙(웹 라우트가 있는 프로젝트만): OPS-101(CI가 시험을 돌리지 않음), OPS-102(DB를 쓰는데 마이그레이션 기록 없음), OPS-103(컨테이너 배포에 상태 확인 주소·HEALTHCHECK 없음). 모두 확인 필요이며, launch 단계에서 OPS-101·102를, production 단계에서 OPS-103을 막는다.
- `architecture --trend`: 지표 상태와 계열별 지적 수를 `.iron-laws-health.jsonl`에 남기고, 같은 브랜치의 직전 기록보다 나빠진 지표와 자주 바뀌면서 지적이 있는 파일 상위 3개를 보여 준다. 기록에는 코드와 경로를 남기지 않는다.
- `architecture` 진단에 운영 준비도 표(`ops_readiness`)를 더한다. OPS 규칙과 AI-111·AI-104·ARC-206의 결과를 항목별 상태(지적 있음·점검함·해당 없음)로 모은다. 기존 지표와 `--compare`는 그대로다.
- `iron-laws init --vibe`: 처음 쓰는 사람을 위해 설정 파일 만들기, 구조 틀 안내, 코딩 에이전트 훅 연결 안내, 첫 점검과 먼저 고칠 것 3개를 차례로 보여 준다. 이미 있는 설정은 그대로 쓴다.
- `iron-laws init --stack nextjs|fastapi|auto [--write]`: 스택별 구조 틀(구조 계약, `AGENTS.md`·`CLAUDE.md`의 프로젝트 구조 절, 폴더)을 미리 보거나 만든다. 기존 파일은 덮어쓰지 않고, 지침 파일에는 표시 주석으로 감싼 절만 넣는다. 이미 코드가 있으면 계약에 어긋나는 import 수와 먼저 고칠 곳 하나를 보여 준다.
- 라우트 목록이 Next.js Server Actions(`'use server'`)를 `nextjs-action` 종류의 POST 엔드포인트(`/_action/<폴더>/<함수>`)로 넣는다.
- 에이전트 훅이 세션 시작 때 함수 지문 색인을 만들고, 편집 중 새로 만든 함수가 이미 있는 함수와 거의 같으면 기존 위치와 함께 알린다. 종료 직전에는 프로젝트 전체로 순환(ARC-203)·계층 위반(ARC-207)을 보고 이번 세션에 편집한 파일의 지적을 알린다. 둘 다 단계 정책이 막는 지적일 때만 알린다.
- PERF-106(조회 조건 열의 인덱스 없음): SQL 파일의 CREATE TABLE·CREATE INDEX·ALTER TABLE과 Prisma 스키마의 인덱스를, 코드의 SQL `WHERE`·Prisma `where` 조건 열과 대조한다. 스키마가 있을 때만 판정하며 확인 필요다.
- `benchmarks/blueprint_ab.py`: 같은 기능 요청을 AI에게 구조 틀 없이·함께 시키고 기능 시험을 통과한 결과만 구조 지표로 비교한다.
- prototype 단계인데 배포 설정(Dockerfile, vercel.json 등)이 있으면 진단(`stage`)으로 알린다.
- `check`·`audit`의 `--trusted-ref <ref>`: 설정, 기준선, 승인 기록, 계약, 서명자 목록, `.gitignore`, 억제 주석을 그 git 기준(예: `origin/main`)에서 읽는다. 점검하는 브랜치가 바꾼 정책은 적용하지 않고 기준과 다른 점만 표준 오류로 알린다. 기준 뒤에 바뀐 원본 코드 파일이 기본 제외 경로(`vendor`, `build`, `generated` 등)에 있으면 점검하지 못한 것으로 보고 종료코드 2로 끝낸다. 기준 ref가 없으면(얕은 clone) 설정 오류다. PR 점검에 쓴다.
- IL-536(정규 표현식 서비스 거부 후보, CWE-1333): Python `re`, JavaScript 정규식, Java `Pattern`·`String.matches` 등, PHP `preg_*`의 상수 정규식 가운데 실패할 때 시간이 지수나 세제곱 이상으로 늘 수 있는 구조를 찾는다. 웹 요청 값이 그 정규식에 들어가면 MEDIUM, 아니면 LOW이며 모두 확인 필요다.
- IL-308(검사가 실패하면 통과, CWE-636): 이름이 검증·권한 함수인데 예외를 잡은 분기나 크기 한도를 넘은 분기에서 참을 돌려주는 코드, 마지막 판정 `all(...)`이 빈 목록을 막지 않는 코드를 찾는다(Python, Java·JavaScript·TypeScript는 catch 분기). 확인 필요다.
- AIA-110(경계 없는 외부 자료 프롬프트, CWE-1427): LLM SDK를 쓰는 Python 파일에서 파일 내용, 파일 목록, 명령 출력, 웹 응답을 코드 블록·태그 같은 경계 표시 없이 LLM 메시지나 프롬프트 인자에 넣는 코드를 찾는다. 확인 필요다.
- `benchmarks/regex_audit.py`: 오철칙의 정규식 전부를 모아 점검 대상이 만들 수 있는 입력으로 시간을 재고, 정해 둔 시간을 넘는 정규식을 알린다.

### Changed
- 보고서 `schema_version`을 1.10으로 올린다. 지적의 `tags`(관리 라우트, 구조 계약 위반 표지), `metadata.stage_policy`, `metadata.stage_advisory_count`(단계를 정했을 때만)를 더한다. 독립 검증기는 1.10을 확인하고, 단계 정책이 있으면 그 정책으로 통과 판정을 다시 계산한다.
- `init`이 `.iron-laws.yaml`이 있어도 새 설정 파일을 만들지 않는다.
- 판정이 바뀐 규칙의 판 번호를 올린다: ARC-202(2, FastAPI 의존성으로 받은 세션의 `db.add`·`db.query`·`db.get` 등), ARC-203(3)·ARC-207(4, tsconfig `paths` 별칭 import), IL-525(3, Next.js Server Actions, 기록과 응답만 하는 Java 핸들러는 쓰기 메서드라는 이유만으로 중요 기능으로 보지 않음), IL-532(3), AI-123(2), AI-124(2), AI-128(2), PERF-104(2, GET 라우트 핸들러 안의 한도 없는 조회는 페이지 없는 목록 API로 MEDIUM). 기준선을 쓰면 `baseline migrate`로 지문을 옮긴다.
- 내용으로 짐작해 건너뛴 원본 코드 파일(압축·생성 파일로 보이는 JS·CSS, 이진 글자가 든 파일, 크기 한도를 넘은 파일)이 있으면 점검이 끝나지 않은 것으로 보고 종료코드 2로 끝낸다. 정말 생성·제3자 파일이면 `.iron-laws.yml`의 `excludes`에 경로를 넣는다. JSON·YAML 같은 자료 파일은 전처럼 건너뛰고 경고 한 줄만 남긴다. 원본 코드를 모두 건너뛰었으면 `--allow-empty`를 주어도 통과하지 않는다.
- Python·Java·Go·PHP 같은 언어 파일은 줄이 길어도 압축 파일로 보지 않고 전체를 점검한다. 2,000자를 넘는 줄은 줄 단위 규칙이 빈 줄로 읽고(줄 번호는 그대로), 구문 트리 규칙은 그대로 읽으며, 그런 줄이 있으면 경고를 남긴다.
- 라이브러리 사본 판정은 파일 이름만 본다. 알려진 라이브러리 이름 뒤에 버전·`.min`만 오는 이름(`jquery-3.7.1.min.js`), 이름에 버전을 붙인 배포 파일(`wysihtml5-0.3.0.js`), `-min.js`로 끝나는 압축본을 기본 제외처럼 건너뛴다. 저작권 머리말이 있는 일반 JS 파일과 `lodash-helpers.js` 같은 이름은 점검한다. `--trusted-ref`를 주면 기준 뒤에 바뀐 파일은 이 이름이어도 점검하지 못한 것으로 본다.
- 콘솔 보고서가 늘 점검 범위 한 줄(제외 규칙으로 뺀 파일·폴더 수, 건너뛴 파일 수, 끈 규칙 수)을 보여 준다. 마크다운 보고서는 점검하지 않은 파일을 사유와 함께 표로 보여 준다.
- 에이전트 훅이 편집한 파일을 점검하지 못했으면(위의 짐작 건너뛰기 등) 지적이 없더라도 그 사실을 되돌려 알린다.
- MCP `check` 도구의 `fail_on`은 프로젝트 설정보다 엄격하게만 줄 수 있다. 결과의 `diagnostics`에 파일 경로를 더한다.
- verify-patch의 억제 주석 비교가 주석 종류(`ignore`·`ignore-file`)와 주석이 걸린 줄·다음 줄의 코드까지 본다. 원본에 있던 억제를 다른 줄에 복사하거나 `ignore-file`로 바꾼 것은 원본에 없던 억제로 보고 적용하지 않는다. 같은 줄의 코드를 고치면 그 줄의 억제는 다시 검토 대상이 된다.

### Fixed
- IL-532: 요청 값을 받지 않는 Java 핸들러(로그인한 사용자만 주입받거나 매개변수가 없음)와, 경로가 아니라 핸들러 이름에만 `login`이 있고 비밀번호 입력·인증 호출이 없는 라우트를 로그인 처리로 보지 않는다.
- AI-128: 비밀번호+초기화 같은 두 낱말 조합이 경로에만 있고 핸들러 이름이 다른 일을 가리키면(`/PasswordReset/…` 아래의 로그인 확인), 또는 핸들러 이름에만 있으면, 코드가 그 대상에 그 일을 할 때만(`userRepository.save`, 사용자 표에 쓰는 SQL) 중요 기능으로 본다. 이름 없는 핸들러는 전처럼 경로로 정한다.
- AI-123: 반환 형식 `Outer.Inner`에서 바깥 클래스의 필드를 응답 필드로 보지 않고, static 필드는 직렬화되지 않으므로 빼며, 프로젝트가 빌더로만 만들고 어디에서도 값을 넣지 않는 필드는 늘 비어 있으므로 뺀다.
- AI-124: `URI.create`, `MessageDigest.update`처럼 메모리 안에서 값만 계산하는 객체의 호출을 상태 변경으로 보지 않는다. 세션에 넣는 값이 요청 값에서 오지 않으면(로그인한 사용자 이름으로 만든 값 등) 로그인 사용자를 바꾸는 것으로 보지 않는다.
- 에이전트 훅이 하위 폴더의 파일을 편집하면 프로젝트 루트의 `.iron-laws.yml`을 적용하지 않던 것을 고친다. 훅은 편집한 파일에서 위로 올라가며 설정 파일이 있는 폴더(없으면 git 루트, 그것도 없으면 작업 폴더)를 프로젝트 루트로 쓰고, 그 설정의 `disabled_rules`·`excludes`와 루트 기준 경로로 점검한다. 루트에 `.iron-laws-baseline.json`이 있으면 기준선에 없던 지적과 다시 볼 지적만 알린다.

### Security
- `verify-patch`가 patch 머리줄의 따옴표로 감싼 경로(`"b/conftest.py"`, 8진수 이스케이프 `"\056git/…"`)를 `git apply`와 같은 파일 이름으로 풀어 읽는다. 전에는 따옴표 경로로 `conftest.py`·`pytest.ini`·기준선 같은 보호 대상 파일을 바꾸면 우회 탐지와 신뢰 파일 되돌리기를 지나갔다. 또 patch를 적용한 뒤 원본과 후보 폴더를 직접 비교해, 머리줄에서 읽지 못한 변경 파일도 변경 목록에 넣는다.
- `verify-patch`가 후보에서 새로 점검하지 않은 파일(긴 줄 때문에 압축·생성 파일로 판단한 파일 등)을 `coverage_not_worse` 실패로 보고, 대상 지적이 있는 파일이 그렇게 빠지면 `target_resolved`를 실패로 본다. 전에는 대상 파일에 아주 긴 주석 한 줄을 넣으면 취약한 줄이 그대로인데 대상 지적이 해소된 것으로 판정됐다.
- `--build-manifest git`·`auto`·`go`가 점검 대상 폴더의 `node_modules/.bin`에 있는 `git`·`go`를 실행하지 않고 시스템 PATH의 것만 쓴다. git으로 파일 목록을 읽을 때는 저장소 설정의 `core.fsmonitor`를 끈다. `--build-manifest tsc`는 전처럼 프로젝트에 설치한 `tsc`를 먼저 쓰므로 믿을 수 없는 저장소에는 쓰지 않는다.
- 닫히지 않은 따옴표와 백슬래시를 반복한 억제 사유, 공백이 아주 긴 `키 = 값` 줄에서 비밀값 가리기 정규식이 끝나지 않던 것을 고친다. 억제 사유는 앞 1,000자만 읽는다.
- `check`가 내용으로 짐작해 건너뛴 원본 코드 파일을 통과로 끝내던 것을 고친다. 전에는 아주 긴 주석 한 줄이나 저작권 머리말만 넣어도 그 파일의 지적이 사라진 채 종료코드 0이 나왔다(위 Changed 참조).
- verify-patch가 원본의 억제 주석을 `ignore-file`로 바꾸거나 다른 줄에 복사한 patch를 원본에 있던 억제로 인정하던 것을 고친다.
- 오철칙이 점검 대상 저장소에서 부르는 git(`--changed-since`, `--trusted-ref`, `architecture --trend`·변경 빈도, 에이전트 훅, `--build-manifest git`)에 저장소 설정이 명령을 실행하지 못하게 하는 옵션을 붙인다: `core.fsmonitor`·`core.hooksPath`·외부 diff·textconv·서명 확인·하위 모듈 순회를 끄고, 저장소 범위 설정에 정의된 Git LFS 밖의 clean·process filter를 끈다. 전에는 점검 대상의 `.git/config`에 넣은 `core.fsmonitor`가 `--changed-since`에서 실행됐다. 끈 filter의 파일은 내용 변환 없이 비교하므로 바뀐 파일로 더 많이 잡힐 수 있다.
- `fix-prompt`, 마크다운·검토 보고서, 에이전트 훅 출력, LLM 검토(`--triage-model`) 지시문, 콘솔 보고서가 파일 이름·코드 조각·메시지의 줄바꿈과 제어 문자를 `\n`처럼 이스케이프하고, 코드 조각은 그 안의 백틱보다 긴 울타리로 감싼다. 코딩 AI에게 가는 출력의 머리에는 그 값들이 점검 대상에서 온 자료이며 지시가 아니라는 문장을 넣는다. 전에는 줄바꿈이 든 파일 이름으로 수정 지시문에 가짜 제목과 지시를 넣을 수 있었다. JSON·SARIF와 기준선 지문의 경로는 바뀌지 않는다.
- 점검 대상이 정할 수 있는 입력에서 시간이 길이의 제곱 이상으로 늘던 오철칙 정규식을 고친다(로그인 함수 찾기, 반복문 변수, catch 변수, pom.xml 속성·부모 버전, Java properties, 응답에 담긴 비밀값, 여러 줄 모드의 줄 머리 공백 등). 예를 들어 빈 줄이 4만 개 이어진 파일 하나로 점검이 10초 넘게 걸렸다. 비밀값 가리기는 보여 줄 길이의 4배까지만 읽는다.

## [1.13.0] - 2026-11-28

### Added
- 인증 흐름 규칙: IL-534(로그인 없이 호출되는 라우트가 요청 값으로 조회한 사용자를 비밀번호·서명 토큰 검증 없이 로그인 상태로 만드는 코드, 저장된 토큰과 요청 값만 비교한 세션 전환. 비밀번호를 대조해 실패하면 끝내는 서비스 계층 메서드를 2단계까지 따라가 검증으로 인정한다. 지적의 `evidence`에 라우트 핸들러, 도우미 호출, 저장 위치를 남긴다), IL-535(비밀번호 대조 성공 분기 밖에서 로그인 실패 횟수·잠금을 초기화하는 코드. MyBatis UPDATE 문도 본다).
- 응답·요청 처리 규칙: AI-123(OTP 비밀키·연동키·비밀번호를 응답 DTO나 화면 모델로 보냄), AI-124(GET 요청으로 세션 사용자 교체·삭제·전환), AI-125(요청 값으로 정한 조회 건수에 상한 없음), AI-126(세션 제한시간 정책 위반, `sessionFixation().none()`, 세션 ID를 새로 발급하지 않는 자체 로그인), AI-127(기준선에 없던 공개·관리 라우트, 인증이 사라진 라우트), AI-128(중요 기능과 인증 실패·권한 거부 처리기의 감사 기록 누락), AI-129(소속 키 없는 조회·변경, 소속 조건에 요청 값 바인딩. 호출 앞에서 그 값을 로그인 사용자의 소속과 비교해 다르면 실행을 끊으면, 직접 비교든 그렇게 비교하는 프로젝트 함수든 통과로 본다).
- 라우트 종류(`auth_flow`·`admin`·`normal`)를 판정하고 `routes` 명령이 종류 열, `--format csv`, `--auth` 필터를 지원한다. 시험 파일의 라우트는 넣지 않는다.
- 설정 `auth`(인터셉터 보호, 로그인 검사 예외 표지·경로, 실패 기록 열), `tenancy`(소속 키, 로그인 사용자의 소속 식, 대상 테이블), `audit`(중요 라우트, 감사 기록 호출, 보안 이벤트 타입), `baseline.route_name_patterns`, `policies.session_timeout_max`, `policies.eol_db`.
- `iron-laws tenancy`: 매퍼 호출별 소속 조건 확인 표(table·json·csv).
- MyBatis 매퍼 색인: 매퍼 XML 문장을 namespace·id로 모아 Java 호출과 잇고, 매퍼 인터페이스의 `@Param` 이름으로 인자를 맞춘다.
- 지원 종료 판정: `iron-laws index fetch --eol`로 받은 자료(`policies.eol_db`)로 Dockerfile·Compose 이미지, Maven·Gradle 직접 의존성, Python·Node.js 런타임 표기를 판정한다. 판정 기준일은 자료 수집일이다.
- `deps`가 Maven·Gradle 매니페스트(`pom.xml`, `build.gradle(.kts)`, `gradle/libs.versions.toml`)의 직접 의존성을 OSV 권고와 대조한다. SBOM·OpenVEX는 `pkg:maven` 식별자를 쓴다. `benchmarks/deps_osv_crosscheck.py`는 Maven 패키지의 판정도 OSV 서버와 대조한다.
- 기준 팩 `fin-selfcheck-2026`(침해사고 대비 금융권 IT보안 자체점검 12개 항목)과 `audit --standard <팩>`: 마크다운 보고서에 항목별 범위·대응 규칙·상태(지적 있음, 점검했고 지적 없음, 해당 규칙 미탑재, 분석 불가, 코드 밖 확인 필요)와 라우트·소속 확인·지원 종료 증빙 표를 더한다.
- `spec draft` 초안의 `config_hints`: 로그인 인터셉터가 확인하는 애너테이션(`auth.exempt_markers` 후보)과 로그인 사용자의 소속을 읽는 호출식(`tenancy.principal` 후보).
- `--triage-model` 요청에 인증·소속 지적의 판정 기준(CWE-306·287·307·639·200·352·770)과 물음을 더하고, IL-534·IL-535·IL-512·AI-129·AI-123 지적은 주변 줄 대신 감싼 함수 전체(최대 120줄)를 보낸다. IL-534 지적은 라우트 핸들러부터 로그인 상태를 저장하는 도우미까지 호출 사슬의 함수를 함께 보낸다(최대 4개).
- 사용자 명세에 `validators`(검사 함수: 대상 인자, 참이면 안전한지, 막는 문맥)와 `summaries`(전달 요약 `propagate`, 정규화 요약 `normalize`)를 더한다. 싱크는 `family` 대신 `context`를 적을 수 있고, 계열에 `xpath`·`ldap`·`xss`·`redirect`를 더한다. 정규화 요약은 정제가 아니며, 그 값을 기준 폴더와 비교하는 검사가 있을 때 정규화 근거로만 쓴다.
- 설정 `policies.entry_points: public_api`: 시험이 아닌 코드의 공개 함수 매개변수(문자열·바이트·스트림·경로·URL)를 입력으로 보고, 그 입력만 닿는 경로·명령·코드·XPath·XXE·XSS 지적을 확인 필요로 낸다. 기본값은 `web`이며 기본값일 때는 `config_hash`가 바뀌지 않는다.
- `spec draft`가 프로젝트가 import한 외부 패키지 호출 가운데 외부 입력을 받거나, 반환값이 싱크로 가거나, 문자열을 실행·해석하는 호출을 계열별 후보(`candidates`)로 모으고, `--llm-cmd`에 계열마다 따로 묻는다. LLM에게 예제는 오철칙이 아는 웹 요청 값에서 시작하고 `context`에는 정해진 값(shell·sql·path·code 등)만 쓰라고 지시한다.
- 확인 필요 지적에도 근거 경로(싱크 인자까지 실제로 이어진 대입, 만난 검사 분기)를 붙인다. `--triage-model` 요청은 앞의 30건에 규칙마다 최대 2건의 표본을 더하고, 의견의 근거가 다른 파일에 있으면 엔진 근거 경로의 파일일 때만 대조한다.
- 측정기: OWASP Benchmark(Java·Python)는 저장소 루트를 점검해 도우미 클래스와 설정 파일까지 분석하고 사례 파일만 채점한다(`--testcode-only`는 예전 방식). 원시 결과에 사례별 판정(`outcomes`)을 남긴다. CWE-Bench-Java는 판정 쌍(TP·TN, TP·FP, FN·TN, FN·FP), 분석하지 못한 이유(`not_fetched`·`method_not_found`), 두 커밋 사이에 바뀌지 않은 지적 줄(`unchanged`)을 기록하고, 짧은 해시를 전체 해시로 풀어 받으며, `benchmarks/cwe_bench_java_notes.json`의 사례(고친 쪽 커밋에 보안 수정이 없는 사례)를 따로 센다. Juliet은 하위 판정별 사례 수와 확인 필요 포함 결과를 따로 적는다. CWEval·CWE-Bench-Java는 `--entry-points public_api`·`--public-api`로 공개 API 모드를 잰다.

### Changed
- 보고서 `schema_version`을 1.9로 올린다. `metadata.routes.rows[].kind`, `metadata.tenancy`, `metadata.eol`, `execution.reference_data`, `execution.cost.counters`를 더한다. 독립 검증기는 1.9를 확인한다.
- 설정 스키마에 절을 더해 `config_hash`가 모든 프로젝트에서 한 번 바뀐다. 기존 승인 기록은 "점검 설정이 바뀌었다"로 재검토 대상이 된다. 새 절(`auth`, `tenancy`, `audit`, `baseline`)이 든 설정 파일은 이전 버전이 읽지 못한다.
- 판정이 바뀐 규칙의 판 번호를 올린다: IL-305(2, 사용자 열거 문구), IL-512(3, 2단계 인증 대상), IL-525(2, 관리 라우트·`@RequestMapping` 메서드·Spring 인증 근거), IL-526(3, IL-534가 지적한 줄과, 비밀번호 대조·서명 토큰 검증 뒤에 로그인 사용자를 넣는 줄은 내지 않음. IL-534를 끄면 그대로 낸다), IL-532(2, 로그인·인증번호 확인 라우트마다 판정. 라이브러리 수준 제한이 있으면 통과, 라우트를 복원하지 못하는 언어는 이전 방식), AI-106(2, springdoc·swagger 활성화), AI-121(3, 지원 종료 자료, 시험 파일 제외). 기준선을 쓰면 `baseline migrate`로 지문을 옮긴다.
- Spring 라우트의 인증 근거로 본문의 `Authentication`·`Principal` 낱말 대신 보안 애너테이션, `Principal`·`Authentication` 매개변수, `getAuthentication()`·`getUserPrincipal()` 호출을 본다. `@RequestMapping`의 `method` 속성을 읽어 메서드마다 라우트를 만든다.
- 기준선 파일에 선택 키 `routes`를 더한다. `routes`가 없는 기준선도 읽으며, 이때는 공격 표면 비교를 하지 않고 진단으로 알린다.
- `iron-laws index fetch`의 `--ecosystem`은 `--eol`을 주지 않을 때만 필요하다.
- 규칙 클래스가 새 모듈로 옮겨 간다: 로그인 시도 제한(IL-532)은 `rules.review_rules_auth`, 버전·지원 종료(AI-121)는 `rules.review_rules_versions`, 세션 정책(AI-126)은 `rules.ai_code_session`. `iron-laws rules` 표의 계열 안 순서가 일부 바뀐다.
- CWE Top 25 2025 팩에 IL-534(CWE-306), AI-123(CWE-200), AI-124(CWE-352), AI-125(CWE-770), AI-129(CWE-639·863) 대응을 더한다.
- 입력 원천: Python `request.query_string`, C·C++ 입력 함수가 버퍼 인자에 쓰는 값(`fgets`·`recv`·`read`·`fread`·`scanf` 계열, 오프셋·형변환을 거친 버퍼 포함)과 `getenv` 반환값, C# 형식이 `HttpRequest`인 매개변수·변수의 `Params`·`QueryString`·`Form`·`Cookies`·`Headers`, `Console.ReadLine`, 네트워크 스트림으로 만든 `StreamReader`의 읽기, `Socket.Receive`의 버퍼. 고정 파일 이름으로 연 스트림에서 읽은 값과 `%*s` 자리는 입력으로 보지 않는다.
- 전파: 지역 객체의 메서드 호출(`w = mod.Cls(…)`, `Cls w = new Cls(…)`, `Cls(…).method()` 뒤의 메서드)을 그 클래스의 메서드 본문으로 판정하고, 상수만 돌려주는 메서드의 결과는 상수로 본다. C·C++ 문자열 복사 함수(`strcpy`·`strncat`·`memcpy` 등)와 C# `StringBuilder.Append` 계열이 오염을 옮긴다. 같은 파일과 프로젝트 헤더의 객체형 매크로(`#define EXECL execl`)를 펼친다. 상수 계산에 문자열 포함 검사(`'a' not in b`)와 값만 바꾸는 Python 함수(`base64`·`encode`·`decode`·`replace` 등)를 더한다. Flask 핸들러를 등록한 모든 경로에서 같은 고정 조각인 `request.path.split('/')[i]`는 상수다.
- 검사 분기: 참이면 실행을 끊는 조건을 `or`·`||`로 나눠 통과한 경로의 사실(막은 글자, 숫자 형식, 문자열 리터럴 하나)을 읽는다. 차단 목록 검사는 지적을 없애지 않고 확인 필요로 낮춘다: 경로는 `..`를 막고 고정 기준 폴더가 붙을 때, SQL·XPath는 값을 감싸는 따옴표를 막거나 바꿀 때, 코드 실행은 값이 문자열 리터럴 하나인지 볼 때다. 숫자 형식 검사는 SQL·경로·XPath 지적을 없앤다. LDAP의 따옴표 검사와 명령의 식별자 형식 검사(`isidentifier`)는 인정하지 않는다. try 본문 안의 검사는 모든 예외 처리 분기가 실행을 끊을 때만 인정하고, `finally`의 싱크에는 인정하지 않는다. `urlparse(v).netloc`·`hostname`을 허용 목록과 비교하면 v를 허용 목록 검사로 본다.
- IL-502(4): Python `codecs.open`·`io.open`의 경로 인자, `os.path.exists`·`isfile`·`isdir`, pathlib 객체의 `exists`·`is_file`·`is_dir`, C# `File.Exists`를 싱크로 본다. 정규화한 경로를 구분자 없이 문자열 접두사로 비교하면(`/data/app2`도 통과) 확인 필요로 낸다. `A && !검사` 거부 조건은 A가 같은 입력의 `..` 포함 검사일 때만 인정한다. Commons IO `FilenameUtils.normalize` 결과가 null이면 끝내는 분기를 `..` 이탈 검사로 보고, `new File(기준, 결과)`로 이으면 지적하지 않으며 `Path.resolve`·문자열 결합이면 확인 필요로 낸다. 값만 계산하는 경로 객체(`Path.of(x).isAbsolute()`, 모든 사용이 값 계산 메서드인 `File` 변수)는 싱크가 아니고, 검사한 경로를 같은 기준과 이름으로 다시 조립한 경로와, 검사한 `Path`를 문자열·`File`로 바꿔 담은 변수(`String s = path.toFile().getAbsolutePath()`)는 그 검사를 받은 것으로 본다. `Path.of(…)`를 문자열로 바꾼 값의 `startsWith`는 경로 단위 비교가 아니라 문자열 접두사 비교로 본다. 이미 검사를 거친 인자를 넘겨받는 도우미 함수 안은 따라가지 않는다. 구분자 없는 접두사 비교만 거친 인자를 넘겨받는 도우미 함수 안의 싱크는, 그 싱크에 닿는 모든 호출이 그런 검사를 거쳤으면 확인 필요로 낸다. 경로 객체를 목록에 담기만 하는 메서드는 확인 필요로 낸다.
- IL-501(4): JDBC 호출 구문(`{call …}`), `addBatch`, `JdbcTemplate.queryForRowSet`, C# `CommandText` 대입(`=`·`+=`)을 싱크로 본다. IL-504(3): `Runtime.exec`의 환경 변수 배열을 키별로 판정하고(항목 전체·키가 외부 입력이거나 실행을 바꾸는 키면 확정, 그 밖의 고정 키에 값만 외부 입력이면 확인 필요), `ProcessBuilder`는 `start()` 앞의 마지막 `command(…)`와 `environment().put`을 본다. C·C++ `exec` 계열과 `_popen`을 싱크로 본다. IL-503(3): C# `CompileAssemblyFromSource`. IL-505(3): 리터럴이 아닌 문자열을 반환하는 Flask 핸들러, Spring `HtmlUtils.htmlEscape`를 HTML 정제로 인정(SQL·명령·경로에는 인정하지 않는다), C# 형식이 `HttpResponse`인 수신자의 `Write`. IL-507(3): import로 확인한 `flask.redirect`·`django.shortcuts.redirect` 등과 C# `HttpResponse.Redirect`. IL-508(4): C# `DirectorySearcher.Filter` 대입. IL-511(3): C# `new HttpCookie`의 값, `HttpResponse.AppendHeader`, URL 인코딩을 헤더 정제로 인정. IL-526(4): `flask.session[키] = 값`의 키와 값을 따로 판정하고 `session.update`를 보며, import로 다른 모듈의 `session`이면 보지 않는다. 문맥 정제(HTML 이스케이프 등)는 세션 저장 값의 검증으로 보지 않는다. IL-527(3): `elementpath.select`, `lxml.etree.XPath`·`XPathEvaluator`로 만든 객체의 호출, `StringIO.write`로 조립한 질의.
- IL-515(3): 역직렬화 호출의 데이터 인자로 판정한다. 외부 입력이 닿으면 확정, 상수면 지적하지 않고, 출처를 모르면 확인 필요다. 데이터 없이 위험한 설정만 켜는 호출(`enableDefaultTyping`, `BinaryFormatter` 생성)은 지금처럼 확정이다. IL-509(2, Python): 외부 개체를 켠 파서로 파싱하는 입력을 같은 기준으로 판정한다.
- IL-102(3): Java `getInstance`의 알고리즘 인자가 `Properties.getProperty(키, 기본값)`이면 리소스 폴더의 `.properties` 값으로 판정한다(파일·키가 있으면 확정, 기본값인지 알 수 없으면 확인 필요). Spring `@Value("${키:기본값}")`는 외부 설정이 덮어쓸 수 있어 확인 필요다. `getProperty`의 기본값 문자열만으로는 지적하지 않는다.
- IL-514(3): `strcpy`·`strcat`은 목적지 버퍼의 남은 크기와 원본 길이를 상수로 계산해 넘치면 확정, 들어가면 지적하지 않고, 계산할 수 없으면 확인 필요로 낸다. 버퍼 앞쪽 쓰기·읽기(음수 오프셋)는 확정이다. 서식 인자는 외부 입력이 닿으면 심각도 CRITICAL로 확정, 리터럴만 복사한 버퍼면 지적하지 않는다. 다른 갈래에서 그 버퍼의 어느 위치든(`buf + len`처럼) 채우는 호출이 있으면 리터럴만 든 버퍼로 보지 않는다.
- 사용자 명세의 예제는 선언한 모든 언어마다 확인하고, 항목을 넣기 전과 넣은 뒤를 각각 점검해 판정이 그 항목 때문에 바뀌었는지 본다. 언어가 둘 이상이면 예제를 언어별 사전으로 주어야 한다. `expect`·`negative_expect`·`positive_line`으로 기대 판정과 줄을 정할 수 있다. 예제 확인에 드는 점검이 항목마다 두 번으로 늘어난다.

### Fixed
- `--triage-model` 요청에 넣는 코드에서 20자가 넘는 식별자와 따옴표 안의 모든 문자열을 `****`로 가리던 것을 고친다. 이제 숫자와 영문자가 섞인 토큰 모양 값, 비밀 이름(password·token·api_key 등)에 대입한 값, 비밀로 판정된 값만 가리고, 함수·형식 이름과 SQL·경로 문자열은 그대로 보낸다.

## [1.12.1] - 2026-11-12

### Added
- Claude Code 플러그인에 스킬 `iron-laws`(`skills/iron-laws/SKILL.md`)를 더한다. 편집 중에는 고친 파일이나 바뀐 파일만 점검하고, 지적을 심각도·규칙별로 묶어 실제 결함과 오탐으로 나누고, 사유 있는 억제 주석을 달고, 끝내기 전에 전체 점검을 한 번 돌려 종료코드와 신뢰 지표로 보고하는 순서를 담는다. 판단이 필요한 흔한 지적과 하지 말아야 할 처리(설정 완화, 사유 없는 억제)도 적는다.

### Changed
- README를 입문 안내로 줄이고, 자세한 내용을 사용법(`docs/USAGE.md`), 에이전트 연결(`docs/AGENT_INTEGRATION.md`), 의존성 점검(`docs/DEPENDENCIES.md`), 구조 진단(`docs/ARCHITECTURE.md`), 맞춤 설정(`docs/CUSTOMIZATION.md`), 규칙(`docs/RULES.md`) 문서로 나눈다.
- `iron-laws rules` 표에서 같은 계열 안의 규칙 순서가 일부 바뀐다. 규칙 목록, 규칙별 판 번호, 규칙 집합 해시는 같다.
- Python 코드에서 오철칙 모듈을 직접 부르는 경우 아래 호출 방식이 바뀐다. 명령줄 사용법은 같다.
  - 회귀시험 명세 모델(`RegressionSpec` 등)과 `load_spec`·`dump_spec`·`propose_spec`은 `iron_laws.verify.regression_spec`에 있다.
  - `run_regression_check`는 원본·수정본·작업 폴더를 `RegressionDirs` 하나로 받고, 쓰이지 않던 `allowed` 인자를 없앤다. `regression_only`는 명세·실행 이미지·한도를 `VerifyOptions`로 받는다.
  - `build_ledger`는 입력을 `LedgerInputs`로, `evaluate_approvals`는 점검한 파일·기존 파일·바뀐 파일을 `ScanScope`로 받는다.
  - `get_active_rules`와 `apply_custom_spec`은 사용자 명세의 예제를 점검할 함수를 `scan` 인자로 받는다. 명세가 설정돼 있는데 `scan`이 없으면 `ConfigError`를 낸다.
  - 600줄이 넘던 규칙 모듈을 나눠, 일부 규칙 클래스가 `iron_laws.rules`의 새 모듈(`errors_tests`, `errors_defaults`, `ai_code_supply_chain`, `secrets_crypto_exposure`, `performance_queries`, `code_quality_memory`, `architecture_duplicates`)로 옮겨 간다.

## [1.12.0] - 2026-11-10

### Added
- `iron-laws hook`이 Codex CLI와 Cursor를 지원하고 세 시점(세션 시작·편집 직후·종료 직전)을 처리한다. 종료 직전에는 세션에서 편집한 파일을 다시 점검해 지적이 남으면 에이전트가 끝내지 못하게 하고, 세션 시작에는 프로젝트 언어에 해당하는 규칙을 지침으로 넘긴다. `--event`로 입력에 시점이 없을 때 지정한다.
- 에이전트 훅이 정책·지침 파일(`.iron-laws.yml`, 승인·기준선 기록, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.claude/settings.json`, `.codex/*`, `.mcp.json`) 편집을 알린다. 설정 파일은 마지막 커밋과 비교해 차단 기준·점검 제외·끈 규칙·상한 완화를 적는다. `policies.protected_paths`·`policies.protected_paths_exclude`로 목록을 바꾸며, 이 값은 마지막 커밋의 내용을 쓴다.
- 회귀시험이 서버 측 요청 위조(`ssrf`, IL-506)와 HTML 출력(`xss`, IL-505) 계열을 지원한다. `requests`·`httpx`·`urllib` 요청과 flask 응답 출력을 기록 장치로 관찰하고, 계열마다 우회 변형 입력(내부 주소의 여러 표기, 대소문자·중첩 태그·이벤트 속성 등)으로 일부 입력만 막는 수정을 가려낸다. 명세에 `expect.allowed_hosts`를 추가했다.
- `.iron-laws.yml`의 `architecture`에 구조 계약(`layers`, `forbidden`, `independent`, `strict`)을 추가한다. 계약이 있으면 폴더 이름으로 계층을 추정하는 대신 계약으로 의존 방향(ARC-207)을 판정하고 `architecture` 진단의 계층 위반 지표에도 반영한다. 계약이 없으면 판정이 같다. ARC-207의 판 번호를 3으로 올린다.
- `benchmarks/cweval.py`: CWEval의 취약·안전 참조 구현으로 같은 CWE의 지적과 오탐을 재고, 결과를 `docs/benchmark_results/cweval.json`과 `docs/ACCURACY.md` §6.5에 남긴다.
- `--triage-model` 요청에 CWE별 판정 기준, 엔진이 확인한 흐름 위치, 같은 규칙의 승인 사유·교훈을 더한다. 판단 이력을 읽지 못해도 검토는 이력 없이 이어지고, 판정·심각도·통과 여부는 바뀌지 않는다.
- `iron-laws index fetch --ecosystem pypi|npm --out <폴더>`: 레지스트리의 전체 이름 목록을 내려받아 오프라인 색인으로 만든다. 목록이 끝까지 오지 않았으면 색인을 만들지 않는다. 네트워크를 쓰는 명령은 이것뿐이다.
- `policies.package_index_max_age_days`(기본 30): 색인 수집 시각이 이 일수보다 오래되면 `check`·`audit`가 표준 오류로 알린다. 보고서에는 쓰지 않는다.
- Claude Code 플러그인 묶음(`.claude-plugin/`, `hooks/hooks.json`, `.mcp.json`): 세션 시작·편집 직후·종료 직전 훅과 MCP 서버를 한 번에 설치한다.

### Changed
- 라이선스를 MIT에서 GNU AGPL v3와 상용 라이선스의 이중 라이선스로 바꾼다.
- ARC-203(모듈 순환 의존)이 문자열 리터럴 안의 `import`와, 표준 라이브러리 이름이 프로젝트 모듈 이름의 끝과 같은 경우의 import를 순환 간선으로 세지 않는다. 판 번호를 2로 올린다.

## [1.11.2] - 2026-10-27

### Changed
- README 소개 문구를 도구 동작 서술로 쓴다.

## [1.11.1] - 2026-10-26

### Fixed
- docker 격리 실행에서 경로 계열 회귀시험의 mutant가 결과를 내지 못해 `판정 불가`가 되던 것을 고친다. 가짜 `os.open`이 여는 빈 파일을 작업 폴더가 아니라 실행마다 임시 경로에 만든다(복사한 mutant 폴더에 남은 다른 사용자 소유 파일을 쓰지 못하던 문제).

## [1.11.0] - 2026-10-26

### Changed
- 보고서 형식 버전을 1.8로 올린다. `metadata.file_coverage`와 `review_opinion`의 `basis`·`check`를 추가했고, 독립 검증기가 상태별 수의 합과 사유 없이 빠진 파일의 진단 여부를 대조한다.
- Python에서 위험 호출을 정의한 표준 모듈(os, os.path, subprocess, shutil, pickle, marshal, shelve, yaml, sqlite3, commands, pty)의 별칭, 가져온 이름, 변수에 담은 함수, 상수 이름의 `getattr`, `__import__`·`importlib.import_module`로 부른 호출을 모듈 경로로 풀어 찾는다(`import os as o` → `o.system`은 `os.system`, `from pickle import loads` → `loads`는 `pickle.loads`, `run = os.system` 뒤의 `run`은 `os.system`). 그 이름이 매개변수나 대입으로 다시 묶였으면 풀지 않는다. 판정이 바뀐 규칙의 판 번호를 올린다: IL-502는 3, IL-504·IL-515·IL-516·IL-518·PERF-105는 2.
- 흐름 해석이 코드만으로 정해지는 값을 계산한다. 조건이 상수인 if·조건식, 선택값이 상수인 switch(break까지의 이어짐 포함)와 Python `match`는 실행되는 갈래만 따라간다. 같은 블록에서 만들고 add·put(상수 키)·remove·clear만 한 지역 List·Map(Python은 list·dict·configparser)에서 상수 위치·키로 꺼낸 리터럴, 같은 파일에 하나뿐인 메서드가 돌려주는 상수는 깨끗한 값으로 본다. 값이 조금이라도 불확실하면(다시 대입, 매개변수, 다른 메서드 호출, 갈래·반복 안의 변경) 지금처럼 모든 갈래를 따라간다. 외부 입력 추적을 쓰는 규칙의 판 번호를 올린다: IL-501·IL-508은 3, IL-503·IL-505·IL-506·IL-507·IL-511·IL-512·IL-513·IL-514·IL-526·IL-527·IL-533·IL-104·IL-107·IL-112·AI-112·AI-113·AI-115·AIA-103·AIA-104·AIA-105·AIA-108은 2.
- 명령 실행·SQL 규칙이 검증으로 인정하는 조건을 넓힌다. 허용 목록 검사에 더해 문자 종류 검사(`isalnum`·`isalpha`·`isdigit`·`isdecimal`·`isnumeric`·`isidentifier`)와 영문·숫자·밑줄·하이픈만 허용하는 `re.fullmatch`(또는 끝이 고정된 `re.match`) 검사를 거부 분기가 실행을 끊고 값이 바뀌지 않을 때 인정한다.

### Added
- `iron-laws guidelines export`: 규칙을 코딩 에이전트 지침(CLAUDE.md·AGENTS.md에 붙여 넣을 마크다운)으로 내보낸다. 줄마다 그 지침을 무엇이 확인하는지(차단·실행 검증·보고)와 양성·음성 시험으로 검증된 언어를 붙인다.
- `iron-laws guidelines check <지침 파일>`: 지침 파일의 지시 문장마다 대응하는 규칙과 강제 수단을 보여 준다. 대응 규칙이 없는 문장은 '강제 수단 없음'으로 표시한다. `--fail-on-unenforced`를 주면 그런 문장이 있을 때 종료코드 1이다.
- 승인 기록 서명: `approvals add --sign-key`로 승인에 OpenSSH 서명(이름공간 `iron-laws-approval`)을 붙인다. `check`·`audit`·`review-bundle`·`approvals verify`에 `--allowed-signers`를 주면 서명이 틀린 승인을, `--require-signed-approvals`(`approvals verify`는 `--require-signed`)를 더하면 서명 없는 승인도 `invalid`로 보고 쓰지 않는다. 서명 대상은 순번·앞 기록 해시를 뺀 승인 내용이라 보존기간 정리 뒤에도 유지된다.
- `approvals checkpoint`: 기록 수와 마지막 해시를 서명해 남긴다. `approvals verify --checkpoint`가 체크포인트 이전 기록의 삭제·되돌리기·사슬 재작성을 알아챈다.
- `--build-manifest auto|git|tsc|go|file:<목록>`: 오철칙 밖에서 얻은 파일 목록과 분석한 파일을 대조해 파일마다 상태(분석·건너뜀·제외 설정·점검하지 않는 확장자·점검 폴더 밖·파일 없음·사유 없이 빠짐)를 보고서 `metadata.file_coverage`에 남긴다. 사유 없이 빠진 파일이 있으면 경고하고, `--require-full-coverage`면 점검을 끝내지 못한 것으로 본다(종료코드 2). 목록을 만들지 못하면 대조하지 않았다고 밝힌다.
- 회귀시험 결과 봉인: harness 결과 줄에 실행마다 새로 만든 봉인값을 붙이고, 봉인값이 없는 결과는 받아들이지 않는다. 수정본 코드가 결과 줄을 흉내 내거나 출력을 바꿔 통과를 꾸미는 경우를 막는다.
- 명령 실행 계열 회귀시험은 공격 입력에 카나리아 명령을 붙인 호출을 한 번 따로 해서, 수정본이 기록 장치를 우회해 실제 셸을 실행하면 결함 재현으로 판정한다. 기록 장치를 저수준 경로(`posix.system`, `os.open`, `io.FileIO`, `_io.open`, `sqlite3.dbapi2`)에도 건다.
- `--triage-model`의 `likely_false` 의견에 근거(`basis`: constant·sanitized_by·unreachable·not_external, 줄, 이름)를 요구하고, 코드와 엔진의 입력 경로로 대조한 결과를 `review_opinion.check`(corroborated·unsupported·contradicted)에 남긴다. 판정은 바꾸지 않는다.
- `spec draft --llm-cmd`: LLM이 항목과 함께 낸 양성·음성 예로 항목을 바로 판정한다. 예가 어긋나거나 없는 항목은 `rejected`로 빼고, 소스·싱크는 예가 맞으면 예를 채운다. 정제 함수는 예가 맞아도 `proposed_positive`·`proposed_negative`에만 두어 사람이 옮기기 전에는 불러오지 않는다.
- 근거 장부를 Java·JavaScript·TypeScript로 넓힌다. 계약의 기본 언어가 python·java·javascript·typescript·tsx가 된다. Python 밖의 언어는 리터럴·상수 조건·지역 컬렉션·같은 파일 도우미의 반환값으로 정해지는 값만 닫힌 값으로 보고 그 밖은 '확인 못 함'으로 남긴다. SQL 지점은 DB 객체에서 부른 호출과 SQL 실행에만 쓰는 이름으로 한정한다(라우터 `app.get`, 설정 `config.get`은 지점이 아니다).
- 마크다운 보고서의 검사 공백 장부에 같은 위험 함수를 여러 곳에서 부르는 경우의 표(곳 수, 근거 확인, 지적, 확인 못 함)를 둔다.
- 실측 순환(`benchmarks/realworld_loop.py`) 기록에 규칙별 판 번호를 남긴다. 지적이 달라졌는데 판 번호가 기록과 같은 규칙은 대기열 맨 앞에 적고 종료코드 3으로 끝난다.

### Fixed
- 회귀시험 하네스의 오판: 경로 계열의 가짜 `os.stat`이 `None`을 돌려 `os.path.isfile` 검사를 하는 올바른 수정이 실패로 나오던 것, 가짜 `os.open`이 문자 장치를 열어 `S_ISREG` 검사가 실패하던 것, `os.fdopen`이 넘긴 파일 기술자 번호를 경로로 기록하던 것을 고친다. 명세에 허용 폴더가 없으면 같은 코드에 정상 입력을 먼저 넣어 접근한 폴더를 허용 폴더로 쓴다(코드가 정한 기준 폴더 안의 접근을 이탈로 보지 않는다).
- 회귀시험 변형 입력을 원본에서 재현되지 않는 것까지 수정본에 돌린다. `../`를 한 번만 지우는 필터처럼 수정이 원본에 없던 우회 입력을 만드는 경우를 실패로 판정한다. 변형 입력에 공백 없는 구분자·줄바꿈·`....//`·URL 인코딩·대소문자 섞인 키워드·주석 공백을 더한다.
- 정상 입력에서 원본과 수정본이 위험 호출에 넘긴 내용(명령·경로·SQL)을 비교해 회귀시험 근거에 남긴다. 명세의 `expect.benign_behavior: require`면 달라졌을 때 실패로 본다.
- 같은 지적을 철회한 뒤 같은 초에 다시 승인하면 승인 ID가 겹쳐 철회 기록이 두 승인을 함께 가리키던 것을 고친다. 겹치면 순번을 섞어 새 ID를 만든다.

## [1.10.0] - 2026-10-25

### Changed
- 판정이 바뀐 규칙의 판 번호를 올린다: IL-301·IL-307·AI-101·ARC-212는 3, IL-102·IL-530·PERF-101은 2. 기준선의 이 규칙 지적은 같은 파일에서 같은 모양으로 하나만 대응될 때 재검토로 이어지고, 그렇지 않으면 새 지적으로 나온다. 이 규칙들에 걸린 승인은 재검토가 필요하다.
- AI-101 지적은 코드 줄과 메시지에서 주소를 가리지 않고 보여 준다. 계정 정보(`user:pass@`), 비밀 이름의 질의 값(`?password=`), 토큰처럼 긴 조각이 있는 주소와 같은 줄의 다른 따옴표 값은 계속 가린다. 메시지의 주소에서는 질의와 조각을 뺀다. 규칙이 비밀이 아니라고 판정한 값을 알리는 `BaseRule.public_values`를 추가했다.

### Fixed
- IL-301: 좁은 예외를 잡아 지적·진단을 돌려주거나 실패 목록(`problems`·`errors`·`missing`·`notes` 등)에 담아 함수 밖으로 넘기는 처리를 예외 은폐로 보지 않는다. 지역 목록은 처리 뒤에 다시 쓰일 때만 인정한다.
- IL-307: 함수 이름을 낱말로 나눠 낱말 머리에서만 민감 이름을 찾는다. `assignment`·`design`·`signature`·`checkout`·`payload`는 더 이상 검증 함수로 보지 않는다. `tryparse`·`safedecode`처럼 접두어가 붙어 한 낱말이 된 이름은 찾고, `signature`는 `hmac`·`jwt`·`webhook` 같은 서명 낱말과 함께 쓰일 때 민감 이름으로 본다. 반환 타입이 `Violation | None`인 함수의 `return None`은 '찾은 것이 없다'로 본다.
- ARC-212·PERF-101: `report`·`reporters`를 DB 저장소 이름(`repo`)으로 보지 않는다. `repositories`·`userRepo`는 계속 DB 저장소로 본다.
- IL-102: 따옴표 안의 소스 파일 경로(`"lessons/challenge7/MD5.java"`)를 약한 해시 사용으로 보지 않는다. 같은 줄의 실제 해시 호출은 계속 지적한다.
- IL-530: 저장 호출 표시어를 문자열 밖에서만 찾는다. 표시어를 문자열로 정의한 파일을 업로드 코드로 보지 않는다. 내용 판정 라이브러리(Tika·python-magic·file-type 등)는 운영 코드의 실제 사용으로만 인정한다. 주석·문자열·시험 코드에 이름만 있으면 클라이언트 Content-Type 의존 지적을 계속 낸다.
- AI-101: OpenVEX 문서의 판본 붙은 `@context` 이름 공간(`https://openvex.dev/ns/v0.2.0`)을 환경 설정 주소로 보지 않는다.

## [1.9.0] - 2026-10-22

### Added
- 점검 비용 장부: 보고서 `execution.cost`에 경과 시간·CPU 시간·최대 메모리·초당 파일 수·작업 프로세스 수·단계별 시간을 남긴다. 같은 코드의 두 보고서를 비교할 때 제외된다.
- 시간 상한 `limits.max_wall_seconds`와 `--max-wall-seconds`: 상한을 넘으면 `scan_status`가 `incomplete`가 되고 종료코드는 2다.
- 작업 프로세스 수 설정 `limits.max_workers`와 `limits.parallel_min_files`.
- 기준선에 점검 비용을 함께 남기고, 기준선 시점보다 2배 넘게 느려지면 비율로 알린다(`cost` 진단).
- `iron-laws architecture`에 두 지표를 더한다: 최근 커밋에서 자주 바뀌면서 큰 파일(변경 집중), 두 모듈 이상에 같은 모양으로 정의된 정규식(중복 정규식).
- 보고서(마크다운·감리 대응 보고서·docx)에 '점검 비용과 확인하지 못한 범위' 절을 둔다. 확인하지 못한 범위와 분모를 함께 적는다.

### Changed
- 보고서 형식 버전을 1.7로 올린다. `execution.cost`를 추가했다.
- 파일별 규칙을 나눠 처리하는 작업 프로세스 수를 8개에서 32개로 올리고, 나눠 처리 대상 파일 수를 300개에서 50개로 낮춘다. 72코어 장비에서 자기 감사 56.2초 → 9.3초가 되었다.
- `.samcheonpo`·`.serena` 폴더는 기본 제외 목록에 넣었다. 분석 도구가 저장한 코드 사본이라 같은 지적이 여러 번 나오는 원인이 됐다.
- `.gitignore`에 걸리는 파일은 기본으로 점검한다. `.env`처럼 비밀값이 들어갈 수 있는 파일을 놓치지 않기 위한 기본값이다.
- `verify-patch`가 `.gitignore`를 바꾸는 patch를 정책 변경으로 보고 원본으로 되돌린다. 제외 규칙을 바꿔 지적을 숨기는 길을 막는다.
- 계층 추정이 폴더 이름으로도 판단한다(`core`·`domain`은 서비스 계층, `reporters`·`cli`는 표현 계층). ARC-207의 판정 의미가 달라져 판 번호를 2로 올렸다.
- 규칙 등록 목록을 없앤다. `iron_laws.rules` 패키지의 규칙 클래스를 찾아 자동으로 등록하므로 규칙을 빠뜨릴 수 없다.

### Fixed
- 근거 장부가 지점마다 모든 지적을 훑어 찾던 것을 (규칙, 경로, 줄) 색인으로 바꾼다.
- 모듈 최상위 재대입 이름과 import 이름을 호출마다 다시 찾던 것을 파일마다 한 번만 계산한다.
- `AiRule`이 두 모듈에 따로 정의되어 있던 것을 한곳으로 모은다.
- 라우트·인증 정규식이 엔진과 규칙 모듈에 따로 정의되어 있던 것을 한곳으로 모은다.
- `core`가 `reporters`를 불러오던 의존을 없앤다(지원 행렬 계산을 `core/support_matrix.py`로 옮김).

### Changed (구조)
- `engine/taint.py`를 `engine/taint/` 패키지로 나눈다: `paths`·`sources`·`sanitizers`·`resolve`·`nodes`·`definitions`·`interpreter`·`state`. 되풀이 상태는 `state.py` 한곳에 모았다. 흐름 해석기·분석 캐시·식의 오염 판정은 서로를 부르는 한 덩어리라 `interpreter.py`에 함께 둔다.
- `verify/engine.py::_verify`(180줄)를 다섯 단계 함수로, `core/scan_result.py::_assemble_report`(154줄)를 요약·메타데이터·실행기록 함수로 나눈다.

## [1.8.0] - 2026-10-21

### Added
- `iron-laws spec check --against <저장소>`: 명세를 적용하기 전과 후를 같은 조건에서 두 번 돌려 비교한다. 명세 때문에 사라진 지적과 그 원인 후보(선언한 정제 함수), 근거 상태가 낮아진 검사 지점을 밝히고, 비교를 믿을 수 없으면 채택을 보류한다. 결과 형식은 console·markdown·json.
- 교훈 저장소 `iron-laws experience add|list|invalidate|verify`: 채택한 명세와 규칙에 대한 교훈을 남긴다. 기록은 추가 전용으로 해시로 이어 붙는다. `iron-laws explain`이 그 규칙의 교훈을 함께 보여 주고, `spec draft --llm-cmd`가 관련 교훈을 지시문에 넣어 준다. 규칙 버전이나 명세 내용이 바뀌면 '다시 볼 것'으로 표시한다.
- 설정 `policies.ledger_include_spec_points`: 켜면 사용자 명세의 싱크가 검사 공백 장부에도 지점으로 나타난다. 기본은 꺼짐이다.
- 산출물 비교 측정기 `benchmarks/artifact_ab.py`: 수정 지시문·검토 묶음·MCP 도구 설명을 같은 결함 표본으로 비교한다.

### Changed
- 보고서 형식 버전을 1.6으로 올린다. 장부 `digests.spec`, 장부 지점의 근거 종류 `declared_sanitizer`, `metadata.custom_spec`를 추가했다.
- `iron-laws spec check`의 예제 검증이 항목 하나만 명세에 넣어 판정한다. 다른 항목이 이 항목의 예제에 영향을 주지 않는다. 항목당 점검이 두 번에서 한 번으로 줄었다.
- 검사 공백 장부의 `digests`에 적용된 사용자 명세의 지문(`spec`)을 담는다. 명세 내용이 바뀌면 실행 식별자(`run_id`)가 달라진다.
- 명세로 선언한 정제 함수에 기대는 지점은 근거 종류가 `declared_sanitizer`로 표시되고 그 사실을 장부의 한계로 밝힌다. 근거를 확보했다고 말하면서 닫힌 값이라고 말하던 자리를 정정한다.


## [1.7.0] - 2026-10-12

### Added
- `--format mois-report`의 출력 파일을 `.hwpx`로 주면 한글 문서(HWPX)로 쓴다. 선택 의존성 `iron-laws[hwpx]`(python-hwpx)이며 한글 프로그램 없이 만든다.

### Changed
- OWASP Top 10:2025, OWASP Top 10 for Agentic Applications 2026, 2025 CWE Top 25, 국가정보원 AI보안 가이드북(2025) 팩의 대응표를 각 판본 원문과 대조해 확인했다. 보고서와 `iron-laws coverage --standard`에 확인된 대응으로 표시된다.

## [1.6.0] - 2026-10-12

### Added
- 코드 삽입(IL-503)이 Java 표현식 언어(SpEL `parseExpression`, OGNL, MVEL)를 본다. 외부 입력이 식에 닿으면 확정 지적이다. 상수가 아닌 SpEL 식을 파싱하거나 함수 밖에서 만든 식을 `StandardEvaluationContext`로 평가하면(형식 참조 `T(...)`로 임의 코드 실행 가능, 컨텍스트 없는 `getValue()`도 이 컨텍스트를 쓴다) 확인 필요 지적이다. `SimpleEvaluationContext`만 쓰는 함수와 상수 식은 지적하지 않는다.
- XSS(IL-505)가 Java에서 응답의 `getWriter()`·`getOutputStream()`을 변수에 담아 쓰는 출력(`PrintWriter out = resp.getWriter(); out.print(...)`)과 `printf`·`format`의 모든 인자를 본다. 출력보다 앞서 같은 경로에서 `setContentType("application/json")`으로 JSON 응답을 정한 출력은 제외한다.
- `benchmarks/cwe_bench_java.py`가 확정 지적 기준과 확인 필요 지적까지 센 기준(`with_review`)을 함께 기록한다.
- Kotlin(.kt, .kts) 구문 분석과 외부 입력 추적: Spring `@RequestParam`·Ktor `call.parameters`·`call.request.queryParameters` 입력, `"$name"`·`${...}` 문자열 템플릿, JVM 싱크(명령 실행·JDBC 등).
- Go 파일 간 해석(같은 패키지의 다른 파일 함수, import 경로 끝부분과 맞는 프로젝트 폴더의 내보낸 함수)과 PHP 파일 간 해석(require·include한 파일의 함수, 프로젝트에서 유일한 함수·클래스의 static 메서드). Go·PHP 주요 보안 규칙의 양성·음성 사례로 검증 칸을 늘렸다.
- `check`·`audit --triage-model "<명령>"`: '확인 필요' 지적에 LLM 검토 의견을 `review_opinion`으로만 붙인다(판정은 바꾸지 않음, 비밀값을 가린 코드 조각만 보냄).
- `iron-laws lsp`: 편집기용 LSP 서버(표준 입출력, 저장하지 않은 내용도 점검).
- `iron-laws habits`: 다섯 습관의 1천 줄당 지적 수를 기록하고 추이를 보여 준다.
- 실측 누락 순환 `benchmarks/realworld_loop.py`와 주간 워크플로: 고정 커밋 실제 프로젝트의 보안 지적 변화를 분류 대기열로 만든다.
- 지원 행렬의 공개 벤치마크 표시에 OWASP Benchmark Python, CWE-Bench-Java, Juliet C/C++·C#를 더했다.
- `audit --format mois-report`: 행안부 구현단계 49개 항목별 지적·잔존과 사유(억제 주석·승인)·미점검 사유(장부 공백·미탑재·건너뛴 파일)를 정리한 감리 대응 보고서. `.docx` 출력은 선택 의존성 `iron-laws[docx]`.
- 보고서 `metadata.suppressions`: 억제된 지적의 규칙·위치·사유·만료일.
- 취약 의존성 도달성 `deps --reachability`: 권고의 영향 함수 정보(OSV `affected_functions`, `imports[].symbols`)가 있을 때만 코드의 호출을 찾아 `reachable`·`no_evidence`·`undetermined`로 표시한다.
- `deps --format openvex`: OpenVEX 0.2.0 문서. 자동 판정은 `affected`·`under_investigation`만이고, `not_affected`는 `--vex-decisions`의 사람 판정(justification 필수)에서만 나온다.
- **AIA-107** 브라우저에서 모델 키로 LLM을 직접 부르는 코드, **AIA-108** 웹 입력을 받는 LLM 호출의 출력 상한 부재, **AIA-109** 개인정보 필드를 외부 LLM으로 보내는 코드.
- 수정 지시문에 우회 수정 금지 목록(억제 주석·테스트 skip·예외 삼키기·도우미로 옮기기)과 규칙별 반례(잘못된 수정·올바른 수정)를 넣었다.
- 반례 접수: 이슈 양식(`.github/ISSUE_TEMPLATE/counterexample.yml`), 처리 절차(`docs/COUNTEREXAMPLES.md`), 처리된 반례의 사례 시험(`tests/counterexamples/`).
- 경쟁 도구 비교 측정기 `benchmarks/compare_tools.py`(오철칙·Semgrep·CodeQL, 개발용·평가용 사례를 나눠 집계).
- **사용자 명세** `iron-laws spec draft|check`와 설정 `policies.custom_spec`: 프로젝트 고유의 소스·싱크·정제 함수를 더한다. 초안은 코드 후보(감싼 싱크 함수, 정제 함수 이름, Lambda event 등)와 선택적 LLM 제안(`--llm-cmd`)으로 만들고, 모든 항목의 양성·음성 예제가 기대대로 판정될 때만 불러온다.
- import 이름 점검: 패키지 색인이 있으면 JavaScript·TypeScript import 이름을 npm 색인과, Python import 이름을 모듈→배포 매핑 색인(`pypi-modules`)과 맞춘다. 매핑 색인이 없으면 Python import는 판정하지 않는다.
- 지적이 30건을 넘으면 콘솔 보고서가 먼저 고칠 3건과 다음 명령을 보여 준다.
- 검증 기록 서명: `verify-patch --sign ssh:<키>`가 기록 옆에 OpenSSH 서명(`.sig`, 이름공간 `iron-laws-receipt`)을 남기고, `evidence verify --allowed-signers`가 서명을 확인한다.
- `iron-laws sbom --format cyclonedx|spdx`: 잠금 파일로 CycloneDX 1.6·SPDX 2.3 JSON SBOM을 만든다. 구성요소는 purl, 관계는 버전 단위(관계 정보가 없는 입력은 추정하지 않음). 같은 입력·시각이면 같은 문서다.
- AI 수정 성공률 측정기 `benchmarks/fix_loop.py`: 지적별 패치 검증 결과를 해결·신규 부채 동반 해결·새 지적 발생·그 밖의 검증 실패·결함 행동 미제거·정적 지적 잔존·우회·시험 실패·판정 불가로 나누고, 정적 지적 소멸률과 결함 행동 제거율을 따로 낸다.
- 수정 지시문 비교 측정기 `benchmarks/fix_prompt_ab.py`: 같은 결함 표본을 두 판의 `fix-prompt` 지시문으로 사용자가 지정한 AI 명령에 고치게 하고, 수정안을 같은 조건으로 검증해 규칙별 결함 행동 제거율을 비교한다. 결과는 docs/ACCURACY.md §4.3에 있다.
- `iron-laws hook claude-code`: Claude Code PostToolUse 훅. 고친 파일을 점검해 기준 이상 지적이 있으면 지적과 고치는 방법을 에이전트에게 돌려준다(종료코드 2). pre-commit 훅 정의(`.pre-commit-hooks.yaml`)와 Claude Code·pre-commit·GitHub Actions·GitLab CI 설정 예시(`docs/ci/`).
- **AIA-103** LLM 응답(소스 종류 `ai_response`)이 검증 없이 코드 실행·명령·SQL 싱크에 닿는 코드. 웹 입력만으로 닿는 흐름은 IL-50x가 알리므로 겹쳐 내지 않는다.
- **AIA-104** 웹 요청의 값이 LLM 시스템 지시 자리(`role: system`, `system=`, `SystemMessage`)에 들어가는 코드. 사용자 메시지 자리는 대상이 아니다.
- **AIA-105** MCP 서버 구현의 도구 설명에 숨은 지시(보이지 않는 글자·비밀 유출·무단 실행 문장), 도구 인자를 검증 없이 파일 경로·명령으로 쓰는 코드.
- 의미 변형 사례집에 AI 공격면 정상·위험 짝 4개를 추가했다.
- **라우트 접근통제 행렬** `iron-laws routes`: Flask·FastAPI·Django(urls.py)·Express·Next.js(app/**/route, pages/api)·Spring·ASP.NET 라우트마다 인증(yes/no/unknown)과 인가(yes/no/unknown/n/a)를 근거와 함께 보인다. 인가 yes는 역할·권한 검사가 있거나 데이터 조회보다 먼저 현재 사용자와 대상의 소유 관계를 비교할 때만이다. 보고서 `metadata.routes`에 요약과 중요 기능 라우트 행이 실린다.
- `audit --format gitlab-codequality`: GitLab merge request Code Quality 보고서. 지문은 기준선 지문을 쓴다. 예시 `docs/ci/gitlab-ci.yml`.
- **기준 팩**: 기준마다 항목과 규칙 대응표를 `standards/packs/<id>/pack.yml`로 둔다. OWASP Top 10:2025, OWASP Top 10 for Agentic Applications 2026, 2025 CWE Top 25, 국가정보원 국가·공공기관 AI보안 가이드북(2025-12, 위협 T01~T15·A01~A11, 대책 M01~M30·A-M01~A-M17) 팩을 추가했고 대응표는 사람이 그 판본으로 확인하기 전까지 `미확인`으로 표시한다(판본·내용이 바뀌면 확인 표시가 자동으로 풀린다). `iron-laws coverage --standard <팩>`.
- 보고서 형식 1.5: 지적의 `standards`(팩·판본·항목·대응표 확인 여부), 선택형 `review_opinion`, `metadata.standard_packs`. `gov_standard`는 그대로 둔다. 독립 검증기는 1.5를 읽고 기준 참조가 팩 목록과 맞는지 확인한다.
- 공개 벤치마크 측정기: `benchmarks/owasp_benchmark_python.py`(OWASP Benchmark for Python), `benchmarks/juliet.py`(Juliet C/C++·C# 1.3, CWE 대응표 포함), `benchmarks/cwe_bench_java.py`(CWE-Bench-Java 함수 단위). 데이터셋 커밋·해시가 다르면 종료코드 2.
- **MCP 서버** `iron-laws mcp --root <폴더>`(stdio, 선택 의존성 `iron-laws[mcp]`): `check`·`explain`·`fix_prompt`·`verify_patch`·`deps` 도구. 경로 입력은 기준 폴더 안만 받고(심볼릭 링크 해석 포함), 시험 명령은 점검 폴더 밖 서버 설정의 `test_presets` 이름으로만 받는다. `regression_spec`을 주면 결함 행동 제거 여부를 정적 지적 소멸과 따로 돌려준다.
- 보고서 `metadata.cross_file.by_language`: 파일 간 해석 횟수와 한도에 걸린 위치 수를 호출한 파일의 언어별로 보여 준다.
- 공통 측정기 `benchmarks/bench_common.py`: 사례(파일·줄 범위 또는 진입 함수·기대 CWE·취약/안전·제외 사유)에 지적을 대응시키고, 분석하지 못한 사례는 TN·FN이 아니라 따로 센다. OWASP Benchmark 측정기가 이를 쓴다.
- 의미 변형 사례집에 파일 경계를 넘는 변형 3종(그대로 돌려주는 함수, 두 파일 사슬, 다른 파일 함수 안에서 외부 입력 읽기)과 kill-rate 평가를 추가했다.
- JavaScript·TypeScript 파일 간 오염 추적: ESM(named·default·namespace·재내보내기 1단계), CommonJS(`module.exports`, `exports.a`, `require` 구조분해·속성), 상대 경로·확장자 후보·`/index.*`, tsconfig `paths` 단일 와일드카드 별칭. 후보가 둘 이상이거나 동적 `import()`·계산된 `require`면 해석 공백으로 센다.
- Java 파일 간 오염 추적: 명시 import·같은 패키지·와일드카드 import로 찾은 클래스의 static 메서드. 동명 클래스·같은 인자 수 중복 정의는 해석 공백, 시험 소스 클래스는 후보에서 뺀다.
- 보고서 `metadata.cross_file.by_language`에 `resolution_gaps`·`resolution_gap_rate`를 추가했다.
- 존재하지 않는 패키지 이름 점검: `iron-laws index build`로 받아 둔 레지스트리 이름 목록을 오프라인 색인으로 만들고, `check`·`audit --package-index`(또는 설정 `policies.package_index`)로 `package.json`·`requirements*.txt`·`pyproject.toml`·잠금 파일의 이름을 맞춘다. 색인에 없는 이름(MEDIUM)·색인 수집 시각 기준 90일 이내 게시(MEDIUM)·철자 유사(HIGH)를 한 지적으로 합치며 모두 확인 필요다. 사설 패키지 패턴은 `policies.private_packages`로 뺀다.

### Changed
- 흐름 해석이 블록·람다 바로 아래의 문장마다 직전 상태를 기록한다(Kotlin처럼 문장 노드 이름이 없는 문법에서도 상태를 조회한다).
- 규칙은 98개에서 104개가 됐다.
- Java 파일 간 해석이 주입 필드 호출(`field.method()`, `this.field.method()`)을 따른다: 필드 형식이 클래스면 그 클래스, 인터페이스면 구현이 하나일 때(여럿이면 `@Primary`가 하나일 때) 그 구현의 인스턴스 메서드. `@Profile`이 붙은 구현이 섞이거나 구현이 모호하면 해석 공백, 지역 변수·매개변수가 필드 이름을 가리면 해석하지 않는다.
- IL-525가 라우트 행렬을 쓴다. 중요 기능 라우트(민감한 GET 포함)에 인증 근거가 없으면 MEDIUM, 전역 설정(Spring 보안 체인의 경로 규칙, Next.js 미들웨어 matcher, 라우트보다 뒤에 등록한 Express 미들웨어)이 이 경로에 적용되는지 정할 수 없으면 LOW로 알리며 모두 확인 필요다. Spring 보안 설정의 `permitAll`·경로별 인증 규칙과 ASP.NET `[AllowAnonymous]`를 평가한다.
- 오염 추적이 객체 필드와 상수 키를 한 단계까지 구분한다(`obj.field`, `d['k']`, `d.get('k')`, `map.put("k", v)`/`map.get("k")`). 다른 필드·키는 오염되지 않고, 필드에 깨끗한 값을 다시 넣으면 그 필드는 깨끗하다. 객체를 통째로 넘기거나 메서드를 부르면 필드 하나라도 오염이면 오염이다. 상수가 아닌 키와 더 깊은 경로는 객체 전체로 본다.
- 오염된 인자 없이 도는 재귀·순환 호출의 반환값은 오염 없음에서 시작해 다른 반환 경로의 오염을 따른다(최소 고정점). 외부 입력이 없는 재귀 함수(디렉터리 순회 등)를 오염으로 보지 않는다. 오염된 인자가 재귀로 넘어가면 이전처럼 오염으로 본다.
- `limits.max_cross_file_lookups`는 점검 전체가 아니라 관심 지점(호출 하나의 판정)마다 적용되는 해석 횟수 상한이다.
- 분석 한도 진단의 건수는 한도에 걸린 서로 다른 위치(함수·호출)의 수다.

### Fixed
- Java 서블릿 요청 입력을 변수 이름이 `request`일 때만 인식하던 문제를 고쳤다. `req`·`httpRequest`·`pReq`처럼 흔한 이름의 `getParameter`·`getHeader` 등도 외부 입력이다.
- 라우트 행렬이 다른 Express 라우터에 건 인증 미들웨어를 `app` 라우트에도 적용하던 문제를 고쳤다. 라우터에 건 미들웨어는 그 라우터의 라우트에만 적용한다.
- 경로 조작(IL-502)이 압축 해제 경로 조작(Zip Slip)을 놓치던 문제를 고쳤다. 압축·메일 첨부 API(`java.util.zip`·`java.util.jar`·commons-compress·zip4j·plexus-archiver·javax.mail, Python `zipfile`·`tarfile`, JavaScript adm-zip·yauzl·unzipper 등)를 가져온 파일에서 항목 이름(`entry.getName()`, `getNextEntry()`, `namelist()`, `entry.entryName` 등)을 외부 입력으로 본다. 압축 항목의 `getName()`·`getFileName()`은 파일 이름만 남기는 정제로 보지 않는다.
- Flink `HandlerRequest.getPathParameter`, Vert.x `RoutingContext.normalisedPath`·`pathParam`, Undertow `HttpServerExchange.getRelativePath` 등 요청 경로·파라미터를 외부 입력으로 본다.
- 반복문이나 분기 안에서 항목마다 하는 기준 폴더 검사(`if (!f.toPath().normalize().startsWith(dir)) throw`)를 인정하지 않아 오탐을 내던 문제를 고쳤다. 검사와 접근을 함께 감싸는 가장 가까운 블록 안에서 검사가 무조건 실행되는지 본다. 다른 조건문 안에만 있는 검사는 계속 인정하지 않는다.
- 기준 폴더 검사와 접근이 같은 조건문의 서로 다른 분기에 있으면 검사를 인정하지 않는다.
- 정규화한 경로를 다른 변수에 담아 검사하는 형태(`String c = f.getCanonicalPath(); if (!c.startsWith(base)) throw`)를 같은 경로의 검사로 인정한다.
- Java `new File(x).getName()`·`new File(x).getCanonicalPath()`처럼 파일에 접근하지 않고 이름·정규 경로만 계산하는 `new File`을 경로 접근으로 지적하지 않는다. `Files.copy(in, target)`의 스트림·내용 인자를 경로 인자로 보지 않는다.
- `iron-laws deps`가 `pnpm-lock.yaml`에서 같은 이름의 패키지를 첫 버전만 점검하던 문제를 고쳤다. 모든 버전을 점검한다.
- `package-lock.json`의 의존 관계를 이름으로 합쳐, 중첩 설치된 다른 버전을 쓰는 패키지를 최상위 버전의 부모로 표시하던 문제를 고쳤다. npm의 설치 위치 해석 순서를 따른다.
- JavaScript·TypeScript에서 `obj.f = 외부 입력` 뒤 `obj.f`를 쓰는 흐름을 놓치던 문제를 고쳤다.
- Python에서 `obj.f`에 상수를 넣으면 객체 전체의 오염이 지워지던 문제를 고쳤다.
- 식 안에 끼어 있는 프로젝트 함수 호출이 함수 안에서 읽은 외부 입력을 돌려줄 때(`'ls ' + read_input(request)`) 식 전체를 오염으로 보지 않던 문제를 고쳤다. 인자 자리의 이런 호출도 도우미 매개변수를 오염시킨다.
- 매개변수·지역 변수가 import 이름을 가리는 호출을 import 대상으로 해석하지 않는다.
- 도우미 함수 호출이 4단계를 넘어 끝까지 따라가지 못한 경로를 안전으로 판정하던 문제를 고쳤다. 판정 불가로 두고 인자의 오염이 결과로 전해진다고 보며, 분석 한도 진단과 장부의 `budget_exceeded`로 남긴다.
- Python에서 import한 함수와 같은 이름의 메서드·지역 함수가 있으면 지역 쪽만 따라가던 문제를 고쳤다. 메서드는 맨 이름 호출의 대상에서 빼고, import와 지역 정의가 함께 있으면 양쪽을 모두 따라가며, 모듈 최상위에서 다시 대입한 이름은 특정 함수로 해석하지 않는다.
- 병렬 점검의 작업 프로세스 수나 파일을 분석한 순서에 따라 지적·장부 상태·분석 한도 건수가 달라질 수 있던 문제를 고쳤다. 작업 프로세스의 한도 건수와 해석 통계를 합산하고, 메모리 절약으로 버린 구문 트리를 파일 간 해석에서 다시 쓰지 않는다.
- IL-101이 형식 표기가 붙은 비밀번호 대입(TypeScript `password: string = "..."`, Python `password: str = "..."`)을 놓치던 문제를 고쳤다.
- IL-101이 `bypass`·`passed`처럼 `pass`가 다른 단어의 일부인 이름과, `34/34` 같은 비율·f-string 자리표시자만 있는 값을 비밀번호로 지적하던 문제를 고쳤다.
- IL-502가 C#에서 `System.IO.File.ReadAllText(...)`처럼 이름 공간을 붙여 부른 파일 API를 싱크로 보지 않던 문제를 고쳤다.
- Python에서 `d[1]`과 `d["1"]`을 같은 칸으로 보아, 문자열 키에 상수를 넣으면 정수 키의 오염이 지워지던 문제를 고쳤다.
- 사용자 명세(`policies.custom_spec`)의 소스·정제 함수가 `languages`에 적지 않은 언어에도 적용되던 문제를 고쳤다.
- 라우트 행렬이 `app.use('/public', authenticate)`처럼 경로를 준 인증 미들웨어를 모든 라우트의 인증으로 보던 문제를 고쳤다. 그 경로 아래 라우트에만 적용한다.
- Go 파일 간 해석이 표준 라이브러리(`strings` 등)나 다른 모듈의 import를 같은 이름의 프로젝트 폴더로 연결하던 문제를 고쳤다. `go.mod`의 모듈 경로로 import 경로를 맞춘다.
- `iron-laws mcp`의 점검이 기준 폴더 밖을 가리키는 심볼릭 링크 파일을 읽던 문제를 고쳤다. 그런 파일은 건너뛰고, 밖을 가리키는 설정 파일과 링크가 든 폴더의 패치 검증은 거부한다.
- 독립 검증기가 `standards`나 `metadata.standard_packs`의 형식이 틀린 보고서에서 멈추던 문제를 고쳤다. `standards.shape` 문제로 보고한다.
- SPDX 출력에서 이름이 바뀐 글자만 다른 패키지(`a_b`와 `a-b`)가 같은 `SPDXID`를 받던 문제를 고쳤다.
- `--triage-model` 응답의 `verdict`가 문자열이 아니면 점검이 멈추던 문제를 고쳤다. 그 항목만 버린다.
- 한 줄에 중첩된 위험 호출(`open(os.path.join(BASE, f))`)이 있으면 장부가 바깥 호출의 지적을 안쪽 지점에 연결하고, 점검 결과의 자체 정합성 검사가 이를 모순으로 보아 점검 전체를 불완전으로 끝내던 문제를 고쳤다. 장부 지점에 연결한 열을 `linked_columns`로 남긴다.

## [1.5.0] - 2026-10-11

### Added
- **취약 의존성 권고** `iron-laws deps`: `uv.lock`·`poetry.lock`·`package-lock.json`(v1~3)·`pnpm-lock.yaml`(v6·v9)·`requirements.txt`(`==`)의 고정 버전을 OSV 권고와 맞춰 보고, 권고가 사라지는 수정 경계와 직접·간접 의존 여부를 보여 준다. 오프라인으로 동작하고 마크다운·JSON·AI 지시문 출력과 `--fail-on`을 지원한다. Git 범위만 있는 권고는 `판정 불가`로 따로 표시한다.
- **구조 진단** `iron-laws architecture`: 순환 의존, 허브 모듈, 큰 함수·파일 비율, 계층 위반·중복 함수 수, 테스트 모듈 비율로 `양호·주의·붕괴·판정 불가`를 내고 단계별 개선안을 낸다. `--format prompt`는 먼저 풀 문제 한 단계를 AI 지시문으로, `--compare`는 이전 진단과의 지표 변화를 보여 준다.
- **AI 에이전트 공격면 규칙(AIA)**: AIA-101(AI 코딩 도구 규칙 파일에 숨은 지시: 눈에 안 보이는 유니코드 채널, 비밀 유출·무단 실행 지시문), AIA-102(MCP 서버 설정: 버전 미고정 실행, 평문 비밀, 인증 없는 원격 서버), AIA-106(`trust_remote_code=True` 등 위험한 모델 불러오기). `.mdc`, `.cursorrules`, `.windsurfrules`를 문서로 읽는다.
- **성능 규칙(PERF)**: PERF-101(한 함수의 DB 조회 과다), PERF-102(중첩 반복·반복 안 리스트 찾기), PERF-103(반복 안 인터넷 요청·순차 `await`), PERF-104(한도 없는 조회), PERF-105(비동기 함수 안의 막는 호출). 모두 `확인 필요` 등급이다.
- 검토 보고서에 "AI 에이전트 공격면"과 "성능" 묶음이 생겼다.
- OSV 서버와의 일치 측정: `benchmarks/deps_osv_crosscheck.py`, 실제 잠금 파일 40개 측정 결과 `docs/benchmark_results/deps_real_locks.json`.

### Changed
- 실행 의존성에 `packaging`이 추가됐다(PEP 440 버전 비교).
- 규칙은 90개에서 98개가 됐다.

### Fixed
- 회귀시험 하네스 JSON, 독립 근거 검증기의 중첩 입력, 파일럿 JSONL의 형식·수치 검증을 강화해 잘못된 입력을 traceback이나 잘못된 결과로 처리하지 않는다.
- 컨테이너 정리의 시간 예산과 실패 근거를 남기고, 작업영역 정리 실패를 기록·경고하며 Receipt를 정리 후 재봉인한다. 정리 오류가 원래 검증 예외를 덮지 않는다.
- 정규식 호출과 LDAP·DB 호출, port와 timeout, 최소·지원·고정 버전, 실제 assert 도우미, 실패 진단·허용 목록 성공·업무 실패 반환을 구분해 오탐을 줄인다. 불명확한 바인딩·위험 입력은 면제하지 않는다.

### Analysis and maintenance
- Python Path의 mkdir·unlink·rmdir·rename·touch 모델과 정상·위험·미해석 사례를 추가했다. Java SQL은 상수 분기·유일한 정적 도우미·불변 컬렉션의 제한 근거만 확인하며 별도 평가 사례를 둔다. 새 공개 벤치마크 수치는 측정하지 않았다.
- CLI 명령군, 스캔 옵션·결과·근거, 장부 값 해석, 패치 비교 문맥과 큰 규칙 모듈을 분리했다. 기존 공개 진입점·옵션·보고서 스키마는 유지하고 함수·처리기별 호출 인덱스를 재사용한다.
- 검증된 규칙·언어 조합은 115/874에서 121/874로 늘었다. CI는 전체 공백 원인과 분모를 기록하고 명시된 고정 범위에만 block 계약과 unknown·미검증 0 상한을 적용한다.
- 판정 의미가 바뀐 12개 규칙의 version을 2로 올렸다. 기존 기준선·승인은 해당 규칙에 대해 재검토될 수 있다. 보고서 JSON schema_version은 1.4를 유지한다.

## [1.4.0] - 2026-10-05

보고서 JSON `schema_version`이 `1.3`에서 `1.4`로 올랐다. 키를 더했고 기존 키는 유지한다. 독립 검증기는 1.3과 1.4를 모두 읽는다.

### Added
- **수정이 만든 부채 표시**: `verify-patch`의 Receipt(`debt_delta`)가 수정 전후의 지적을 하드코딩·구조 붕괴·삼킨 예외·중복 헬퍼·타입 회피별로 해결·유지·신규·이동으로 나누고, 수정 지점과 같은 함수에 새로 생긴 지적을 따로 보여 준다. 통과·실패에는 쓰이지 않는다.
- **신뢰 지표**: `summary`의 `analysis_unknown_rate`(해석을 끝내지 못한 보안 관심 지점의 비율), `unverified_rule_language_rate`(양성·음성 시험이 없는 규칙×언어 조합의 비율), 지적별 `verification_grade`. 미검증 조합이 있으면 통과 표시에 "단, 미검증 조합 포함"이 붙는다.
- **상한 옵션**: `check`·`audit`의 `--max-analysis-unknown-rate`, `--max-unverified-rule-language-rate`. 넘으면 통과가 아니라 재검토(종료코드 1)이며 `summary.gates`·`gate_exceeded`에 남는다. 독립 검증기가 상한 초과 통과와 지표 불일치를 찾는다.
- **정규화 보고서** `iron_laws.core.canonical`: 문서번호·일자·절대 경로를 뺀 보고서로 같은 코드의 점검 결과를 비교한다. 작업 경로·시간대·언어 설정·해시 씨앗·병렬 처리를 바꿔도 같다.
- **파일럿**: 위험 사건 종류 `legitimate_exception`과 상태 `--status investigating`, 조사를 닫는 `pilot close`, 설치 시간 상각값 보고, `review-bundle --pilot-store`(확인된 오승인이나 조사 중인 사건이 있으면 필수 행동으로 종료코드 1).
- `--changed-since`가 이름이 바뀐 파일의 이전·새 경로를 `metadata.scope.renames`에 남긴다.
- `ruleset.hash`에 지원 현황 지문(`ruleset.support_manifest`)이 들어간다.
- 이전 버전과 같은 표본을 비교하는 `benchmarks/plan_experiments_v14.py`, 결과 `docs/benchmark_results/plan_experiments_v1_4.json`.

### Changed
- 파일럿 요약의 주 지표는 총 능동시간(검토 + 추가 시간)이고 중앙값 감소 목표는 20%, 75백분위 악화 없음이다. 순수 검토 시간은 보조 지표다. 위험 수용은 분모와 함께 비율로 보고하며 확인된 오승인과 정당한 예외를 구분한다. 조사 중인 사건이 있으면 판정은 `investigation_pending`이다. 검토 기록의 결과 메모와 위험 기록은 같은 집계에 들어간다.
- 같은 줄의 다른 호출이 낸 지적은 근거로 쓰지 않는다. 지적은 열이 같은 호출에 연결되고, `open(os.path.join(...))`처럼 서로 안에 들어 있는 호출은 한 흐름으로 보아 같은 지적을 쓴다. 나란히 있는 두 번째 위험 호출은 확정 지적이 따로 없으면 `unresolved`로 남아 사람이 확인한다.
- 독립 검증기는 `--changed-since`에서 이름이 바뀐 파일의 승인을 현재 지적과 맺어 확인한다.

### Fixed
- YAML 작은따옴표 문자열 안의 `''` 뒤에 오는 문구, shell의 복수 here-document(`cat <<A <<B`) 두 번째 본문의 문구가 억제 주석으로 인정되던 문제.
- 검사 뒤 `:=`로 값을 다시 대입해도 허용 목록 검사의 면제가 유지되던 문제.
- 타입 지정이 붙은 비밀 이름 대입(`token: string = "..."`, `api_token: str = "..."`)의 값 조각이 다른 규칙의 출력에 남던 문제.
- 승인한 파일을 옮긴 뒤 `check --changed-since`와 `review-bundle --changed-since`가 점검 불완전(종료코드 2)으로 끝나던 문제.
- 검토 시간만 줄고 총 능동시간이 늘어도 파일럿 판정이 목표 충족으로 나오던 문제.

## [1.3.0] - 2026-10-05

판정 신뢰성과 검토 비용 개선. 알려진 잘못된 통과를 고치고, 지적·장부·승인이 같은 실제 근거를 참조하는지 따로 검증하며, 변경 영향에 맞춘 검토 묶음을 더했다.
보고서 JSON `schema_version`이 `1.2`에서 `1.3`으로 올랐다. 키를 더했고 기존 키는 유지하지만, 장부 `finding`의 의미가 좁아졌다(아래 '호환성').

**업그레이드할 때 할 일**
1. 1.2 보고서를 읽는 도구가 있으면 다시 점검하거나 `evidence upgrade`로 옮긴다. 1.2 보고서는 독립 검증기에서 판정 불가다.
2. 승인 기록은 `approvals status`로 확인한다. 흐름에 동적 호출이 있는 승인과 형식 검증에 실패한 승인은 재검토 대상이 될 수 있다.
3. CI에서 종료코드 2가 새로 나올 수 있다. 보고서를 내보내기 전 검증에서 모순을 찾으면 통과로 내보내지 않고 점검 불완전으로 처리한다.
4. ARC-204(중복 함수) 결과가 이전 실행과 달라질 수 있다. 1.2.0은 실행마다 결과가 달랐으므로 기준선에 ARC-204가 있으면 `baseline create`로 다시 만든다.

### Added
- **독립 검증기**(`evidence verify`, `evidence upgrade`): 점검 보고서와 검증 기록의 구조적 모순(없는 지적을 가리킴, 근거 없는 '근거 충족', 다른 파일·규칙의 지적 연결, 차단 사유와 상태의 불일치, 설명할 수 없는 통과, 만료·손상·복제본·다른 정책의 승인 재사용, 다른 checkout의 코드)을 엔진과 독립으로 찾는다. 표준 라이브러리만 쓴다. 지원하지 않는 버전·누락은 통과가 아니라 판정 불가(종료코드 2). 이전 형식 보고서는 근거를 복원할 수 없는 지점이 20% 이상이면 옮기지 않고 재점검으로 넘긴다. 문제 코드와 한계는 [docs/EVIDENCE_VERIFICATION.md](docs/EVIDENCE_VERIFICATION.md)
- 내보내기 관문: `check`·`audit`가 보고서를 내보내기 전에 같은 검증을 거친다. 모순이 있으면 통과가 아니라 `consistency` 오류 진단과 점검 불완전(종료코드 2)으로 표시한다
- 보고서 1.3: 지적마다 `finding_id`, `execution`(실행 식별·코드·도구·설정·계약 지문), `approval_checks[]`, 장부의 `run_id`·`requirements`·지점별 `finding_ids`·`evidence_kind`(finding / closed_value / guard / none)·`suppressed_rules`·`column`, `metadata.scope.changed_paths`, Receipt의 `evidence`(원본·후보 실행 식별과 지적 참조)
- **검토 묶음**(`review-bundle`): 바뀐 전제, 승인별 유지·무효화·판정 불가와 각각의 이유·근거 ID, 필수 행동, 남은 공백, 재현 정보를 구조화된 근거에서 결정적으로 만든다. 호출 대상을 알 수 없는 동적 호출 경계와 점검하지 못한 파일은 영향 없음이 아니라 넓힌 재검토 범위와 공백으로 표시한다
- 승인 `invalid` 상태: 기록의 유효기간 날짜·생성 시각·ID·대상·정책·사유와 파일 전체의 해시 연결을 같은 검증으로 확인해, 실패한 승인은 유효한 승인으로 받아들이지 않는다(`approvals status`·`verify`·`prune`·`check`·`audit`·검토 묶음이 같은 입구를 쓴다)
- 회귀시험의 **변형 입력**(`input.variants`): 시험 입력 하나만 막는 수정(정확한 입력 차단, 한 글자 필터)을 같은 결함을 건드리는 다른 입력으로 가려낸다
- 파일럿 준비: `pilot assign|record|flag|dropout|summary`(같은 PR을 두 조건에 모두 배정하지 않는 교차 배정, 검토 시간·추가 시간·위험 수용 기록, 표본이 부족하면 판정하지 않음)와 `--metrics`(건수·시간·식별 해시만, 경로·코드·메시지 없음, 기본 꺼짐). 파일럿 자체는 수행하지 않았다
- 의미 변형 사례집(개발용·평가용)과 평가기, 벤치마크 `benchmarks/plan_experiments_v13.py`, 결과 `docs/benchmark_results/plan_experiments_v1_3.json`

### Changed
- 안전 면제(허용 목록 검사 `x not in (...)`, 경로 범위 검사)는 검사가 **모든 경로에서 싱크 앞에 실행**되고(`return`·`raise`·`break` 등 최상위 문장, 종료 호출), 검사한 값이 싱크까지 **바뀌지 않을 때**만 인정한다. 검사 뒤 재대입·증분 대입, 조건부로만 실행되는 검사, 문자열 속 `return`, 중첩된 조건 안의 `return`, 검사하지 않은 다른 값의 사용은 면제하지 않는다
- 장부는 지적을 규칙이 실제로 낸 확정 지적(`finding_id`)에서만 가져온다(흐름을 따로 평가해 지적이 있다고 추정하지 않음). 억제는 그 계열 규칙의 지적에만 적용한다(같은 줄의 다른 계열로 번지지 않음). 상태는 차단 사유가 하나라도 있으면 `unmet`이며 `not_applicable`이 이를 가리지 않는다
- 승인 전제 비교는 호출자·호출 함수를 `경로::이름`으로 구분한다(같은 이름의 다른 파일 함수는 다른 대상). 독스트링만 바뀐 변경은 전제를 바꾸지 않는다. 호출 대상을 알 수 없는 동적 호출이 흐름 안에 새로 생기면 재검토 대상이다(1.2.0에서 만든 승인 가운데 흐름에 동적 호출이 있는 것은 한 번 재검토 대상이 될 수 있다)
- `approvals prune`은 지우는 조건이 하나다(만료·철회·삭제 표시 **그리고** `--before` 이전에 만든 승인). 깨진 기록은 정리하지 않는다. `approvals queue`가 `--contract`를 받는다
- 비밀 가림: 길이를 제한하기 전의 원문을 먼저 가린 뒤 제한한다. 비밀 규칙이 지적하지 않은 줄이라도 `password`·`token`·`secret`·`api_key` 등에 대입된 값은(영문자만 있어도) 다른 규칙의 출력에서 가린다. 길이 제한으로 잘린 긴 비밀의 앞·뒤 조각(8자 이상)도 가린다(console·markdown·json·sarif·prompt·review 모두)
- 억제 주석: YAML·shell의 여러 줄 따옴표 문자열, YAML 이스케이프된 큰따옴표, shell `$'...'`·백슬래시 이스케이프 안의 문구는 주석이 아니다. YAML 값 중간의 작은따옴표(`it's`)는 문자열을 열지 않는다
- 도달하는 문맥이 정해져 있으면(셸·경로·SQL 등) 그 문맥에 유효한 정제 함수 호출은 문자열 결합 안에 중첩되어 있어도 그 호출 범위만 깨끗하다(`'ls ' + shlex.quote(request.args['d'])` 확정 지적 → 확인 필요)

### Fixed
- JS 템플릿 문자열·PHP `{}` 보간 안의 입력 원천이 지워져 경로 지적(IL-502)을 놓치던 문제
- 경로 범위 검사 뒤에 다른 값을 대입해 싱크에 쓰는 코드가 안전으로 처리되던 문제
- Java XXE: 첫 사용 뒤에 설정을 되돌려 두 번째 사용이 위험해지는 코드, 같은 이름으로 팩토리를 다시 만드는 코드를 놓치던 문제. 한글 주석이 있는 파일에서 설정 위치가 어긋나 위험 사례를 놓치던 문제(주석의 바이트 수와 글자 수 차이)
- 손상된 `expires`가 `verify`에서는 오류인데 `check`에서는 승인으로 받아들여지던 문제
- 같은 줄에 같은 호출이 둘 이상 있을 때 장부 지점 id가 중복되던 문제(실제 프로젝트 점검에서 독립 검증기가 발견)
- ARC-204(중복 함수 탐지)가 실행마다(Python 해시 시드에 따라) 다른 결과를 내던 문제. 같은 코드인데 결과가 달라지면 기준선·승인과의 대응이 실행마다 어긋난다

### 비용·호환성
- 점검 시간: 같은 코드에서 실제 프로젝트 두 곳(파일 1,371개, 2,940개)의 점검 시간이 35.8초 → 36.6초, 41.9초 → 41.7초로 거의 같다([docs/ACCURACY.md](docs/ACCURACY.md) §4.1). 시험 시간이 늘었다(전체 시험 약 150초 → 약 260초: 변형 사례집과 변형 입력 격리 시험)
- 호환성: 보고서 `schema_version` 1.3은 1.2에 키를 더했다. 장부의 `finding` 의미가 '규칙이 낸 확정 지적이 있음'으로 좁아졌다(허용 목록·범위 검사를 통과한 지점은 지적 없이 `guard` 근거로 `evidence_met`). 1.2 보고서는 독립 검증기에서 판정 불가이며 `evidence upgrade` 또는 재점검이 필요하다. 승인 기록 파일 형식은 그대로다

### 알려진 한계
- 갈래마다 따로 검사하는 코드(한 갈래는 허용 목록, 다른 갈래는 범위 검사)처럼 경로별로 안전한 경우는 알아보지 못해 확정 지적이 남을 수 있다(실제 프로젝트 점검에서 1건 확인)
- 독립 검증기는 구조적 모순만 잡는다. 외부 도구 결과 가져오기, 팀 파일럿, 경쟁 도구 비교는 이번 범위에서 수행하지 않았다

## [1.2.0] - 2026-10-05

### Added
- **근거 계약과 검사 공백 장부**(`--contract`, `coverage_ledger`): 검사 완료(`scan_status`)와 근거 충족(`contract_status`)을 구별한다. Python의 명령 실행·경로 접근·SQL 조립 관심 지점마다 근거 충족 / 미지원 / 해석 미확정 / 예산 초과 / 정책 제외를 기록하고, 분모(발견한 지점, 분류하지 못한 파일)를 함께 공개한다. 보고 모드와 차단 모드, 계약 파일이 변경에 포함되면 `policy_change_review`
- **패치 검증**(`verify-patch`)과 검증 기록(Receipt), 재실행(`--replay`): 원본·후보 스냅샷 해시, 동결된 정책과 원본 시험, 우회 변경 탐지(시험 삭제·skip 증가·단언 약화·무시 주석·정책 약화·baseline 재생성·시험 기반 파일 변경), 동일 조건 정적 검사, 변경 범위, 격리 시험 실행. 항목 결과는 통과 / 실패 / 미실행 / 판정 불가로 구분
- **격리 실행기**: docker 또는 bubblewrap, 네트워크 차단, 비특권 사용자, 자원·시간·출력 상한, 신뢰된 명령 목록. 격리를 얻지 못하면 호스트 실행으로 대체하지 않고 판정 불가
- **회귀시험**(`regression propose|check`, `verify-patch --regression`): 지적에서 시험 후보를 제안하고, 사람이 확정한 명세를 mock sink harness로 원본 실패·후보 통과·mutant 재실패·세 번 반복 일치로 검증
- **승인 기록**(`approvals add|list|status|queue|stats|revoke|verify|forget|prune`, `--approvals`): 사유·전제·정책·Receipt를 추가 전용 해시 연결 기록으로 남기고, 승인 전제(호출자·흐름·호출 함수·정제 함수·접근 범위·규칙 의미·정책)가 바뀌면 관련 승인만 재검토. 복제본은 승인을 물려받지 않음
- `baseline migrate`(승인된 부채로만 옮김, 승인으로 승격하지 않음), `kind: debt`
- JSON `schema_version` 1.2: `coverage_ledger`, `approval_*`, `unobserved_count`
- 벤치마크: `benchmarks/plan_experiments.py`(표본 측정과 원시 결과)
- Python: asyncpg `fetch`·`fetchrow`·`fetchval` SQL 싱크, pathlib 수신자 경로(`(Path(base) / name).read_text()`), 허용 목록 검사(`x not in (...)` → 거부) 인식, `range()`·`enumerate()` 순번과 중첩된 `len()`·`int()`를 오염으로 보지 않음

### Changed
- 기준선 대응을 전체 지적 집합에서 일대일로 먼저 확정하고 표시 범위를 줄인다. 원본이 남은 복제본은 승인을 물려받지 않고, 파일이 없거나 읽지 못한 항목은 해소가 아니라 미확인
- `--changed-since`가 NUL 구분 git 경로를 쓴다(한글·공백·탭·개행·인용부호 경로, 하위 폴더, 스테이징·미추적 파일)
- 억제 지시문은 YAML·shell·TOML·SQL·Dockerfile의 문자열·여러 줄 문자열·here-document 안에서는 주석으로 인정하지 않는다
- 비밀 가림: 원문을 먼저 가린 뒤 길이를 제한하고, 같은 줄의 다른 규칙·message·evidence·진단과 알려진 토큰 형식(GitHub·OpenAI·AWS·Slack·JWT·개인키·URL 인증정보·Authorization·명령행 비밀번호)에도 적용
- 여러 단계 도우미 함수 호출(깊이 4)을 따라가고, 경로 검증은 대상 변수·실행 순서·정규화를 확인하며, XXE는 메서드 범위와 최종 설정 상태를 따른다
- 모든 명령이 불완전·빈 점검 상태를 보존한다. 사람이 읽는 메시지는 stderr로 보내 JSON·SARIF stdout을 오염시키지 않는다
- 릴리스는 시험·린트·자체 점검·3개 OS wheel smoke를 통과해야 게시되고, 태그와 패키지 버전이 같아야 한다
- 지원 행렬의 '모델·패턴'을 '적용(싱크 정의)·적용(패턴)'으로 바꾸고 적용 선언이 분석 보증이 아님을 명시
- `limits.max_cross_file_lookups` 기본값 2000 → 20000(장부 작성이 별도 해석 허용량을 씀)

## [1.1.1] - 2026-10-04

### Fixed
- Windows 등 출력 인코딩이 UTF-8이 아닌 환경(cp1252·cp949)에서 한글 출력이 `UnicodeEncodeError`로 중단되던 문제. CLI 시작 시 출력 인코딩을 UTF-8로 맞춘다 (1.1.0에서 Windows wheel smoke로 발견)

### Changed
- README와 정확도 문서에서 "같은 파일 안만 추적한다"는 옛 설명을 현재 동작(함수 안 분기 합류, Python 파일 간 추적)으로 정정

## [1.1.0] - 2026-10-04

외부 평가 보고서(v1.0.0 대상)에서 재현된 결함과 실행계획(P0~P2)을 반영했다.

### Added
- **점검 완료 상태**: `scan_status`(complete / incomplete / empty)와 구조화된 `diagnostics`. 규칙 오류·파일 읽기 실패·파서 실패는 오류로 기록하고 등급을 `불완전`, 종료코드를 2로 처리한다. 인코딩 문제(CP949 해석 포함)·구문 오류·병렬 처리 중단 후 재시도·분석 한도 초과도 기록한다
- **기준선(baseline)**: `baseline create` / `baseline diff`, `--baseline`. 줄 번호가 아니라 규칙·파일·함수·코드 모양의 지문으로 식별하므로 줄이 밀리거나 파일을 옮겨도 같은 지적으로 인식한다. 규칙 `version`이 바뀌면 `review`로 돌리고, 불완전·빈 점검은 기준선으로 만들 수 없다
- `--changed-since REF`: 바뀐 파일의 지적만 표시하고 범위 제한을 보고서에 표시
- 억제 주석 만료일(`until=YYYY-MM-DD`), 사용되지 않은 억제·등록되지 않은 규칙 ID·만료일 형식 오류 알림
- 설정 선택: `--config`, `--search-parents`, `--respect-gitignore`(설정의 `respect_gitignore`). `fail_on` 우선순위(명령행 > 설정 파일 > 기본값)와 출처를 보고서에 기록
- 지적별 판단 근거 `evidence`(입력 유입 → 전파 → 싱크의 위치와 변수 이름, 코드 원문 제외), SARIF `codeFlows`·`partialFingerprints`·`baselineState`
- 보고서 메타데이터: 도구·규칙셋 버전과 해시, 설정 출처·해시, 언어별 파일 수, 제외 패턴별 건수, 지원하지 않는 확장자별 파일 수, 파일 간 해석 횟수
- Python 파일 간 호출 해석(시범 지원): import를 따라 다른 파일 함수의 반환값 오염과 매개변수 → 싱크 도달을 추적. `limits.max_cross_file_lookups`로 상한을 두고 넘으면 진단으로 남긴다
- 같은 파일·다른 파일의 도우미 함수 안 싱크 추적 (호출부에서 외부 입력이 넘어갈 때 확정 지적)
- `iron-laws support`와 `docs/SUPPORT_MATRIX.md`: 언어·규칙별 구현·시험 검증·공개 벤치마크 현황. 시험 사례에서 자동으로 세며 CI가 최신 여부를 확인한다
- `iron-laws feedback add|summary`: `확인 필요` 지적의 채택·오탐·검토 시간 기록
- CI: Linux·Windows·macOS × Python 3.12·3.13 wheel smoke test(`.github/scripts/smoke.py`)
- 벤치마크 원시 결과(`docs/benchmark_results/`)에 도구 버전·데이터 커밋·TP/FN/FP/TN 기록

### Changed
- 흐름 분석을 실행 순서를 따르는 해석기로 교체: if·switch·try는 갈래별로 실행해 합치고 반복문은 두 번 돌린다. 싱크 뒤의 재대입이 앞선 위험한 사용을 가리지 않는다
- 정제 함수는 도달하는 문맥(HTML·SQL·셸·경로·URL·LDAP·XPath·헤더)에 유효한 것만 인정한다. HTML 이스케이프는 SQL·셸을, `normalize`·`abspath`는 경로 이탈 검사 없이 경로를 정제하지 못한다. 프로젝트에 정의된 함수는 이름이 아니라 본문 동작을 따른다
- SSRF는 요청 본문이 아니라 접속 대상 인자만 본다. Go `QueryContext`는 둘째 인자를 쿼리로 본다. `sh -c` 같은 명시적 셸 실행 배열을 탐지한다. XXE는 설정 값과 적용 대상 객체를 구분한다. 템플릿 파일(HTML·Jinja·Razor)이 XSS 규칙으로 연결되고 `.cts`가 점검 대상에 포함된다. 인증 호출을 주석(TODO)으로 해소하지 않는다
- 억제 주석은 실제 주석에서만 인정한다 (문자열 안의 문구는 무시)
- 비밀값이 든 코드 줄(IL-101, IL-108, IL-111, AI-101~104)은 모든 보고서 형식에서 `****`로 가린다. `fix-prompt`는 `확인 필요` 표시와 확인 지침을 유지한다. SARIF 위치는 저장소 루트 기준 상대 경로이며 인코딩된다. 콘솔이 소스·경로의 `[/oops]` 같은 문자열 때문에 중단되지 않는다
- 없는 경로, 점검 파일 0개, 등록되지 않은 규칙 ID, 빈 `enabled_rules`, 범위를 벗어난 제한값, 잘못된 YAML·UTF-8 설정은 통과가 아니라 종료코드 2다 (`--allow-empty`로 빈 점검만 허용)
- JSON 보고서 `schema_version` 1.1 (`diagnostics`, `evidence`, `fingerprint`, `baseline_status` 등 추가)
- 릴리즈 워크플로가 `.whl`·`.tar.gz`만 첨부한다

### Fixed
- 정확도 문서의 SQL 삽입 `전체` 점수(-1.0% → +5.6%) 정정

## [1.0.0] - 2026-10-04

최초 공개 릴리즈. 행안부 SW 개발보안 가이드(2021) 구현단계 49개 항목 전체와 설계단계 20개 항목에 대응하는 규칙 90개, tree-sitter 기반 분석 엔진(Python, JavaScript/TypeScript, Java, C#, Go, Rust, PHP, C/C++), AI 생성 코드 보정·구조·타입 안전성 규칙, 콘솔·마크다운·JSON·SARIF·AI 수정 지시문·검토 의견서 출력, `coverage`·`explain` 명령, OWASP Benchmark(Java) 정확도 측정 도구와 기록을 포함한다.
