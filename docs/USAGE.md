# 사용법

명령, 종료코드, 설정, 보고서 사용법입니다. 설치와 첫 점검은 [README](../README.md)에 있습니다.

## 명령 목록

```bash
iron-laws check .                          # 점검. HIGH 이상 확정 지적이 있으면 종료코드 1
iron-laws check . --only IL-501,IL-504     # 고른 규칙의 지적만 표시. 통과 여부는 전체 지적으로 정함
iron-laws check . --format json            # 보고서를 JSON으로 출력. 안내와 실패 사유는 표준 오류에 씀
iron-laws fix-prompt .                     # 코딩 AI에게 붙여 넣을 수정 지시문
iron-laws audit . --format markdown -o report.md     # 행안부 49개 항목별 점검 현황
iron-laws audit . --format sarif -o iron-laws.sarif  # GitHub Code Scanning용 SARIF
iron-laws explain IL-501                   # 규칙 하나를 쉬운 말로 설명
iron-laws rules                            # 규칙 목록
iron-laws coverage                         # 행안부 49개 항목 중 무엇을 점검하는지
iron-laws deps . --advisory-db ./osv       # 취약한 의존성과 올릴 버전
iron-laws architecture .                   # 프로젝트 전체 구조 진단
iron-laws support                          # 언어·규칙별 구현·시험 현황
iron-laws routes .                         # 웹 주소(라우트)별 로그인·권한 검사 여부
iron-laws routes . --auth no --format csv   # 로그인 검사가 없는 라우트 목록(CSV)
iron-laws tenancy .                        # 매퍼 문장별 소속(테넌트) 조건 확인 표(설정의 tenancy 필요)
iron-laws audit . --format markdown --standard fin-selfcheck-2026 -o report.md   # 금융권 자체점검 12개 항목별 현황과 증빙 표
iron-laws init --vibe                      # 처음 한 번: 설정, 구조 틀 안내, 에이전트 연결 안내, 먼저 고칠 것 3개
iron-laws init --stage launch              # 기본 설정 파일 .iron-laws.yml 만들기(단계 지정)
iron-laws stage preview production         # 단계를 올리면 새로 막히는 지적 미리 보기
iron-laws init --stack fastapi              # 구조 틀(구조 계약·에이전트 지침 절·폴더) 미리 보기. --write로 만들기
iron-laws guidelines export -o 지침.md      # 코딩 에이전트 지침(CLAUDE.md용)
iron-laws check . --build-manifest git     # git 추적 파일과 대조해 빠진 파일과 이유 보기
```

`--build-manifest tsc`는 점검 폴더의 `node_modules/.bin/tsc`를 먼저 실행합니다. 믿을 수 없는 저장소를 점검할 때는 `git`이나 `file:<목록>`을 쓰십시오. `git`·`go`는 시스템 PATH에 있는 것만 씁니다.

## 프로젝트 단계

`stage`를 정하면 프로젝트 단계에 맞춰 통과를 막는 지적의 범주가 바뀝니다. 정하지 않으면 심각도가 `fail_on` 이상인 확정 지적이 모두 통과를 막습니다.

외부 입력이 실제로 닿는지 확인하지 못한 지적은 `확인 필요`로 나옵니다. 이런 지적은 통과를 막지 않고 건수를 알려 줍니다. `확인 필요`까지 막으려면 설정에 `block_review: true`를 적습니다. `launch`에도 적용되고, 심각도 기준이 없는 `prototype`은 달라지지 않습니다.

| 단계 | 언제 | 통과를 막는 지적 |
|---|---|---|
| `prototype` | 내 PC에서만 돌려 본다 | 비밀값 노출(IL-101, AI-102~104), 확정 CRITICAL 지적 |
| `launch` | 링크를 공유하거나 시험 배포한다 | 위에 더해 인증 없는 관리 라우트(IL-525 가운데 관리 라우트), CI 시험 없음(OPS-101), DB 마이그레이션 없음(OPS-102), 보안 규칙의 확정 지적 가운데 `fail_on` 이상 |
| `production` | 실제 사용자·결제가 있다 | 위에 더해 모든 규칙의 `fail_on` 이상 지적, 중복 함수(ARC-204), 구조 계약 위반(ARC-207 가운데 `architecture` 계약으로 판정한 것), 컨테이너 상태 확인 없음(OPS-103). 기준선을 쓰면 기준선에 없던 지적만 막습니다 |

```yaml
stage: launch
```

- 막지 않는 지적도 보고서와 수정 지시문에 그대로 나옵니다. 단계가 있으면 `fix-prompt`와 콘솔의 "먼저 할 일"이 그 단계에서 막는 지적을 앞에 둡니다.
- 단계를 올리기 전에 `iron-laws stage preview <단계>`로 새로 막히는 지적을 봅니다.
- `prototype`인데 Dockerfile·`vercel.json` 같은 배포 설정이 있으면 단계를 올리라고 알립니다.
- 에이전트 훅, `guidelines export`의 차단 표시도 같은 단계 정책을 씁니다. 에이전트가 단계를 낮추면 훅이 정책 완화로 알립니다.

## 지적이 많은 프로젝트에 도입하기

처음부터 모든 지적을 고치기 어려우면 새로 생긴 문제만 보도록 범위를 줄입니다. 기준선 없이 `check`가 실패하면 먼저 고칠 CRITICAL 확정 지적과 기준선을 만드는 명령을 끝에 알려 줍니다. `.gitignore`에 걸리는 파일도 점검했으면 그 수를 함께 알립니다.

```bash
iron-laws baseline create .                              # 지금 있는 지적을 기준선으로 기록
iron-laws baseline diff .                                # 기준선과 비교해 새 지적·기존 지적·해소된 지적 보기
iron-laws baseline migrate .iron-laws-baseline.json .    # 규칙 버전이 바뀐 뒤 같은 지적을 새 기준선으로 옮기기
iron-laws check . --baseline .iron-laws-baseline.json    # 기준선 이후 새로 생긴 지적만 판정
iron-laws check . --changed-since origin/main            # 바뀐 파일의 지적만 표시
iron-laws audit . --impact-since origin/main --format json   # 바뀐 파일과 그 영향을 받는 Java 파일 표시
iron-laws check . --cache-dir ~/.cache/iron-laws         # 파일 단위 구조 규칙의 결과를 저장해 두고 다시 쓰기
iron-laws feedback add IL-501 src/a.py:3 --verdict false-positive --minutes 10   # '확인 필요' 지적을 검토한 결과 기록
iron-laws feedback summary                               # 기록한 검토 결과를 규칙별로 모아 보기
```

### 바뀐 코드의 영향 범위 보기 (`--impact-since`)

바뀐 Java 코드를 다른 파일이 쓰고 있으면 그 파일도 함께 보여 줍니다. 삭제하거나 이름을 바꾼 클래스와 메서드도 찾습니다.

- 통과 여부는 바뀐 파일만이 아니라 전체 지적으로 정합니다.
- 매퍼, 정책, 빌드 파일이 바뀌었거나 실행 중에 정해지는 연결을 해석하지 못하면, 전체를 검토해야 한다고 알리고 이유를 적습니다.
- JSON 보고서의 `metadata.impact`에 기준 커밋, 현재 커밋, 바뀐 파일, 영향을 받는 파일이 나옵니다.
- `--changed-since`와 함께 쓸 수 없습니다.

### 결과 저장해 두고 다시 쓰기 (`--cache-dir`)

함수·파일 크기(ARC-201)와 DB 직접 접근(ARC-202) 규칙의 결과를 파일별로 저장합니다. 저장 폴더는 저장소 밖에 있는 자기 폴더로 지정합니다.

- 코드, 설정, 오철칙 버전, 파서 버전이 모두 같은 파일만 저장한 결과를 씁니다.
- 지적의 메시지와 위치만 저장합니다. 코드는 저장하지 않습니다.
- JSON 보고서의 `metadata.incremental`에 다시 쓴 파일 수와 새로 계산한 파일 수가 나옵니다.

### 한 번 실행해 두고 여러 번 점검하기 (`--batch`)

같은 폴더를 자주 점검하는 도구를 만들 때 씁니다. `iron-laws audit . --format json --batch`를 실행해 두고 표준 입력에 `scan`을 한 줄 보내면, 그때마다 점검해서 결과를 JSON 한 줄(`exit_code`, `report`)로 돌려줍니다.

- 코드와 설정, git 기준은 요청할 때마다 새로 읽습니다. 내용이 바뀌지 않은 파일은 앞에서 분석한 결과 일부를 다시 씁니다. 파일 4,096개, 합계 128KiB까지 기억합니다.
- 설정을 읽지 못하거나 요청이 `scan`이 아니면 `exit_code`는 2, `report`는 `null`입니다.
- 입력이 끝나면 그동안 나온 종료코드 가운데 가장 큰 값으로 종료합니다.
- 오철칙이나 파서를 업데이트하면 프로세스를 다시 시작하십시오.

### 점검이 느려졌는지 보기

기준선에는 그때의 점검 비용(시간, 초당 파일 수)도 남습니다. 기준선 이후 점검이 2배 넘게 느려지면 비율로 알려 줍니다. 절대 시간은 장비마다 달라서 같은 장비, 같은 작업 프로세스 수에서만 비교하십시오.

## 종료코드

| 종료코드 | `check`·`audit` | `evidence verify`·`review-bundle`·`approvals status`·`verify-patch` |
|---|---|---|
| `0` | 통과 | 모순 없음, 할 일 없음, 모든 승인 유효, 검증 통과 |
| `1` | 기준 심각도 이상의 지적이 있거나, 신뢰 지표가 상한을 넘음 | 모순 발견, 할 일 있음, 다시 볼 승인 있음, 검증 실패 |
| `2` | 잘못된 입력·설정, 점검한 파일 0개, 점검을 끝까지 하지 못함(규칙 오류, 파일 읽기 실패, 보고서 내부 모순) | 판정할 수 없음(지원하지 않는 형식, 필요한 정보 누락, 격리 실행 실패) 또는 입력 오류 |

- 점검을 끝까지 하지 못하면 등급과 통과를 정하지 않고 보고서의 `diagnostics`에 이유를 남깁니다. 없는 경로, 등록되지 않은 규칙 ID, 범위를 벗어난 설정값, 점검한 파일 0개도 통과로 치지 않습니다. 빈 폴더 점검이 의도라면 `--allow-empty`를 씁니다.
- `--approvals`나 `--baseline`을 쓰면 새 지적과 다시 볼 지적만으로 통과를 정하므로, 등급이 F여도 통과일 수 있습니다.
- `fix-prompt`는 지시문을 만드는 명령이라 지적이 있어도 종료코드가 0입니다. 배포 관문에는 `check`나 `audit`을 쓰십시오.

## Windows에서 쓸 때

- 보고서는 `-o 파일`로 저장하십시오. Windows PowerShell 5.1은 `>`와 파이프로 받은 출력을 시스템 인코딩으로 다시 읽기 때문에 한글이 깨집니다. 화면에 나온 결과를 그대로 받아야 하면 먼저 `[Console]::OutputEncoding = [Text.Encoding]::UTF8`을 실행합니다.
- 경로가 260자를 넘는 폴더는 Windows의 긴 경로 지원(`LongPathsEnabled`)을 켜야 점검합니다. 켜지 않으면 점검하지 못한 폴더를 알리고 종료코드 2로 끝냅니다.
- 검증 기록과 승인 기록의 서명에는 Git for Windows에 들어 있는 `ssh-keygen`을 씁니다. Windows에 기본으로 있는 것은 8KB를 넘는 기록의 서명을 확인할 때 끝나지 않습니다.
- 시험을 격리해 돌리는 기능은 Linux에서만 지원합니다. Windows와 macOS에서는 `verify-patch`의 정적 검사까지 쓸 수 있습니다.

## AI 수정본 검증과 승인 기록

AI가 고친 코드를 받아들일 때 무엇을 확인했고 무엇을 확인하지 못했는지 기록으로 남깁니다. 동작과 안전 장치는 [PATCH_VERIFICATION.md](PATCH_VERIFICATION.md)에 있습니다.

```bash
iron-laws verify-patch ./proj --patch ../fix.diff --finding IL-504@app.py:8 \
  --runner docker --image iron-laws-verify:py313 \
  --test-cmd python --test-cmd -m --test-cmd pytest --test-cmd -q -o ../receipt.json
iron-laws regression propose . --finding IL-504@app.py -o spec.yml   # 결함을 가려내는 회귀시험 초안
iron-laws approvals add . --finding IL-504@app.py --reason "사유" --store 승인기록.jsonl --sign-key ~/.ssh/id_ed25519
iron-laws approvals checkpoint --store 승인기록.jsonl -o /안전한/위치/체크포인트.json --sign-key ~/.ssh/id_ed25519
iron-laws check . --approvals 승인기록.jsonl --allowed-signers 허용서명자   # 서명과 전제가 맞는 승인만 받아들임
iron-laws review-bundle . --approvals 승인기록.jsonl   # 코드 변경이 각 승인에 준 영향
iron-laws audit . --format json -o ../report.json && iron-laws evidence verify ../report.json
iron-laws check . --contract .iron-laws-contract.yml   # 팀이 정한 근거 요구를 채웠는지
iron-laws check . --max-analysis-unknown-rate 0.3 --max-unverified-rule-language-rate 0.5
```

- `--finding`에는 `iron-laws check` 출력의 위치를 그대로 씁니다(`규칙@경로:줄` 또는 `규칙@경로`).
- `verify-patch`에는 docker와 시험용 이미지가 필요합니다(`docker build -t iron-laws-verify:py313 .`). Dockerfile 예시는 [PATCH_VERIFICATION.md](PATCH_VERIFICATION.md) §4에 있습니다. `--test-cmd`를 주지 않으면 시험을 돌리지 않고 `판정 불가`(종료코드 2)로 끝납니다.
- patch, 보고서, 검증 기록(Receipt), 승인 기록은 점검하는 폴더 밖에 두십시오. 안에 두면 다음 점검 대상이 되어 원본의 해시가 달라집니다.
- 보고서의 신뢰 지표 두 개에 상한을 둘 수 있습니다. `analysis_unknown_rate`는 근거 장부의 호출 가운데 분석을 끝내지 못한 비율이고, `unverified_rule_language_rate`는 이번 점검에 쓰인 (규칙, 언어) 조합 가운데 시험으로 확인되지 않은 비율입니다. 상한을 넘으면 통과 대신 재검토(종료코드 1)입니다.

'통과'는 정한 검사 조건을 채웠다는 뜻입니다. 코드가 안전하다는 보증도, 취약점이 없다는 증명도, 수정 전후 동작이 같다는 증명도 아닙니다. 분석하지 못한 부분과 돌리지 않은 검사는 결과 옆에 표시합니다.

## 지적 억제

오탐이거나 의도한 예외는 사유를 적어야 억제됩니다. 사유가 없는 억제 주석은 무시합니다.

```python
except ImportError:  # iron-laws: ignore[IL-301] 선택 의존성이 없으면 기능을 끈다
    yaml = None
```

```python
# iron-laws: ignore-file[IL-102] 취약 알고리즘을 탐지하는 패턴 정의 파일   (파일 상단 30줄 안)
```

만료일도 둘 수 있습니다(`# iron-laws: ignore[IL-101] until=2026-12-31 사유`). 만료된 억제는 적용하지 않고 보고서에 드러냅니다. 쓰이지 않은 억제와 등록되지 않은 규칙 ID도 알려 줍니다.

## 설정 (`.iron-laws.yml`)

```yaml
fail_on: HIGH            # CRITICAL, HIGH, MEDIUM, LOW
block_review: false      # 켜면 fail_on 이상의 '확인 필요' 지적도 통과를 막음
excludes: [".git", "node_modules", "dist"]
disabled_rules: ["ARC-206"]
policies:
  ledger_include_spec_points: false   # 켜면 사용자 명세의 싱크를 근거 장부에도 반영
  # session_timeout_max: 10m                  # 세션 제한시간 상한(AI-126)
  # eol_db: ./eol                             # 지원 종료 자료 폴더(iron-laws index fetch --eol, AI-121)
  # protected_paths: ["deploy/*.yml"]         # 에이전트 훅이 편집을 알릴 경로를 더함
  # protected_paths_exclude: ["CLAUDE.md"]    # 기본 보호 경로에서 뺌
limits:
  max_function_lines: 80
  max_file_lines: 600
  max_parameters: 7
  max_nesting: 5
  duplicate_similarity: 0.9
  max_workers: 32              # 점검을 나눠 처리할 작업 프로세스 수의 상한. 실제로는 CPU 수를 넘지 않음
  parallel_min_files: 50       # 파일이 이 수 이상이면 나눠 처리(Linux만). 그보다 적으면 한 프로세스로 처리
  max_wall_seconds: 120        # 점검 시간 상한(초). 넘으면 통과로 보지 않음. 적지 않으면 상한 없음
```

필요할 때만 쓰는 키입니다.

| 키 | 뜻 | 기본값 |
|---|---|---|
| `enabled_rules` | 이 목록의 규칙만 실행 | 전체 규칙 |
| `include_extensions` | 점검할 파일 확장자 | 지원하는 확장자 전체 |
| `respect_gitignore` | `.gitignore`에 걸리는 파일을 뺌 | `false` |
| `limits.max_file_bytes` | 이보다 큰 파일은 점검하지 않음 | 1,000,000 |
| `limits.max_cross_file_lookups` | 위험 호출 하나를 판정할 때 다른 파일을 찾아가는 횟수 상한 | 20,000 |
| `limits.duplicate_min_nodes` | 중복 검사에 넣을 함수의 최소 크기(구문 트리 노드 수) | 40 |
| `policies.min_versions` | 이름별 최소 버전. 예: `{spring-boot: "4.0.8", java: "21"}` | 없음 |

### 설정할 때 알아 둘 점

- 점검 폴더의 `.iron-laws.yml`을 씁니다. `--config 파일`로 지정하면 그 파일이 우선하고, `--search-parents`를 주면 상위 폴더에서도 찾습니다.
- `fail_on`은 `--fail-on` 옵션, 설정 파일, 기본값(HIGH) 순으로 정합니다. 어느 것을 썼는지 보고서에 남습니다.
- 설정 오류와 알 수 없는 키는 무시하지 않고 종료코드 2로 알립니다.
- 라이브러리 배포 파일 이름(`jquery-3.7.1.min.js`, `wysihtml5-0.3.0.js`, `backbone-min.js`)은 기본 제외처럼 건너뜁니다. 압축·생성 파일로 보이는 JS·CSS, 이진 글자가 든 파일, 크기 한도(`limits.max_file_bytes`)를 넘은 파일도 점검하지 않고 보고서의 `skipped_files`에 이유와 함께 남깁니다. 뒤의 세 가지는 내용으로 짐작한 것이라 원본 코드 파일이 여기에 걸리면 점검을 끝내지 못한 것으로 보고 종료코드 2로 끝냅니다. 정말 생성·제3자 파일이면 `excludes`에 경로를 넣으십시오. JSON·YAML 같은 자료 파일은 경고만 남깁니다.
- Python·Java·Go·PHP 같은 언어 파일은 줄이 길어도 전체를 점검합니다. 2,000자를 넘는 줄은 줄 단위 규칙이 읽지 않고 구문 트리 규칙만 읽으며, 경고로 알립니다.
- `limits.max_wall_seconds`를 넘으면 `scan_status`가 `incomplete`가 되고 종료코드는 2입니다. 명령행에서는 `--max-wall-seconds`로 덮어씁니다.
- `.gitignore`에 걸리는 파일도 기본으로 점검합니다. `.env`처럼 비밀값이 들어가는 파일을 놓치지 않기 위해서입니다. 빼려면 `respect_gitignore: true`를 씁니다.
- 프로젝트 구조 계약은 [ARCHITECTURE.md](ARCHITECTURE.md), 사용자 명세와 로그인 검사 구조(`auth`)·소속 경계(`tenancy`)·감사 기록(`audit`)·기준선 비교(`baseline`) 설정은 [CUSTOMIZATION.md](CUSTOMIZATION.md)에 있습니다.

## CI 연결

GitHub Actions 예시입니다.

```yaml
name: Iron Laws
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v7
      - run: uv tool install git+https://github.com/JinHo-von-Choi/iron-laws.git
      - run: iron-laws audit . --format sarif -o iron-laws.sarif || true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: iron-laws.sarif
      - run: iron-laws check . --fail-on HIGH
```

PR을 점검할 때는 `--trusted-ref`로 기준 브랜치의 설정을 쓰십시오. 그러지 않으면 PR을 올린 사람이 `.iron-laws.yml`에 `excludes`나 `disabled_rules`를 더하거나 억제 주석을 달아서 점검을 통과할 수 있습니다.

```yaml
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0          # 기준 브랜치를 함께 받는다
      - if: github.event_name == 'pull_request'
        run: iron-laws check . --fail-on HIGH --trusted-ref origin/${{ github.base_ref }}
      - if: github.event_name != 'pull_request'
        run: iron-laws check . --fail-on HIGH
```

- `--trusted-ref`를 주면 다음을 작업 폴더가 아니라 기준 브랜치의 내용으로 읽습니다. 저장소 밖에 있는 파일은 그대로 읽습니다.
  - 설정, 기준선, 승인 기록, 계약, 서명자 목록, `.gitignore`
  - 사용자 명세(`policies.custom_spec`), 패키지 색인(`policies.package_index`, `--package-index`), 지원 종료 자료(`policies.eol_db`)
- 억제 주석은 기준 브랜치에 이미 있던 것만 적용합니다.
- PR에서 바꾼 정책은 적용하지 않고, 무엇이 다른지 표준 오류로 알립니다. 정책을 바꾸려면 그 변경을 기준 브랜치에 먼저 넣으십시오.
- 기본으로 제외하는 폴더(`vendor`, `build`, `generated` 등)의 코드가 PR에서 바뀌면, 점검하지 못한 것으로 보고 종료코드 2로 끝냅니다. 그 폴더를 빼는 것이 맞으면 기준 브랜치의 `.iron-laws.yml`에서 `excludes`에 경로를 적습니다.
- PR은 워크플로 파일도 바꿀 수 있습니다. `.github/workflows/`와 `.iron-laws.yml`은 CODEOWNERS나 브랜치 규칙으로 따로 보호하십시오.

GitLab은 `audit --format gitlab-codequality`로 merge request의 Code Quality 위젯에 지적을 표시합니다. 예시는 [ci/gitlab-ci.yml](ci/gitlab-ci.yml)에 있고, 기준선과 같은 지문을 쓰므로 코드가 같으면 같은 지적으로 이어집니다. pre-commit 설정은 [ci/pre-commit-config.yaml](ci/pre-commit-config.yaml)에 있습니다.

## 보고서

### 감리 대응 보고서

```bash
iron-laws audit . --format mois-report -o 감리대응.md
```

행안부 구현단계 49개 항목마다 다음을 적습니다.

- 지적
- 남겨 둔 지적(억제 주석의 사유·만료일, 승인 기록)
- 점검하지 못한 이유(규칙이 없거나 사람이 확인할 항목, 근거 장부에서 확인하지 못한 호출, 건너뛴 파일)

출력 파일 이름이 `.docx`로 끝나면 Word 문서, `.hwpx`로 끝나면 한글 문서를 만듭니다. Word나 한글 프로그램은 필요 없지만, 오철칙을 설치할 때 선택 항목 `docx`나 `hwpx`를 함께 설치해야 합니다([설치](../README.md#설치)).

마크다운·감리 대응·Word 보고서에는 '점검 비용과 확인하지 못한 범위' 절이 들어갑니다. 점검 시간, 초당 파일 수, 최대 메모리, 확인하지 못한 보안 관심 지점 수, 미검증 (규칙, 언어) 조합 수를 적습니다. 이 수치는 프로그램이 스스로 확인한 범위이며, 확인하지 못한 곳이 안전하다는 뜻은 아닙니다. 보고서 파일 형식은 [REPORT_FORMATS.md](REPORT_FORMATS.md)에 있습니다.

### 편집기와 검토 보조

- **LSP 서버** `iron-laws lsp`: 편집기에 연결하면 파일을 열거나 고칠 때마다 점검해 진단으로 보여 줍니다. 저장하지 않은 내용도 점검하며 파일 하나 단위로 봅니다.
- **LLM 검토 의견** `check`·`audit --triage-model "<명령>"`: '확인 필요' 지적을 지정한 LLM 명령에 보내고, 돌아온 의견(`likely_true`·`likely_false`·`unsure`)을 보고서의 `review_opinion`에만 담습니다. 판정·심각도·통과 여부는 바꾸지 않습니다.
  - 보내는 코드는 비밀값을 가린 조각입니다.
  - 지적마다 결함 종류별 판정 기준, 엔진이 확인한 입력 유입→전파→싱크 위치, 같은 규칙에 사람이 남긴 판단(승인 사유, 교훈)을 함께 보냅니다.
  - 인증·소속 지적(IL-534·IL-535·IL-512·AI-129·AI-123)은 주변 줄 대신 감싼 함수 전체를 보내고, IL-534는 라우트 핸들러부터 지적 위치까지 호출 사슬의 함수를 함께 보냅니다.
  - `likely_false`에는 근거(상수, 정제 함수, 실행되지 않는 분기, 외부 입력 아님 같은 이유와 줄, 이름)를 요구합니다. 그 근거를 코드와 엔진의 입력 경로로 대조해 `corroborated`(확인), `unsupported`(확인 못 함), `contradicted`(엔진 근거와 모순)를 남깁니다.
- **AI 습관 추이** `iron-laws habits`: 점검할 때마다 다섯 습관(하드코딩, 구조 붕괴, 삼킨 예외, 중복 함수, 타입 회피)의 1천 줄당 지적 수를 `.iron-laws-habits.jsonl`에 기록하고 처음, 직전, 최근 값을 보여 줍니다. 코드와 경로는 기록하지 않습니다.
