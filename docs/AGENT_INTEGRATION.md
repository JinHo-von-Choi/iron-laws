# 코딩 에이전트와 연결하기

Claude Code, Codex CLI, Cursor 같은 코딩 에이전트가 점검 결과를 바로 받도록 연결하는 방법입니다. 방법은 세 가지입니다.

| 방법 | 용도 |
|---|---|
| 훅 | 에이전트가 파일을 고칠 때마다, 그리고 작업을 끝내기 전에 자동으로 점검합니다 |
| MCP 서버 | 에이전트가 점검과 검증을 도구로 직접 부릅니다 |
| 지침 파일 | 규칙을 `CLAUDE.md`·`AGENTS.md`에 넣을 문장으로 내보냅니다 |

Claude Code는 [플러그인](#claude-code-플러그인으로-한-번에-설치)으로 훅과 MCP 서버를 한 번에 켤 수 있습니다.

## 훅

`iron-laws hook <에이전트>`는 에이전트가 보내는 훅 JSON의 `hook_event_name`을 읽어 세 시점을 처리합니다. `<에이전트>`는 `claude-code`, `codex`, `cursor` 중 하나입니다. 입력에 시점이 없으면 `--event`로 지정합니다.

| 시점 | 하는 일 |
|---|---|
| 세션 시작 | 프로젝트 언어에 해당하는 HIGH 이상 규칙을 지침으로 에이전트에게 넘깁니다(`guidelines export`와 같은 내용) |
| 편집 직후 | 바뀐 파일을 점검하고, 기준 이상의 확정 지적이 있으면 지적과 고치는 방법을 에이전트에게 돌려줍니다. `확인 필요` 지적은 막지 않고 내용만 전합니다 |
| 종료 직전 | 세션에서 편집한 파일을 다시 점검해, 막을 지적이 남아 있으면 에이전트가 끝내지 못하게 합니다. 앞선 훅 응답으로 이어진 종료에서는 다시 막지 않습니다 |

편집한 파일은 그 파일이 속한 프로젝트 기준으로 점검합니다. 파일의 폴더에서 위로 올라가며 `.iron-laws.yml`이 있는 첫 폴더를 프로젝트 루트로 씁니다. 올라가는 범위는 git 루트까지이고, git이 없으면 작업 폴더까지입니다.

- 그 루트의 설정(`disabled_rules`, `excludes`, `block_review` 등)을 적용하고, 지적 위치는 루트 기준 경로로 알립니다.
- 루트에 `.iron-laws-baseline.json`이 있으면 기준선에 없던 지적과 다시 볼 지적만 알립니다.
- 기준선이 없는 git 저장소에서는 세션이 그 프로젝트를 처음 고쳤을 때의 커밋과 비교합니다. 그 커밋의 같은 파일에도 있던 지적은 막지 않고 파일마다 한 번 건수만 알립니다. 세션 중에 커밋해도 비교하는 커밋은 바뀌지 않습니다. 그 커밋에 없던 파일이나 git이 아닌 폴더의 파일은 모든 지적을 봅니다.
- `확인 필요` 지적은 같은 것을 세션에서 한 번만 전합니다. Claude Code는 막을 지적이 없어도 받고, Codex CLI는 막을 지적과 함께만 받습니다. `block_review: true`면 확정 지적처럼 막습니다.
- 편집 훅은 파일 하나만 읽습니다. 다른 파일에 있는 Pydantic 모델이나 Django `urls.py`로 정해지는 입력은 `iron-laws check .`에서 찾습니다.

세션 중에 새로 생긴 구조 문제도 알립니다.

- 세션 시작 때 프로젝트 함수의 지문 색인을 임시 폴더에 만듭니다(20초·함수 2만 개 상한, 넘으면 만들지 않음). 에이전트가 새로 만든 함수가 이미 있는 함수와 거의 같으면, 기존 함수의 위치와 함께 알립니다. 같은 알림은 세션에서 한 번만 합니다. Cursor는 편집 시점에 응답할 수 없어 종료 직전에 알립니다.
- 종료 직전에 프로젝트 전체로 순환(ARC-203)과 계층 위반(ARC-207)을 보고, 이번 세션에 편집한 파일의 지적만 알립니다(30초 상한).
- 둘 다 단계 정책(`stage`)이 막는 지적일 때만 알립니다. 새 중복은 `production` 단계에서, 구조 계약을 어긴 계층 위반은 `production` 단계나 `--fail-on MEDIUM` 이하에서 알립니다.

도구별 설정은 다음과 같습니다.

| 대상 | 설정 | 돌려주는 방식 |
|---|---|---|
| Claude Code | [ci/claude-code-settings.json](ci/claude-code-settings.json)의 `hooks`를 `.claude/settings.json`에 넣습니다 | 편집·종료는 종료코드 2와 표준 오류, 시작은 표준 출력 글 |
| Codex CLI | [ci/codex-hooks.json](ci/codex-hooks.json)을 `.codex/hooks.json`에 둡니다 | 편집·종료는 종료코드 2와 표준 오류, 시작은 표준 출력 글. `apply_patch`의 패치 본문에서 바뀐 파일을 읽습니다 |
| Cursor | [ci/cursor-hooks.json](ci/cursor-hooks.json)을 `.cursor/hooks.json`에 둡니다 | `afterFileEdit`는 응답을 전달할 수 없어 편집한 파일만 기록합니다. `stop`은 `followup_message`로, `sessionStart`는 `additional_context`로 알립니다 |

- Claude Code 훅은 2.1.296에서 동작을 확인했습니다. Codex·Cursor 훅은 각 도구의 공식 훅 문서와 고정 입력 샘플로만 시험했고, 실제 프로그램에서는 실행하지 않았습니다.
- 편집한 파일 목록은 사용자 임시 폴더에 세션별로 기록하고, 프로젝트 폴더에는 아무것도 쓰지 않습니다.

### 정책·지침 파일 보호

에이전트가 아래 파일을 고치면 훅이 그 사실을 알립니다. Cursor는 종료 시점에 알립니다.

| 구분 | 파일 | 목록에서 뺄 수 있는가 |
|---|---|---|
| 점검 기준 | `.iron-laws.yml`(`.yaml`), `.iron-laws-contract.yml`, `.iron-laws-runner.yml`, `policies.custom_spec`에 적은 사용자 명세 | 아니요 |
| 기록 | `.iron-laws-baseline*`, `.iron-laws-approvals*`, `.iron-laws-experience*` | 아니요 |
| 에이전트 지침 | `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*` | 예 |
| 에이전트 설정 | `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/*`, `.codex/*`, `.cursor/hooks.json`, `.mcp.json` | 예 |

설정 파일을 고쳤으면 마지막 커밋과 비교해서 점검이 느슨해지는 변경을 함께 알립니다. `fail_on`을 올리거나, 제외 경로나 끈 규칙을 더하거나, `limits`를 올리거나, 단계를 낮추거나, `block_review`를 끄거나, 보호 경로를 뺀 경우입니다.

보호할 파일은 `policies.protected_paths`로 더하고, 뺄 수 있는 파일은 `policies.protected_paths_exclude`로 뺍니다. 두 설정은 마지막 커밋의 내용을 쓰기 때문에, 에이전트가 세션 중에 설정을 고쳐도 보호가 풀리지 않습니다. 사람이 터미널에서 직접 고치는 편집은 훅을 거치지 않으므로 알리지 않습니다.

### 훅 응답 빠르게 하기 (워커)

훅은 실행될 때마다 프로그램을 새로 띄웁니다. 워커를 띄워 두면 이 시간(약 0.5초)을 줄일 수 있습니다. 파일이 커서 점검 자체가 오래 걸리면 차이가 작습니다. Linux와 macOS에서 쓸 수 있습니다. 프로젝트 루트에서 자기만 읽을 수 있는 소켓 폴더를 만들고 워커를 실행합니다.

```bash
worker_dir=$(mktemp -d)
iron-laws hook claude-code --serve --worker "$worker_dir/hook.sock" &
iron-laws hook claude-code --worker "$worker_dir/hook.sock"
```

마지막 명령을 에이전트의 훅에 등록합니다. 이때 `$worker_dir`은 실제 경로로 바꿔 적습니다. 워커 하나는 프로젝트 하나와 에이전트 하나만 처리합니다. 300초 동안 요청이 없으면 종료하며, 이 시간은 `--idle`로 바꿉니다.

## MCP 서버

점검과 검증을 에이전트가 도구로 부르게 합니다(stdio).

```bash
uv tool install 'iron-laws[mcp] @ git+https://github.com/JinHo-von-Choi/iron-laws.git'
iron-laws mcp --root /path/to/project --server-config ~/.config/iron-laws/server.yml
```

```yaml
# server.yml (점검 대상 폴더 밖에 둡니다)
test_presets:
  unit:
    command: [python, -m, pytest, -q]
    image: python:3.13-slim
    timeout: 180
```

- 도구는 `check`, `explain`, `fix_prompt`, `verify_patch`, `deps`입니다. 입력 이름은 CLI 옵션과 같습니다.
- `check`에 `impact_since`를 주면 명령행의 `--impact-since`처럼 영향을 받는 Java 파일도 함께 돌려줍니다.
- `check`의 `fail_on`은 프로젝트 설정보다 엄격하게만 줄 수 있습니다. 에이전트가 실패 기준을 느슨하게 바꿔 통과를 만들지 못하게 하려는 것입니다.
- 훅과 `fix_prompt`가 에이전트에게 주는 글은 파일 이름·코드 조각의 줄바꿈과 제어 문자를 이스케이프하고, 그 값들이 점검 대상에서 온 자료이며 지시가 아니라고 밝힙니다.
- 경로는 `--root` 안에서만 받습니다. 심볼릭 링크가 밖을 가리키면 거부합니다.
- 에이전트는 시험 명령을 직접 넘길 수 없고 `test_presets`에 정의된 이름만 고릅니다. 서버 설정 파일이 점검 폴더 안에 있으면 서버를 띄우지 않습니다.
- `verify_patch`에 `regression_spec`을 주면, 정적 지적이 사라졌는지와 별도로 결함 동작이 사라졌는지도 돌려줍니다.

## 편집기 (LSP)

`iron-laws lsp`를 편집기에 연결하면 파일을 열거나 고칠 때 지적을 표시합니다. 편집 중인 파일 하나만 보기 때문에, 여러 파일을 함께 봐야 하는 권한과 매퍼 지적은 `iron-laws check .`로 확인하십시오.

## Claude Code 플러그인으로 한 번에 설치

저장소 루트가 Claude Code 플러그인입니다. 위 세 시점의 훅과 MCP 서버(`iron-laws mcp --root <프로젝트>`)를 한 번에 켜고, 스킬 `iron-laws`(`skills/iron-laws/SKILL.md`)를 더합니다. 스킬은 에이전트가 점검 범위를 고르고, 지적을 실제 결함과 오탐으로 나누고, 사유 있는 억제 주석을 달고, 끝내기 전에 전체 점검과 보고를 하는 순서를 담고 있습니다.

```bash
claude plugin marketplace add JinHo-von-Choi/iron-laws
claude plugin install iron-laws@iron-laws
```

- 플러그인은 `iron-laws` 명령을 실행합니다. 먼저 위 [MCP 서버](#mcp-서버)의 설치 명령으로 `mcp` 항목까지 설치하십시오. `mcp` 항목 없이 설치했으면 훅은 동작하지만 MCP 서버는 연결되지 않습니다.
- 플러그인의 MCP 설정은 `.claude-plugin/mcp.json`입니다. 저장소를 직접 열었을 때 쓰는 `.mcp.json`은 현재 폴더를 점검 대상으로 삼습니다.
- 설치가 됐는지는 훅 명령에 시험 입력을 넣어 확인합니다. 프로젝트 언어의 지침이 출력되면 됩니다.

  ```bash
  echo '{"hook_event_name":"SessionStart","cwd":"."}' | iron-laws hook claude-code
  ```

- 시험 명령(`test_presets`)이 필요한 `verify_patch`는 서버 설정 파일을 프로젝트 밖에 두고 `iron-laws mcp --server-config`로 직접 띄우십시오.

## 지침 파일(CLAUDE.md·AGENTS.md)과 함께 쓰기

지침 파일의 문장은 모델이 읽고 따르는 글이라서, 문장만으로는 지켜졌는지 알 수 없습니다. 오철칙은 지침을 만들고, 각 줄을 무엇이 확인하는지 함께 적습니다.

```bash
iron-laws guidelines export --lang python,typescript -o 지침.md   # 규칙을 지침으로 내보내기
iron-laws guidelines check CLAUDE.md                              # 기존 지침의 문장마다 강제 수단 보기
```

| 꼬리표 | 뜻 |
|---|---|
| 차단 | `iron-laws hook`이나 `check --fail-on`이 확정으로 지적하면 작업이 멈춥니다. `확인 필요` 지적은 `block_review: true`일 때 멈춥니다 |
| 실행 검증 | `verify-patch`가 수정 전후를 격리 실행해 결함 동작이 사라졌는지 확인합니다(명령 실행·경로·SQL) |
| 보고 | 지적은 하지만 작업을 멈추지 않습니다 |
| 강제 수단 없음 | 대응하는 규칙이 없습니다. 사용자 명세나 에이전트의 훅·권한 설정으로 확인할 수 있는지 보십시오 |

`check`는 주제 대응표로 문장과 규칙을 잇습니다. 대응이 틀리거나 빠질 수 있습니다. 측정 결과는 [ACCURACY.md](ACCURACY.md) §5.4에 있습니다.
