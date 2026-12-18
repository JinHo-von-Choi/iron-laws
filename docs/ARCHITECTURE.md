# 프로젝트 구조 진단

`iron-laws architecture`는 파일 단위 지적과 별개로 프로젝트 전체의 구조 상태를 `양호`, `주의`, `붕괴`, `판정 불가` 중 하나로 보여 줍니다. 먼저 풀 문제와 단계별 개선안도 함께 냅니다.

```bash
iron-laws architecture .                          # 진단과 단계별 개선안
iron-laws architecture . --format prompt          # 먼저 풀 문제 한 단계를 코딩 AI 지시문으로
iron-laws architecture . --format json -o now.json
iron-laws architecture . --compare before.json    # 이전 진단과 지표 비교
iron-laws architecture . --trend                  # 기록을 남기고 직전 기록보다 나빠진 곳과 먼저 볼 파일 3개
```

`--trend`는 점검할 때마다 지표 상태와 계열별 지적 수를 `.iron-laws-health.jsonl`에 한 줄 남깁니다. 같은 브랜치의 직전 기록과 비교해 나빠진 지표와 늘어난 지적을 보여 주고, 자주 바뀌면서 지적이 있는 파일 상위 3개를 먼저 볼 곳으로 냅니다. 점수 하나로 합치지 않고 지표마다 상태를 비교합니다. 기록에는 시각, 브랜치, 커밋, 규칙 집합 지문, 지표 상태, 지적 수만 남기며 코드와 파일 경로는 남기지 않습니다. 기록 파일이 심볼릭 링크나 하드 링크, 특수 파일이면 쓰지 않고 `추이 기록 오류`를 알린 뒤 종료코드 2로 끝냅니다.

## 구조 틀 (`init --stack`)

코드를 쓰기 전에 많이 쓰는 스택의 기본 계층 구조를 정해 둡니다. 지금은 `nextjs`(App Router + DB)와 `fastapi` 두 가지이고, `auto`는 코드에서 스택을 알아냅니다.

```bash
iron-laws init --stack fastapi                 # 미리보기: 구조 계약, 에이전트 지침 절, 만들 폴더
iron-laws init --stack fastapi --write         # 실제로 만들기
iron-laws init --stack auto                    # package.json의 next, fastapi import로 스택을 정한다
```

`--write`가 만드는 것은 세 가지입니다.

1. `.iron-laws.yml`의 구조 계약(`architecture`, `strict: true`). 설정 파일이 없으면 만들고, 있으면 `architecture` 절이 없을 때만 끝에 더합니다.
2. `AGENTS.md`·`CLAUDE.md`의 "프로젝트 구조" 절. 표시 주석으로 감싸 넣고, 다시 실행하면 그 절만 바꿉니다. 둘 다 없으면 `AGENTS.md`를 만듭니다. 규칙 ID를 단 문장은 오철칙이 점검으로 강제하고(`guidelines check`로 확인), "안내" 문장은 에이전트가 읽고 따르는 내용입니다.
3. 없는 폴더(`app/services` 등)와 빈 `.gitkeep`.

이미 코드가 있으면 틀의 계약으로 점검해, 어긋나는 import 수와 지금 고칠 곳 하나, 고친 뒤 확인할 명령을 보여 줍니다. 한꺼번에 옮기지 말고 하나씩 고치십시오.

JS·TS의 import는 상대 경로와 tsconfig `paths` 별칭(`@/…`)을 따라 계층을 판정합니다.

## 운영 준비도

진단 끝에 웹 서비스를 계속 돌리는 데 필요한 기본 장치를 한 표로 보여 줍니다. JSON에서는 `ops_readiness`이며, 아래 지표와 `--compare` 비교에는 들어가지 않습니다.

| 항목 | 규칙 |
|---|---|
| CI가 시험을 돌린다 | OPS-101 |
| DB 구조 변경을 마이그레이션으로 기록한다 | OPS-102 |
| 컨테이너 배포에 상태 확인이 있다 | OPS-103 |
| 의존성 버전을 고정한다 | AI-111 |
| 비밀 파일을 저장소에 올리지 않는다 | AI-104 |
| 시험이 있다 | ARC-206 |

상태는 `지적 있음`, `점검함·지적 없음`, `해당 없음(웹 라우트 없음)` 가운데 하나입니다. OPS 규칙은 웹 라우트가 있는 프로젝트에만 적용합니다. 파일과 설정만 보고 판정하므로, CI가 최근에 성공했는지나 상태 확인 주소가 실제로 응답하는지는 확인하지 않습니다.

## 판단 지표

- 서로 물고 도는 모듈 묶음(순환 의존)의 크기
- 많은 곳이 불러 쓰면서 자신도 많은 곳을 부르는 모듈(허브)
- 큰 함수와 큰 파일의 비율
- 계층 위반 수, 중복 함수 수
- 테스트 모듈의 비율
- 최근 커밋에서 자주 바뀌면서 큰 파일(변경 집중). 최근 100커밋의 git 이력이 있어야 나옵니다. 이력이 없거나 저장소가 아니면 비어 있습니다.
- 두 모듈 이상에 같은 모양으로 정의된 정규식(중복 정규식). Python 파일만 봅니다.

개선안은 한 번에 갈아엎지 않고 "순환 끊기, 허브 쪼개기, 큰 함수 나누기"처럼 작은 단계로 나뉩니다. 지표는 구조의 한 단면이며 설계가 좋은지 나쁜지를 보증하지 않습니다.

## 계층 판단

계약이 없으면 폴더 이름으로 계층을 추정합니다. 다음은 그 예입니다.

| 폴더 이름 | 계층 |
|---|---|
| `core`, `domain` | 서비스 |
| `reporters`, `cli`, `api` | 표현 |
| `repository`, `entities` | 데이터 접근 |

폴더 이름과 실제 역할이 다르면 계층 위반이 잘못 나올 수 있습니다. 그럴 때는 아래 구조 계약으로 계층을 직접 정하십시오.

## 구조 계약

폴더 이름 추정이 맞지 않으면 `.iron-laws.yml`의 `architecture`에 계약을 적습니다. 계약이 있으면 그 계약으로 의존 방향(ARC-207)을 판정하고, `architecture` 진단의 계층 위반 지표에도 같은 계약을 씁니다. 계약이 없으면 위와 같이 폴더 이름으로 추정합니다.

```yaml
architecture:
  layers:                       # 위에서 아래 순서. 위 계층은 아래 계층을 import할 수 있고 반대는 안 됨
    - {name: handlers, paths: ["app/handlers/**"], kind: presentation}   # kind를 주면 DB 드라이버·웹 프레임워크 import도 점검
    - {name: logic,    paths: ["app/logic/**"],    kind: service}
    - {name: store,    paths: ["app/store/**"],    kind: data}
  forbidden:                    # 금지할 import(출발 → 도착)
    - {from: "app/domain/**", to: "app/infra/**", reason: "도메인은 인프라를 몰라야 한다"}
  independent:                  # 한 묶음 안의 서로 다른 패턴끼리 import 금지
    - ["app/plugins/a/**", "app/plugins/b/**"]
  strict: false                 # true면 계층에 속한 파일이 어느 계층에도 속하지 않는 파일을 import하는 것도 지적
```

패턴은 프로젝트 루트 기준 glob입니다. `*`는 한 폴더 안, `**`는 하위 폴더 전체입니다. 파일이 여러 계층 패턴에 맞으면 먼저 적은 계층에 속합니다.
