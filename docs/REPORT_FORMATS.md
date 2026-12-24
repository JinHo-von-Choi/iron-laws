# 보고서 형식과 호환 정책

오철칙이 내는 보고서와 기록 파일의 형식이다. 이 파일들을 읽는 도구를 만들 때 참고한다.

## JSON (`audit --format json`)

최상위 키: `schema_version`, `document_id`, `title`, `auditor`, `audit_date`, `target_path`, `summary`, `violations`, `diagnostics`, `coverage_ledger`, `execution`, `approval_checks`, `metadata`.

### 버전 정책
- `schema_version`은 `주.부` 형식이다. 현재 `1.11`이다.
- 키를 **추가**하면 부 버전을 올린다. 소비하는 쪽은 모르는 키를 무시해야 한다.
- 키를 **삭제하거나 의미를 바꾸면** 주 버전을 올리고 CHANGELOG에 알린다. 주 버전이 같으면 기존 키는 유지된다.
- 버전마다 추가한 키:

  | 버전 | 추가한 것 |
  |---|---|
  | 1.11 | `metadata.stage_policy`와 `metadata.stage_advisory_count`를 `stage`를 정하지 않은 보고서에도 적는다. 이때 `stage_policy.stage`는 `null`이고, `threshold_confirmed_only`가 참이면 확정 지적만 통과를 막았다는 뜻이다(설정 `block_review`가 참이면 거짓). 1.10 이하에서 `stage_policy`가 없는 보고서는 확정 여부와 관계없이 `fail_on` 이상을 모두 막은 것이다. `metadata.display_filter`(`rules`, `shown`, `hidden`)는 `check --only`로 `violations`를 거른 보고서에만 있다. `summary`는 거르기 전 전체 지적의 집계이므로, 이 보고서는 건수가 맞지 않아 독립 검증기를 통과하지 못한다 |
  | 1.10 | 지적의 `tags`(판정 세부 표지: `admin_route` 관리 라우트, `contract` 구조 계약 위반), `metadata.stage_policy`(설정의 `stage`에 따른 차단 정책: `always_block_rules`(`규칙#표지` 항목은 그 표지가 있는 지적만 막는다), `block_confirmed_critical`, `threshold`, `threshold_layers`, `threshold_confirmed_only`), `metadata.stage_advisory_count`(fail_on 이상이지만 단계 정책 때문에 막지 않은 지적 수). 둘 다 `stage`를 정했을 때만 있다. 진단 종류 `stage` |
  | 1.9 | `metadata.routes.rows[].kind`(라우트 종류 auth_flow·admin·normal, 관리 라우트 행 포함), `metadata.tenancy`(조회문별 소속 확인 표), `metadata.eol`(지원 종료 판정 표와 자료 출처), `execution.reference_data`(판정에 쓴 외부 자료의 기준일과 지문), `execution.cost.counters`(매퍼 문장 수·미해석 매퍼 호출 수) |
  | 1.8 | `metadata.file_coverage`(외부 파일 목록과 분석한 파일의 대조), `review_opinion`의 `basis`(오탐 의견의 근거)·`check`(근거 대조 결과) |
  | 1.7 | `execution.cost`(점검에 쓴 시간과 메모리) |
  | 1.6 | 장부 `digests.spec`(적용된 사용자 명세의 지문), 장부 지점의 근거 종류 `declared_sanitizer`, `metadata.custom_spec` |
  | 1.5 | 지적의 `review_opinion`·`standards`, `metadata.standard_packs`, 장부 지점의 `linked_columns` |
  | 1.4 | 신뢰 지표와 상한 정책 필드, 지적의 `verification_grade` |
  | 1.3 | 지적의 `finding_id`, `execution`·`approval_checks`, 장부 근거 필드 |

  `gov_standard`는 그대로 둔다.
- 독립 검증기는 1.3·1.4·1.5·1.6·1.7·1.8·1.9·1.10·1.11을 확인하며, 그 밖의 버전은 통과가 아니라 `판정 불가`로 끝낸다([EVIDENCE_VERIFICATION.md](EVIDENCE_VERIFICATION.md)).
- 기준선 파일(`.iron-laws-baseline.json`)은 별도의 `schema_version`(정수)을 가진다. 형식이 바뀌면 이전 기준선은 읽지 않고 다시 만들도록 안내한다. 선택 키 `routes`(기준선 시점의 라우트 목록)가 없는 기준선도 그대로 읽으며, 이때는 공격 표면 비교(AI-127)를 하지 않는다.

### `summary`
| 키 | 의미 |
|---|---|
| `scan_status` | `complete`(끝까지 점검) / `incomplete`(일부를 점검하지 못함, 오류 진단 있음) / `empty`(점검한 파일 0개) |
| `grade` | A+~F. `incomplete`면 `불완전`, `empty`면 `점검 없음`이며 어느 쪽도 통과로 판정하지 않는다 |
| `is_passed` | `--fail-on` 기준 통과 여부. 기준선을 쓰면 신규·재검토 지적만 센다 |
| `new_count`, `existing_count`, `resolved_count`, `unobserved_count` | 기준선을 쓸 때만 채워진다. 기준선 대응은 전체 지적 집합에서 확정한 뒤 표시 범위(`--changed-since`)를 줄인다. 파일이 없거나 읽지 못한 항목은 해소가 아니라 `unobserved_count`다 |
| `contract_status`, `contract_mode` | 계약(근거 요구) 충족 여부(`met` / `unmet` / `policy_change_review` / `not_applicable`)와 모드. `scan_status`와 별개다 |
| `approvals_valid`, `approvals_review`, `approvals_unobserved` | 승인 기록(`--approvals`)을 쓸 때만 채워진다 |
| `analysis_unknown_rate`(1.4) | 근거 장부의 범위 안 위험 호출 가운데 `unresolved`·`unsupported`·`budget_exceeded` 상태의 비율. 분모는 범위 안 위험 호출 수이며, 없으면 `null`이다 |
| `evaluated_rule_language_pairs`, `unverified_rule_language_pairs`, `unverified_rule_language_rate`(1.4) | 이번 점검에서 실제로 적용된 (규칙, 언어) 조합 수, 그중 양성·음성 시험이 모두 있지 않은 조합 수와 비율. 분모는 위 조합 수이며 `analysis_unknown_rate`와 분모가 다르다. 미검증 조합에서 지적이 없다는 것은 통과 근거가 아니다 |
| `gates`, `gate_exceeded`(1.4) | 적용한 상한 정책(`--max-analysis-unknown-rate`, `--max-unverified-rule-language-rate`)과 넘은 지표. `gate_exceeded`가 비어 있지 않으면 `is_passed`는 거짓이며 통과가 아니라 재검토다 |

### `violations[]`
기존 키에 더해 다음이 있다.
- `fingerprint`: 규칙·파일·함수·코드 모양으로 만든 지문. 줄 번호가 밀려도 같다.
- `finding_id`: 이 점검 실행의 지적 식별자(`F-` + 규칙·경로·줄·열·지문의 해시). 장부·승인·검증 기록이 같은 지적을 가리키는 키다. 줄이 밀리면 바뀌므로 실행을 넘어 같은 지적을 맺을 때는 `fingerprint`를 쓴다.
- `scope_name`: 지적이 속한 함수 이름(구문 분석 언어)
- `verification_grade`(1.4): 이 지적의 (규칙, 언어) 조합 검증 등급. `verified`(양성·음성 시험이 모두 있음) / `unverified`. 구문 분석 언어가 아닌 파일의 지적은 빈 값이다.
- `rule_version`: 규칙 판정 의미의 버전. 올라가면 기준선의 기존 지적이 `review`로 바뀐다.
- `evidence[]`: 외부 입력이 들어온 곳 → 전달 → 위험 호출(싱크)의 `role`·`file_path`·`line`·`note`. `role`은 `source`·`propagation`·`guard`(만난 검사 분기와 확인 필요 사유)·`sink`다. **코드 원문과 값은 담지 않는다.** 외부 입력 흐름을 추적하는 규칙과 IL-534에서 채워진다. 확인 필요 지적에도 싱크 인자까지 실제로 이어진 대입과 검사 분기를 담는다. IL-534는 라우트 핸들러(`source`), 핸들러에서 도우미까지의 호출(`propagation`), 로그인 상태를 저장하는 곳(`sink`)을 담는다. `source`는 싱크 인자까지 이어진 정의에서 찾은 곳이라, 찾지 못하면 비어 있을 수 있다.
- `baseline_status`: `new` / `existing` / `review` (기준선을 쓸 때만)
- `approval_status`: `approved` / `needs_review` / `expired` / `revoked` / `invalid`(승인 기록의 무결성·형식 검증에 실패) / `none` (승인 기록을 쓸 때만), `approval_id`, `approval_reasons`(승인을 유지할 수 없는 이유)
- `snippet`: 비밀값이 있을 수 있는 규칙(IL-101, IL-108, IL-111, AI-101~104)은 값을 `****`로 가린 줄이다.

### `coverage_ledger`
`contract_*`(버전·모드·범위·해시·출처), `digests`(code·tool·config·contract·spec. `spec`는 적용된 사용자 명세의 지문이며 명세가 없으면 빈 문자열이다), `run_id`(지문 묶음에서 만든 실행 식별자 `R-…`), `requirements`(계열별 필수 여부·차단 상태. 독립 검증기가 차단 사유를 다시 계산하는 입력), `families[]`(계열별 지점 수와 상태별 수), `points[]`(위험 호출마다 종류·경로·줄·열·호출·상태·이유·범위 안 여부·지적 여부), `files[]`(분류: analyzed / unsupported_language / out_of_scope / policy_excluded / unclassified), `unclassified_changed_files`, `status`, `blockers`, `limitations`. 상태의 뜻은 [PATCH_VERIFICATION.md](PATCH_VERIFICATION.md) §1에 있다.

`points[]`의 근거 필드(1.3): `finding_ids`(그 지점·계열의 규칙이 실제로 낸 확정 지적의 `finding_id`), `evidence_kind`(`finding` 지적이 났다 / `closed_value` 모든 입력이 닫혀 있다 / `guard` 규칙이 인정한 안전 조건(허용 목록·범위 검증·셸을 거치지 않는 호출) / `declared_sanitizer` 사용자가 명세로 선언한 정제 함수가 막는다고 선언된 흐름 / `none`), `suppressed_rules`(이 지점에서 억제된 규칙. 억제는 그 계열 규칙에만 적용한다). `finding`은 `finding_ids`가 비어 있지 않을 때만 참이며, 장부는 흐름을 따로 평가해 지적이 있다고 추정하지 않는다. 지점과 다른 열의 지적은 그 열이 `linked_columns`(1.5)에 있을 때만 연결할 수 있다.
상태 계산 순서: 차단 사유가 하나라도 있으면 `unmet`(비적용·충족보다 먼저), 정책 변경이 있으면 `policy_change_review`, 차단 사유가 없고 분석한 파일이 없을 때만 `not_applicable`, 그 밖에는 `met`.

### `execution`(1.3)
`run_id`, `tool_version`, `ruleset_hash`, `config_hash`, `contract_digest`, `code_digest`, `scan_status`, `files_scanned`, `files_skipped`, `error_diagnostics`, `cross_file_limit_hits`, `reference_data`(1.9). 이 보고서를 만든 점검 실행의 식별과 범위이며, 지적·장부·승인이 같은 실행의 근거인지 확인하는 기준이다. `code_digest`는 본문의 CRLF를 LF로 바꾼 뒤 `(경로, 본문의 sha256)`을 경로순으로 sha256한 앞 16자다.

`cost`(1.7)는 이 점검에 쓴 비용이다. `wall_seconds`(벽시계 초), `cpu_seconds`(이 프로세스와 작업 프로세스가 함께 쓴 CPU 초), `peak_rss_mb`(최대 메모리), `files_per_second`(초당 점검 파일 수), `workers`(작업 프로세스 수), `phase_seconds`(단계별 초: `file_rules`·`project_rules`·`ledger`. 병렬로 처리하면 `file_rules`와 `project_rules`의 시간이 겹친다), `budget_seconds`(설정한 시간 상한), `budget_exceeded`(상한 초과 여부), `counters`(1.9, `mapper_statements`·`mapper_unresolved_calls` 같은 분석 규모)다. 실행마다 달라지므로 같은 코드의 두 보고서를 비교할 때 제외된다. `budget_exceeded`가 참이면 `scan_status`는 `incomplete`이고 종료코드는 2다.

`reference_data`(1.9)는 판정에 쓴 외부 자료의 식별이다. 지원 종료 자료를 쓰면 `eol`에 `수집일:내용 지문`, 자료를 쓰지 않으면 `내장 목록`, 지정한 자료를 읽지 못했으면 `읽기 실패`가 들어간다. 같은 코드라도 이 값이 다르면 판정이 다를 수 있다.

`metadata.file_coverage`(1.8)는 `--build-manifest`를 줬을 때만 있다. `source`(쓴 목록: `git`·`tsc`·`go`·`file:<이름>`), `listed`(목록의 파일 수), `counts`(상태별 수: `analyzed`·`skipped`·`excluded`·`unsupported`·`outside_root`·`missing`·`unexplained`), `unexplained`(사유 없이 빠진 파일, 최대 200개), `examples`(상태·사유별 예 5개)다. `unexplained`가 있으면 `coverage` 진단이 함께 나오며, `--require-full-coverage`면 그 진단이 오류라서 `scan_status`가 `incomplete`다.

### `approval_checks[]`(1.3, `--approvals`를 쓸 때만)
`approval_id`, `status`(`valid` / `needs_review` / `invalid` / `revoked` / `resolved` / `unobserved`), `reasons`, `rule_id`, `path`, `approved_fingerprint`, `finding_id`(이번 실행에서 맺어진 지적), `expires`, `policy`(승인 당시 계약·설정·규칙·도구 지문). `valid`는 승인한 지적과 같은 코드 모양의 지적이 지금도 있다는 뜻이다. 승인 기록 파일의 해시 연결이나 기록 형식이 틀리면 그 승인은 `invalid`이며 유효한 승인으로 쓰지 않는다.

### `diagnostics[]`
`kind`(read, encoding, parse, rule_error, worker, analysis_limit, suppression, baseline, approval, consistency, eol_data, stage), `severity`(info, warning, error), `message`, `file_path`, `line`.
`error`가 하나라도 있으면 `scan_status`가 `incomplete`다. `consistency`는 보고서를 내보내기 전에 독립 검증기가 찾은 내부 모순이며, 있으면 통과로 내보내지 않고 `incomplete`로 표시한다.

### `metadata`
`tool_version`, `ruleset`(규칙 수·해시·규칙별 버전), `config`·`config_source`·`config_hash`·`fail_on_source`, `files_by_language`, `skipped_files`, `excluded_summary`(제외 패턴별 파일·폴더 수), `unscanned_by_extension`(지원하지 않는 확장자 파일 수), `cross_file`(파일 간 해석 횟수, 한도에 걸린 위치 수, 호출한 파일의 언어별 `resolved_calls`·`resolution_gaps`·`limit_hits`·`resolution_gap_rate` = 공백 / (해석 + 공백)), `repo_relative_prefix`, `routes`(웹 라우트 수, 중요 기능 라우트의 인증·인가 yes/no/unknown 건수와, 중요 기능·관리 라우트의 행. 행의 `kind`(1.9)는 `auth_flow`·`admin`·`normal`), `tenancy`(1.9, 설정의 `tenancy`가 있을 때 매퍼 호출마다 `mapper`·`statement`·`kind`·`tables`·`key_column`(where·optional·missing·n/a)·`binding`·`source`(principal·checked·request·unknown)·`call`·`verdict`(ok·violation·review·n/a)), `eol`(1.9, `policies.eol_db`를 줬을 때 자료 설명 `data`와 판정 행 `rows`: `product`·`version`·`cycle`·`eol`·`url`·`file`·`line`·`source`), `suppressions`(적용된 억제 주석의 규칙·위치·사유·만료일·범위), `standard_packs`(1.5, 기준 팩 목록), `custom_spec`(1.6, 적용한 사용자 명세의 경로·지문·장부 반영 여부), `scope`(`--changed-since` 사용 시: `mode`·`ref`·`changed_files`·`changed_paths`·`renames`(이름이 바뀐 파일의 `from`·`to`)·`full_findings`), `baseline`. `ruleset`에는 `support_manifest`(규칙 검증 등급의 근거 지문)가 있으며 규칙 집합 `hash`에 포함된다.

## SARIF (`audit --format sarif`)
- 버전 2.1.0. 결과 위치는 **저장소 루트(`.git`이 있는 가장 가까운 상위 폴더) 기준 상대 경로**이고 `uriBaseId`는 `%SRCROOT%`, 경로 구간은 URI 인코딩된다.
- `partialFingerprints["ironLaws/v1"]`에 지문, `baselineState`에 기준선 대비 상태(`new`/`unchanged`), `codeFlows`에 외부 입력이 들어온 곳 → 전달 → 위험 호출 흐름을 담는다.
- GitHub Code Scanning에 실제로 올리는 과정은 시험하지 않았다. 파일 구조와 경로 규칙만 시험한다.

## GitLab Code Quality (`audit --format gitlab-codequality`)
- GitLab Code Quality JSON 배열. 지적마다 `description`(규칙 ID·이름·메시지, 확인 필요 지적은 표시), `check_name`(규칙 ID), `fingerprint`(기준선과 같은 지문), `severity`, `location`(`path`, `lines.begin`)을 담는다.
- 심각도 대응: CRITICAL → `blocker`, HIGH → `critical`, MEDIUM → `major`, LOW → `minor`.

## 감리 대응 보고서 (`audit --format mois-report`)
- 행안부 구현단계 49개 항목별 점검 규칙, 지적 수, 잔존(억제 주석의 사유·만료일, 승인 기록), 상태, 미점검 사유를 담는다.
- 출력 파일의 확장자로 형식을 정한다. `.md`(기본), `.docx`(선택 항목 `docx` 설치 필요), `.hwpx`(선택 항목 `hwpx` 설치 필요).

## SBOM·VEX
- `sbom --format cyclonedx`는 CycloneDX 1.6 JSON, `--format spdx`는 SPDX 2.3 JSON이다. 구성요소는 package URL로 적고, 의존 관계는 잠금 파일이 알려 주는 버전 단위 관계만 쓴다.
- `deps --format openvex`는 OpenVEX 0.2.0 문서다. 자동으로는 `affected`와 `under_investigation`만 쓰고, `not_affected`는 사람의 판정 기록(`--vex-decisions`)에 근거가 있을 때만 쓴다.

## 마크다운·검토 의견서·수정 지시문
- 마크다운 보고서에는 점검 완료 상태, 도구·규칙셋 버전, 설정 출처, 점검 진단, 판단 근거, 기준선 대비 상태가 들어간다.
- 수정 지시문(`fix-prompt`)은 `확인 필요` 지적에 "먼저 흐름을 확인하라"는 지침을 붙이고, 기준선을 쓰면 신규·재검토 지적만 담는다. 비밀값은 가려서 담는다.

## 패치 검증 기록 (Receipt, `verify-patch -o`)
`schema_version`(정수 문자열, 현재 `1`), `created`, `options`(재실행에 필요한 입력), `inputs`(원본·후보 트리 해시, patch 해시·파일, 되돌린 신뢰 파일), `digests`, `environment`(실행기·이미지 ID·격리 여부), `target`, `checks[]`(`id`·`title`·`result`·`required`·`executed`·`reason`·`evidence`·`duration_s`·`limit_reached`), `findings`, `evidence`(원본·후보 점검의 `run_id`·`code_digest`·`finding_ids`·`fingerprints`·`scan_status`), `coverage`, `bypass_changes[]`, `verdict`(`overall`: verified / failed / undeterminable), `receipt_digest`.
`result`는 `pass`/`fail`/`not_run`/`unknown`이며 실패와 미실행을 합치지 않는다. `receipt_digest`는 변조 탐지용 무결성 해시다.
`debt_delta`(키 추가)는 수정이 만든 부채의 표시다. `status`(`compared` / `not_compared`), `mapping_version`(규칙과 다섯 습관의 대응표 버전), `habits`(습관별 `resolved`·`maintained`·`new`·`moved`·`undetermined`), `totals`, `fix_adjacent_new`(수정 지점과 같은 함수에 새로 생긴 습관 지적), `details`, `limits`. 판정에 쓰이지 않는다.

## 승인 기록 (`.iron-laws-approvals.jsonl`)
한 줄이 JSON 하나이며 추가 전용이다. `kind`(approve / revoke / forget), `seq`, `prev`·`hash`(앞 줄을 이어받는 해시), `finding`(규칙·버전·경로·함수·지문), `reason`, `reviewer`(인증되지 않은 표기), `expires`, `policy`(승인 당시 정책 해시), `flow`, `dependencies`(의존성 지문), `receipt_digest`, `minutes`. 코드 원문과 비밀값은 담지 않는다.

## 회귀시험 명세 (`regression propose`)
`family`(command / path / sql / ssrf / xss), `target`(모듈·함수·파일), `source`(request 또는 매개변수), `input`(payload·benign), `expect`, `call_args`, `fake_sink`, `review_notes`, `confirmed`. `confirmed: true`인 명세만 검증에 쓰인다. `input.variants`(1.3)는 같은 결함을 건드리는 다른 입력이며, 시험 입력 하나만 막는 수정을 가려내는 데 쓴다([PATCH_VERIFICATION.md](PATCH_VERIFICATION.md)).

## 검토 묶음 (`review-bundle --format json`)
`schema`(`iron-laws.review-bundle/1`), `run`, `counts`(keep·invalidate·undeterminable·resolved·revoked), `changed_premises[]`(`kind`: file / premise / policy), `approvals[]`(`decision`, `why_changed`, `why_kept`, `boundaries`, `evidence`: 승인·지적·지문·검증 기록 ID와 기록된·현재 정책), `actions[]`, `gaps[]`, `findings[]`(비교에 쓰는 지적의 ID·확신도·근거), `reproduction`, `caveat`. `--impact-since`를 주면 `impact`, `tenancy`를 설정한 Java 프로젝트면 `access_trace`, `--compare-to`를 주면 `replay`(`reproduced`, `differences`)가 더해진다. 같은 입력이면 같은 묶음이 나온다.

## 점검 계측 (`--metrics`)
한 줄이 JSON 하나다. `schema`(`iron-laws.metrics/1`), `at`, `command`, `tool_version`, `run_id`, `elapsed_s`, `scan_status`, `files_scanned`, `findings`(건수), `contract`(상태·범위 안 지점 수·공백 수·`unknown_rate`), `approvals`, `review_queue_size`, `diagnostics`(건수), `passed`, `trust`(`analysis_unknown_rate`·평가한 조합 수·미검증 조합 수·미검증 비율·상한 초과 수). 경로·코드·메시지·이름은 담지 않으며 기본은 꺼짐이다.

## 파일럿 기록 (`.iron-laws-pilot.jsonl`)
`assign`(팀·PR 이름표·난도층·조건·블록), `review`(분 단위 시간·추가 시간·위험 수용 여부·결과 메모), `risk`(`risk`: misaccept / dangerous_inheritance / legitimate_exception, `status`: confirmed / investigating, 조사 종료 기록의 `closes`), `dropout`. 식별자와 수치만 담는다.

## 같은 코드의 보고서 비교
같은 코드를 다른 경로·환경에서 점검한 두 JSON 보고서는 바이트 단위로 같지 않다. 비교할 때는 `iron_laws.core.canonical.canonical_projection`으로 바꾼 문자열을 쓴다. 키 순서를 고정하고 아래 값을 지운 것이며, 그 밖의 값이 다르면 점검 결과가 실행 환경에 따라 달라진 것이다.

| JSON Pointer | 제외 사유 |
|---|---|
| `/document_id` | 점검 시각으로 만든 문서번호 |
| `/audit_date` | 점검 일자 |
| `/target_path` | 점검 대상의 절대 경로 |
| `/metadata/repo_relative_prefix` | 저장소 안에서 점검 대상까지의 상대 경로 |
| `/metadata/config_source` | 설정 파일의 경로 표시 |

작업 경로·시간대·언어 설정·해시 씨앗·병렬 처리 여부를 바꿔도 이 문자열은 같다(`tests/test_determinism.py`).
