# 오철칙 제품·엔진 개선 계획

2026-12-06 · 기준 `v1.14.0` (`49e8fde`)

## 목표

한국 Java·Spring·MyBatis 프로젝트에서 코딩 에이전트가 바꾼 인증·소속 경계를 빠르게 점검하고, 담당자가 같은 소스와 정책으로 판정을 재검증할 수 있게 한다. 첫 사용자는 소스 코드 외부 반출이 어려운 SI 개발팀과 코드 리뷰어다. 이들이 커밋 전에 쓰는 로컬 점검과 인수 전에 남기는 검토 기록을 한 흐름으로 연결한다. 전자정부 표준프레임워크는 검증할 대표 환경이다. [표준프레임워크 5.0 개발가이드](https://www.egovframe.go.kr/docs/5.0/) · [행정안전부 소프트웨어 개발보안 가이드](https://www.mois.go.kr/frt/bbs/type001/commonSelectBoardArticle.do?bbsId=BBSMSTR_000000000015&nttId=88956)

첫 번째 제품 이정표는 **라우트에서 서비스와 매퍼까지 이어지는 접근 통제 근거, 변경으로 새로 생긴 위험, 분석이 끝나지 않은 지점**을 한 화면과 하나의 검토 묶음에서 확인하는 것이다. 차별화 여부는 실제 패치 쌍의 판정 품질, 편집 중 응답 시간, 검토 기록을 받아 본 팀의 재검증 성공률로 결정한다.

## 자체점검 지적 개선

커밋본 418개 파일에서 지적 23건이 나왔다. 치명·고위험 0건, 중위험 16건, 저위험 7건이다. 두 순환과 C 버퍼 헬퍼 중복은 의존 그래프와 양쪽 구현에서 확인했다. 나머지는 호출부에서 반환값의 의미를 보고, 성능과 구조 지적은 실제 비용과 결합도를 기준으로 우선순위를 매긴다. 같은 점검에서 적용된 규칙·언어 조합 중 102/225개가 미검증으로 표시됐고 분석 지점 `unknown` 비율은 77%였다. 지원 사례 유무와 개별 지점의 분석 성공 여부를 별개로 개선한다. [현재 지원 기준](SUPPORT_MATRIX.md) · [신뢰 지표](../src/iron_laws/core/trust_metrics.py)

| 판정 | 건수 | 대상과 작업 | 인수 조건 |
| --- | ---: | --- | --- |
| 확정 구조 결함 | 2 | `ARC-203`. `taint/__init__.py` ↔ `interpreter.py`는 인터프리터가 패키지 공개 API 대신 정의 모듈을 직접 쓰도록 고친다. 또 다른 묶음의 `c_inputs → definitions → paths → c_inputs`, `definitions → paths → resolve → definitions`는 C 이름·매크로 해석과 호출 이름 파싱을 하위로 내리고, 정의 조회가 필요한 호출 해석만 상위에 둔다. | 두 강결합 요소가 사라지고 새 순환이 생기지 않는다. 공개 import와 CLI 결과는 호환된다. [패키지](../src/iron_laws/engine/taint/__init__.py#L19) · [C 입력](../src/iron_laws/engine/taint/c_inputs.py#L31) · [파일 간 해석](../src/iron_laws/engine/taint/resolve.py#L150) |
| 확정 중복 | 1 | `ARC-204`. C 버퍼의 `_base_name`과 `base_variable`은 식의 바탕 이름을 찾는 순회 로직을 공유한다. 현재 후자만 포인터·첨자 노드까지 처리하므로 두 호출부가 허용하는 식의 범위를 먼저 고정한다. | 식 종류와 매크로 해석이 모호한 경우까지 포함한 기존 판정과 호환되고 두 순회 구현이 하나로 줄어든다. [버퍼 크기 분석](../src/iron_laws/engine/c_buffers.py#L108) · [C 입력 분석](../src/iron_laws/engine/taint/c_inputs.py#L49) |
| 성능 개선 후보 | 3 | `PERF-102`. `injection_documents`의 버퍼 쓰기 수집과 `injection_web`의 공개 API 출력 검사에서 캐시된 호출 목록의 소스 범위로 후보를 좁힌다. `spec_draft`는 언어별 싱크 패턴과 파일별 호출 이름의 판정을 재사용한다. | 렉시컬 범위, 중첩 함수, 호출 순서, 복수 규칙 매칭과 중복 제거 결과가 전수 대조에서 일치한다. 표적 단계 p95가 20% 이상 줄거나 변경을 보류한다. [호출 범위 조회](../src/iron_laws/engine/ast_tools.py#L256) · [문서](../src/iron_laws/rules/injection_documents.py#L361) · [웹](../src/iron_laws/rules/injection_web.py#L136) · [명세](../src/iron_laws/core/spec_draft.py#L70) |
| 구조 개선 후보 | 4 | `ARC-201`. `injection_paths.py`의 파일 길이와 `_confined`의 길이는 경로 표현 해석, 분기 근거, 최종 판정의 경계를 명확히 할 기회다. `taint/interpreter.py`는 순환 해소와 함께 언어별 전이 로직과 공통 평가 루프의 경계를 잡는다. `sinks.py`의 `sink_hits` 인자 수는 위 변경과 연계되는 경우에만 본다. | 분리한 단위가 독립적으로 시험 가능하고 시그니처·흐름·근거 결과가 호환된다. 파일 길이와 인자 수는 참고 지표로 사용한다. [경로 검사](../src/iron_laws/rules/injection_paths.py#L386) · [인터프리터](../src/iron_laws/engine/taint/interpreter.py) · [싱크](../src/iron_laws/rules/sinks.py#L197) |
| 우선순위 밖 | 1 | `ARC-205`. `java_literals.py`의 `consequence`, `alternative`는 트리 문법이 정한 필드 이름이다. 문법 어댑터를 공통화하는 작업이 생길 때 함께 검토한다. | 현재 지적을 줄이는 별도 변경은 일정에 배정하지 않는다. [Java 트리 필드](../src/iron_laws/engine/java_literals.py#L27) |
| 수정 대상에서 제외한 오탐 | 12 | `IL-307`. 세 파일의 가드가 반환하는 `None`·`False`는 검사 패턴 불일치나 채택할 근거가 없음을 뜻한다. 호출자는 별도의 긍정 근거를 얻어야 가드를 인정한다. | 코드 수정 대상에서 제외한다. [사용자 검증 규칙](../src/iron_laws/rules/guards.py#L245) · [URL 후보](../src/iron_laws/rules/injection_common.py#L209) · [경로 검사](../src/iron_laws/rules/injection_paths.py#L563) |

`IL-307` 12건의 위치는 `guards.py:259`, `injection_common.py:230,233,237,241`, `injection_paths.py:140,151,154,300,302,524,532`다. 커밋에 없는 계획서의 `IL-102` 사례는 위 23건 집계에서 제외한다. 제품 평가에서도 원본·생성물·문서·제외 범위를 명시하고, CI가 점검하지 못한 원본은 별도 공백으로 알린다. [파일 목록 대조](USAGE.md) · [자체점검 CI](../.github/workflows/ci.yml#L41)

## 경쟁 환경과 연구 근거

### 제품 비교

| 제품 | 공개 문서에서 확인한 기능 | 오철칙이 입증할 가치 |
| --- | --- | --- |
| GitHub CodeQL | 증분 DB를 재사용하는 오버레이 분석과 변경 범위에 초점을 맞추는 분석을 제공한다. GitHub에는 코드 스캐닝 수정 제안도 있다. | 독립적으로 실행하는 CI와 내부망에서 기준 커밋부터 검토 결과까지 재생하고, 변경되지 않은 호출부·매퍼도 영향을 받으면 함께 제시한다. [증분 분석](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/incremental-analysis) · [코드 스캐닝 수정 제안](https://docs.github.com/en/code-security/concepts/code-scanning/autofix-for-code-scanning) |
| Semgrep | Pro의 파일 간 분석, 의존성 도달성, 수정 제안이 있다. | 공통 JS·Python 패턴에 더해 Spring·MyBatis의 인증과 조직 경계 근거를 한 흐름으로 보여 주고, 고정된 규칙·정책으로 결과를 재현한다. [파일 간 분석](https://docs.semgrep.dev/semgrep-code/semgrep-pro-engine-intro) · [Supply Chain](https://semgrep.dev/products/semgrep-supply-chain/) · [Autofix](https://semgrep.dev/products/product-updates/accelerate-remediation-with-semgrep-autofix/) |
| SonarQube Server 2026.1 | 새 코드 기준 품질 게이트와 언어별 증분 분석을 제공한다. | 구조 규칙 위반과 보안 근거의 변경을 같은 검토에서 보여 주고, 배포 판단에 필요한 분석 공백을 함께 기록한다. [새 코드 기준](https://docs.sonarsource.com/sonarqube-server/2026.1/user-guide/about-new-code) · [증분 분석](https://docs.sonarsource.com/sonarqube-server/2026.1/discovering/code-analysis/incremental-analysis.md) |
| GitLab Advanced SAST | 파일·함수 간 오염 추적과 차분 스캔을 제공한다. | GitHub·GitLab·로컬 훅에서 같은 판정과 지문을 내고, 내부 정책의 근거를 동일한 검토 묶음으로 가져온다. [GitLab Advanced SAST](https://docs.gitlab.com/user/application_security/sast/gitlab_advanced_sast/) |
| Sparrow SAST | 국내 개발보안 요구에 맞춘 소스 분석 제품이다. 공공 시장에서 실제 비교 대상이다. | 개발자 로컬에서의 조기 점검과 변경·수정 검증 자료의 재현성을 검증한다. 인증 제품과 함께 쓰는 개발 단계 도입부터 평가한다. [Sparrow SAST](https://sparrow.im/kr/product/sast/) |

비교 실험에는 도구 버전, 규칙 또는 쿼리 묶음, 에디션, 빌드 모드, 프레임워크 연결 여부를 기록한다. 공통 CWE를 대상으로 한 수치와 각 제품의 기본 설정 결과를 별도로 공개한다. 기존 오철칙 비교의 평가용 위험 사례는 9건이고 일부 프레임워크 연결이 생략됐다. 다음 비교는 실제 빌드와 소스 구조가 갖춰진 저장소를 중심으로 다시 구성한다. [기존 비교 실험](ACCURACY.md#63-semgrepcodeql과의-같은-조건-비교)

### 연구에서 가져올 설계

- **버전별 탐지 위치와 수정 전후를 재검증한다.** 2026년 CodeQL 종단 연구는 도구 버전 사이에서 탐지가 사라지는 사례를 확인했고, 결함과 경고 위치의 거리를 별도 지표로 다뤘다. 오철칙도 정답 함수 위치 일치율, 수정 전후 쌍을 가르는 비율, 기존에 탐지한 사례의 퇴행을 릴리스마다 공개한다. [CodeQL 종단 연구, 프리프린트](https://arxiv.org/abs/2605.07900)
- **LLM은 프레임워크 모델 후보를 제안한다.** ICLR 2025의 IRIS는 Java 저장소에서 LLM으로 입력·싱크 후보를 추론하고 정적 분석과 결합했다. 오철칙에서는 운영자가 검토하고 양성·음성 사례를 통과한 후보만 버전 있는 선언형 모델로 배포한다. 모델이 보고서에 남기는 참고 의견은 기존 `review_opinion` 경로를 쓴다. [IRIS, ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/hash/582d4e27fa24168f3af1f4582655034b-Abstract-Conference.html) · [기존 검토 의견](USAGE.md)
- **기능과 보안을 따로 판정한다.** SusVibes는 실제 저장소의 기능 요구에서 두 결과 사이에 차이가 있음을 보고했다. CWEval은 기능과 보안 기대 동작을 분리한다. TRACER 프리프린트는 에이전트 변경의 심벌 이력을 검토 범위 후보로 보여 준다. 첫 실험은 Git의 기준·후보 심벌 차이만 사용하고, 판정에는 코드 근거와 신뢰된 테스트를 요구한다. 심벌을 검토 범위에 포함한 비율과 실제 결함을 검출한 비율은 별개로 잰다. [SusVibes](https://arxiv.org/abs/2512.03262) · [CWEval](https://github.com/Co1lin/CWEval) · [TRACER, 프리프린트](https://arxiv.org/abs/2610.34098)
- **증분화의 정확성을 전체 검사와 비교한다.** Reviser는 변경 뒤 데이터흐름 결과를 재사용하는 선례다. 오철칙은 현재 파일·호출 규칙의 의존성부터 기록해 작은 범위에서 동일성을 검증한다. 런타임 등록이나 공통 정책처럼 영향 범위를 닫을 수 없는 경우에는 프로젝트 전체로 범위를 확대한다. [Reviser, ICSE 2014](https://doi.org/10.1145/2568225.2568243) · [CodeQL의 오버레이와 변경 범위 분석](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/incremental-analysis)
- **정책 묶음은 검사 가능한 항목부터 배포한다.** OWASP의 에이전트 보안 자료에서 MCP 도구 승인, 자격 증명 범위, 감사 기록처럼 선언이나 코드에서 관찰 가능한 항목을 선별한다. 운영 통제는 필요한 별도 증빙을 표시한다. [OWASP Agentic Top 10](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) · [OWASP Agent Control Standard](https://genai.owasp.org/resource/agent-control-standard-acs/)
- **Spring·MyBatis 평가는 로그인 여부와 객체 소속을 함께 본다.** IDORacle은 인증 주체와 SQL의 소속 조건을 연결한다. 학술지 논문은 Java 실행 사례 9쌍과 공개 구현을 기록한다. PCFinder는 권한 검사 지점 라벨을 공개했고, IRIS의 CWE-639 제안 12건에는 수정본이 없다. 세 자료의 평가 단위는 Spring·MyBatis 수정 전후 소스 40쌍 기준과 다르다. [IDORacle 논문](https://doi.org/10.1016/j.cose.2026.105143) · [PCFinder 평가 자료](https://github.com/seclab-fudan/PCFinder#empirical-data) · [IRIS CWE-639 제안](https://github.com/iris-sast/iris/pull/79)

## 기능과 적용 순서

### 1. Spring·MyBatis 접근 통제 검토

기존 `engine/routes.py`, `rules/auth_flow.py`, `rules/ai_code_tenancy.py`, `engine/mybatis.py`를 연결한다. 우선 REST 라우트, 보안 필터·애노테이션, 서비스에서 넘긴 사용자·조직 식별자, 매퍼의 SQL 바인딩을 대상으로 한다. 조회·변경 작업별로 권한 결정 지점과 근거 위치를 내고, 프레임워크 버전·설정·동적 SQL 때문에 확인할 수 없는 부분은 이유와 함께 표시한다. 취약점 확인과 가드 존재 확인에는 각각 다른 근거 요건을 둔다. [라우트 분석](../src/iron_laws/engine/routes.py) · [소속 경계 규칙](../src/iron_laws/rules/ai_code_tenancy.py) · [MyBatis 색인](../src/iron_laws/engine/mybatis.py)

첫 배포 프로필은 Spring/Spring Security·MyBatis 버전을 고정한 표준프레임워크 4.3·5.0 검증 표본으로 구성한다. 담당자는 `check`에서 새 지적을 보고, `review-bundle`에서 경로·근거·정책 버전·분석 공백을 확인한다. 행안부 항목과 연결할 때는 프로필 버전, 근거 종류, 자동 확인 가능 범위, 사람이 확인할 부분을 함께 표시한다. 인수 자료에는 개발 중 사전점검이라는 사용 범위를 명시한다. [표준프레임워크 가이드 아카이브](https://www.egovframe.go.kr/docs/archive/) · [5.0 가이드](https://www.egovframe.go.kr/docs/5.0/) · [패치 검증](PATCH_VERIFICATION.md)

### 2. 에이전트 변경 검토와 수정 검증

기존 훅·LSP·MCP에서 같은 지적 ID와 근거를 쓰게 하고, 생략된 구간도 같은 진단 형식으로 보낸다. 편집 때 파일·심벌 후보를 빠르게 반환하고, PR에서는 변경 파일과 영향을 받은 심벌을 확장해 검토한다. 최종 검증은 `verify-patch`, `regression`, `evidence verify`, 서명된 `approvals` 기록을 재사용한다. 기준·후보의 분석 범위와 정책이 일치할 때 수정 전후 지적을 연결한다. 정책 변경, 검사 대상 누락, 근거 부족, 기능시험 실패는 각각 판정에 반영한다. [에이전트 연동](AGENT_INTEGRATION.md) · [근거 검증](EVIDENCE_VERIFICATION.md) · [패치 검증](PATCH_VERIFICATION.md)

검토 묶음에는 기준·후보 커밋, 파일 목록 요약, 엔진·파서·룰·정책 식별자, 지적의 전후 근거와 승인 상태를 넣는다. 원본 로그와 코드 인용은 마스킹 정책을 거친 최소 범위만 남긴다. 같은 스냅샷과 정책의 정규화된 결과는 재생할 수 있어야 한다. 기존 SARIF의 `codeFlows`와 지문은 코드 리뷰 연동에 사용한다. 서명이 필요한 환경에는 기존 서명 검증을 연결하고, 외부 provenance 포맷 연동은 시범 수요를 확인한 뒤 우선순위를 정한다. [SARIF 리포터](../src/iron_laws/reporters/sarif.py) · [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html) · [SLSA 1.2](https://slsa.dev/spec/v1.2/)

### 3. 공급망과 AI 정책 확장

- **Maven 도달성.** 현재 `deps --reachability`에서 Maven은 미판정이다. 잠금된 구성요소·직접 호출과 미해결 전이 의존성을 구분해 정적 근거를 붙인다. 입력으로는 신뢰된 CI가 만든 의존성 자료나 SBOM을 우선 사용한다. 확정할 수 없는 관계는 `under_investigation`으로 내보내고, 근거 있는 승인 절차로만 `not_affected`를 발행한다. 실제 시범팀이 요구할 때 기존 SBOM·VEX 출력에 확장한다. [의존성 점검](DEPENDENCIES.md) · [CycloneDX VEX](https://cyclonedx.org/capabilities/vex/) · [OSV-Scanner V2](https://github.com/google/osv-scanner/blob/main/docs/usage.md)
- **AI 에이전트 설정 검사.** 기존 `AIA`와 에이전트 훅에서 프로젝트 설정의 도구 실행 범위, 외부 연결, 승인 정책과 기록을 검토하는 규칙을 추가한다. 파일로 확인할 수 있는 제약을 우선하고, 실제 권한·운영 집행은 외부 증빙 항목으로 표시한다. 지원 버전마다 검사할 구성 형식과 정상·위험 표본을 공개한다. [기존 AIA 규칙](../src/iron_laws/rules/ai_agent_surface.py) · [OWASP Agent Control Standard](https://genai.owasp.org/resource/agent-control-standard-acs/)
- **프로젝트 구조·성능 검토.** `architecture --trend`와 구조 계약의 기준선을 검토 묶음에 연결한다. PR이 새로 만든 계층 위반, 순환, 중복 의존과 영향을 받는 경계를 우선 표시한다. `PERF` 지적에는 입력 규모와 반복 원인을 표시하고, 팀이 수집한 성능 측정값을 별도 근거로 연결할 수 있게 한다. 이 흐름의 가치는 경고 건수보다 팀이 실제로 승인 기준에 채택한 구조 지표와 해결한 성능 회귀로 평가한다. [구조 계약](ARCHITECTURE.md#구조-계약) · [성능 규칙 평가](ACCURACY.md#52-성능-규칙perf)

## 엔진과 성능 설계

```mermaid
flowchart LR
    A[편집 훅과 LSP, PR, 전체 검사] --> B[소스 스냅샷과 신뢰된 정책]
    B --> C[파일 파싱과 심벌·호출·라우트 색인]
    C --> D[변경 영향 범위 계산]
    C --> E[함수별 흐름 요약]
    D --> F[분석과 규칙 평가]
    E --> F
    F --> G[지적·근거·분석 공백]
    G --> H[CLI와 MCP, SARIF, 검토 묶음]
    G --> I[패치 검증과 승인 기록]
```

| 경계 | 입력과 출력 | 구현 방향 |
| --- | --- | --- |
| 소스 스냅샷 | 기준·후보 커밋 및 정책 → 정규화 경로, 파일 해시, 변경·삭제 목록, 신뢰된 설정 ID | `core/git_safe.py`, `trusted_ref.py`, `build_manifest.py` 재사용. PR의 정책 후보와 판정에 사용하는 기준 정책을 각각 기록한다. |
| 파일·프로젝트 색인 | 파일과 해석 설정 → 심벌, 가져오기·호출 후보, 라우트, 매퍼, 역참조 | `SourceFile.memo`, `call_index`, `ProjectContext`, `xfile.ProjectIndex`를 기반으로 한다. 저장용 위치는 경로·바이트 범위·내용 지문으로 구성한다. |
| 함수 흐름 요약 | 함수 본문·호출 문맥·모델 → 인자·반환 전이, 가드 근거, 도달한 호출과 분석 공백 | 기존 오염 추적 위에 Java의 한 규칙군부터 도입한다. 호출 대상별 의존성과 사용한 설정을 기록하고, 재귀는 강결합 요소 단위로 처리한다. 정해진 예산에서 수렴하지 못하면 미확정 근거를 남긴다. |
| 변경 영향 계획 | 경로·심벌·정책의 변경과 역참조 → 다시 평가할 대상, 전역 규칙, 전체 검사 사유 | 기준·후보 양쪽 그래프를 사용한다. 삭제·이름 변경·별칭·메서드 재정의·매퍼 바인딩 변경의 역참조를 찾는다. 모호한 임포트나 전역 정책 변경은 범위를 보수적으로 넓힌다. |
| 판정과 산출 | 분석 결과·정책·스냅샷 ID → 지적, 근거, 검사 공백 및 검증 기록 | `AuditReport`, 기존 지문, `scan_evidence`, `ledger`, `evidence verify`에 추가 필드를 도입한다. 콘솔·JSON·SARIF·MCP가 같은 근거를 읽는다. |

현재 `--changed-since`는 전체 규칙을 실행한 뒤 표시 지적을 변경 파일로 거른다. 증분 분석은 별도 선택으로 시작하고 소스 수정이 없는 호출자에 새로 생긴 지적도 영향 범위로 가져온다. 기존 필터의 동작과 영향 분석의 동작을 각각 문서화한다. 전체 검사는 초기 색인을 만들고 참조 결과를 내는 경로로 사용한다. [스캐너](../src/iron_laws/core/scanner.py#L371) · [변경 범위 결과 필터](../src/iron_laws/core/scan_result.py#L89)

재사용 키에는 저장소 범위, 경로, 소스·관련 설정 해시와 파서·규칙·모델·스키마 버전을 넣는다. 호출 요약은 참조하는 요약이나 외부 구성의 버전도 확인한다. 캐시 히트·무효화·전체 전환 사유를 단계별 시간, 최고 RSS와 함께 수집한다. 초기에는 프로세스 안에서 같은 계산을 합치고, 이후 내용 주소 방식의 로컬 영속 캐시를 추가한다. 내용 해시와 형식 검증을 적용하고, 취소·프로세스 중단 시에는 완성된 스냅샷만 읽을 수 있게 원자적으로 교체한다. 원격 공유나 서명된 캐시 도입은 여러 팀에서 병목이 확인될 때 평가한다.

| 선택 | 적용 기준 |
| --- | --- |
| 기존 Python·Tree-sitter 분석의 단계적 확장 | 현재 지원 언어와 근거 형식을 토대로 프로파일링, 호출 인덱스, 증분 범위를 순서대로 도입한다. |
| 제한된 공통 흐름 표현 | Java 분석의 가드·호출 요약에서 유용성이 입증된 필드만 추린 뒤 다른 언어에 확장한다. 문법별 세부사항은 언어 어댑터에 둔다. |
| 외부 분석 도구 결과 연동 | 선택적으로 SARIF를 받아 출처와 위치를 비교한다. 자사 규칙의 근거와 서명은 해당 엔진이 산출한 결과에 귀속한다. |
| 네이티브 구현 검토 | 프로파일, 인덱싱, 캐시 적용 후에도 같은 연산이 반복해서 전체 p95의 30% 이상이면 그 커널만 후보로 삼는다. 플랫폼별 배포 비용과 출력 동일성을 함께 비교한다. |

## 검증 설계와 출시 기준

아래 수치는 출시 목표다. 첫 주에 `v1.14.0` 기준값을 다시 재고, 표본과 성공 기준을 고정한 뒤 개발 분기에서 개선 폭을 확인한다.

| 측정 | 표본과 기준 |
| --- | --- |
| 진단 품질 | 선택한 Java·Spring·MyBatis 프로필의 잠금 평가 세트에 정상·결함 쌍 최소 40개를 둔다. 개발과 평가 표본은 프로젝트 계열 단위로 나눈다. 확정 지적 정밀도 95% 이상, 재현율 80% 이상이 목표다. 신뢰구간과 분모를 표시하고, 같은 코드의 복제본은 한 묶음으로 센다. |
| 실제 패치 판정 | 기존 CWE-Bench-Java의 실제 vulnerable/fixed 라벨 데이터를 사용한다. 첫 개선 대상 CWE-22에서 기존 확정 `TP/TN` 10쌍을 기준으로 5쌍 이상을 추가하고, 기존 구별 성공 쌍과 고친 쪽 오탐은 퇴행을 허용하지 않는다. 기존에 분석하지 못한 사례도 분모와 따로 기록한다. 지역 표본의 성과를 다른 CWE로 일반화할 수 있는지는 별도로 시험한다. [기존 기준과 판정 방식](ACCURACY.md#64-cwe-bench-java실제-오픈소스-cve) · [CWE-Bench-Java](https://github.com/iris-sast/cwe-bench-java) |
| 분석 공백 | 선택 프로필에서 기준 파일과 검사 지점 집합을 잠그고 `unresolved`, `unsupported`, `budget_exceeded`의 합을 기준선 대비 상대 25% 이상 줄인다. 새로 관측된 지점 수를 같이 보고하고, 필터나 분모 변경으로 생긴 변동은 따로 표시한다. 작업자 수와 캐시 유무를 바꿔도 판정과 근거가 일치해야 한다. [기존 신뢰 지표](../src/iron_laws/core/trust_metrics.py) |
| 증분 동일성 | 파일·설정의 추가, 삭제, 이름 변경, 권한 가드·매퍼 교체, 모호한 호출, 롤백, 캐시 불일치가 포함된 커밋 전환에서 전체 검사와 비교한다. 같은 분석 범위의 확정·확인 필요·미확정 분류, 차단 여부, 근거 경로가 일치해야 기본 적용을 검토한다. 불일치 첫 사례에서 해당 모드의 배포 관문 승격을 중단한다. |
| 응답 시간과 자원 | 동일 장비·고정 작업자 수·입력 커밋에서 워밍업과 캐시 제거 조건을 나누고 시나리오별 30회 측정한다. 약 1천 파일 프로젝트의 파일 단일 편집 훅 p95 700ms 이하, 2천~5천 파일 프로젝트의 작은 PR 검사 p95를 전체 검사의 3분의 1 이하로 줄이는 것이 목표다. 전체 검사 p95는 기준선 대비 5% 이내, 최고 RSS는 10% 이내 증가를 상한으로 둔다. p50·p95와 캐시 히트율·실행 실패율을 함께 기록한다. |
| 수정 검증과 도구 독립성 | 기본 브랜치·후보의 호환 정책에서 검토 묶음으로 판정을 재생한다. SQL·경로·인증·소속 유형의 기존 회귀와 프로젝트 기능시험 결과를 구분해 남긴다. CLI·MCP·SARIF 소비자가 같은 지적을 식별하고 파일 생략·검사 시간 초과를 같은 수준으로 이해해야 한다. [패치 측정과 한계](PATCH_VERIFICATION.md#6-측정-결과와-한계) |
| 사용자 효과 | 최소 2개 팀, 합계 3개 프로젝트의 최소 30개 PR에서 기존 흐름과 비교한다. PR당 검토 시간 중앙값을 25% 이상 줄이고, 승인자가 검토 묶음만 받아 동일 결과를 재생하는 비율 90% 이상을 목표로 한다. 표본 수가 작으면 시범 결과로 게시한다. |

합성 OWASP·Juliet 결과, 실제 수정 커밋 쌍, 독립 평가용 에이전트 변경은 각각 보고한다. 보안 기준이 확인된 참조 구현과 신뢰된 기능시험 결과를 재사용한다. 경쟁 도구에는 같은 저장소 리비전과 평가 기준을 적용하고, 에디션이나 지원 범위로 실행할 수 없는 경우에는 미측정으로 표시한다. P/R 외에 PR당 오탐, 변경 파일 밖의 실제 판정, 지적 위치, 결과 재현율과 비용을 남긴다. [현재 정확도와 재현 절차](ACCURACY.md) · [종단 연구](https://arxiv.org/abs/2605.07900)

### P0 성능 표본

비교 기준은 `v1.14.0`의 같은 함수다. 표본별 동일 입력과 예열된 구문 트리에서 기준과 후보를 교대로 30회 실행했다. 네 표본의 출력은 기준과 일치했다. 표의 시간은 각 구간의 처리 시간이다.

| 구간 | 입력 | 기준 p95 | 개선 p95 |
| --- | --- | ---: | ---: |
| XPath 문자열 조립 | 함수 240개 합성 파일 | 137.89ms | 5.96ms |
| 공개 API XSS 검사 | 함수 240개 합성 파일 | 84.89ms | 5.56ms |
| 명세 초안 싱크 분류 | 오철칙 규칙 파일 45개, 호출 6,075개 | 40.78ms | 8.20ms |
| 명세 초안 외부 호출 후보 추출 | 엔진 소스 190개, 후보 14개 | 2,582.2ms | 2,288.1ms |

### P1 캐시·편집 훅 성능 표본

작은 Java 파일 2,000개 중 한 파일을 바꾸고 구조 규칙 `ARC-201`·`ARC-202`를 점검했다. 설정 파일을 포함한 전체 검사 대상은 2,001개였다. 설정한 작업자 상한은 4개였으며 전체 검사는 작업자 4개, 이 두 규칙을 캐시하는 모드는 작업자 1개를 사용했다. 동일한 변경 상태에서 각 모드를 30회 실행했으며 코드 지문, 지적, 근거 장부, 승인 판정과 진단이 모두 일치했다. 예열된 캐시는 4,000개 규칙 판정을 재사용했다.

| 명령 | p50 | p95 | 최고 RSS |
| --- | ---: | ---: | ---: |
| 전체 검사 | 1.396초 | 1.562초 | 62.1MiB |
| 캐시·영향 범위 검사 | 1.672초 | 1.948초 | 61.6MiB |
| 예열된 배치 검사, 캐시·영향 범위 포함 | 0.436초 | 0.497초 | 66.2MiB |
| 기존 독립 프로세스의 단일 편집 훅 | 1,036ms | 1,235ms | |
| 예열된 로컬 워커의 단일 편집 훅 | 204ms | 266ms | |
| 기본 규칙의 Spring 편집 훅, 예열 워커 | 127ms | 176ms | |

배치의 첫 응답은 디스크 규칙 캐시가 채워진 상태에서 프로세스 시작을 포함해 1.835초였다. 예열된 배치의 p95는 이 표본의 전체 검사보다 68% 짧았고 최고 RSS는 6.6% 증가했다. 같은 배치 프로세스에서 파일을 하나씩 바꾼 12회 비교에서도 종료 코드, 변경 경로, 코드 지문, 지적과 분석 근거가 일치했다. 이 비교에서는 파일 크기와 수정 시각을 유지했다. 기본 규칙 표본은 Java 1,001개 파일에서 Spring 컨트롤러 한 파일을 30회 편집 점검했다. 예열된 편집 훅은 700ms 목표를 충족했다. 편집 훅 최초 시작과 첫 요청은 예열 표본에서 제외했다. [로컬 워커 실행](AGENT_INTEGRATION.md#편집-훅-로컬-워커)

### 공개 정확도 회귀

OWASP BenchmarkJava의 고정 커밋에서 기준 소스 `49e8fde`와 후보 소스를 같은 조건으로 실행했다. 확정 지적 기준 사례 2,740개가 모두 일치했다. TP 1,161건, FN 254건, FP 0건, TN 1,325건이었다. [OWASP 자료와 측정 절차](ACCURACY.md)

합성 사례 106개에는 위험·정상 코드와 다른 파일로 호출을 옮긴 변형이 들어 있다. 아래는 개발 표본과 분리된 평가 세트의 정확도 결과다. 세 도구가 공통으로 분석한 사례만 비교하며, 지적의 대표 시작 줄이 지정한 범위에 든 경우를 센다. CodeQL은 Java에서 사례별로, 그 밖의 언어에서 언어별로 데이터베이스를 만들었다. 필수 파일 기준을 적용해 입력이 동일한 94개를 다시 채점하고, 입력이 바뀐 개발 사례 12개는 다시 검사했다. 세 도구가 모두 분석한 사례는 106개였고 평가 세트 결과는 같았다. 처리 시간 비교는 세 도구에 같은 프로젝트를 한 번씩 전달해 측정하며, CodeQL 데이터베이스 생성 시간과 분석 시간을 별도 기록한다. [비교 결과와 도구·규칙 지문](benchmark_results/product_competitors.json)

| 도구와 규칙 | 위험 탐지 | 정상 지적 | 파일을 옮긴 변형 탐지 |
| --- | ---: | ---: | ---: |
| 오철칙 1.14.0 후보 기본 규칙 | 9/9 | 0/9 | 7/7 |
| Semgrep 1.179.0 `p/default` | 5/9 | 2/9 | 2/7 |
| CodeQL 2.27.2 `security-extended` | 2/9 | 1/9 | 0/7 |

도구 비교는 실행마다 새 하위 폴더에 입력을 만들고 코드 분석과 Semgrep 규칙팩 취득 시간을 따로 잰다. 사용한 YAML을 실행 폴더에 저장하고 결과에 상대 경로와 SHA-256을 기록한다. 이전 실행의 YAML은 `--semgrep-config`로 지정한다. 도구가 모두 주 파일과 필수 도우미 파일을 분석한 변형을 확인한 뒤 사례별로 변형 전체가 갖춰진 묶음만 비교한다. 정상 사례의 확정 지적, 확인 필요 지적, 장부 공백은 각각 집계한다. CodeQL 지적은 SARIF의 기준 URI를 풀어 원본 파일과 대조한다. 시간 초과나 오류가 발생한 프로젝트는 분석 불가로 기록한다. 공통 변형 묶음이 없거나 평가용 묶음이 하나도 남지 않으면 결과와 사유를 기록하고 종료코드 2를 반환한다.

Semgrep은 `--time` 출력에서 주 파일에 대상 CWE 규칙이 적용된 것을 확인한다. 해당 규칙이 파일을 제외했거나 규칙 적용 정보를 얻지 못한 사례는 분석 불가로 기록한다. 이 출력 형식은 Semgrep 버전에 따라 달라질 수 있다. CodeQL은 사례별 임시 데이터베이스를 사용하고 SARIF를 읽은 뒤 임시 파일을 정리한다. [Semgrep CLI 옵션](https://docs.semgrep.dev/cli-reference)

Spring 파일 경로 평가 사례 1쌍에서 새 집계를 확인했다. 오철칙과 Semgrep을 다시 실행하고, CodeQL은 분석 사본의 바이트가 같은 결과를 재채점했다. 세 도구 모두 결함 코드 1건을 탐지했고 정상 코드 지적은 0건이었다. 이 검증은 해당 사례의 판정과 집계에 한정한다.

CWE-Bench-Java의 이전 경로 조작 측정은 55쌍 중 42쌍의 수정 전후 결과를 집계했다. 이 기록에는 스캔 완료와 메서드 파일의 분석 상태를 모두 요구하는 현재 기준이 적용되기 전의 결과가 포함된다. 현재 기준으로 사례당 45초를 부여한 검증에서는 양쪽을 판정한 6쌍이 나왔다. 판정은 `TP/TN` 2쌍, `TP/FP` 1쌍, `FN/TN` 3쌍이었다. 시간 초과는 38쌍이었고, 파일 커버리지 공백은 취약본 7건과 수정본 8건이었다. 실행 제한이 달라 탐지 성능의 변화는 이 수치로 비교할 수 없다. [기준 판정과 데이터](ACCURACY.md#64-cwe-bench-java실제-오픈소스-cve)

커버리지 공백이 기록된 8쌍에서는 시험 파일 라벨과 제품 코드 라벨을 분리하고 지목된 제품 메서드가 모두 확인되는지 대조했다. 사례당 90초를 부여해 `49e8fde`와 후보판을 다시 실행했다. 양쪽 버전에서 동일한 6쌍을 판정했으며 모두 `FN/TN`이었다. 1쌍은 제품 코드의 대상 메서드 일부를 찾지 못했고, 다른 1쌍에는 시험 메서드 라벨만 있었다. 이 재검사는 커버리지 공백 사례에 한정했다.

CWE-Bench-Java는 Git 객체에서 분석 사본을 만든다. 사본은 파일 목록과 Git 객체 해시가 일치할 때 재사용한다. 스캐너가 읽은 Java 소스와 구문 트리에서 라벨의 파일·클래스·메서드·매개변수 서명과 줄 범위를 대조한다. 라벨 줄에서 확정한 메서드의 실제 매개변수 타입을 반대쪽 커밋에도 적용한다. 지적은 줄과 열에서 가장 안쪽 메서드에 귀속한다. 현재 채점은 스캔을 마친 취약본에서 지적 없이 미해결 지점이 남으면 미탐과 공백을 함께 기록한다. 수정본에 미해결 지점이 남으면 미판정으로 기록한다. 지적 없이 미지원 지점이나 분석 한도 초과 지점이 남으면 양쪽 모두 사유와 함께 분석 불가로 기록한다. 초기 16초 상한 검증은 CWE-22 55쌍 중 `TP/TN`과 `FN/TN`을 각각 1쌍 기록했고 37쌍이 시간 초과됐다.

앞선 CWE-22 실행에서 시간 초과된 쌍 중 제품 메서드 라벨을 양쪽에서 찾을 수 있는 작은 저장소를 8개 골랐다. 기준판과 후보판에 같은 사례당 55초 상한을 적용했을 때 두 버전 모두 `TP/TN` 2쌍과 `FN/TN` 4쌍을 판정했다. 라벨 커밋의 행 범위를 필수 조건으로 바꾼 뒤 같은 8쌍을 다시 검사했다. `TP/TN` 2쌍과 `FN/TN` 2쌍을 판정했고, 2쌍은 수정본의 라벨이 실제 선언 범위와 충돌했으며 2쌍은 시간 초과됐다.

JDK 21과 CWE-22 규칙을 지정해 55쌍 전체를 사례당 60초 상한으로 실행했다. 양쪽을 모두 판정한 11쌍은 `TP/TN` 4쌍, `FN/TN` 6쌍, `TP/FP` 1쌍이었다. 44쌍 중 20쌍은 시간 초과됐다. 검사 미완료 2쌍에서는 Java 파일 크기 한도와 압축 JavaScript 파일이 각각 검사 공백으로 기록됐다. 실행 범위와 제한이 이전 기준판 측정과 달라 수정 판정 개선 폭은 이 수치만으로 산정할 수 없다.

지적 없이 대상 메서드의 해당 계열에 미지원 지점이 남은 경우를 분석 불가로 분류한 뒤 같은 55쌍을 다시 검사했다. 양쪽을 판정한 결과는 `TP/TN` 2쌍, `FN/TN` 3쌍, `TP/FP` 1쌍이었다. 미지원 지점으로 분석 불가가 된 쪽은 취약본 5건과 수정본 4건이고, 시간 초과는 21쌍이었다.

시간 초과된 21쌍을 같은 JDK·작업자 수·60초 상한으로 다시 검사했다. 취약본 검사 시간 초과 전에 완료된 수정본 정상 판정 3건을 복구했다. 6쌍에서는 한쪽 검사의 미판정 사유가 남았고, 12쌍에서는 양쪽 결과가 모두 시간 한도 안에 나오지 않았다.

이전에 양쪽을 판정한 6쌍과 수정본 판정을 복구한 3쌍을 새 사본 선택 및 미해결 기준으로 다시 검사했다. `FN/TN` 1쌍과 `TP/FP` 1쌍을 판정했고 7쌍은 한쪽 이상을 판정하지 못했다. 표본의 DolphinScheduler 커밋 한 건에서 사본의 Git 객체 데이터는 52.2MB에서 11.9MB로 줄었다.

분석 공백은 OWASP BenchmarkJava의 명령·경로·SQL 세 계열에서 정상과 위험 각각 15개씩을 사례 ID 순서로 고른 표본에서 대조했다. 공통 도우미까지 111개 파일을 같은 설정과 Java 근거 계약으로 검사했다. 기준판과 후보판은 같은 153개 지점을 관측했다. Java 정적 메서드의 스칼라 인자, 다른 곳에 넘기지 않은 배열, JDK 컬렉션 조회를 따라가며 분석 공백을 80개에서 70개로 줄였다. 감소 폭은 12.5%로 출시 기준 25%에 미달했다.

Java 경로 분석은 패키지로 한정한 정적 메서드 호출과 이름을 명시한 정적 가져오기를 따라간다. Servlet 입력은 선언 타입과 호출 위치로 확인하며 요청 객체의 별칭과 래퍼에서 요청을 교체하는 호출도 추적한다. 외부 상위 타입의 중첩 타입 때문에 요청 타입 해석을 확정할 수 없으면 근거 장부에 분석 공백으로 남긴다. JDK의 경로 생성에 쓰인 인자 값이 모두 상수이면 근거 장부에서 닫힌 값으로 표시한다. 이 확장을 적용한 뒤 고정 표본의 관측 지점 153개와 분석 공백 70개는 같았다. [Jakarta Servlet 상속 선언](https://github.com/jakartaee/servlet/blob/main/api/src/main/java/jakarta/servlet/http/HttpServlet.java) · [Tomcat의 javax Servlet 상속 선언](https://github.com/apache/tomcat/blob/9.0.x/java/javax/servlet/http/HttpServlet.java)

Java 근거 장부는 프로젝트의 정규 이름이나 명시적 import로 연결된 `static final` 스칼라 초기값을 따라간다. 지원하는 JDK `File`에서 `toPath()` 등 경로 값을 읽을 때도 생성 인자의 근거를 이어받는다. 초기값이 시스템 속성처럼 실행 환경에서 결정되는 경우는 미해결로 기록한다. Java 메서드 한 개에서 배열 참조 250개를 검사한 표본에서 참조 색인 작성까지 포함한 구간 중앙값은 1.075초에서 4.77ms로 줄었다. 각 방식의 5회 실행에서 배열 판정이 일치했다.

Java 경로 분석은 `java.io.File`의 파일 생성, 삭제, 이름 변경, 목록과 속성 조회를 추적한다. 이름 변경은 원본과 목적지 경로를 모두 평가한다. 생성 시점에 확인한 경로 범위 검증은 동일한 값에 대한 후속 호출에도 적용한다. 외부 입력이 실제 `File` 접근에 도달하면 구분자 없는 문자열 접두사 검사 뒤에도 확정 지적을 유지한다. 매개변수나 필드의 선언 타입만 확인된 경우에는 경로 출처를 찾지 못한 지점을 미해결로 기록한다. 기존 153개 지점의 분석 공백은 70개였다. 새 16개 지점 중 확정 지적 7개는 모두 공식 라벨에서 경로 조작 결함으로 분류됐고 9개는 미해결이었다. [JDK File API](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/io/File.html)

문자열 접두사 검사 판정을 조정하기 전에는 CWE-22 55쌍을 JDK 21에서 사례당 60초 상한으로 검사했다. 양쪽을 판정한 결과는 `FN/TN` 1쌍과 `TP/FP` 1쌍이었다. 53쌍은 한쪽 이상을 판정하지 못했고, 그중 21쌍에서 시간 초과가 발생했다. 당시 zip4j 수정본은 확인 필요 지적이 남아 확정 판정에서 미판정으로 집계됐다. plexus-utils 수정본에는 확정 지적 1건이 남았다.

확정 지적을 유지하는 현재 규칙으로 같은 55쌍을 재검사했다. `FN/TN` 1쌍, `TP/FP` 2쌍을 판정했다. 52쌍은 한쪽 이상을 판정하지 못했고, 그중 21쌍에서 시간 초과가 발생했다. zip4j 수정본에는 구분자 없는 문자열 접두사 검사가 남아 있다. 해당 파일 접근은 확정 지적으로 보고되며 수정본 라벨 기준 `FP`로 집계된다.

출시 검증에는 독립 Spring·MyBatis 평가 40쌍, 현재 버전의 CWE-22 실제 수정 판정 개선, 시범 운영 2팀·3프로젝트·30PR 기록이 필요하다.

## 단계별 실행

기간은 담당 개발자 1명과 주기적으로 결과를 판정하는 리뷰어 1명을 가정한 추정이다. 각 단계는 직전 단계의 인수 기준을 만족한 뒤 시작한다.

| 우선순위·기간 | 작업 순서와 산출물 | 단계 종료 기준 |
| --- | --- | --- |
| P0 · 1주 | 고정 커밋에서 점검과 성능을 재측정하고, 23건의 판정 목록과 릴리스 비교 기준을 만든다. 기존 `benchmarks/`와 CI 신뢰 보고서를 재사용한다. | 전체 검사·편집 훅·PR의 p50/p95·RSS와 OWASP/CWE-Bench-Java 기준점이 재현된다. 비교 실험의 버전·데이터·룰이 고정된다. |
| P0 · 2~3주 | `taint` 순환 두 묶음과 C 중복을 기존 경계에서 풀고, 호출 범위 조회로 두 순회 병목을 개선한다. 경로 규칙을 분리하는 경우 근거까지 비교한다. | 확정 구조 결함 3건이 사라진다. 전체 자체점검, 대상 회귀, 공개 진입점과 지원 매니페스트가 통과한다. 속도 기준을 못 채운 마이크로 최적화는 채택하지 않는다. |
| P1 · 4~7주 | Spring 인증→서비스→MyBatis 소속 근거의 예제 프로젝트 두 버전을 완성한다. 기존 `review-bundle`에 권한 경계, 도달 경로와 공백을 추가한다. Java의 좁은 흐름 규칙군에서 함수 요약을 전체 결과와 비교한다. | 독립 평가에서 확정 정밀도·재현율과 실제 수정 쌍 기준을 충족한다. 담당자가 결과에서 정책·근거 위치·수정 후 상태를 따라갈 수 있다. |
| P1 · 8~12주 | 파일·심벌 역참조 기반 영향 분석과 로컬 캐시를 선택 기능으로 제공한다. 처음에는 CI에서 전체 검사와 나란히 실행해 대조하고, 훅·LSP와 PR에 같은 결과를 연결한다. | 삭제·이름 변경·정책 차이·불완전 캐시 시나리오에서 전체와 일치한다. 두 성능 목표를 충족한 표본에서 배포 관문 후보로 승격한다. |
| P2 · 13~16주 | 시범팀에서 한국어 검토 묶음과 내부망 설치를 써 보고 대상 제품과 공통 과제로 비교한다. 동일 결과를 다른 환경에서 재생한다. 시범 수요에 따라 Maven 도달성 또는 AI 에이전트 정책을 다음 소규모 릴리스에 배정한다. | 공개 가능한 결과에 판정 근거, 동일 조건의 경쟁 비교, 효과 크기와 한계가 담긴다. 시범 기준을 충족한 기능을 다음 프로필에 반영한다. |

## 구현된 프로필과 검증 명령

- Spring·MyBatis 프로필 `spring-mybatis/1`은 Java 라우트, 서비스 호출, 매퍼 XML 위치, 소속 조건을 검토 묶음에 싣는다. 재정의 가능한 서비스 호출은 후보 경로와 미해결 호출 근거를 표시한다. 연결된 값 출처와 매퍼 규칙 판정도 함께 확인할 수 있다. [검토 묶음 사용법](PATCH_VERIFICATION.md#검토-묶음-review-bundle)
- `--impact-since`는 기준·후보 소스의 Java 역참조를 검토 범위에 포함한다. `--cache-dir`는 파일 단위 구조 규칙 `ARC-201`·`ARC-202`를 로컬에 재사용한다. 프로젝트 수준 규칙과 판정은 전체 검사에서 평가한다. [점검과 변경 범위](USAGE.md#지적이-많은-프로젝트에-도입하기)
- CycloneDX 빌드 SBOM의 Maven 의존 관계, 권고에 정규 이름이 있는 Java 직접 호출, Codex 프로젝트 설정의 승인·실행 범위를 검사한다. [의존성 점검](DEPENDENCIES.md) · [에이전트 연결](AGENT_INTEGRATION.md)

```bash
uv run python -m benchmarks.product_acceptance performance ./project --cache-dir /var/tmp/iron-laws-bench --impact-since HEAD~1 --batch
uv run python -m benchmarks.product_acceptance hook ./project src/main/java/example/Controller.java
uv run python -m benchmarks.product_acceptance holdout ./reviewed-cases/manifest.json
uv run python benchmarks/cwe_bench_java.py ./cwe-bench-java afe0ebd0adc237abb46255f9cd479b1d71819136 ./cwe-work --fetch --cwe CWE-022 --jobs 8 --scan-workers 2 --case-timeout 240 cwe-22.json
```

`performance`는 비운 캐시에서 첫 실행을 측정한 뒤 전체 검사와 캐시·영향 범위 모드를 30회씩 교차 실행한다. `--batch`를 지정하면 배치의 첫 응답과 예열 후 30회도 따로 기록한다. 명령 또는 요청부터 JSON 출력까지의 p50·p95, 최고 RSS, 판정과 근거의 일치를 기록한다. JSON은 `review-bundle --performance-evidence`로 첨부한다. 편집 훅 지연 시간의 집계에는 대상 파일 점검이 완료된 실행만 포함한다. `holdout`은 `cases` 배열의 `id`, `split`, `family`, `pair`, `project`, `file`, `vulnerable`, `rules`와 선택 `lines`를 읽는다. `project`는 평가 목록의 디렉터리 아래에 있어야 하고, `split`의 `development`와 `holdout`은 계열이 겹칠 수 없다. 설정에서 제외된 파일과 해당 파일에 적용할 규칙이 없는 사례는 분석 불가로 센다. 독립 평가로 제공된 정답을 기준으로 정밀도·재현율과 신뢰구간을 낸다.

CWE-Bench-Java에서 `--target-rules-only`를 지정하면 채점할 CWE에 해당하는 규칙과 근거 계열만 실행한다. 사본에는 스캐너 입력 경로, 루트 `.gitignore`, 라벨이 지목한 파일을 옮긴다. `--snapshot-max-file-bytes`와 `--snapshot-max-total-bytes`를 지정하면 Git 객체 목록에서 용량을 미리 확인하며, 한도를 넘긴 사본은 `snapshot_size_limit`로 기록한다. 비교 실행에는 `--java-home`으로 같은 JDK를 지정하고 결과의 `jdk_type_input.sha256`을 대조한다.

경쟁 도구 비교의 기본 출력에는 공통 사례에서 사용한 분석 시간 합계와 준비 시간 합계가 표시된다. CodeQL의 데이터베이스 생성 시간과 Semgrep의 규칙팩 준비 시간은 준비 시간에 들어간다.

`--case-timeout`은 수정 전후 검사 전체에 적용한다. 한쪽 검사가 끝나면 판정과 지적 위치를 저장한다. 제한 시간이 지나면 미완료 쪽만 `case_timeout`으로 기록한다. 완료된 한쪽은 개별 통계에 포함하며, 짝 판정과 지적 줄의 변경 여부는 양쪽 비교가 끝난 경우에만 기록한다. `scan_error`에는 검사 상태, 오류 진단 건수, 오류별 종류·파일·메시지를 최대 10개까지 남긴다.

실제 팀 평가에는 `pilot assign --project`로 프로젝트를 구분하고, `review-bundle --pilot-pr`로 발행과 재실행을 각각 기록한다. `product_evidence.status`는 검토한 팀·프로젝트·PR 수와 해당 PR·커밋의 묶음 재실행 결과가 모두 기록돼야 제품 목표를 판정한다. [시범 운영 기록](PATCH_VERIFICATION.md#시범-운영-기록-pilot)

### Spring·MyBatis 변경 전후 예제

저장소 루트에서 인증 흐름 예제를 복사하고, 조회 기준을 요청 값에서 인증 세션의 소속 값으로 바꾼 후보를 만들 수 있다. 예제는 소스 분석으로 판정하므로 웹 서버나 데이터베이스 실행이 필요 없다.

```bash
sample_dir=$(mktemp -d)
cp -R tests/fixtures/auth_flow "$sample_dir/before"
cat > "$sample_dir/before/.iron-laws.yml" <<'YAML'
tenancy:
  keys: [mid]
  principal: ['getLoginUser().getMid()']
  tables: [payout]
YAML
cp -R "$sample_dir/before" "$sample_dir/after"
python3 - "$sample_dir/after/src/main/java/demo/LegacyController.java" <<'PY'
from pathlib import Path
from sys import argv

controller = Path(argv[1])
source = controller.read_text()
before = "return payoutMapper.selectPayoutList(mid, size);"
after = "return payoutMapper.selectPayoutList(getLoginUser().getMid(), size);"
if source.count(before) != 1:
    raise ValueError("교체할 조회 호출을 하나만 찾을 수 있어야 합니다")
controller.write_text(source.replace(before, after))
PY
uv run iron-laws review-bundle "$sample_dir/before" --format json > "$sample_dir/before.json" || test "$?" -eq 1
uv run iron-laws review-bundle "$sample_dir/after" --format json > "$sample_dir/after.json" || test "$?" -eq 1
```

두 JSON의 `access_trace.routes`에서 `/payout/list`와 `PayoutMapper.xml`의 `selectPayoutList`를 찾는다. `linked_source`는 `request`에서 `principal`로, 소속 판정은 `violation`에서 `ok`로 바뀐다.

## 위험과 판단 기준

- **캐시나 영향 범위의 누락.** 동적 연결, 공통 매퍼, 정책 파일 변경, 모호한 심벌과 스키마 불일치는 전체 검사 사유로 남긴다. 전체 결과와 일치율을 기록하고 문제가 발견되면 CI가 기존 전체 검사 경로를 사용하도록 전환한다.
- **정확도에 대한 과도한 해석.** 공개 비교는 도구가 실제로 실행된 표본과 에디션을 적는다. 미확정 항목의 빈도, 정답 위치의 일치 여부, 정상 코드 오탐을 함께 발표한다. 제품 설명에는 실제 시범팀에서 측정한 범위를 명시한다.
- **정책과 모델의 유지 비용.** 최초 배포는 Spring·MyBatis 지원 버전을 좁게 고정한다. 버전별 양성·음성 사례와 명세 유지 담당자가 있는 모델부터 추가한다. 새 언어는 시범 수요와 독립 평가 자료가 확보될 때 투자한다.
- **검토 기록의 신뢰 경계.** 신뢰된 기준 설정과 보고서 서명을 사용한다. 분석 대상 코드·구성·모델 응답은 입력 자료로 취급하고, 테스트 실행은 기존 신뢰된 실행 정책을 사용한다. 검토 묶음에 원본 코드가 포함되는 범위와 보존 기간을 배포 전에 정한다. [근거 검증](EVIDENCE_VERIFICATION.md) · [패치 검증과 격리](PATCH_VERIFICATION.md#4-격리-실행)
