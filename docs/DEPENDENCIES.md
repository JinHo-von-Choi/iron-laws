# 의존성 점검

잠금 파일과 매니페스트를 읽어 네 가지를 합니다.

- 취약한 의존성 찾기(`deps`)
- SBOM 만들기(`sbom`)
- 존재하지 않는 패키지 이름 찾기(`--package-index`)
- 지원이 끝난 런타임·OS 이미지·라이브러리 찾기(`policies.eol_db`, AI-121)

## 취약한 의존성: `iron-laws deps`

`uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, `requirements.txt`(`==`로 고정한 것)와 Maven·Gradle 매니페스트(`pom.xml`, `build.gradle`, `build.gradle.kts`, `gradle/libs.versions.toml`)에 적힌 버전이 공개 취약점 데이터베이스(OSV)의 권고에 걸리는지 봅니다. 걸리면 몇 버전 이상으로 올려야 권고가 사라지는지도 알려 줍니다. Python·Node.js 프로젝트는 잠금 파일이 없으면 설치될 버전을 알 수 없어 점검하지 않습니다.

```bash
# 권고 목록을 한 번 받아 둡니다(에코시스템별 all.zip)
mkdir -p osv/PyPI osv/npm osv/Maven
curl -o osv/PyPI/all.zip  https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
curl -o osv/npm/all.zip   https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
curl -o osv/Maven/all.zip https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip

iron-laws deps . --advisory-db osv                 # 마크다운 보고서
iron-laws deps . --advisory-db osv --format prompt # 코딩 AI에 붙여 넣을 업그레이드 지시문
iron-laws deps . --advisory-db osv --fail-on high  # HIGH 이상 권고가 있으면 종료코드 1
```

- 점검 중에는 네트워크를 쓰지 않고, 코드나 의존성 목록을 어디로도 보내지 않습니다. 권고 목록은 직접 받아 둔 파일을 씁니다.
- 안내하는 버전은 권고가 "이 버전에서 고쳤다"고 적은 버전입니다. 앱과 호환된다는 보증은 아니니 올린 뒤 테스트를 돌리십시오. 직접 의존인지, 간접 의존이면 어느 패키지가 끌어오는지도 보여 줍니다.
- Maven·Gradle은 잠금 파일이 없어 직접 의존성만 봅니다. 전이 의존성까지 보려면 아래처럼 SBOM을 함께 주십시오. SBOM이 없으면 전이 의존성은 확인하지 않았다고 보고서에 적고, BOM·플러그인이 버전을 관리해 버전을 정하지 못한 의존성은 건너뛴 수를 적습니다.
- `--reachability`를 붙이면, 권고가 영향받는 함수를 알려 줄 때 코드가 그 함수를 부르는지 봅니다.

  | 결과 | 뜻 |
  |---|---|
  | `reachable` | 부르는 곳을 찾았습니다 |
  | `no_evidence` | 부르는 곳을 못 찾았습니다. 영향이 없다는 뜻은 아닙니다 |
  | `undetermined` | 권고에 지원하는 영향 함수 정보가 없어 호출을 판단할 수 없습니다 |

- `--format openvex`는 OpenVEX 0.2.0 문서를 씁니다. 자동으로는 `affected`(영향 함수 호출 확인)와 `under_investigation`만 쓰고, `not_affected`는 `--vex-decisions`로 준 사람의 판정 기록에 근거(justification)가 있을 때만 씁니다.
- 권고가 Git 커밋 범위만 주거나 해석할 수 없으면 "영향 여부 판정 불가"로 따로 표시합니다. 영향이 없다는 뜻은 아닙니다.

### Maven 전이 의존성까지 보기 (`--maven-sbom`)

빌드에서 만든 CycloneDX JSON 파일을 `--maven-sbom`으로 주면, 매니페스트에 적힌 의존성과 함께 SBOM에 적힌 버전과 의존 관계도 점검합니다. SBOM은 믿을 수 있는 빌드에서 만든 것을 쓰십시오.

```bash
iron-laws deps . --advisory-db ./osv --maven-sbom ./build/bom.json --reachability --format json
```

- 결과는 매니페스트와 SBOM으로 나눠 표시합니다. 일부 모듈의 SBOM만 주어도 나머지 모듈은 매니페스트로 점검합니다.
- 프로젝트와 어떻게 이어지는지 알 수 없는 구성요소는 직접·전이 구분을 `불명`으로 표시합니다.
- `--reachability`를 함께 주면, 권고에 클래스와 메서드의 전체 이름이 있을 때 Java 코드가 그 메서드를 직접 부르는지 찾습니다. 전체 이름으로 부르거나, 클래스나 static 메서드를 이름으로 import해서 부르는 호출이 대상입니다.
- SBOM의 프로젝트와 그룹·아티팩트·버전이 같은 Maven 모듈을 하나로 정할 수 없거나 호출 대상이 모호하면 `undetermined`로 표시합니다.
- 매개변수가 다른 같은 이름의 메서드(오버로드)는 구분하지 않습니다. 다른 메서드를 거친 호출과 동적 로딩은 찾지 못하므로 따로 확인하십시오.

## SBOM: `iron-laws sbom`

잠금 파일로 CycloneDX 1.6 또는 SPDX 2.3 JSON 형식의 SBOM(소프트웨어 구성 목록)을 만듭니다. 구성요소는 package URL로 적고, 의존 관계는 잠금 파일에 적힌 버전 단위 관계만 씁니다. npm은 실제 설치 위치를 따르고 pnpm은 버전별로 적습니다. `requirements.txt`처럼 관계 정보가 없는 입력은 관계를 추정하지 않고 비워 둡니다.

```bash
iron-laws sbom . --format cyclonedx -o sbom.cdx.json
iron-laws sbom . --format spdx -o sbom.spdx.json --timestamp 2026-10-12T00:00:00Z
```

## 존재하지 않는 패키지 이름: `--package-index`

AI가 지어낸 패키지 이름은, 나중에 누군가 같은 이름으로 악성 패키지를 올리면 그대로 설치됩니다. 레지스트리의 전체 이름 목록으로 오프라인 색인을 만들어 두면, `check`와 `audit`가 `package.json`, `requirements*.txt`, `pyproject.toml`, 잠금 파일(직접·간접 의존 모두)의 이름을 색인과 맞춥니다.

### 색인 만들기

```bash
# 레지스트리의 전체 이름 목록을 받아 색인으로 만듭니다(네트워크를 쓰는 명령은 이것뿐)
iron-laws index fetch --ecosystem pypi --out pkg-index     # 이름 약 90만 개, 수십 MB
iron-laws index fetch --ecosystem npm  --out pkg-index     # 이름 수백만 개, 수백 MB

# 직접 받아 둔 목록(JSON 배열, PEP 691 JSON, 줄마다 이름)으로 만들 수도 있습니다
curl -H "Accept: application/vnd.pypi.simple.v1+json" -o pypi.json https://pypi.org/simple/
iron-laws index build --ecosystem pypi --source pypi.json --out pkg-index \
  --source-name "pypi.org/simple" --collected-at 2026-10-01T00:00:00Z --complete

iron-laws audit . --package-index pkg-index
```

- `index fetch`는 목록이 끝까지 오지 않았으면(응답 형식 오류, npm의 `total_rows`에 못 미치는 행 수) 색인을 만들지 않습니다.
- npm 목록은 `replicate.npmjs.com`의 `_all_docs` 응답이며, 최초 게시일은 들어 있지 않습니다.
- 색인의 수집 시각이 `policies.package_index_max_age_days`(기본 30일)보다 오래되면 `check`와 `audit`가 표준 오류로 갱신을 권합니다. 보고서의 판정에는 영향이 없고, `0`이면 알리지 않습니다.

### 판정 방식

- 색인에 없는 이름은 `확인 필요`(MEDIUM)로, 인기 패키지와 한 글자 다른 이름은 `확인 필요`(HIGH)로 알립니다. 둘 다 해당하면 한 지적으로 합칩니다.
- 목록에 최초 게시일이 있으면, 색인 수집 시각 기준 90일 안에 처음 올라온 패키지도 알립니다. 실행 날짜가 아니라 색인 시각이 기준이라서 같은 색인이면 결과가 같습니다.
- `--complete`를 붙이지 않은 색인(일부 목록)이거나 프로젝트가 쓰는 에코시스템의 색인이 없으면, "없는 이름"은 판정하지 않고 진단으로 알립니다.
- 색인 파일이 manifest.json의 sha256과 다르면 쓰지 않습니다.
- `workspace:`·`file:`·Git·URL 의존, 그리고 `policies.private_packages`(예: `['@acme/*']`)에 맞는 사내 패키지는 공개 색인과 맞추지 않습니다.
- 코드의 import 이름도 맞춥니다. JavaScript·TypeScript는 npm 색인으로 맞춥니다. Python은 모듈 이름→배포 이름 색인(`--ecosystem pypi-modules`, 한 줄에 `모듈 배포이름`)이 있을 때만 판정합니다. 표준 라이브러리, Node 내장 모듈, 프로젝트 안의 모듈은 제외합니다.
- 색인을 주지 않으면 인기 패키지와 철자가 비슷한 이름만 지적합니다.

## 지원 종료 제품: `policies.eol_db`

지원이 끝난 OS 이미지(`FROM centos:7` 등), DB 이미지, Spring Boot·Spring Framework·log4j·Tomcat 같은 Java 직접 의존성, Python·Node.js 런타임 표기를 찾습니다. 판정에는 endoflife.date의 제품별 지원 주기 자료를 내려받아 둔 폴더를 씁니다.

```bash
iron-laws index fetch --eol --out ./eol   # 지원 종료 자료를 받습니다(네트워크를 쓰는 명령은 index fetch뿐)
```

```yaml
policies:
  eol_db: ./eol
```

- 판정 기준일은 자료 수집일입니다. 같은 코드·같은 자료면 언제 돌려도 결과가 같고, 보고서의 `execution.reference_data`에 수집일과 내용 지문이 남습니다.
- 마크다운 보고서(`--standard fin-selfcheck-2026`)와 JSON 보고서의 `metadata.eol`에 제품, 쓰는 버전, 지원 종료일, 위치, 근거 주소를 표로 냅니다.
- 자료를 지정했는데 읽을 수 없거나 내용이 `manifest.json`의 지문과 다르면, 내장 목록으로 대체하지 않고 오류 진단을 내며 점검은 `incomplete`가 됩니다.
- 자료를 지정하지 않으면 내장 목록만 봅니다. 내장 목록은 21보다 낮은 Node.js, 3.10보다 낮은 Python, 주 버전 2 이하의 Spring Boot입니다.

