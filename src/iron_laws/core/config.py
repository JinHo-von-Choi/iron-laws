"""
오철칙 Configuration Module
작성자: 최진호
작성일: 2026-10-04
"""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from iron_laws.core.models import Severity
from iron_laws.core.safe_files import read_limited
from iron_laws.engine.languages import EXTENSION_TO_LANG

DEFAULT_EXCLUDES = [
    ".git",
    ".svn",
    ".hg",
    # 분석 도구가 저장한 코드 사본. 원본 코드의 복제본이라 점검하면 같은 findings가 여러 번 나온다
    ".serena",
    ".samcheonpo",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    "bin",
    "obj",
    ".next*",
    ".nuxt*",
    ".svelte-kit*",
    ".vercel",
    ".output",
    ".expo",
    ".dart_tool",
    ".angular",
    ".turbo",
    ".cache",
    ".parcel-cache",
    ".gradle",
    ".idea",
    ".vscode",
    "out",
    "coverage",
    "vendor",
    "third_party",
    "storybook-static",
    "generated",
    "__generated__",
    "generated-assets",
    "*-build",
    "*-dist",
    "*.min.js",
    "*.min.css",
    "*.bundle.js",
    "*.map",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "*.lock",
]

CONFIG_AND_TEMPLATE_EXTENSIONS = [
    ".sql",
    ".sh",
    ".xml",
    ".yml",
    ".yaml",
    ".json",
    ".properties",
    ".ini",
    ".cfg",
    ".toml",
    ".rules",
    ".html",
    ".htm",
    ".jinja",
    ".j2",
    ".cshtml",
    ".gradle",
    ".md",
    ".mdc",
]
# 언어 정의에 있는 확장자는 모두 기본 점검 대상이다. 두 목록이 어긋나 파일이 조용히 빠지는 일을 막는다.
DEFAULT_EXTENSIONS = [*EXTENSION_TO_LANG, *CONFIG_AND_TEMPLATE_EXTENSIONS]

SPECIAL_FILE_PATTERNS = [
    "Dockerfile",
    "Dockerfile.*",
    "*.dockerfile",
    ".env",
    ".env.*",
    "*.env",
    "requirements*.txt",
    ".nvmrc",
    ".node-version",
    ".python-version",
    ".java-version",
    ".tool-versions",
    ".cursorrules",
    ".windsurfrules",
]


class Limits(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_function_lines: int = Field(default=80, gt=0)
    max_file_lines: int = Field(default=600, gt=0)
    max_parameters: int = Field(default=7, gt=0)
    max_nesting: int = Field(default=5, gt=0)
    duplicate_min_nodes: int = Field(default=40, gt=0)
    duplicate_similarity: float = Field(default=0.9, gt=0, le=1)
    max_file_bytes: int = Field(default=1_000_000, gt=0)
    max_cross_file_lookups: int = Field(default=20000, ge=0)
    max_workers: int | None = Field(
        default=None,
        ge=1,
        description="파일별 규칙을 나눠 처리하는 작업 프로세스 수. 비우면 CPU 수를 넘지 않는 기본값을 쓴다",
    )
    parallel_min_files: int | None = Field(
        default=None,
        ge=1,
        description="이 파일 수 이상이면 작업 프로세스로 나눠 처리한다. 비우면 기본값을 쓴다",
    )
    max_wall_seconds: float | None = Field(
        default=None,
        gt=0,
        description="점검 시간 상한(초). 넘으면 점검이 끝까지 되지 않은 것으로 보고 통과로 보지 않는다",
    )


class Policies(BaseModel):
    """발주사·기관이 정한 최소 버전 등 프로젝트별 정책"""

    model_config = ConfigDict(extra="forbid")

    min_versions: dict[str, str] = Field(
        default_factory=dict,
        description="이름별 최소 버전. 예: {spring-boot: '4.0.8', java: '21', node: '22'}",
    )
    package_index: str | None = Field(
        default=None,
        description="오프라인 패키지 색인 폴더(iron-laws index build로 만든 것). 있으면 레지스트리에 없는 이름·최근 게시 패키지를 점검한다",
    )
    package_index_max_age_days: int = Field(
        default=30,
        ge=0,
        description="패키지 색인의 수집 시각이 이 일수보다 오래되면 명령 실행 때 경고한다(0이면 경고하지 않는다). 보고서의 판정에는 영향이 없다",
    )
    custom_spec: str | None = Field(
        default=None,
        description="사용자 명세 파일(소스·싱크·정제 함수). 모든 항목의 양성·음성 예제가 기대대로 판정될 때만 불러온다",
    )
    entry_points: Literal["web", "public_api"] = Field(
        default="web",
        description="외부 입력으로 볼 진입점. public_api면 시험이 아닌 코드의 공개 함수 매개변수(문자열·바이트·스트림·경로·URL)도 "
        "입력으로 보고, 그 입력만 닿는 경로·명령·코드·XPath·XXE·XSS 지적은 확인 필요로 낸다",
    )
    ledger_include_spec_points: bool = Field(
        default=False,
        description="사용자 명세의 싱크를 검사 공백 장부에도 반영합니다. 켜면 명세가 더한 싱크가 장부 지점으로 나타나고 장부 상태가 바뀔 수 있습니다",
    )
    private_packages: list[str] = Field(
        default_factory=list,
        description="사설 레지스트리 패키지 이름 패턴(glob). 예: ['@acme/*', 'acme-*']. 공개 색인 점검에서 뺀다",
    )
    protected_paths: list[str] = Field(
        default_factory=list,
        description="에이전트 훅이 편집을 알릴 보호 경로 패턴(glob)을 기본 목록에 더한다. 예: ['deploy/*.yml']",
    )
    protected_paths_exclude: list[str] = Field(
        default_factory=list,
        description="기본 보호 경로에서 뺄 패턴. 설정 파일과 승인·기준선 기록은 뺄 수 없다",
    )
    session_timeout_max: str | None = Field(
        default=None,
        description="세션 제한시간 상한. 예: '10m', '600s', 'PT10M'. 있으면 세션 설정값이 이보다 길 때 알린다",
    )
    eol_db: str | None = Field(
        default=None,
        description="지원 종료 자료 폴더(iron-laws index fetch --eol로 만든 것). 지정했는데 읽을 수 없으면 판정을 대체하지 않고 오류 진단을 낸다",
    )


class AuthSettings(BaseModel):
    """로그인 검사 구조. 코드에서 읽은 근거(보안 애너테이션, permitAll, anyRequest)가 이 설정보다 우선한다."""

    model_config = ConfigDict(extra="forbid")

    interceptor_protects: bool = Field(
        default=False,
        description="true면 인터셉터·필터가 로그인을 요구한다고 본다. 인터셉터의 addPathPatterns를 읽으면 그 범위만 보호로 본다",
    )
    exempt_markers: list[str] = Field(
        default_factory=list, description="로그인 검사 예외 표지(애너테이션, 데코레이터, 미들웨어 이름). 예: ['@SessionExclude']"
    )
    exempt_paths: list[str] = Field(default_factory=list, description="코드에서 읽지 못한 로그인 검사 예외 경로(ant 패턴). 예: ['/login/**']")
    fail_columns: list[str] = Field(default_factory=list, description="로그인 실패 횟수·잠금 상태를 담는 열·필드 이름을 기본 목록에 더한다")


class TenancySettings(BaseModel):
    """소속(테넌트) 경계. keys와 principal을 모두 적어야 소속 격리 판정(AI-129)을 한다."""

    model_config = ConfigDict(extra="forbid")

    keys: list[str] = Field(default_factory=list, description="소속을 나타내는 열·파라미터 이름. 예: ['merchant_id', 'mid']")
    principal: list[str] = Field(default_factory=list, description="로그인 사용자의 소속을 읽는 표현식. 예: ['getLoginUser().getMid()']")
    tables: list[str] = Field(default_factory=list, description="소속 격리 대상 테이블. 비우면 매퍼 SQL과 DDL에서 keys 열이 있는 테이블")

    @property
    def active(self) -> bool:
        return bool(self.keys and self.principal)


class AuditSettings(BaseModel):
    """보안 이벤트 기록(AI-128)의 대상과 근거"""

    model_config = ConfigDict(extra="forbid")

    critical_routes: list[str] = Field(default_factory=list, description="감사 기록이 있어야 할 라우트의 경로·핸들러 이름 정규식을 기본 목록에 더한다")
    markers: list[str] = Field(default_factory=list, description="감사 기록 호출 이름을 기본 목록(audit, securityEvent, security 로거)에 더한다")
    event_types: list[str] = Field(default_factory=list, description="감사 근거로 인정할 보안 이벤트 타입 이름. 이 타입을 publishEvent로 발행해야 인정한다")


class BaselineSettings(BaseModel):
    """기준선 비교 옵션"""

    model_config = ConfigDict(extra="forbid")

    route_name_patterns: list[str] = Field(
        default_factory=list, description="기준선에 없던 라우트 가운데 경로가 이 정규식과 맞으면 알린다. 예: ['(?i)/(legacy|old|bak)/', '/v1/']"
    )


class LayerContract(BaseModel):
    """계층 하나: 이름과 그 계층에 속한 파일 패턴(glob, 프로젝트 루트 기준)"""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    paths: list[str] = Field(..., min_length=1, description="이 계층에 속한 파일 패턴. `**`는 하위 폴더 전체")
    kind: Literal["presentation", "service", "data"] | None = Field(
        default=None, description="DB 라이브러리·웹 프레임워크 import 점검에서 이 계층을 어느 역할로 볼지. 생략하면 그 점검을 하지 않는다"
    )


class ForbiddenImport(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    source: str = Field(..., alias="from", description="import하는 쪽 파일 패턴")
    target: str = Field(..., alias="to", description="import당하는 쪽 파일 패턴")
    reason: str = ""


class ArchitectureContract(BaseModel):
    """구조 계약. 있으면 폴더 이름으로 계층을 추정하는 대신 이 계약으로 의존 방향을 판정한다."""

    model_config = ConfigDict(extra="forbid")

    layers: list[LayerContract] = Field(default_factory=list, description="위에서 아래 순서. 위 계층은 아래 계층을 import할 수 있고 반대는 안 된다")
    forbidden: list[ForbiddenImport] = Field(default_factory=list, description="금지할 import(출발 → 도착)")
    independent: list[list[str]] = Field(default_factory=list, description="서로 import하면 안 되는 파일 패턴 묶음. 한 묶음 안의 서로 다른 패턴끼리 금지")
    strict: bool = Field(default=False, description="true면 계층에 속한 파일이 계층에 속하지 않은 프로젝트 파일을 import하는 것도 지적")

    @property
    def active(self) -> bool:
        return bool(self.layers or self.forbidden or self.independent)


class ConfigError(Exception):
    """설정 파일을 읽거나 검증할 수 없을 때 발생"""


class InputPathError(ConfigError):
    """점검 대상 경로가 없을 때 발생"""


class IronLawsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fail_on: Severity = Field(
        default=Severity.HIGH, description="CI 실패 기준 심각도 (CRITICAL, HIGH, MEDIUM, LOW)"
    )
    excludes: list[str] = Field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    include_extensions: list[str] = Field(default_factory=lambda: list(DEFAULT_EXTENSIONS))
    limits: Limits = Field(default_factory=Limits)
    policies: Policies = Field(default_factory=Policies)
    architecture: ArchitectureContract = Field(default_factory=ArchitectureContract)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    tenancy: TenancySettings = Field(default_factory=TenancySettings)
    audit: AuditSettings = Field(default_factory=AuditSettings)
    baseline: BaselineSettings = Field(default_factory=BaselineSettings)
    respect_gitignore: bool = Field(
        default=False,
        description="true면 .gitignore에 걸리는 파일과 폴더를 점검하지 않는다 (기본은 점검)",
    )
    enabled_rules: list[str] | None = None
    disabled_rules: list[str] = Field(default_factory=list)
    stage: Literal["prototype", "launch", "production"] | None = Field(
        default=None,
        description="프로젝트 단계. 단계에 따라 통과를 막는 지적의 범주가 정해진다(core/gating.py). 비우면 fail_on 이상의 확정 지적이 막는다",
    )
    block_review: bool = Field(
        default=False,
        description="true면 fail_on 이상의 '확인 필요' 지적도 통과를 막는다 (기본은 확정 지적만)",
    )

    def _unset_optional(self) -> dict:
        """나중에 더한 선택 항목 가운데 기본값인 것. 지문과 보고서에서 빼서, 그 항목을 쓰지 않는 프로젝트의 결과가 바뀌지 않게 한다"""
        exclude: dict = {}
        if self.policies.entry_points == "web":
            exclude["policies"] = {"entry_points"}
        if self.stage is None:
            exclude["stage"] = True
        if not self.block_review:
            exclude["block_review"] = True
        return exclude

    def hash_json(self) -> str:
        """설정 지문용 직렬화"""
        exclude = self._unset_optional()
        return self.model_dump_json(exclude=exclude) if exclude else self.model_dump_json()

    def report_dump(self) -> dict:
        """보고서 metadata.config에 적는 설정. 기본값인 선택 항목은 뺀다"""
        unset = self._unset_optional()
        return self.model_dump(mode="json", exclude={name for name in ("stage", "block_review") if name in unset})


CONFIG_NAMES = (".iron-laws.yml", ".iron-laws.yaml")
MAX_CONFIG_BYTES = 1_000_000


def find_config_file(root_path: Path, explicit: Path | None = None, search_parents: bool = False) -> Path | None:
    """설정 파일 위치를 정한다. 우선순위: --config > 점검 폴더 > (선택) 상위 폴더 탐색"""
    if explicit is not None:
        if not explicit.is_file():
            raise ConfigError(f"설정 파일이 없습니다: {explicit}")
        return explicit
    base = (root_path if root_path.is_dir() else root_path.parent).resolve()
    folders = [base, *base.parents] if search_parents else [base]
    for folder in folders:
        for name in CONFIG_NAMES:
            candidate = folder / name
            if candidate.exists():
                return candidate
    return None


def load_config(
    root_path: Path, config_path: Path | None = None, search_parents: bool = False
) -> tuple[IronLawsConfig, str]:
    """(설정, 출처)를 돌려준다. 출처는 '기본값' 또는 사용한 설정 파일 경로"""
    config_file = find_config_file(root_path, config_path, search_parents)
    if config_file is None:
        return IronLawsConfig(), "기본값"

    try:
        raw = read_limited(config_file, MAX_CONFIG_BYTES)
        if raw is None:
            raise ConfigError(f"설정 파일이 너무 큽니다({MAX_CONFIG_BYTES:,}바이트 초과): {config_file}")
        data = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"설정 파일을 읽을 수 없습니다: {config_file} ({e})") from e

    if data is None:
        data = {}  # 비어 있는 파일은 기본 설정이다. false, 0, 빈 배열 같은 값은 아래에서 오류가 된다
    if not isinstance(data, dict):
        raise ConfigError(f"설정 파일의 최상위 구조는 매핑이어야 합니다: {config_file}")

    try:
        return IronLawsConfig(**data), str(config_file)
    except ValidationError as e:
        raise ConfigError(f"설정 파일 검증 실패: {config_file}\n{e}") from e
