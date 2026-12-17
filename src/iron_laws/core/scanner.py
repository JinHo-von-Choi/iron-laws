"""
오철칙 Scanner & Audit Engine
작성자: 최진호
작성일: 2026-10-04
"""

import hashlib
import multiprocessing
import os
import re
import sys
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path, PurePosixPath

try:  # Windows에는 resource가 없다
    import resource
except ImportError:  # pragma: no cover - Windows 경로
    resource = None  # type: ignore[assignment]  # iron-laws: ignore[TYP-302] Windows에는 resource 모듈이 없어 None으로 두고 사용 전에 확인한다

from iron_laws.core.approvals import ApprovalStatusRow, ApprovalStore
from iron_laws.core.baseline import Baseline
from iron_laws.core.config import InputPathError, IronLawsConfig, load_config
from iron_laws.core.contract import Contract, default_contract
from iron_laws.core.impact import ImpactInput, impact_scope
from iron_laws.core.ledger import build_ledger as build_ledger
from iron_laws.core.masking import mask_secrets
from iron_laws.core.models import (
    AuditReport,
    Diagnostic,
    ScanCost,
    Violation,
)
from iron_laws.core.policy_diff import directive_key
from iron_laws.core.project_reports import collect_project_reports
from iron_laws.core.redaction import (
    MAX_MESSAGE_LENGTH,
    MAX_SNIPPET_LENGTH,
    REASON_SCAN_CHARS,
    REDACT_WINDOW,
    collect_named_secrets,
    collect_secret_values,
    limit,
    redact_text,
)
from iron_laws.core.rule_cache import RULES as CACHEABLE_FILE_RULES
from iron_laws.core.rule_cache import CacheConfig, RuleCache
from iron_laws.core.scan_constants import SEVERITY_ORDER as SEVERITY_ORDER
from iron_laws.core.scan_constants import tool_version as tool_version
from iron_laws.core.scan_evidence import ScanEvidenceBuilder
from iron_laws.core.scan_evidence import self_shape as self_shape
from iron_laws.core.scan_files import ScanFileReader
from iron_laws.core.scan_options import ScanOptions
from iron_laws.core.scan_result import ScanResultBuilder, ScanResultInputs
from iron_laws.core.suppress import Directive, FileSuppressions, parse_suppressions
from iron_laws.core.trusted_ref import TrustedRef
from iron_laws.engine import xfile
from iron_laws.engine.project import ProjectContext
from iron_laws.engine.source import SourceFile
from iron_laws.rules.base import BaseRule
from iron_laws.rules.catalog import all_rule_classes, get_active_rules

PARALLEL_MIN_FILES = 50
MAX_WORKERS = 32
SUPPRESS_MARKER = "iron-laws:"




def _safe_error_text(error: Exception) -> str:
    """예외 메시지에는 소스 줄이 섞일 수 있어 비밀 후보(따옴표 값·대입 값·긴 토큰)를 가리고 길이를 제한한다."""
    return limit(mask_secrets(redact_text(f"{type(error).__name__}: {error}")), 200)


def _check_file(src: SourceFile, rules: list[BaseRule], cache: RuleCache | None = None) -> tuple[list[Violation], list[Diagnostic]]:
    """한 파일에 파일 단위 규칙을 적용한다. 규칙 하나가 실패해도 나머지는 계속하고, 실패는 진단으로 남긴다."""
    violations: list[Violation] = []
    diagnostics: list[Diagnostic] = []
    path = src.path.as_posix()
    for rule in rules:
        if not rule.checks_file(src):
            continue
        try:
            violations.extend(cache.check(src, rule) if cache is not None else rule.check(src))
        except Exception as e:  # 규칙 오류가 점검 전체를 막지 않게 하되, 점검이 불완전했음을 보고서에 남긴다
            diagnostics.append(
                Diagnostic(
                    kind="rule_error",
                    severity="error",
                    file_path=path,
                    message=f"{rule.rule_id} 규칙 실행 중 오류로 이 파일의 해당 점검이 이루어지지 않았습니다: {_safe_error_text(e)}",
                )
            )
    try:
        has_error = src.root is not None and src.root.has_error
    except Exception as e:  # 파서 오류도 점검 불완전으로 기록한다
        has_error = False
        diagnostics.append(Diagnostic(kind="parse", severity="error", file_path=path, message=f"구문 분석 실패: {_safe_error_text(e)}"))
    if has_error:
        diagnostics.append(
            Diagnostic(kind="parse", severity="warning", file_path=path, message="구문 오류가 있어 이 파일의 분석이 부정확할 수 있습니다")
        )
    return violations, diagnostics



def _check_project_rule(rule: BaseRule, project: ProjectContext) -> tuple[list[Violation], list[Diagnostic]]:
    violations: list[Violation] = []
    diagnostics: list[Diagnostic] = []
    try:
        violations.extend(rule.check_project(project))
    except Exception as error:
        diagnostics.append(Diagnostic(kind="rule_error", severity="error", message=f"{rule.rule_id} 프로젝트 단위 점검 중 오류: {_safe_error_text(error)}"))
    return violations, diagnostics


def _scan_chunk(config_data: dict, items: list[tuple[str, str, bool]], cache_config: CacheConfig | None = None) -> tuple[list[Violation], list[Diagnostic], int, set, set, set, tuple[int, int]]:
    """작업 프로세스에서 파일 단위 규칙을 실행한다. 파일 간 해석 통계(한도 도달 수, 해석한 호출)도 함께 돌려준다."""
    config = IronLawsConfig(**config_data)
    rules = get_active_rules(
        enabled=config.enabled_rules, disabled=config.disabled_rules, config=config, scan=scan_examples
    )
    violations: list[Violation] = []
    diagnostics: list[Diagnostic] = []
    index = xfile.get_index()
    cache = RuleCache(cache_config) if cache_config is not None else None
    before = index.limit_hits if index else 0
    for rel, content, in_test in items:
        src = SourceFile(Path(rel), content, is_test=in_test)
        found, diags = _check_file(src, rules, cache)
        violations.extend(found)
        diagnostics.extend(diags)
        src.release()
    stats = (cache.hits, cache.misses) if cache is not None else (0, 0)
    if cache is not None:
        cache.finish()
    if index is None:
        return violations, diagnostics, 0, set(), set(), set(), stats
    return violations, diagnostics, index.limit_hits - before, set(index.resolved_keys), set(index.limit_keys), set(index.gap_keys), stats


def _cross_file_by_language(index: xfile.ProjectIndex | None, sources: list[SourceFile]) -> dict[str, dict[str, int]]:
    """해석한 호출, 해석 공백(프로젝트 안의 대상으로 보이지만 정하지 못한 호출), 한도에 걸린 위치를 호출한 파일의 언어별로 센다.
    resolution_gap_rate = 공백 / (해석 + 공백)"""
    if index is None:
        return {}
    langs = {s.path.as_posix(): (s.lang.value if s.lang else s.kind) for s in sources}
    counts: dict[str, dict] = {}
    gaps = {key[:3] for key in index.gap_keys}
    for kind, keys in (("resolved_calls", index.resolved_keys), ("resolution_gaps", gaps), ("limit_hits", index.limit_keys)):
        for key in keys:
            lang = langs.get(key[0], "unknown")
            counts.setdefault(lang, {"resolved_calls": 0, "resolution_gaps": 0, "limit_hits": 0})[kind] += 1
    for row in counts.values():
        attempted = row["resolved_calls"] + row["resolution_gaps"]
        row["resolution_gap_rate"] = round(row["resolution_gaps"] / attempted, 4) if attempted else 0.0
    return dict(sorted(counts.items()))


class AuditScanner(ScanFileReader, ScanEvidenceBuilder, ScanResultBuilder):
    @property
    def _ledger_builder(self):
        # 기존 scanner.build_ledger 대체 지점은 독립 검증 실패 주입에도 사용된다.
        return build_ledger

    @classmethod
    def from_options(cls, options: ScanOptions) -> 'AuditScanner':
        return cls(**options.kwargs())

    def __init__(  # iron-laws: ignore[ARC-201] 공개 생성자라 기존 키워드 호출을 유지한다. 내부 호출은 ScanOptions로 묶어 from_options를 쓴다
        self,
        root_path: Path,
        config: IronLawsConfig | None = None,
        config_path: Path | None = None,
        search_parents: bool = False,
        baseline: Baseline | None = None,
        changed_files: set[str] | None = None,
        changed_since: str | None = None,
        renames: list[tuple[str, str]] | None = None,
        gates: dict[str, float] | None = None,
        respect_gitignore: bool | None = None,
        contract: Contract | None = None,
        contract_source: str = "기본값",
        contract_path: Path | None = None,
        directive_filter: Callable[[str, Directive, list[str]], bool] | None = None,
        approvals: ApprovalStore | None = None,
        collect_dependencies: bool = False,
        confine_root: Path | None = None,
        build_manifest: str | None = None,
        require_full_coverage: bool = False,
        trusted_ref: TrustedRef | None = None,
    ):
        if not root_path.exists():
            raise InputPathError(f"점검 대상 경로가 없습니다: {root_path}")
        self.root_path = root_path.resolve()
        self._root_is_file = self.root_path.is_file()
        self.confine_root = confine_root.resolve() if confine_root is not None else None  # 지정하면 이 폴더 밖을 가리키는 심볼릭 링크 파일은 읽지 않는다
        if config is not None:
            self.config, self.config_source = config, "코드에서 전달"
        else:
            self.config, self.config_source = load_config(self.root_path, config_path, search_parents)
        if respect_gitignore is not None:
            self.config.respect_gitignore = respect_gitignore
        self.fail_on_source = "설정 파일" if self.config_source not in ("기본값", "코드에서 전달") else "기본값"
        self.contract = contract or default_contract()
        self.contract_source = contract_source if contract is not None else "기본값"
        self.contract_path = contract_path
        self.trusted_ref = trusted_ref  # 지정하면 .gitignore·억제 주석을 기준 ref의 것으로 쓰고, 그 뒤 바뀐 원본 파일이 기본 제외에 걸리면 점검 공백으로 본다
        directive_filter = directive_filter or (trusted_ref.directive_filter if trusted_ref is not None else None)
        self.directive_filter = directive_filter  # 지정하면 이 함수가 True를 돌려준 억제 주석만 인정한다(패치 검증에서 후보가 새로 단 억제를 무시)
        self.approvals = approvals
        self.build_manifest = build_manifest  # 분석한 파일과 대조할 외부 파일 목록(auto·git·tsc·go·file:<목록>)
        self.require_full_coverage = require_full_coverage  # 사유 없이 빠진 파일이 있으면 점검을 끝내지 못한 것으로 본다
        self._file_coverage: dict | None = None
        self.collect_dependencies = collect_dependencies or approvals is not None
        self.approval_rows: list[ApprovalStatusRow] = []
        self.baseline = baseline
        self.changed_files = changed_files
        self.changed_since = changed_since
        self.renames = sorted(renames or [])
        self.gates = dict(gates) if gates else None
        self._trust_cells: dict[tuple[str, str], bool] | None = None
        self._skipped: list[dict[str, str]] = []
        self._diagnostics: list[Diagnostic] = []
        self.single_file_rel: Path | None = None  # 파일 하나를 점검할 때 프로젝트 루트 기준 상대 경로(에이전트 훅이 정한다)
        self._gitignore_patterns: list[str] = self._load_gitignore() if self.config.respect_gitignore else []
        self._all_paths: set[str] = set()
        self._excluded_files: Counter[str] = Counter()
        self._excluded_dirs: Counter[str] = Counter()
        self._unscanned_ext: Counter[str] = Counter()
        self._cross_file: dict = {"resolved_calls": 0, "limit_hits": 0, "by_language": {}}
        self._phases: dict[str, float] = {}
        self._cost: ScanCost | None = None
        self._routes: list[dict] = []
        self._counters: dict[str, int] = {}
        self._eol = None
        self._tenancy: list[dict] | None = None
        self._access_trace: dict | None = None
        self.file_cache: CacheConfig | None = None
        self._file_cache_stats = (0, 0)
        self.impact_input: ImpactInput | None = None
        self._impact: dict | None = None
        self._suppression_rows: list[dict] = []
        self._secrets: set[str] = set()
        self._suppressed_lines: set[tuple[str, int, str]] = set()
        self.directives_seen: set[tuple] = set()  # 이번 점검에서 본 억제 주석 식별자(policy_diff.directive_key)
        if trusted_ref is not None:
            trusted_ref.policy_paths(self.config.policies, self.root_path)  # 사용자 명세·패키지 색인·지원 종료 자료도 기준 ref의 것으로 읽는다
        self.rules = get_active_rules(
            enabled=self.config.enabled_rules,
            disabled=self.config.disabled_rules,
            config=self.config,
            scan=scan_examples,
        )

    @staticmethod
    def _dedupe(violations: list[Violation]) -> list[Violation]:
        """같은 규칙이 같은 줄에서 여러 번 보고된 경우 하나만 남긴다."""
        seen: set[tuple[str, str, int]] = set()
        unique = []
        for v in violations:
            key = (v.rule_id, v.file_path.as_posix(), v.line_number)
            if key not in seen:
                seen.add(key)
                unique.append(v)
        return unique

    def _apply_suppressions(
        self, violations: list[Violation], sources: list[SourceFile]
    ) -> tuple[list[Violation], int]:
        known = set()
        table: dict[str, FileSuppressions] = {}
        for src in sources:
            path = src.path.as_posix()
            if SUPPRESS_MARKER not in src.text:
                continue  # 억제 주석이 있을 수 없는 파일은 구문 분석을 다시 하지 않는다
            if not known:
                known = {rule_cls.rule_id for rule_cls in all_rule_classes()}
            sup = parse_suppressions(src)
            for d in sup.directives:
                self.directives_seen.add(directive_key(path, d, src.lines))
            if self.directive_filter is not None:
                trusted = []
                for d in sup.directives:
                    if self.directive_filter(path, d, src.lines):
                        trusted.append(d)
                    else:
                        self._diagnostics.append(
                            Diagnostic(kind="suppression", severity="warning", file_path=path, line=d.line, message="신뢰된 정책에 없던 억제 주석이라 적용하지 않았습니다.")
                        )
                sup.directives = trusted
            table[path] = sup
            for line, problem in sup.problems:
                self._diagnostics.append(Diagnostic(kind="suppression", severity="warning", file_path=path, line=line, message=problem))
            for d in sup.directives:
                for unknown in sorted(d.ids - known):
                    self._diagnostics.append(
                        Diagnostic(kind="suppression", severity="warning", file_path=path, line=d.line, message=f"억제 주석의 규칙 ID가 등록되어 있지 않습니다: {unknown}")
                    )
                if d.expired:
                    self._diagnostics.append(
                        Diagnostic(kind="suppression", severity="warning", file_path=path, line=d.line, message=f"억제가 만료되어 적용되지 않습니다 (until={d.expires}): {', '.join(sorted(d.ids))}")
                    )
            src.release()
        kept = []
        suppressed = 0
        self._suppressed_lines = set()
        self._suppression_rows = []
        for v in violations:
            rules = table.get(v.file_path.as_posix())
            directive = rules.covering(v) if rules is not None else None
            if directive is not None:
                suppressed += 1
                self._suppressed_lines.add((v.file_path.as_posix(), v.line_number, v.rule_id))
                self._suppression_rows.append({
                    "rule_id": v.rule_id, "path": v.file_path.as_posix(), "line": v.line_number, "severity": v.severity.value,
                    "reason": limit(mask_secrets(redact_text(directive.reason[:REASON_SCAN_CHARS])), 200), "until": str(directive.expires) if directive.expires else "", "scope": directive.kind,
                })
            else:
                kept.append(v)
        for path, sup in table.items():
            for d in sup.directives:
                unused = sorted((d.ids & known) - d.used) if not d.expired else []
                if unused:
                    self._diagnostics.append(
                        Diagnostic(kind="suppression", severity="info", file_path=path, line=d.line, message=f"사용되지 않은 억제입니다. 더 이상 필요 없으면 지우십시오: {', '.join(unused)}")
                    )
        return kept, suppressed

    # -- 규칙 실행 --
    def _run_file_rules_serial(self, sources: list[SourceFile]) -> list[Violation]:
        violations: list[Violation] = []
        cache = RuleCache(self.file_cache) if self.file_cache is not None else None
        for src in sources:
            found, diags = _check_file(src, self.rules, cache)
            violations.extend(found)
            self._diagnostics.extend(diags)
            src.release()
        self._file_cache_stats = (cache.hits, cache.misses) if cache is not None else (0, 0)
        if cache is not None:
            cache.finish()
        return violations

    def _run_file_rules(self, sources: list[SourceFile]) -> list[Violation]:
        limits = self.config.limits
        worker_cap = limits.max_workers if limits.max_workers is not None else MAX_WORKERS
        min_files = limits.parallel_min_files if limits.parallel_min_files is not None else PARALLEL_MIN_FILES
        workers = min(os.cpu_count() or 1, worker_cap)
        parallel_ok = sys.platform.startswith("linux") and len(sources) >= min_files
        cached_profile = self.file_cache is not None and all(rule.rule_id in CACHEABLE_FILE_RULES for rule in self.rules)
        if not parallel_ok or workers < 2 or cached_profile:
            self._file_workers = 1
            started = time.monotonic()
            result = self._run_file_rules_serial(sources)
            self._phases["file_rules"] = time.monotonic() - started
            return result

        self._file_workers = workers
        items = [(s.path.as_posix(), s.text, s.is_test) for s in sources]
        size = -(-len(items) // (workers * 4))
        chunks = [items[i : i + size] for i in range(0, len(items), size)]
        config_data = self.config.model_dump(mode="json")
        started = time.monotonic()
        try:
            with ProcessPoolExecutor(
                max_workers=workers, mp_context=multiprocessing.get_context("fork")
            ) as pool:
                results = list(pool.map(_scan_chunk, [config_data] * len(chunks), chunks, [self.file_cache] * len(chunks)))
        except BrokenProcessPool:
            self._file_workers = 1
            self._skipped.append({"path": "(병렬 처리)", "reason": "작업 프로세스 오류로 순차 처리로 전환"})
            self._diagnostics.append(
                Diagnostic(kind="worker", severity="warning", message="병렬 처리 중 작업 프로세스가 중단되어 순차 처리로 처음부터 다시 점검했습니다. 결과는 완전합니다.")
            )
            result = self._run_file_rules_serial(sources)
            self._phases["file_rules"] = time.monotonic() - started
            return result
        self._phases["file_rules"] = time.monotonic() - started
        violations: list[Violation] = []
        index = xfile.get_index()
        hits = misses = 0
        for found, diags, limit_hits, resolved_keys, limit_keys, gap_keys, cached in results:
            violations.extend(found)
            self._diagnostics.extend(diags)
            hits += cached[0]
            misses += cached[1]
            if index is not None:
                index.limit_hits += limit_hits
                index.resolved_keys |= resolved_keys
                index.limit_keys |= limit_keys
                index.gap_keys |= gap_keys
        self._file_cache_stats = (hits, misses)
        return violations

    def _run_rules(self, sources: list[SourceFile]) -> list[Violation]:
        # 파일 간 색인은 장부 작성까지 유지한다. scan()이 끝나기 전에 지우지 않는다
        xfile.set_index(xfile.ProjectIndex.build(sources, self.config.limits.max_cross_file_lookups, self.root_path))
        violations = self._run_file_rules(sources)
        project_started = time.monotonic()
        project = ProjectContext(
            root=self.root_path,
            files=sources,
            config=self.config,
            all_paths=self._all_paths,
            gitignore_patterns=self._load_gitignore(),
            baseline_routes=self.baseline.routes if self.baseline is not None else None,
        )
        for rule in self.rules:
            project_findings, diagnostics = _check_project_rule(rule, project)
            violations.extend(project_findings)
            self._diagnostics.extend(diagnostics)
        self._phases["project_rules"] = time.monotonic() - project_started
        reports = collect_project_reports(project, self.baseline is not None)
        self._routes, self._tenancy, self._eol, self._counters = reports.routes, reports.tenancy, reports.eol, reports.counters
        self._access_trace = reports.access_trace
        self._diagnostics.extend(reports.diagnostics)
        for src in sources:
            src.release()
        return violations

    def _package_index_diagnostics(self) -> list[Diagnostic]:
        """패키지 색인을 지정했는데 읽을 수 없거나, 이 프로젝트가 쓰는 에코시스템의 색인이 없거나 불완전하면 판정 불가로 알린다."""
        from iron_laws.deps.package_index import PackageIndexError, load_index

        location = self.config.policies.package_index
        if not location:
            return []
        try:
            index = load_index(location)
        except PackageIndexError as e:
            return [Diagnostic(kind="package_index", severity="warning", message=f"패키지 색인을 쓸 수 없어 레지스트리 존재 여부를 판정하지 못했습니다: {e}")]
        names = {PurePosixPath(p).name for p in self._all_paths}
        used = set()
        if names & {"package.json", "package-lock.json", "pnpm-lock.yaml"}:
            used.add("npm")
        if names & {"pyproject.toml", "uv.lock", "poetry.lock"} or any(re.fullmatch(r"requirements.*\.txt", n) for n in names):
            used.add("pypi")
        missing = sorted(e for e in used if index.usable(e) is None)
        if not missing:
            return []
        return [Diagnostic(kind="package_index", severity="info", message=f"{', '.join(missing)} 색인이 없거나 완전한 목록이 아니어서 레지스트리에 없는 이름은 판정하지 못했습니다(철자 유사 검사만 했습니다).")]

    # -- 가림 --
    def _redact(self, violations: list[Violation], sources: list[SourceFile]) -> None:
        """비밀로 판정된 줄과 비밀 이름에 대입된 값을 뽑아, 같은 줄의 다른 규칙 지적과 진단을 포함한 모든 출력에서 지운다.
        길이를 제한하기 전의 원문을 먼저 가리고 나서 제한한다."""
        sensitive = {rule.rule_id: rule for rule in self.rules if rule.sensitive_snippet}
        by_path = {s.path.as_posix(): s for s in sources}
        secrets: set[str] = set()
        for v in violations:
            src = by_path.get(v.file_path.as_posix())
            if src is None or not (1 <= v.line_number <= len(src.lines)):
                continue
            line = src.lines[v.line_number - 1]
            rule = sensitive.get(v.rule_id)
            secrets |= collect_secret_values(line) - rule.public_values(line) if rule is not None else collect_named_secrets(line)
        for v in violations:
            full = redact_text((v.snippet_full or v.snippet)[:REDACT_WINDOW], secrets)
            v.snippet = limit(full, MAX_SNIPPET_LENGTH)
            v.snippet_full = ""
            v.message = limit(redact_text(v.message, secrets), MAX_MESSAGE_LENGTH)
            for step in v.evidence:
                step.note = redact_text(step.note, secrets)
            if v.fix is not None:
                v.fix = v.fix.model_copy(
                    update={
                        "before_snippet": redact_text(v.fix.before_snippet, secrets),
                        "after_snippet": redact_text(v.fix.after_snippet, secrets),
                        "rationale": redact_text(v.fix.rationale, secrets),
                    }
                )
        self._secrets = secrets

    # -- 검사 공백 장부 --
    def _code_digest(self, sources: list[SourceFile]) -> str:
        h = hashlib.sha256()
        for src in sorted(sources, key=lambda s: s.path.as_posix()):
            h.update(src.path.as_posix().encode())
            h.update(hashlib.sha256(src.text.encode()).digest())
        return h.hexdigest()[:16]

    def _contract_changed(self) -> bool:
        """계약 파일이 점검 대상 폴더 안에 있고 이번 변경에 포함되어 있으면 후보 변경이 정책을 바꾼 것이다."""
        if self.contract_path is None or self.changed_files is None:
            return False
        base = self.root_path if self.root_path.is_dir() else self.root_path.parent
        contract = self.contract_path.resolve()
        if not contract.is_relative_to(base):
            return False  # 점검 폴더 밖의 계약 파일은 이번 변경에 포함될 수 없다
        return contract.relative_to(base).as_posix() in self.changed_files


    # -- 승인 --



    # -- 지문 --

    # -- 보고 --





    def scan(self) -> AuditReport:
        self._skipped = []
        self._diagnostics = []
        self._all_paths = set()
        self._excluded_files = Counter()
        self._excluded_dirs = Counter()
        self._unscanned_ext = Counter()
        started = time.monotonic()
        cpu_baseline = self._cpu_baseline()
        phases: dict[str, float] = {}
        self._phases = phases
        sources = self._read_sources()
        self._impact = impact_scope(self.impact_input, sources) if self.impact_input is not None else None
        self._flag_excluded_changes(sources)
        self._file_coverage = self._check_file_coverage(sources)
        files_by_language = Counter((s.lang.value if s.lang else s.kind) for s in sources)
        try:
            violations = self._run_rules(sources)
            violations = self._dedupe(violations)
            violations, suppressed = self._apply_suppressions(violations, sources)
            self._redact(violations, sources)
            self._fingerprint(violations, sources)
            ledger_started = time.monotonic()
            ledger = self._build_ledger(sources, violations)
            self._phases["ledger"] = time.monotonic() - ledger_started
            if self.collect_dependencies:
                self._attach_dependencies(sources, violations)
        finally:
            index = xfile.get_index()
            self._cross_file = {
                "resolved_calls": index.resolved if index else 0,
                "limit_hits": len(index.limit_keys) if index else 0,
                "by_language": _cross_file_by_language(index, sources),
            }
            self._diagnostics.extend(self._package_index_diagnostics())
            if index is not None and index.config_errors:
                self._diagnostics.append(
                    Diagnostic(
                        kind="analysis_limit",
                        severity="warning",
                        message=f"tsconfig를 읽지 못해 경로 별칭 없이 파일 간 해석을 했습니다: {', '.join(sorted(index.config_errors)[:5])}",
                    )
                )
            xfile.set_index(None)
        if self._cross_file["limit_hits"]:
            self._diagnostics.append(
                Diagnostic(
                    kind="analysis_limit",
                    severity="info",
                    message=f"파일 간·함수 간 분석 한도를 넘어 {self._cross_file['limit_hits']}건은 해석하지 않았습니다. 해당 흐름은 미확인 상태입니다 (limits.max_cross_file_lookups로 조정).",
                )
            )

        if self.batch_sources is not None:
            self.batch_sources.release_trees()
        self._cost = self._measure_cost(started, cpu_baseline, len(sources), phases)
        return self._assemble_report(ScanResultInputs(sources, violations, suppressed, ledger, files_by_language))

    def _measure_cost(
        self, started: float, cpu_baseline: tuple[float, ...], files: int, phases: dict[str, float]
    ) -> ScanCost:
        """이번 점검에 쓴 시간과 메모리를 잰다. 같은 입력에서 반복하면 값이 비슷하게 나와야 한다."""
        wall = max(0.0, time.monotonic() - started)
        cpu = self._cpu_seconds(cpu_baseline)
        peak_kb = 0
        if resource is not None:
            for who in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN):
                peak_kb = max(peak_kb, resource.getrusage(who).ru_maxrss)
        budget = self.config.limits.max_wall_seconds
        cost = ScanCost(
            wall_seconds=round(wall, 3),
            cpu_seconds=round(cpu, 3),
            peak_rss_mb=round(peak_kb / 1024, 1),
            files_per_second=round(files / wall, 2) if wall > 0 else 0.0,
            workers=self._file_workers,
            phase_seconds={k: round(v, 3) for k, v in phases.items()},
            budget_seconds=budget,
            budget_exceeded=bool(budget is not None and wall > budget),
            counters=dict(self._counters),
        )
        if cost.budget_exceeded:
            self._diagnostics.append(
                Diagnostic(
                    kind="budget",
                    severity="error",
                    message=(
                        f"점검 시간 상한 {budget:g}초를 넘어 {cost.wall_seconds:g}초 걸렸습니다. "
                        "상한 안에 끝나지 못했으므로 점검 결과를 통과로 보지 않습니다 (limits.max_wall_seconds)"
                    ),
                )
            )
        return cost

    @staticmethod
    def _cpu_baseline() -> tuple[float, ...]:
        try:
            times = os.times()
        except OSError:  # pragma: no cover - os.times는 POSIX에서만 있다  # iron-laws: ignore[IL-301] os.times가 없는 플랫폼에서는 CPU 사용량을 0으로 기록한다
            return (0.0, 0.0, 0.0, 0.0)
        return (times.user, times.system, times.children_user, times.children_system)

    @staticmethod
    def _cpu_seconds(cpu_baseline: tuple[float, ...]) -> float:
        """이 프로세스와 작업 프로세스가 함께 쓴 CPU 시간(초). 작업 프로세스 몫까지 더한다."""
        try:
            times = os.times()
        except OSError:  # pragma: no cover - os.times는 POSIX에서만 있다  # iron-laws: ignore[IL-301] os.times가 없는 플랫폼에서는 CPU 사용량을 0으로 기록한다
            return 0.0
        now = (times.user, times.system, times.children_user, times.children_system)
        return max(0.0, sum(now[i] - cpu_baseline[i] for i in range(4)))


def scan_examples(root: Path, config: IronLawsConfig) -> AuditReport:
    """사용자 명세의 예제 폴더를 점검한다. 명세 모듈이 예제를 확인할 때 쓴다."""
    return AuditScanner(root, config).scan()
