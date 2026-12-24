"""
규칙 실행: 파일 단위 규칙과 프로젝트 단위 규칙을 순서대로, 또는 작업 프로세스로 나눠 돌린다.
나눠 돌릴 때는 구문 분석을 이미 끝낸 작업 프로세스가 그 파일의 호출자 지도까지 함께 만든다.
본 프로세스는 기다리는 동안 라우트·매퍼를 함께 쓰는 프로젝트 규칙을 돌리고, 나머지 프로젝트 규칙은 묶음별로 작업 프로세스에 맡긴다.
파일마다 뽑은 자료를 모아 판정하는 규칙(collects_facts)은 자료 뽑기를 작업 프로세스가 하고 판정만 본 프로세스가 한다.
작성자: 최진호
작성일: 2026-12-18
"""

import time
from collections import defaultdict
from concurrent.futures.process import BrokenProcessPool as BrokenProcessPool
from dataclasses import dataclass, field
from typing import NamedTuple

from iron_laws.core.ledger import callers_in
from iron_laws.core.ledger_values import CallerMap
from iron_laws.core.masking import mask_secrets
from iron_laws.core.models import Confidence, Diagnostic, Violation
from iron_laws.core.redaction import limit, redact_text
from iron_laws.core.rule_cache import CacheConfig, RuleCache
from iron_laws.core.workers import balanced_chunks, fork_pool, shared
from iron_laws.engine import xfile
from iron_laws.engine.ast_tools import function_spans
from iron_laws.engine.project import ProjectContext
from iron_laws.engine.source import SourceFile
from iron_laws.rules.base import BaseRule

# 프로젝트 규칙 묶음마다 모든 파일을 다시 구문 분석한다. 작업 프로세스가 적거나 소스가 크면 얻는 시간보다 CPU와 메모리 비용이 커서 나누지 않는다
SPLIT_MIN_WORKERS = 8
SPLIT_MAX_SOURCE_CHARS = 16_000_000

Found = tuple[list[Violation], list[Diagnostic]]


@dataclass
class RuleJob:
    """작업 프로세스가 물려받는 입력"""

    sources: list[SourceFile]
    rules: list[BaseRule]
    project: ProjectContext
    file_cache: CacheConfig | None = None


@dataclass
class RuleResults:
    files: dict[int, Found] = field(default_factory=dict)  # 파일 번호 → 지적과 진단
    project: dict[int, Found] = field(default_factory=dict)  # 규칙 번호 → 지적과 진단
    callers: dict[int, CallerMap] | None = None
    outlines: dict[int, "Outline"] = field(default_factory=dict)
    cache_hits: int = 0
    cache_misses: int = 0
    phases: dict[str, float] = field(default_factory=dict)


class Outline(NamedTuple):
    """본 프로세스가 지적의 지문을 만들 때 구문 분석을 다시 하지 않도록 작업 프로세스가 함께 넘기는 값"""

    code_text: str
    functions: list[tuple[int, int, str]]  # (첫 줄, 끝 줄, 이름)


class _FileTask(NamedTuple):
    files: dict[int, Found]
    outlines: dict[int, Outline]
    callers: dict[int, CallerMap]
    facts: dict[tuple[str, str], list]
    cache_stats: tuple[int, int]
    index_stats: tuple


def _in_test_module(src: SourceFile, found: Violation) -> Violation:
    """시험 파일을 보지 않는 규칙이 소스 파일 안의 시험 모듈에서 찾은 지적은 확인할 대상으로 낮춘다"""
    if found.confidence is Confidence.REVIEW or not src.in_test_module(found.line_number):
        return found
    return found.model_copy(update={"confidence": Confidence.REVIEW, "message": f"{found.message} 이 파일의 시험 모듈에 있는 코드입니다."})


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
            found = cache.check(src, rule) if cache is not None else rule.check(src)
            violations.extend(found if rule.include_tests or rule.grades_test_modules else [_in_test_module(src, v) for v in found])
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


def run_serial(job: RuleJob) -> RuleResults:
    """파일 단위 규칙만 이 프로세스에서 차례로 돌린다."""
    started = time.monotonic()
    results = RuleResults()
    cache = RuleCache(job.file_cache) if job.file_cache is not None else None
    for number, src in enumerate(job.sources):
        results.files[number] = _check_file(src, job.rules, cache)
        src.release()
    if cache is not None:
        results.cache_hits, results.cache_misses = cache.hits, cache.misses
        cache.finish()
    results.phases["file_rules"] = time.monotonic() - started
    return results


def run_project_rules(job: RuleJob, numbers: list[int]) -> dict[int, Found]:
    return {n: _check_project_rule(job.rules[n], job.project) for n in numbers}


def run_parallel(job: RuleJob, workers: int) -> RuleResults:
    """파일 단위 규칙을 작업 프로세스로 나누고, 그동안 이 프로세스에서 프로젝트 단위 규칙을 돌린다.
    작업 프로세스가 중단되면 BrokenProcessPool을 그대로 올린다."""
    started = time.monotonic()
    results = RuleResults(callers={})
    here, groups = _project_groups(job, workers)
    with fork_pool(job, workers) as submit:
        group_tasks = [submit(_project_task, numbers) for numbers in groups]
        file_tasks = [submit(_file_task, chunk) for chunk in balanced_chunks([len(s.text) for s in job.sources], workers)]
        results.project.update(run_project_rules(job, here))
        results.phases["project_rules"] = time.monotonic() - started
        for task in file_tasks:
            done: _FileTask = task.result()
            results.files.update(done.files)
            results.callers.update(done.callers)
            results.outlines.update(done.outlines)
            results.cache_hits += done.cache_stats[0]
            results.cache_misses += done.cache_stats[1]
            _absorb(done.index_stats)
            job.project.facts.update(done.facts)
        results.phases["file_rules"] = time.monotonic() - started
        results.project.update(run_project_rules(job, [n for n, rule in enumerate(job.rules) if rule.collects_facts]))
        for task in group_tasks:
            found, stats = task.result()
            results.project.update(found)
            _absorb(stats)
    if groups:
        results.phases["project_rules"] = max(results.phases["project_rules"], time.monotonic() - started)
    return results


def _project_groups(job: RuleJob, workers: int) -> tuple[list[int], list[list[int]]]:
    """본 프로세스에서 돌릴 규칙 번호와 작업 프로세스에 맡길 묶음"""
    split = workers >= SPLIT_MIN_WORKERS and sum(len(s.text) for s in job.sources) <= SPLIT_MAX_SOURCE_CHARS
    here: list[int] = []
    groups: dict[str, list[int]] = defaultdict(list)
    for number, rule in enumerate(job.rules):
        if type(rule).check_project is BaseRule.check_project or rule.collects_facts:
            continue  # 자료를 모으는 규칙은 파일 규칙이 모두 끝난 뒤에 돌린다
        (groups[rule.project_group] if split and rule.project_group else here).append(number)
    return here, list(groups.values())


def _file_task(numbers: list[int]) -> _FileTask:
    job: RuleJob = shared()
    _drain()
    cache = RuleCache(job.file_cache) if job.file_cache is not None else None
    files: dict[int, Found] = {}
    outlines: dict[int, Outline] = {}
    callers: dict[int, CallerMap] = {}
    facts: dict[tuple[str, str], list] = {}
    for number in numbers:
        original = job.sources[number]
        # 파일 간 해석이 쓰는 원본과 따로 둔다. 점검이 끝난 파일의 구문 트리를 버려도 원본을 가리키는 캐시가 남은 채 어긋나지 않는다
        src = SourceFile(original.path, original.text, is_test=original.is_test)
        files[number] = _check_file(src, job.rules, cache)
        callers[number] = callers_in(src)
        if src.root is not None:
            outlines[number] = Outline(src.code_text, function_spans(src))
        facts.update(_collect_facts(src, job))
        src.release()
    stats = (cache.hits, cache.misses) if cache is not None else (0, 0)
    if cache is not None:
        cache.finish()
    return _FileTask(files, outlines, callers, facts, stats, _drain())


def _collect_facts(src: SourceFile, job: RuleJob) -> dict[tuple[str, str], list]:
    facts = {}
    for rule in job.rules:
        if not rule.collects_facts or src.lang is None or src.is_test:
            continue
        try:
            facts[(rule.rule_id, src.path.as_posix())] = rule.file_facts(src, job.project.config)
        except Exception:  # iron-laws: ignore[IL-301,IL-304] 비워 두면 본 프로세스가 check_project에서 다시 뽑고, 그때 난 오류를 진단으로 남긴다
            continue
    return facts


def _project_task(numbers: list[int]) -> tuple[dict[int, Found], tuple]:
    job: RuleJob = shared()
    _drain()
    found = run_project_rules(job, numbers)
    for src in job.sources:
        src.release()
    return found, _drain()


def _drain() -> tuple:
    index = xfile.get_index()
    return index.drain_stats() if index is not None else (0, set(), set(), set())


def _absorb(stats: tuple) -> None:
    index = xfile.get_index()
    if index is not None:
        index.absorb_stats(stats)
