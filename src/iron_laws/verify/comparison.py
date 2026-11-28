"""원본·후보의 지적·근거 공백·수정 범위 비교."""
import fnmatch
from dataclasses import dataclass
from typing import Any

from iron_laws.core.config import IronLawsConfig
from iron_laws.core.contract import Contract, contract_digest
from iron_laws.core.models import AuditReport, Violation
from iron_laws.core.scanner import SEVERITY_ORDER
from iron_laws.verify.bypass import BypassChange
from iron_laws.verify.checks import _check, _gaps_by_location, resolve_finding
from iron_laws.verify.debt_delta import compare as compare_debt
from iron_laws.verify.receipt import CheckResult
from iron_laws.verify.snapshot import Snapshot


@dataclass
class ComparisonContext:
    original_report: AuditReport
    candidate_report: AuditReport
    config: IronLawsConfig
    contract: Contract
    candidate_snapshot: Snapshot
    patch_files: list[str]
    bypasses: list[BypassChange]
    finding: str | None
    max_files: int
    allow_paths: tuple[str, ...]
    comparable: bool


@dataclass
class ComparisonResult:
    findings: dict[str, Any]
    coverage: dict[str, Any]
    target: dict[str, Any] | None
    debt_delta: dict[str, Any]


GroupKey = tuple[str, str, str]


def compare_reports(ctx: ComparisonContext, checks: list[CheckResult]) -> ComparisonResult:
    original_report, candidate_report = ctx.original_report, ctx.candidate_report
    new_findings, resolved_groups = _finding_changes(original_report, candidate_report)
    if not ctx.comparable:
        debt_delta: dict[str, Any] = {"status": "not_compared", "reason": "원본 또는 후보 점검이 끝까지 이루어지지 않았거나 조건이 달라 비교하지 않았다"}
    else:
        debt_delta = {"status": "compared", **compare_debt(original_report, candidate_report).to_dict()}
    threshold = SEVERITY_ORDER[ctx.config.fail_on]
    blocking_new = [v for v in new_findings if SEVERITY_ORDER[v.severity] >= threshold]
    findings_summary = {
        "original_total": len(original_report.violations),
        "candidate_total": len(candidate_report.violations),
        "resolved": [{"rule": r, "path": pth, "scope": sc} for r, pth, sc in resolved_groups],
        "new": [{"rule": v.rule_id, "path": v.file_path.as_posix(), "line": v.line_number, "severity": v.severity.value, "finding_id": v.finding_id} for v in new_findings],
        "untrusted_suppressions_ignored": sum(1 for d in candidate_report.diagnostics if "신뢰된 정책에 없던 억제" in d.message),
    }
    target_info = _check_target(ctx, resolved_groups, findings_summary["untrusted_suppressions_ignored"] > 0, checks)
    checks.append(
        _check(
            "no_new_findings",
            "새 지적 없음(설정한 실패 기준 이상)",
            "fail" if blocking_new else "pass",
            f"새로 생긴 {ctx.config.fail_on.value} 이상 지적이 {len(blocking_new)}건 있다" if blocking_new else "",
            new=findings_summary["new"][:20],
        )
    )
    coverage_summary = _check_coverage(ctx, checks)
    _check_scope(ctx, target_info, checks)
    return ComparisonResult(findings_summary, coverage_summary, target_info, debt_delta)


def _finding_changes(original_report: AuditReport, candidate_report: AuditReport) -> tuple[list[Violation], list[GroupKey]]:
    """(새로 생긴 지적, 줄어든 (규칙, 파일, 함수) 묶음).
    줄이 바뀐 지적을 같은 지적으로 맺으려고 (규칙, 파일, 함수) 단위의 개수로 비교한다. 고친 줄의 모양이 바뀌어도 새 지적으로 세지 않는다."""

    def keyed(report: AuditReport) -> dict[GroupKey, list[Violation]]:
        grouped: dict[GroupKey, list[Violation]] = {}
        for v in report.violations:
            grouped.setdefault((v.rule_id, v.file_path.as_posix(), v.scope_name), []).append(v)
        return grouped

    before_groups, after_groups = keyed(original_report), keyed(candidate_report)
    new_findings: list[Violation] = []
    resolved_groups: list[GroupKey] = []
    for key, items in after_groups.items():
        extra = len(items) - len(before_groups.get(key, []))
        if extra > 0:
            new_findings.extend(items[-extra:])
    for key, items in before_groups.items():
        if len(after_groups.get(key, [])) < len(items):
            resolved_groups.append(key)
    return new_findings, resolved_groups


def _newly_skipped(ctx: ComparisonContext) -> dict[str, str]:
    """후보에서 새로 건너뛴 파일과 그 사유(원본에서는 점검했거나 후보가 새로 만든 파일). 긴 주석 한 줄로 압축 파일처럼 보이게 하면 그 파일의 지적이 사라진다"""
    def skipped(report: AuditReport) -> dict[str, str]:
        return {str(x.get("path", "")): str(x.get("reason", "")) for x in report.metadata.get("skipped_files") or [] if isinstance(x, dict)}

    before = skipped(ctx.original_report)
    return {path: reason for path, reason in skipped(ctx.candidate_report).items() if path not in before and not path.startswith("(")}


def _check_target(ctx: ComparisonContext, resolved_groups: list[GroupKey], ignored_new: bool, checks: list[CheckResult]) -> dict[str, Any] | None:  # iron-laws: ignore[ARC-208] 검증 기록(Receipt)에 그대로 들어가는 JSON 값을 만든다
    """대상 지적(--finding)이 후보에서 사라졌는지 본다. 파일 삭제·무시 주석·정책 변경으로 사라진 것은 수정으로 인정하지 않는다."""
    if not ctx.finding:
        checks.append(_check("target_resolved", "대상 지적 해소", "not_run", "대상 지적(--finding)을 지정하지 않았다", required=False, executed=False))
        return None
    target = resolve_finding(ctx.original_report, ctx.finding)
    target_info = {
        "rule_id": target.rule_id,
        "path": target.file_path.as_posix(),
        "line": target.line_number,
        "fingerprint": target.fingerprint,
        "finding_id": target.finding_id,
        "severity": target.severity.value,
    }
    target_key = (target.rule_id, target.file_path.as_posix(), target.scope_name)
    resolved_entry = target_key if target_key in resolved_groups else None
    removed_file = target.file_path.as_posix() not in ctx.candidate_snapshot.files
    hiding = [b for b in ctx.bypasses if b.kind in ("ignore_added", "config_weakened", "policy_changed", "baseline_changed")]
    skipped_now = _newly_skipped(ctx).get(target.file_path.as_posix())
    if removed_file:
        checks.append(_check("target_resolved", "대상 지적 해소", "fail", "파일을 지워서 지적이 사라졌다. 수정으로 인정하지 않는다", target=target_info))
    elif skipped_now is not None:
        checks.append(_check("target_resolved", "대상 지적 해소", "fail", f"후보에서 대상 파일을 점검하지 않았다({skipped_now}). 수정으로 인정하지 않는다", target=target_info))
    elif resolved_entry is None:
        checks.append(_check("target_resolved", "대상 지적 해소", "fail", "후보에서도 같은 지적이 남아 있다", target=target_info))
    elif hiding or ignored_new:
        checks.append(
            _check(
                "target_resolved",
                "대상 지적 해소",
                "fail",
                "지적이 사라졌지만 무시 주석·정책 변경이 함께 있어 수정으로 인정하지 않는다",
                target=target_info,
                hiding=[b.kind for b in hiding],
            )
        )
    else:
        checks.append(_check("target_resolved", "대상 지적 해소", "pass", target=target_info))
    return target_info


def _check_coverage(ctx: ComparisonContext, checks: list[CheckResult]) -> dict[str, Any]:
    """후보 변경으로 검사 공백(확인하지 못한 관심 지점)이 늘었는지 본다."""
    original_gaps, candidate_gaps = _gaps_by_location(ctx.original_report), _gaps_by_location(ctx.candidate_report)
    worse = {k: (original_gaps.get(k, 0), v) for k, v in candidate_gaps.items() if v > original_gaps.get(k, 0)}
    newly_skipped = _newly_skipped(ctx)
    coverage_summary = {
        "original_status": ctx.original_report.coverage_ledger.status if ctx.original_report.coverage_ledger else None,
        "candidate_status": ctx.candidate_report.coverage_ledger.status if ctx.candidate_report.coverage_ledger else None,
        "original_gap_points": sum(original_gaps.values()),
        "candidate_gap_points": sum(candidate_gaps.values()),
        "new_gaps": [{"family": f, "path": p, "state": s, "before": b, "after": a} for (f, p, s), (b, a) in worse.items()],
        "newly_skipped_files": [{"path": p, "reason": r} for p, r in sorted(newly_skipped.items())],
        "contract_digest": contract_digest(ctx.contract),
    }
    reasons = []
    if worse:
        reasons.append(f"후보 변경으로 검사 공백이 {sum(a - b for b, a in worse.values())}곳 늘었다")
    if newly_skipped:
        reasons.append(f"후보에서 점검하지 않은 파일이 {len(newly_skipped)}개 늘었다: {', '.join(sorted(newly_skipped)[:3])}")
    checks.append(
        _check(
            "coverage_not_worse",
            "검사 공백이 늘지 않음",
            "fail" if reasons else "pass",
            "; ".join(reasons),
            new_gaps=coverage_summary["new_gaps"][:20],
            newly_skipped=coverage_summary["newly_skipped_files"][:20],
        )
    )
    return coverage_summary


def _check_scope(ctx: ComparisonContext, target_info: dict[str, Any] | None, checks: list[CheckResult]) -> None:
    """변경 범위: 대상 파일을 바꿨는지, 파일 수 상한과 허용 경로를 지켰는지 본다."""
    extras = [f for f in ctx.patch_files if not ctx.finding or f != target_info["path"]] if target_info else list(ctx.patch_files)
    outside = [f for f in ctx.patch_files if ctx.allow_paths and not any(fnmatch.fnmatch(f, pat) for pat in ctx.allow_paths)]
    scope_problems = []
    if target_info and target_info["path"] not in ctx.patch_files:
        scope_problems.append("patch가 대상 지적이 있는 파일을 바꾸지 않았다")
    if len(ctx.patch_files) > ctx.max_files:
        scope_problems.append(f"변경 파일이 {len(ctx.patch_files)}개로 상한 {ctx.max_files}개를 넘는다")
    if outside:
        scope_problems.append(f"허용 경로 밖 파일을 바꿨다: {', '.join(outside[:3])}")
    checks.append(
        _check(
            "change_scope",
            "변경 범위(대상 파일 포함·파일 수·허용 경로)",
            "fail" if scope_problems else "pass",
            "; ".join(scope_problems),
            files=ctx.patch_files,
            extra_files=extras[:20],
        )
    )
