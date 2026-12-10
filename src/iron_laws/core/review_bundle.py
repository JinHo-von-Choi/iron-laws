"""
오철칙 검토 묶음(Review Bundle): 변경이 어떤 승인 전제를 건드렸는지, 무엇을 다시 해야 하는지, 무엇이 아직 비어 있는지를
구조화된 근거에서 결정적으로 만든다. 자유로운 AI 요약은 판정 근거로 쓰지 않는다. 같은 입력이면 같은 묶음이 나온다.
- 승인은 유지 / 무효화(재검토) / 판정 불가로 나누고, 유지한 이유와 무효화한 이유를 모두 보여 준다.
- 호출 관계를 해석하지 못한 경계, 점검하지 못한 파일, 분석 한도는 '영향 없음'이 아니라 남은 공백과 넓힌 재검토 범위로 드러낸다.
- baseline의 지적은 사람의 승인으로 세지 않는다. 최소라는 말은 지원하는 의존 관계와 분석 한계 안에서 제안된 범위를 뜻한다.
작성자: 최진호
작성일: 2026-10-05
"""

import hashlib
import json
import math
import shlex
from dataclasses import asdict, dataclass, field
from typing import Any

from iron_laws.core.approvals import ApprovalStatusRow
from iron_laws.core.display import display_text, md_inline
from iron_laws.core.models import AuditReport, CoverageLedger, RuleLayer

DECISION_OF_STATUS = {
    "valid": "keep",
    "needs_review": "invalidate",
    "invalid": "invalidate",
    "unobserved": "undeterminable",
    "resolved": "resolved",
    "revoked": "revoked",
}
DECISION_LABEL = {
    "keep": "유지",
    "invalidate": "무효화(재검토)",
    "undeterminable": "판정 불가",
    "resolved": "해소됨",
    "revoked": "철회됨",
}
CAVEAT = "이 묶음의 '유지'는 기록된 전제가 지금도 같다는 뜻이며 코드가 안전하다는 뜻이 아닙니다. 범위는 지원하는 의존 관계와 분석 한계 안에서 제안된 것입니다."


@dataclass
class ApprovalDecision:
    approval_id: str
    rule_id: str
    location: str
    decision: str
    status: str
    why_changed: list[str] = field(default_factory=list)
    why_kept: list[str] = field(default_factory=list)
    boundaries: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class ReviewBundle:
    run: dict[str, Any]
    changed_premises: list[dict[str, str]]
    approvals: list[ApprovalDecision]
    actions: list[dict[str, str]]
    gaps: list[dict[str, str]]
    reproduction: dict[str, Any]
    caveat: str = CAVEAT
    access_trace: dict[str, Any] | None = None
    impact: dict[str, Any] | None = None
    structural_changes: list[dict[str, Any]] = field(default_factory=list)
    replay: dict[str, Any] | None = None
    supplemental: dict[str, Any] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        result = {"keep": 0, "invalidate": 0, "undeterminable": 0, "resolved": 0, "revoked": 0}
        for a in self.approvals:
            result[a.decision] += 1
        return result

    def to_dict(self) -> dict[str, Any]:
        result = {
            "schema": "iron-laws.review-bundle/1",
            "run": self.run,
            "counts": self.counts(),
            "changed_premises": self.changed_premises,
            "approvals": [asdict(a) for a in self.approvals],
            "actions": self.actions,
            "gaps": self.gaps,
            "findings": self.findings,
            "reproduction": self.reproduction,
            "caveat": self.caveat,
        }
        if self.access_trace is not None:
            result["access_trace"] = self.access_trace
        if self.impact is not None:
            result["impact"] = self.impact
        if self.structural_changes:
            result["structural_changes"] = self.structural_changes
        if self.replay is not None:
            result["replay"] = self.replay
        if self.supplemental:
            result["supplemental"] = self.supplemental
        return result


def _location(row: ApprovalStatusRow) -> str:
    finding = row.approval.record.finding
    if row.violation is not None:
        return f"{row.violation.file_path.as_posix()}:{row.violation.line_number}"
    return f"{finding.path}::{finding.scope_name}" if finding else ""


def build_bundle(
    report: AuditReport,
    rows: list[ApprovalStatusRow],
    *,
    changed_files: set[str] | None,
    command: str,
    approvals_path: str | None,
) -> ReviewBundle:
    execution = report.execution
    ledger = report.coverage_ledger
    run = {
        "run_id": execution.run_id if execution else "",
        "scan_status": report.summary.scan_status,
        "contract_status": report.summary.contract_status,
        "is_passed": report.summary.is_passed,
        "schema_version": report.schema_version,
        "tool_version": execution.tool_version if execution else "",
    }

    changed: list[dict[str, str]] = []
    impact = report.metadata.get("impact")
    directly_changed = set(changed_files or ()) | (set(impact["changed_paths"]) if impact is not None else set())
    for path in sorted(directly_changed):
        changed.append({"kind": "file", "subject": path, "detail": "이번 변경에 포함된 파일"})
    affected = set(impact["affected_paths"]) if impact is not None else set()
    for path in sorted(affected - directly_changed):
        changed.append({"kind": "affected_file", "subject": path, "detail": "변경된 Java 선언을 직접 또는 간접 참조합니다"})
    current = {
        "contract_digest": execution.contract_digest if execution else "",  # iron-laws: ignore[ARC-205] 보고서 JSON의 필드 이름이다
        "config_hash": execution.config_hash if execution else "",
        "ruleset_hash": execution.ruleset_hash if execution else "",
        "tool_version": execution.tool_version if execution else "",
    }
    policy_changes: dict[str, set[str]] = {}
    decisions: list[ApprovalDecision] = []
    for row in sorted(rows, key=lambda r: r.approval.id):
        decisions.append(_decision_of(row, current, policy_changes))
        for p in row.premises:
            if p.state == "changed":
                changed.append({"kind": "premise", "subject": f"{row.approval.id} · {p.label}", "detail": "; ".join(p.reasons)})
    for label, ids in sorted(policy_changes.items()):
        changed.append({"kind": "policy", "subject": label, "detail": f"승인 {len(ids)}건이 기록한 값과 현재 값이 다르다: {', '.join(sorted(ids)[:5])}"})

    actions = _actions(decisions, ledger)
    gaps = _gaps(report, decisions, ledger)

    reproduction = {
        "run_id": run["run_id"],
        "code_digest": execution.code_digest if execution else "",
        "tool": current["tool_version"],
        "ruleset_hash": current["ruleset_hash"],
        "config_hash": current["config_hash"],
        "contract_digest": current["contract_digest"],
        "approvals_file": approvals_path,
        "command": command,
        "verify": "iron-laws evidence verify <audit --format json 보고서>",
        "details": "승인별 근거 ID는 approvals[].evidence, 전제별 비교는 `approvals status --json`",
    }
    return ReviewBundle(
        run=run, changed_premises=changed, approvals=decisions, actions=actions, gaps=gaps, reproduction=reproduction,
        access_trace=report.metadata.get("access_trace"), impact=impact,
        structural_changes=_structural_changes(report, directly_changed | affected),
        findings=[{
            "finding_id": v.finding_id, "rule_id": v.rule_id, "fingerprint": v.fingerprint,
            "severity": v.severity.value, "confidence": v.confidence.value, "message": v.message,
            "file": v.file_path.as_posix(), "line": v.line_number, "column": v.column,
            "evidence": [step.model_dump(mode="json") for step in v.evidence],
        } for v in report.violations],
    )


def _structural_changes(report: AuditReport, focus: set[str]) -> list[dict[str, Any]]:
    results = []
    for violation in report.violations:
        if violation.layer not in {RuleLayer.ARCHITECTURE, RuleLayer.PERFORMANCE}:
            continue
        status = violation.baseline_status.value if violation.baseline_status is not None else None
        rel = violation.file_path.as_posix()
        if status in {"new", "review"} or (status is None and rel in focus):
            results.append({"rule_id": violation.rule_id, "file": rel, "line": violation.line_number, "message": violation.message, "baseline_status": status})
    return results


def bundle_digest(bundle: dict) -> str:
    data = json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def replay_command(argv: list[str], *, windows: bool) -> str:
    if windows:
        return "& " + " ".join("'" + arg.replace("'", "''") + "'" for arg in argv)
    return shlex.join(argv)


def compare_review_bundle(bundle: ReviewBundle | dict, reference: object) -> dict:
    current = bundle.to_dict() if isinstance(bundle, ReviewBundle) else bundle
    if any(not isinstance(item, dict) or item.get("schema") != "iron-laws.review-bundle/1" for item in (reference, current)):
        raise ValueError("비교하려면 iron-laws.review-bundle/1 JSON이 필요합니다")
    identity = ("code_digest", "tool", "config_hash", "contract_digest", "ruleset_hash")
    old, new = reference.get("reproduction"), current.get("reproduction")
    if any(not isinstance(row, dict) or any(not isinstance(row.get(key), str) or not row[key] for key in identity) for row in (old, new)):
        raise ValueError("비교 묶음에 코드·정책 식별자가 없습니다")
    differences = [key for key in identity if old[key] != new[key]]
    sections = ("findings", "changed_premises", "approvals", "actions", "gaps", "impact", "access_trace", "structural_changes", "supplemental")
    if any(not isinstance(item.get(key), list) for item in (reference, current) for key in sections[:5]):
        raise ValueError("비교 묶음에 지적·승인·근거 목록이 없습니다")
    differences.extend(key for key in sections if reference.get(key) != current.get(key))
    run, current_run = reference.get("run"), current.get("run")
    if any(not isinstance(item, dict) or item.get("scan_status") != "complete" for item in (run, current_run)):
        raise ValueError("점검이 완료된 검토 묶음만 재생할 수 있습니다")
    if any(type(item.get("is_passed")) is not bool or not isinstance(item.get("contract_status"), str) for item in (run, current_run)):
        raise ValueError("비교 묶음에 판정과 계약 상태가 없습니다")
    if run.get("contract_status") != current_run.get("contract_status"):
        differences.append("contract_status")
    if run.get("is_passed") is not current_run.get("is_passed"):
        differences.append("is_passed")
    return {"reference_digest": bundle_digest(reference), "reproduced": not differences, "differences": differences}


def performance_evidence(data: object) -> dict:
    if not isinstance(data, dict) or type(data.get("runs_per_mode")) is not int or data["runs_per_mode"] < 1:
        raise ValueError("처리 시간 자료에 실행 횟수가 필요합니다")
    modes = data.get("results")
    if not isinstance(modes, dict) or not all(isinstance(modes.get(name), dict) for name in ("full", "cache_and_impact")):
        raise ValueError("처리 시간 자료에 전체·재사용 검사 결과가 필요합니다")
    summary = {}
    for mode in ("full", "cache_and_impact"):
        result = modes[mode]
        fields = {name: result.get(name) for name in ("p50_seconds", "p95_seconds", "peak_rss_mb")}
        if any(type(value) not in (int, float) or not math.isfinite(value) or value < 0 for value in fields.values()):
            raise ValueError("처리 시간과 메모리 측정값은 유한한 음이 아닌 수여야 합니다")
        summary[mode] = fields
    parity = data.get("verdict_parity")
    return {"runs_per_mode": data["runs_per_mode"], "reported_parity": parity if isinstance(parity, bool) else None, "results": summary}

def _decision_of(row: ApprovalStatusRow, current: dict[str, str], policy_changes: dict[str, set[str]]) -> ApprovalDecision:
    """승인 하나의 판단(유지·무효화·판정 불가)과 근거. 기록한 정책 값이 현재와 다르면 policy_changes에 승인 ID를 더한다."""
    record = row.approval.record
    finding = record.finding
    recorded = record.policy.model_dump() if record.policy else {}
    for key, label in (("contract_digest", "근거 계약"), ("config_hash", "점검 설정"), ("ruleset_hash", "규칙 집합"), ("tool_version", "도구 버전")):
        if recorded.get(key) and current[key] and recorded[key] != current[key]:
            policy_changes.setdefault(label, set()).add(row.approval.id)
    decision = DECISION_OF_STATUS.get(row.status, "undeterminable")
    boundaries = [p.detail for p in row.premises if p.key == "boundaries" and p.state == "unknown"]
    boundaries += [r for p in row.premises if p.key == "boundaries" and p.state == "changed" for r in p.reasons]
    return ApprovalDecision(
        approval_id=row.approval.id,
        rule_id=finding.rule_id if finding else "",
        location=_location(row),
        decision=decision,
        status=row.status,
        why_changed=list(row.reasons) if decision != "keep" else [],
        why_kept=list(row.keep_reasons) if decision == "keep" else [],
        boundaries=boundaries,
        evidence={
            "approval_id": row.approval.id,
            "finding_id": row.violation.finding_id if row.violation is not None else None,
            "approved_fingerprint": finding.fingerprint if finding else "",
            "receipt_digest": record.receipt_digest,
            "expires": record.expires,
            "recorded_policy": recorded,
            "current_policy": current,
        },
    )


def _actions(decisions: list[ApprovalDecision], ledger: CoverageLedger | None) -> list[dict[str, str]]:
    """사람이 해야 할 일: 무효화된 승인 재검토, 대상 확인, 계약이 요구한 근거 보충"""
    actions: list[dict[str, str]] = []
    for d in decisions:
        if d.decision == "invalidate":
            actions.append({"kind": "re_review", "target": d.approval_id, "text": f"{d.rule_id} {d.location} 승인을 다시 검토한 뒤 새 근거로 승인하거나 수정하십시오 — {'; '.join(d.why_changed[:3])}"})
        elif d.decision == "undeterminable":
            actions.append({"kind": "confirm_target", "target": d.approval_id, "text": f"{d.location}: 승인 대상 파일이 없거나 점검하지 못했다. 대상을 확인하십시오(해소로 보지 않는다)"})
    if ledger is not None:
        for blocker in ledger.blockers:
            actions.append({"kind": "new_evidence", "target": ledger.contract_digest, "text": f"계약이 요구한 근거가 없다: {blocker}"})
    return actions


def _gaps(report: AuditReport, decisions: list[ApprovalDecision], ledger: CoverageLedger | None) -> list[dict[str, str]]:
    """확인하지 못한 범위: 계약 공백, 점검 진단, 동적 경계, 승인 없는 '확인 필요' 지적"""
    gaps: list[dict[str, str]] = []
    if ledger is not None:
        for blocker in ledger.blockers:
            gaps.append({"kind": "contract_gap", "text": blocker})
    for d in report.diagnostics:
        if d.severity in ("error", "warning") or d.kind == "analysis_limit":
            gaps.append({"kind": f"diagnostic:{d.kind}", "text": f"{d.file_path + ': ' if d.file_path else ''}{d.message}"})
    for d in decisions:
        for b in d.boundaries:
            gaps.append({"kind": "dynamic_boundary", "text": f"{d.approval_id}: {b}"})
    review_only = [v for v in report.violations if v.confidence.value == "REVIEW" and v.approval_status in (None, "none", "expired", "revoked", "invalid")]
    if review_only:
        gaps.append({"kind": "unreviewed_findings", "text": f"승인 없는 '확인 필요' 지적 {len(review_only)}건(`approvals queue`로 심각도 순 확인). 변경과 무관하게 남아 있는 판단 보류이며 필수 행동은 아니다"})
    gaps = [dict(t) for t in sorted({tuple(sorted(g.items())) for g in gaps})]
    return gaps


def render_markdown(bundle: ReviewBundle) -> str:
    counts = bundle.counts()
    lines = ["# 검토 묶음", ""]
    gate = "통과" if bundle.run.get("is_passed") else "실패"
    lines.append(f"- 점검 상태: {bundle.run['scan_status']} · 차단 판정: {gate} · 계약: {bundle.run['contract_status']} · 실행: `{bundle.run['run_id']}`")
    lines.append(f"- 승인 {len(bundle.approvals)}건 중 유지 {counts['keep']} · 무효화 {counts['invalidate']} · 판정 불가 {counts['undeterminable']}"
                 + (f" · 해소 {counts['resolved']}" if counts["resolved"] else "")
                 + (f" · 철회 {counts['revoked']}" if counts["revoked"] else ""))
    lines += ["", "## 바뀐 전제", ""]
    if bundle.changed_premises:
        lines += [f"- [{c['kind']}] {display_text(c['subject'])} — {display_text(c['detail'])}" for c in bundle.changed_premises]
    else:
        lines.append("- 확인된 변경 없음")
    lines += ["", "## 기존 승인", ""]
    for decision in ("invalidate", "undeterminable", "keep", "resolved", "revoked"):
        items = [a for a in bundle.approvals if a.decision == decision]
        if not items:
            continue
        lines.append(f"### {DECISION_LABEL[decision]} ({len(items)})")
        lines.append("")
        for a in items:
            lines.append(f"- **{a.approval_id}** {a.rule_id} {md_inline(a.location)}")
            for reason in a.why_changed:
                lines.append(f"  - 이유: {reason}")
            for reason in a.why_kept:
                lines.append(f"  - 유지 근거: {reason}")
            for boundary in a.boundaries:
                lines.append(f"  - 경계: {boundary}")
            ev = a.evidence
            lines.append(f"  - 근거 ID: 승인 `{ev['approval_id']}` · 지적 `{ev['finding_id'] or '-'}` · 지문 `{ev['approved_fingerprint']}`" + (f" · 검증 기록 `{ev['receipt_digest']}`" if ev.get("receipt_digest") else ""))
        lines.append("")
    if bundle.access_trace is not None:
        lines.extend(_render_access_trace(bundle.access_trace))
    if bundle.impact is not None:
        lines += ["## 변경 영향 범위", "", f"- 기준 커밋 {md_inline(bundle.impact['baseline'])} · 후보 HEAD {md_inline(bundle.impact['candidate_head'])}"]
        if bundle.impact["mode"] == "full":
            lines.append(f"- 영향 범위를 좁히지 못한 사유 {md_inline(bundle.impact['reason'])}")
        lines.append("")
    if bundle.structural_changes:
        lines += ["## 변경 검토의 구조·성능 지적", ""]
        for finding in bundle.structural_changes:
            lines.append(f"- {finding['rule_id']} {md_inline(finding['file'] + ':' + str(finding['line']))} · {md_inline(finding['message'])}")
        lines.append("")
    if "architecture_trend" in bundle.supplemental:
        trend = bundle.supplemental["architecture_trend"]
        lines += ["## 구조 추이", "", f"- 기준 {md_inline(trend['prior_commit'] or '-')} · {md_inline(trend['status'])}"]
        lines.extend(f"- {display_text(item)}" for item in trend["observations"])
        lines.append("")
    if "performance" in bundle.supplemental:
        performance = bundle.supplemental["performance"]
        parity = {True: "일치", False: "불일치", None: "미확인"}[performance["reported_parity"]]
        lines += ["## 첨부 성능 측정", "", f"- 검사 방식별 {performance['runs_per_mode']}회 · 판정 {parity}"]
        for mode, result in performance["results"].items():
            lines.append(f"- {mode} · p50 {result['p50_seconds']}초 · p95 {result['p95_seconds']}초 · 최고 RSS {result['peak_rss_mb']}MB")
        lines.append("")
    lines += ["## 필수 행동", ""]
    lines += [f"- [{a['kind']}] {display_text(a['text'])}" for a in bundle.actions] or ["- 없음"]
    lines += ["", "## 남은 공백", ""]
    lines += [f"- [{g['kind']}] {display_text(g['text'])}" for g in bundle.gaps] or ["- 없음"]
    lines += ["", "## 재현 정보", ""]
    if bundle.replay is not None:
        verdict = "일치" if bundle.replay["reproduced"] else "불일치"
        lines.append(f"- 비교 묶음과 {verdict}" + (f" · 차이 {', '.join(bundle.replay['differences'])}" if bundle.replay["differences"] else ""))
    r = bundle.reproduction
    lines += [
        f"- 실행 `{r['run_id']}` · 코드 `{r['code_digest']}` · 도구 `{r['tool']}`",
        f"- 규칙 집합 `{r['ruleset_hash']}` · 설정 `{r['config_hash']}` · 계약 `{r['contract_digest']}`",
        f"- 승인 기록: `{r['approvals_file'] or '-'}`",
        f"- 다시 만들기 ({r.get('command_shell', 'sh')}): {md_inline(r['command'])}",
        f"- 검증: {r['verify']}",
        f"- 상세: {r['details']}",
        "",
        f"> {bundle.caveat}",
    ]
    return "\n".join(lines) + "\n"


def _render_access_trace(trace: dict) -> list[str]:
    def location(node: dict) -> str:
        return md_inline(f"{node['file']}:{node['line']}")

    lines = ["## Spring 라우트·MyBatis 접근 통제", ""]
    for entry in trace["routes"]:
        route = entry["route"]
        lines.append(f"- {md_inline(route['method'] + ' ' + route['path'])} {location(route)} · 인증 {route['auth']} · 권한 {route['authz']} · {entry['status']}")
        lines.append(f"  - 인증 근거 {md_inline(route['auth_reason'])} · 권한 근거 {md_inline(route['authz_reason'])}")
        for link in entry["mappers"]:
            mapper = link["mapper"]
            chain = " → ".join([location(step["target"]) for step in link["path"]] + [location(link["call"]), location(mapper)])
            dispatch = "호출 후보" if link["dispatch"] == "candidate" else "정적 연결"
            lines.append(f"  - {md_inline(mapper['namespace'] + '.' + mapper['statement'])} · {mapper['operation']} · {dispatch} · 소속 조건 {link['tenant_condition']} · 값 출처 {link['linked_source']} · {link['verdict']} · {chain}")
        for gap in entry["gaps"]:
            lines.append(f"  - 분석 공백 {gap['reason']} · {location(gap)}")
    if trace["truncated"]:
        lines.append("- 라우트 표시 한도에 도달했습니다.")
    return [*lines, ""]
