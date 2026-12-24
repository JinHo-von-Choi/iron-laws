"""
오철칙 Console Reporter (Rich Terminal Interface)
작성자: 최진호
작성일: 2026-10-04
"""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from iron_laws.core.display import display_lines, display_text
from iron_laws.core.gating import advisory_text, finding_blocks
from iron_laws.core.models import AuditReport, BaselineStatus, Confidence, Severity, Violation

console = Console()

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold magenta",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
}
SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
BASIS_NONE = "오철칙 자체 품질 규칙 (참고 가이드 항목 외)"
DEFAULT_LIMIT = 50


_ROLE = {"source": "입력", "propagation": "전파", "sink": "싱크"}


def _print_diagnostics(report: AuditReport) -> None:
    """점검 과정의 문제는 숨기지 않는다. 오류는 점검이 불완전했다는 뜻이다."""
    shown = [d for d in report.diagnostics if d.severity in ("error", "warning")]
    if not shown:
        return
    errors = sum(1 for d in shown if d.severity == "error")
    console.print(Text(f"점검 진단: 오류 {errors}건 · 경고 {len(shown) - errors}건 (전체는 --format json의 diagnostics)", style="bold yellow" if not errors else "bold red"))
    for d in shown[:8]:
        path = display_text(d.file_path) if d.file_path else ""
        where = f"{path}:{d.line}: " if path and d.line else (f"{path}: " if path else "")
        console.print(Text(f"  [{d.severity}] {where}{display_text(d.message)}", style="red" if d.severity == "error" else "yellow"))
    if len(shown) > 8:
        console.print(Text(f"  … 외 {len(shown) - 8}건", style="dim"))


_STATE_LABEL = {
    "evidence_met": "근거 충족",
    "unsupported": "미지원",
    "unresolved": "해석 미확정",
    "budget_exceeded": "예산 초과",
    "policy_excluded": "정책 제외",
}
_CONTRACT_LABEL = {"met": "충족", "unmet": "미충족", "policy_change_review": "정책 변경 검토 필요", "not_applicable": "해당 없음"}


def _print_ledger(report: AuditReport) -> None:
    ledger = report.coverage_ledger
    if ledger is None:
        return
    console.print(
        Text(
            f"근거 계약: {_CONTRACT_LABEL.get(ledger.status, ledger.status)} (모드 {ledger.contract_mode}, 범위 {ledger.contract_scope}, 계약 {ledger.contract_source})",
            style="bold green" if ledger.status == "met" else "bold yellow",
        )
    )
    for tally in ledger.families:
        states = " · ".join(f"{_STATE_LABEL.get(k, k)} {v}" for k, v in sorted(tally.by_state.items())) or "관심 지점 없음"
        console.print(Text(f"  [{tally.family}] 지점 {tally.in_scope}개(범위 안) — {states}", style="dim"))
    unclassified = [f for f in ledger.files if f.classification == "unclassified"]
    if unclassified:
        console.print(Text(f"  분류하지 못한 파일 {len(unclassified)}개 (변경 파일 중 {len(ledger.unclassified_changed_files)}개)", style="yellow"))
    coverage = (report.metadata or {}).get("file_coverage")
    if coverage:
        missing = coverage.get("counts", {}).get("unexplained", 0)
        console.print(Text(f"  파일 목록({coverage.get('source')}) {coverage.get('listed', 0)}개와 대조: 분석 {coverage.get('counts', {}).get('analyzed', 0)}개, 사유 없이 빠짐 {missing}개", style="yellow" if missing else "dim"))
    for blocker in ledger.blockers[:5]:
        console.print(Text(f"  - {blocker}", style="yellow"))
    if len(ledger.blockers) > 5:
        console.print(Text(f"  … 외 {len(ledger.blockers) - 5}건", style="dim"))


FIRST_STEPS_THRESHOLD = 30
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def first_steps(report: AuditReport) -> list:
    """먼저 볼 3개: 심각도가 높고 외부 입력 도달이 확정된 것부터. 프로젝트 단계가 있으면 그 단계에서 통과를 막는 지적부터 고르고,
    단계가 없으면 지적이 많을 때(FIRST_STEPS_THRESHOLD 초과)만 보여 준다"""
    policy = report.metadata.get("stage_policy") or {}
    if not policy.get("stage") and report.summary.total_violations <= FIRST_STEPS_THRESHOLD:
        return []
    ranked = sorted(report.violations, key=lambda v: (_SEVERITY_ORDER.get(v.severity.value, 9), v.confidence.value != "CONFIRMED", v.file_path.as_posix(), v.line_number))
    if policy.get("stage"):
        ranked = [v for v in ranked if finding_blocks(v, policy)]
    return ranked[:3]


def _first_steps(report: AuditReport) -> None:
    picks = first_steps(report)
    if not picks:
        return
    lines = Text()
    stage = (report.metadata.get("stage_policy") or {}).get("stage")
    head = f"단계 {stage}에서 통과를 막는 지적부터 고치십시오." if stage else f"지적이 {report.summary.total_violations}건입니다. 먼저 아래 {len(picks)}건부터 고치십시오."
    lines.append(head + "\n", style="bold")
    for i, v in enumerate(picks, start=1):
        lines.append(f"{i}. [{v.severity.value}] {v.rule_id} {display_text(v.file_path.as_posix())}:{v.line_number} ", style="bold")
        lines.append(f"{v.plain or display_text(v.message)}\n")
    lines.append(f"다음 명령: iron-laws fix-prompt {report.target_path} --limit 3   (코딩 AI에 붙여넣을 수정 지시문)", style="cyan")
    console.print(Panel(lines, title="먼저 할 일", expand=True))


def print_console_report(report: AuditReport, limit: int = DEFAULT_LIMIT) -> None:
    console.print()
    title_text = Text("오철칙 (五鐵則) SW 개발보안 점검 리포트", style="bold white on blue", justify="center")
    console.print(Panel(title_text, subtitle=f"문서번호: {report.document_id} | 점검 주체: {report.auditor}"))
    console.print()
    _print_summary(report)
    _first_steps(report)
    _print_scan_notes(report)
    _print_diagnostics(report)
    _print_ledger(report)
    if report.summary.suppressed_count:
        console.print(f"[dim]사유와 함께 억제된 지적 {report.summary.suppressed_count}건은 제외되었습니다.[/dim]")
    console.print()

    chosen = report.metadata.get("display_filter")
    if chosen:
        console.print(Text(f"표시 범위: {', '.join(chosen['rules'])}의 지적 {chosen['shown']}건만 표시했습니다. 다른 규칙의 지적 {chosen['hidden']}건은 숨겼으며, 통과 여부는 전체 지적으로 정했습니다.", style="yellow"))
    if not report.violations and chosen:
        console.print(Panel("고른 규칙의 지적이 없습니다."))
        return
    if not report.violations:
        console.print(
            Panel(
                "[bold green]탑재된 규칙 범위에서 위반 사항이 없습니다.[/bold green] 탑재되지 않은 보안약점 항목은 점검되지 않았습니다."
            )
        )
        return

    visible = report.violations
    if report.summary.new_count is not None:
        visible = [v for v in report.violations if v.baseline_status in (BaselineStatus.NEW, BaselineStatus.REVIEW)]
        if not visible:
            console.print(Panel("[bold green]기준선에 없던 새 지적이 없습니다.[/bold green]"))
            return
    ordered = sorted(
        visible,
        key=lambda v: (SEVERITY_ORDER[v.severity], str(v.file_path), v.line_number),
    )
    shown = ordered if limit <= 0 else ordered[:limit]
    console.print("[bold red]● 지적사항 목록 (심각도 순)[/bold red]")
    for idx, v in enumerate(shown, start=1):
        _print_finding(idx, v)
    if len(ordered) > len(shown):
        console.print(
            f"[yellow]나머지 {len(ordered) - len(shown)}건은 생략했습니다. 전체는 --limit 0 또는 --format markdown/json/sarif 로 확인하세요.[/yellow]"
        )
    console.print("[dim]AI 코딩 도구에 붙여넣을 수정 지시문은 `iron-laws fix-prompt` 로 만들 수 있습니다.[/dim]")


def _print_summary(report: AuditReport) -> None:
    """점검 통계와 등급, 합격 여부 표"""
    s = report.summary
    summary_table = Table(title="[점검 통계 및 등급 판정]", expand=True)
    summary_table.add_column("스캔 파일 수", justify="center")
    summary_table.add_column("총 지적 건수", justify="center")
    summary_table.add_column("치명 (Critical)", justify="center", style="bold red")
    summary_table.add_column("고위험 (High)", justify="center", style="bold magenta")
    summary_table.add_column("중위험 (Medium)", justify="center", style="bold yellow")
    summary_table.add_column("저위험 (Low)", justify="center", style="bold cyan")
    summary_table.add_column("종합 판정 등급", justify="center", style="bold white")
    summary_table.add_column("검수 결과", justify="center")

    if s.total_files_scanned == 0:
        result_text = Text("점검 없음 (파일 0개)", style="bold yellow")
    elif s.is_passed and s.unverified_rule_language_pairs:
        result_text = Text("합격 (PASS) · 단, 미검증 조합 포함", style="bold yellow")  # 시험이 없는 조합의 지적 없음은 통과 근거가 아니다
    elif s.is_passed:
        result_text = Text("합격 (PASS)", style="bold green")
    elif s.gate_exceeded and s.gate_only_failure:
        result_text = Text("재검토 (신뢰 지표 상한 초과)", style="bold red")
    else:
        result_text = Text("불합격 (FAIL - 시정조치 필수)", style="bold red")
    summary_table.add_row(
        str(s.total_files_scanned),
        str(s.total_violations),
        str(s.critical_count),
        str(s.high_count),
        str(s.medium_count),
        str(s.low_count),
        f"등급: {s.grade}",
        result_text,
    )
    console.print(summary_table)


def _policy_line(meta: dict) -> str:
    """무엇을 빼고 점검했는지. 설정으로 뺀 파일·끈 규칙은 지적이 없다는 결과와 구분되어야 한다."""
    config = meta.get("config") or {}
    excluded = meta.get("excluded_summary") or {}
    files = sum((excluded.get("files") or {}).values())
    dirs = sum((excluded.get("directories") or {}).values())
    skipped = [x for x in meta.get("skipped_files") or [] if not str(x.get("path", "")).startswith("(")]
    disabled = len(config.get("disabled_rules") or [])
    enabled = config.get("enabled_rules")
    narrowed = f" · 켠 규칙만 {len(enabled)}개" if enabled else ""
    return (
        f"점검 범위: 제외 규칙 {len(config.get('excludes') or [])}개로 파일 {files}개·폴더 {dirs}개 제외 · "
        f"건너뛴 파일 {len(skipped)}개 · 끈 규칙 {disabled}개{narrowed} (자세한 목록은 --format json의 excluded_summary·skipped_files)"
    )


def _print_scan_notes(report: AuditReport) -> None:
    """설정 출처, 신뢰 지표, 범위 제한, 기준선 대비 수치"""
    s = report.summary
    meta = report.metadata
    if meta.get("config_source"):
        console.print(Text(f"설정: {display_text(meta['config_source'])} (fail_on={meta.get('config', {}).get('fail_on', '?')}, 출처: {meta.get('fail_on_source', '기본값')})", style="dim"))
    console.print(Text(_policy_line(meta), style="dim"))
    if s.evaluated_rule_language_pairs:
        rate = f"{s.unverified_rule_language_rate:.0%}" if s.unverified_rule_language_rate is not None else "-"
        unknown = f"{s.analysis_unknown_rate:.0%}" if s.analysis_unknown_rate is not None else "-"
        console.print(Text(f"신뢰 지표: 이번 점검에 적용된 (규칙, 언어) {s.evaluated_rule_language_pairs}개 중 미검증 {s.unverified_rule_language_pairs}개({rate}) · 분석 unknown 비율 {unknown}. 미검증 조합의 '지적 없음'은 통과 근거가 아닙니다.", style="dim"))
    advisory = advisory_text(meta)
    if advisory:
        console.print(Text(advisory, style="yellow"))
    for item in s.gate_exceeded:
        console.print(Text(f"신뢰 지표 상한 초과: {item}", style="bold red"))
    scope = meta.get("scope")
    if scope:
        console.print(Text(f"범위 제한: {scope['ref']} 이후 바뀐 파일 {scope['changed_files']}개의 지적만 표시했습니다. {scope['note']}", style="yellow"))
    if s.new_count is not None:
        console.print(
            Text(f"기준선 대비: 신규·재검토 {s.new_count}건 · 기존(승인) {s.existing_count}건 · 해소 {s.resolved_count}건 · 미확인 {s.unobserved_count}건", style="bold")
        )


def _print_finding(index: int, v: Violation) -> None:
    """지적 하나를 표로 보여 준다. 소스 코드와 경로는 데이터라 Rich 마크업으로 해석되지 않도록 Text로 넘긴다."""
    color = SEVERITY_COLORS.get(v.severity, "white")
    grid = Table(box=None, show_header=False, expand=True)
    grid.add_column("key", style="bold white", width=14)
    grid.add_column("val")
    label = "확인 필요" if v.confidence is Confidence.REVIEW else "확정"
    if v.baseline_status is BaselineStatus.REVIEW:
        label += " · 규칙 의미 변경으로 재검토"
    grid.add_row(
        "지적 항목", Text(f"[{v.rule_id}] {v.rule_name} ({v.severity.value} · {label})", style=color)
    )
    grid.add_row("위치", Text(f"{display_text(v.file_path.as_posix())}:{v.line_number}"))
    grid.add_row(
        "적용 기준",
        Text(f"{v.gov_standard.standard_name} ({v.gov_standard.clause_id})" if v.gov_standard else BASIS_NONE),
    )
    # 소스 코드와 경로는 데이터다. Rich 마크업으로 해석되지 않도록 Text로 넘긴다
    grid.add_row("코드", Text(display_lines(v.snippet), style="dim red"))
    grid.add_row("진단", Text(display_text(v.message)))
    if v.evidence:
        grid.add_row("판단 근거", Text(" → ".join(f"{_ROLE.get(e.role, e.role)} {display_text(e.file_path)}:{e.line}" for e in v.evidence)))
    if v.plain:
        grid.add_row("왜 문제인가", Text(v.plain))
    if v.how_to_fix:
        grid.add_row("고치는 방법", Text(v.how_to_fix, style="green"))
    console.print(Panel(grid, title=f"지적 #{index}", border_style=color.split()[-1]))
