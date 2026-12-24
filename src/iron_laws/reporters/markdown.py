"""
오철칙 Markdown Reporter
작성자: 최진호
작성일: 2026-10-04
"""

from iron_laws.core.display import display_text, md_block, md_cell, md_cell_code, md_inline
from iron_laws.core.gating import advisory_text
from iron_laws.core.models import AuditReport, Confidence, Violation
from iron_laws.reporters.coverage import (
    STATUS_MANUAL,
    build_design_status,
    build_item_status,
    summarize,
)
from iron_laws.rules.base import BaseRule

BASIS_NONE = "오철칙 자체 품질 규칙 (참고 가이드 항목 외)"
CONFIDENCE_LABEL = {Confidence.CONFIRMED: "확정", Confidence.REVIEW: "확인 필요"}


_ROLE = {"source": "입력", "propagation": "전파", "sink": "싱크"}
_BASELINE_LABEL = {"new": "신규", "existing": "기존(승인된 부채)", "review": "규칙 의미 변경으로 재검토 필요"}


_STATUS_LABEL = {"complete": "완료", "incomplete": "불완전 (일부를 점검하지 못함)", "empty": "점검한 파일 없음"}


def _basis(v: Violation) -> str:
    return v.gov_standard.clause_id if v.gov_standard else BASIS_NONE


def _detail(idx: int, v: Violation) -> list[str]:
    md = [f"### [지적-{idx:02d}] {v.rule_name} (`{v.rule_id}`)"]
    md.append(f"- **심각도**: {v.severity.value} ({CONFIDENCE_LABEL[v.confidence]})")
    if v.gov_standard:
        md.append(
            f"- **적용 기준**: {v.gov_standard.standard_name} - {v.gov_standard.clause_id} ({v.gov_standard.description})"
        )
    else:
        md.append(f"- **적용 기준**: {BASIS_NONE}")
    others = [s for s in v.standards if s.pack_id != "mois-2021-impl"]
    if others:
        listed = ", ".join(f"{s.pack_id} {s.item_id}{'' if s.mapping_verified else '(대응표 미확인)'}" for s in others)
        md.append(f"- **다른 기준**: {listed}")
    md.append(f"- **위치**: {md_inline(f'{v.file_path.as_posix()}:{v.line_number}')}")
    md.append(f"- **현황**: {display_text(v.message)}")
    if v.evidence:
        flow = " → ".join(f"{_ROLE.get(e.role, e.role)} {md_inline(f'{e.file_path}:{e.line}')}" for e in v.evidence)
        md.append(f"- **판단 근거**: {flow}")
    if v.baseline_status is not None:
        md.append(f"- **기준선 대비**: {_BASELINE_LABEL[v.baseline_status.value]}")
    if v.plain:
        md.append(f"- **왜 문제인가**: {v.plain}")
    md.append("\n**[해당 코드]**")
    md.append(md_block(v.snippet))
    if v.how_to_fix:
        md.append(f"\n**[고치는 방법]** {v.how_to_fix}")
    if v.fix:
        md.append("\n**[교정 예시 (AFTER)]**")
        md.append(md_block(v.fix.after_snippet))
        md.append(f"- **교정 근거**: {v.fix.rationale}")
    md.append("\n---\n")
    return md


def _coverage_section(report: AuditReport, rules: list[BaseRule]) -> list[str]:
    statuses = build_item_status(report, rules)
    counts = summarize(statuses)
    md = ["## 5. 참고 가이드(행정안전부 SW 개발보안 가이드 2021) 구현단계 49개 항목 점검 현황\n"]
    md.append(
        f"지적 있음 {counts['지적 있음']}개 · 지적 없음 {counts['지적 없음']}개 · "
        f"수동 확인 필요 {counts['수동 확인 필요']}개 · 미탑재 {counts['미탑재']}개\n"
    )
    md.append("`지적 없음`은 탑재된 규칙 범위에서 발견되지 않았다는 뜻이며, `미탑재`와 `수동 확인 필요`는 이 도구가 점검하지 않았다는 뜻입니다.\n")
    md.append("| 항목 | 명칭 | 점검 규칙 | 지적 | 상태 |")
    md.append("|---|---|---|---|---|")
    for s in statuses:
        rule_text = ", ".join(s.rule_ids) if s.rule_ids else "-"
        md.append(f"| {s.item.id} | {s.item.name} | {rule_text} | {s.findings} | {s.status} |")
    return md


def _design_section(report: AuditReport, rules: list[BaseRule]) -> list[str]:
    md = ["\n## 6. 참고 가이드 설계단계 보안설계 기준 20개 항목 점검 현황\n"]
    md.append("설계 문서를 점검하는 것이 아니라, 설계 요구사항이 코드에 반영되었는지를 구현 규칙으로 확인한 결과입니다. 규칙이 없는 항목은 설계 문서와 운영 정책을 사람이 확인해야 합니다.\n")
    md.append("| 항목 | 명칭 | 확인 규칙 | 지적 | 상태 |")
    md.append("|---|---|---|---|---|")
    for s in build_design_status(report, rules):
        rule_text = ", ".join(s.rule_ids) if s.rule_ids else "-"
        md.append(f"| {s.item.id} | {s.item.name} | {rule_text} | {s.findings} | {s.status} |")
    return md


_STATE_LABEL = {
    "evidence_met": "근거 충족",
    "unsupported": "미지원",
    "unresolved": "해석 미확정",
    "budget_exceeded": "예산 초과",
    "policy_excluded": "정책 제외",
}


def _ledger_section(report: AuditReport) -> list[str]:
    ledger = report.coverage_ledger
    if ledger is None:
        return []
    md = ["### 검사 공백 장부 (근거 계약)\n"]
    md.append(
        f"- 계약 상태: **{ledger.status}** (모드 {ledger.contract_mode}, 범위 {ledger.contract_scope}, 계약 {ledger.contract_source}, 계약 해시 {ledger.contract_digest})"
    )
    md.append("- 해시: " + ", ".join(f"{k} `{v}`" for k, v in ledger.digests.items()))
    md.append("\n| 계열 | 필수 | 지점(범위 안/전체) | 상태별 |")
    md.append("|---|---|---|---|")
    for t in ledger.families:
        states = ", ".join(f"{_STATE_LABEL.get(k, k)} {v}" for k, v in sorted(t.by_state.items())) or "-"
        md.append(f"| {t.family} | {'예' if t.required else '아니오'} | {t.in_scope}/{t.total} | {states} |")
    repeated = _repeated_callees(ledger)
    if repeated:
        md.append("\n같은 위험 함수를 여러 곳에서 부르는 경우(범위 안 지점):\n")
        md.append("| 계열 | 함수 | 곳 | 근거 확인 | 지적 | 확인 못 함 |")
        md.append("|---|---|---|---|---|---|")
        md.extend(f"| {family} | `{callee}` | {total} | {met} | {flagged} | {gap} |" for family, callee, total, met, flagged, gap in repeated[:20])
        if len(repeated) > 20:
            md.append(f"\n… 외 {len(repeated) - 20}개 함수")
    unclassified = [f for f in ledger.files if f.classification == "unclassified"]
    md.append(f"\n분모: 분석한 파일 {sum(1 for f in ledger.files if f.classification in ('analyzed', 'policy_excluded'))}개, "
              f"계약 범위 밖 파일 {sum(1 for f in ledger.files if f.classification in ('out_of_scope', 'unsupported_language'))}개, "
              f"분류하지 못한 파일 {len(unclassified)}개(변경 파일 중 {len(ledger.unclassified_changed_files)}개)")
    if ledger.blockers:
        md.append("\n**차단 사유**")
        md.extend(f"- {b}" for b in ledger.blockers[:20])
        if len(ledger.blockers) > 20:
            md.append(f"- … 외 {len(ledger.blockers) - 20}건")
    md.append("\n**한계**")
    md.extend(f"- {x}" for x in ledger.limitations)
    md.append("")
    return md


def _repeated_callees(ledger) -> list[tuple[str, str, int, int, int, int]]:
    """범위 안 지점을 (계열, 호출 함수)로 묶어 두 곳 이상인 것만. (계열, 함수, 곳, 근거 확인, 지적, 확인 못 함)"""
    groups: dict[tuple[str, str], list] = {}
    for p in ledger.points:
        if p.in_scope:
            groups.setdefault((p.family, p.callee), []).append(p)
    rows = []
    for (family, callee), points in groups.items():
        if len(points) < 2:
            continue
        met = sum(1 for p in points if p.state == "evidence_met" and not p.finding)
        flagged = sum(1 for p in points if p.finding)
        rows.append((family, callee, len(points), met, flagged, len(points) - met - flagged))
    return sorted(rows, key=lambda r: (-r[2], r[0], r[1]))


def _file_coverage_line(report: AuditReport) -> str | None:
    coverage = (report.metadata or {}).get("file_coverage")
    if not coverage:
        return None
    counts = coverage.get("counts", {})
    label = {"analyzed": "분석", "skipped": "건너뜀", "excluded": "제외 설정", "unsupported": "점검하지 않는 확장자", "outside_root": "점검 폴더 밖", "missing": "파일 없음", "unexplained": "사유 없이 빠짐"}
    parts = ", ".join(f"{label.get(k, k)} {v}" for k, v in counts.items())
    return f"- 파일 목록({coverage.get('source')}) {coverage.get('listed', 0)}개와 대조: {parts}"


def cost_section(report: AuditReport) -> list[str]:
    """점검에 쓴 비용과 확인하지 못한 범위. 통과 근거와 함께 읽어야 하는 부분이다."""
    md = ["### 점검 비용과 확인하지 못한 범위\n"]
    cost = report.execution.cost if report.execution else None
    if cost is not None:
        md.append(
            f"- 점검 시간 {cost.wall_seconds:.1f}초, 작업 프로세스 {cost.workers}개, 초당 {cost.files_per_second:.1f}파일, 최대 메모리 {cost.peak_rss_mb:.0f}MB"
        )
        if cost.budget_exceeded:
            md.append(f"- 시간 상한 {cost.budget_seconds:g}초를 넘어 점검을 끝까지 마치지 못했습니다")
    ledger = report.coverage_ledger
    if ledger is not None:
        gaps = sum(count for t in ledger.families for state, count in t.by_state.items() if state != "evidence_met")
        total = sum(t.total for t in ledger.families)
        if total:
            md.append(f"- 보안 관심 지점 {total}개 가운데 {gaps}개를 확인하지 못했습니다")
    coverage_line = _file_coverage_line(report)
    if coverage_line:
        md.append(coverage_line)
    s = report.summary
    if s.unverified_rule_language_pairs:
        md.append(f"- 적용된 (규칙, 언어) 조합 {s.evaluated_rule_language_pairs}개 중 {s.unverified_rule_language_pairs}개는 양성·음성 시험이 없어 미검증입니다")
    md.append("- 이 수치는 이 프로그램이 스스로 확인한 범위다. 확인하지 못한 곳이 안전하다는 뜻이 아니다.")
    md.append("")
    return md


SCOPE_LABEL = {"code": "코드로 확인", "mixed": "일부 코드로 확인", "manual": "코드 밖 확인"}


def _cell(text: object) -> str:
    return md_cell(text)


def _standard_section(report: AuditReport, rules: list[BaseRule], pack_id: str) -> list[str]:
    """기준 팩 항목별 현황. 지적이 없는 항목은 점검했고 지적 없음, 해당 규칙 미탑재, 분석 불가, 코드 밖 확인을 나눠 쓴다."""
    from iron_laws.standards.pack_registry import all_packs

    pack = next((x for x in all_packs() if x.id == pack_id), None)
    if pack is None:
        return []
    active = {r.rule_id for r in rules}
    findings: dict[str, int] = {}
    for v in report.violations:
        findings[v.rule_id] = findings.get(v.rule_id, 0) + 1
    by_item: dict[str, list[str]] = {}
    for rule_id, items in pack.mapping.items():
        if rule_id in active:
            for item in items:
                by_item.setdefault(item, []).append(rule_id)
    complete = report.summary.scan_status == "complete"
    md = [f"\n## 7. {pack.title}({pack.edition}) 항목별 점검 현황\n"]
    md.append(f"대응표: {'항목 질문과 규칙을 대조해 확인함' if pack.mapping_verified else '미확인(오철칙이 정한 대응이며 이 판본으로 확인하지 않음)'}.\n")
    md.append("| 항목 | 명칭 | 범위 | 대응 규칙 | 지적 | 상태 |")
    md.append("|---|---|---|---|---|---|")
    for item in pack.items:
        scope = pack.item_scope.get(item.id, "")
        mapped = sorted(by_item.get(item.id, []))
        count = sum(findings.get(r, 0) for r in mapped)
        if scope == "manual":
            state = "코드 밖 확인 필요"
        elif not mapped:
            state = "해당 규칙 미탑재"
        elif not complete:
            state = "분석 불가(점검이 완전하지 않음)"
        elif count:
            state = f"지적 있음 {count}건"
        else:
            state = "점검했고 지적 없음"
        if scope == "mixed" and state not in ("코드 밖 확인 필요",):
            state += " · 코드 밖 부분은 따로 확인"
        md.append(f"| {item.id} | {_cell(item.name)} | {SCOPE_LABEL.get(scope, '-')} | {', '.join(mapped) or '-'} | {count if mapped else '-'} | {state} |")
    if pack.item_question:
        md.append("\n점검 질문\n")
        md.extend(f"- {i}. {_cell(q)}" for i, q in pack.item_question.items())
    md.extend(_evidence_tables(report))
    return md


def _evidence_tables(report: AuditReport) -> list[str]:
    md: list[str] = []
    routes = (report.metadata.get("routes") or {}).get("rows") or []
    if routes:
        md.append("\n### 라우트 접근통제 (중요 기능·관리 라우트)\n")
        md.append("| 메서드 | 경로 | 종류 | 인증 | 인가 | 위치 | 근거 |")
        md.append("|---|---|---|---|---|---|---|")
        for r in routes:
            md.append(f"| {r['method']} | {md_cell_code(r['path'])} | {r.get('kind', '')} | {r['auth']} | {r['authz']} | {md_cell_code(f"{r['file']}:{r['line']}")} | {_cell(r['auth_reason'])} |")
    tenancy = (report.metadata.get("tenancy") or {}).get("rows") or []
    if tenancy:
        md.append("\n### 조회문별 소속 확인\n")
        md.append("| 매퍼 문장 | 종류 | 테이블 | 소속 열 | 값 출처 | 호출 위치 | 판정 |")
        md.append("|---|---|---|---|---|---|---|")
        for r in tenancy:
            md.append(f"| {md_cell_code(f"{r['mapper']}.{r['statement']}")} | {r['kind']} | {_cell(r['tables'])} | {r['key_column']} | {r['source']} | {md_cell_code(r['call'])} | {r['verdict']} |")
    eol = report.metadata.get("eol") or {}
    if eol:
        data = eol.get("data") or {}
        md.append("\n### 지원 종료 제품\n")
        if data.get("error"):
            md.append(f"지원 종료 자료를 읽지 못해 판정하지 않았습니다: {_cell(data['error'])}\n")
        else:
            md.append(f"지원 종료 자료 수집일 {data.get('fetched_at', '-')} · 내용 지문 {data.get('sha256', '-')}\n")
            md.append("| 제품 | 쓰는 버전 | 주기 | 지원 종료일 | 위치 | 근거 |")
            md.append("|---|---|---|---|---|---|")
            for r in eol.get("rows") or []:
                md.append(f"| {r['product']} | {r['version']} | {r['cycle']} | {r['eol']} | `{r['file']}:{r['line']}` | {r['url']} |")
    return md


def generate_markdown_report(report: AuditReport, rules: list[BaseRule] | None = None, standard: str | None = None) -> str:
    s = report.summary
    status_str = _status_text(report)
    md = _header_lines(report, status_str)
    md.extend(_statistics_lines(report, status_str))
    md.append("## 2. 지적사항 총괄표\n")
    if not report.violations:
        md.append(
            "> [!NOTE]\n> 탑재된 규칙 범위에서 지적된 위반 사항이 없습니다. 탑재되지 않은 보안약점 항목은 점검되지 않았습니다.\n"
        )
    else:
        md.append("| 연번 | 규칙 ID | 규칙 명칭 | 심각도 | 위치 | 관련 기준 |")
        md.append("|---|---|---|---|---|---|")
        for idx, v in enumerate(report.violations, start=1):
            md.append(
                f"| {idx} | `{v.rule_id}` | {v.rule_name} | **{v.severity.value}** | {md_cell_code(f'{v.file_path.as_posix()}:{v.line_number}')} | {_basis(v)} |"
            )
        md.append("\n---\n")
        md.append("## 3. 지적사항별 상세\n")
        for idx, v in enumerate(report.violations, start=1):
            md.extend(_detail(idx, v))

    md.append("## 4. 총평 및 시정조치 요구사항\n")
    if s.is_passed:
        md.append("탑재된 규칙 기준으로 통과를 막는 지적이 없습니다. 이 결과는 전체 보안약점 항목의 준수를 보증하지 않습니다.\n")
    else:
        md.append(
            "통과를 막는 결함이 식별되어 **[미통과]**로 판정합니다. 상기 지적사항의 고치는 방법을 반영한 뒤 다시 점검하십시오.\n"
        )
    advisory = advisory_text(report.metadata)
    if advisory:
        md.append(advisory + "\n")
    if rules is not None:
        md.extend(_coverage_section(report, rules))
        md.extend(_design_section(report, rules))
        manual = [x for x in build_item_status(report, rules) if x.status == STATUS_MANUAL]
        if manual:
            md.append("\n정적 분석으로 판정할 수 없어 사람이 직접 확인해야 하는 항목: " + ", ".join(f"{m.item.id} {m.item.name}" for m in manual))
        if standard is not None and standard != "mois-2021-impl":
            md.extend(_standard_section(report, rules, standard))
    return "\n".join(md)


def _status_text(report: AuditReport) -> str:
    s = report.summary
    if s.is_passed and s.unverified_rule_language_pairs:
        status_str = "통과 (PASS) · 단, 미검증 (규칙, 언어) 조합 포함"
    elif s.is_passed:
        status_str = "통과 (PASS)"
    elif s.gate_exceeded and s.gate_only_failure:
        status_str = "재검토 필요 (신뢰 지표 상한 초과)"
    else:
        status_str = "미통과 (시정조치 필요 / FAIL)"
    return status_str


def _header_lines(report: AuditReport, status_str: str) -> list[str]:
    """문서 머리말: 문서번호·대상·등급·신뢰 지표·도구와 설정"""
    s = report.summary
    md = [f"# {report.title}\n"]
    md.append(f"- **문서번호**: {report.document_id}")
    md.append(f"- **점검 대상 경로**: `{report.target_path}`")
    md.append(f"- **점검 주체**: {report.auditor}")
    md.append(f"- **점검일자**: {report.audit_date}")
    md.append(f"- **종합 등급**: **{s.grade}** ({status_str})")
    if s.evaluated_rule_language_pairs:
        md.append(f"- **신뢰 지표**: 적용된 (규칙, 언어) {s.evaluated_rule_language_pairs}개 중 미검증 {s.unverified_rule_language_pairs}개 · 분석 unknown 비율 {s.analysis_unknown_rate if s.analysis_unknown_rate is not None else '-'}. 미검증 조합의 `지적 없음`은 통과 근거가 아닙니다.")
    md.extend(f"- **신뢰 지표 상한 초과**: {item}" for item in s.gate_exceeded)
    meta = report.metadata
    md.append(f"- **점검 완료 상태**: {_STATUS_LABEL.get(s.scan_status, s.scan_status)}")
    if meta.get("tool_version"):
        md.append(f"- **도구·규칙셋**: 오철칙 {meta['tool_version']} / 규칙 {meta.get('ruleset', {}).get('count', '?')}개 (해시 {meta.get('ruleset', {}).get('hash', '?')})")
    if meta.get("config_source"):
        md.append(f"- **설정**: {meta['config_source']} (설정 해시 {meta.get('config_hash', '?')})")
    md.append("")
    md.append("---\n")
    return md


def _statistics_lines(report: AuditReport, status_str: str) -> list[str]:
    """1절 점검 요약 통계: 심각도별 건수, 제외 파일, 점검 진단, 범위 제한, 비용과 근거 장부"""
    s = report.summary
    md: list[str] = []
    md.append("## 1. 점검 요약 통계\n")
    md.append("| 항목 | 결과 | 비고 |")
    md.append("|---|---|---|")
    md.append(f"| 점검 대상 파일 수 | {s.total_files_scanned}개 | 설정의 제외 대상을 뺀 전체 |")
    md.append(f"| 총 지적 건수 | {s.total_violations}건 | 억제된 지적 {s.suppressed_count}건 별도 |")
    md.append(f"| 치명적 (Critical) | {s.critical_count}건 | 배포 차단 사유 |")
    md.append(f"| 고위험 (High) | {s.high_count}건 | 시정조치 필요 |")
    md.append(f"| 중위험 (Medium) | {s.medium_count}건 | 개선 권고 |")
    md.append(f"| 저위험 (Low) | {s.low_count}건 | 참고 |")
    md.append(f"| 최종 판정 | **{status_str}** | 탑재된 규칙 기준 |\n")
    skipped = report.metadata.get("skipped_files") or []
    if skipped:
        md.append(f"### 점검하지 않은 파일 {len(skipped)}개\n")
        md.append("| 파일 | 사유 |")
        md.append("|---|---|")
        md.extend(f"| {md_cell_code(x['path'])} | {md_cell(x['reason'])} |" for x in skipped[:30])
        if len(skipped) > 30:
            md.append(f"| … 외 {len(skipped) - 30}개 | |")
        md.append("")
    problems = [d for d in report.diagnostics if d.severity in ("error", "warning")]
    if problems:
        md.append("### 점검 진단\n")
        for d in problems[:30]:
            where = f"{md_inline(d.file_path)}: " if d.file_path else ""
            md.append(f"- [{d.severity}] {where}{display_text(d.message)}")
        if len(problems) > 30:
            md.append(f"- … 외 {len(problems) - 30}건")
        md.append("")
    scope = report.metadata.get("scope")
    if scope:
        md.append(f"> 범위 제한: {scope['ref']} 이후 바뀐 파일 {scope['changed_files']}개의 지적만 표시했습니다. {scope['note']}\n")
    if s.new_count is not None:
        md.append(f"> 기준선 대비: 신규·재검토 {s.new_count}건, 기존(승인) {s.existing_count}건, 해소 {s.resolved_count}건\n")
    md.extend(cost_section(report))
    md.extend(_ledger_section(report))
    md.append("---\n")
    return md
