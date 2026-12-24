"""scan 명령군."""

import json
import shlex
import sys
from dataclasses import replace
from pathlib import Path

import typer
from rich.markup import escape
from rich.text import Text

from iron_laws.commands.common import (
    AllowedSignersOpt,
    AllowEmptyOpt,
    ApprovalsOpt,
    BaselineOpt,
    BuildManifestOpt,
    CacheDirOpt,
    ChangedSinceOpt,
    ConfigOpt,
    ContractModeOpt,
    ContractOpt,
    FullCoverageOpt,
    GitignoreOpt,
    ImpactSinceOpt,
    LimitOpt,
    MaxUnknownOpt,
    MaxUnverifiedOpt,
    MaxWallSecondsOpt,
    MetricsOpt,
    OnlyOpt,
    PackageIndexOpt,
    PathArg,
    ReportFormat,
    RequireSignedOpt,
    ScanRequest,
    SearchParentsOpt,
    TriageOpt,
    TrustedRefOpt,
    _build_scanner,
    _check_completion,
    _emit_report,
    _gates,
    _git,
    _rule_ids,
    _show_only,
    _timed_scan,
    _write_or_print,
    app,
    err,
    triage_lessons,
)
from iron_laws.commands.pilot import _pilot_call, _pilot_store
from iron_laws.core.approvals import (
    DEFAULT_APPROVALS_FILE,
)
from iron_laws.core.baseline import DEFAULT_BASELINE_FILE
from iron_laws.core.config import ConfigError
from iron_laws.core.display import display_text
from iron_laws.core.models import AuditReport, Confidence, Severity
from iron_laws.core.scanner import AuditScanner
from iron_laws.reporters.console import DEFAULT_LIMIT, print_console_report
from iron_laws.reporters.json_reporter import generate_json_report
from iron_laws.reporters.prompt import generate_fix_prompt


@app.command("check")
def check_command(
    path: Path = PathArg,
    fail_on: Severity | None = typer.Option(
        None,
        "--fail-on",
        "-f",
        case_sensitive=False,
        help="CI 실패 임계치 (CRITICAL, HIGH, MEDIUM, LOW). 우선순위: 이 옵션 > 설정 파일의 fail_on > HIGH",
    ),
    limit: int = LimitOpt,
    allow_empty: bool = AllowEmptyOpt,
    config: Path | None = ConfigOpt,
    search_parents: bool = SearchParentsOpt,
    baseline: Path | None = BaselineOpt,
    changed_since: str | None = ChangedSinceOpt,
    impact_since: str | None = ImpactSinceOpt,
    cache_dir: Path | None = CacheDirOpt,
    respect_gitignore: bool | None = GitignoreOpt,
    contract: Path | None = ContractOpt,
    contract_mode: str | None = ContractModeOpt,
    approvals: Path | None = ApprovalsOpt,
    allowed_signers: Path | None = AllowedSignersOpt,
    require_signed_approvals: bool = RequireSignedOpt,
    build_manifest: str | None = BuildManifestOpt,
    require_full_coverage: bool = FullCoverageOpt,
    trusted_ref: str | None = TrustedRefOpt,
    metrics: Path | None = MetricsOpt,
    max_unknown: float | None = MaxUnknownOpt,
    max_unverified: float | None = MaxUnverifiedOpt,
    max_wall_seconds: float | None = MaxWallSecondsOpt,
    package_index: Path | None = PackageIndexOpt,
    triage_model: str | None = TriageOpt,
    report_format: str = typer.Option("console", "--format", help="출력 형식 (console, json). json이면 보고서를 표준 출력에, 안내를 표준 오류에 씁니다"),
    only: str | None = OnlyOpt,
):
    """
    프로젝트의 보안 약점과 품질 결함을 신속 진단합니다. (CI/CD 적합)
    """
    if report_format not in ("console", "json"):
        raise typer.BadParameter("check의 출력 형식은 console 또는 json입니다. 다른 형식은 `iron-laws audit --format`을 쓰십시오", param_hint="--format")
    rule_ids = _rule_ids(only) if only is not None else None
    scanner = _build_scanner(ScanRequest(path, config=config, search_parents=search_parents, baseline=baseline, changed_since=changed_since, respect_gitignore=respect_gitignore, contract=contract, contract_mode=contract_mode, approvals=approvals, gates=_gates(max_unknown, max_unverified), package_index=package_index, max_wall_seconds=max_wall_seconds, allowed_signers=allowed_signers, require_signed_approvals=require_signed_approvals, build_manifest=build_manifest, require_full_coverage=require_full_coverage, trusted_ref=trusted_ref, cache_dir=cache_dir, impact_since=impact_since))
    if fail_on is not None:
        scanner.config.fail_on = fail_on
        scanner.fail_on_source = "명령행 옵션"
    report = _timed_scan(scanner, metrics, "check")
    if triage_model:
        from iron_laws.core.triage import TriageError, apply_triage

        try:
            attached = apply_triage(report, path, triage_model, getattr(scanner, "_secrets", set()), lessons=triage_lessons(report))
            err.print(f"[dim]LLM 검토 의견 {attached}건을 붙였습니다(판정은 바꾸지 않았습니다).[/dim]")
        except TriageError as e:
            err.print(f"[yellow]{escape(str(e))} 검토 의견 없이 계속합니다.[/yellow]")
    displayed = _show_only(report, rule_ids) if rule_ids is not None else report
    if report_format == "json":
        sys.stdout.write(generate_json_report(displayed) + "\n")
    else:
        print_console_report(displayed, limit)
    _check_completion(report, allow_empty)

    if not report.summary.is_passed:
        if report.summary.contract_mode == "block" and report.summary.contract_status in ("unmet", "policy_change_review"):
            err.print("[bold red]근거 계약을 충족하지 못해 점검이 실패했습니다. 지적이 없어도 요구한 분석 근거가 없으면 통과가 아닙니다.[/bold red]")
        for item in report.summary.gate_exceeded:
            err.print(f"[bold red]신뢰 지표 상한 초과: {escape(item)}. 통과로 세지 않고 사람이 재검토해야 합니다.[/bold red]")
        err.print(
            f"[bold red]오철칙 기준 미달 (등급: {report.summary.grade})로 인해 점검이 실패했습니다.[/bold red]"
        )
        if report_format == "console" and baseline is None and path.is_dir():
            _first_run_advice(report, scanner, path)
        sys.exit(1)
    sys.exit(0)


URGENT_LIMIT = 5


def _first_run_advice(report: AuditReport, scanner: AuditScanner, path: Path) -> None:
    """기준선 없이 실패했을 때, 먼저 고칠 지적과 지금 있는 지적을 기준선으로 남기는 방법을 알려 준다"""
    urgent = [v for v in report.violations if v.severity is Severity.CRITICAL and v.confidence is Confidence.CONFIRMED]
    if urgent:
        err.print(f"\n먼저 고칠 CRITICAL 확정 지적 {len(urgent)}건:")
        for v in urgent[:URGENT_LIMIT]:
            err.print(Text(f"  - {v.rule_id} {display_text(v.file_path.as_posix())}:{v.line_number}"))
        if len(urgent) > URGENT_LIMIT:
            err.print(f"  - … 외 {len(urgent) - URGENT_LIMIT}건")
    where = escape(shlex.quote(path.as_posix()))
    err.print(f"\n지금 있는 지적은 기록해 두고 새로 생긴 지적만 막으려면:\n  iron-laws baseline create {where}\n  iron-laws check {where} --baseline {DEFAULT_BASELINE_FILE}", soft_wrap=True)
    ignored = scanner.scanned_but_gitignored()
    if ignored:
        err.print(f"\n점검한 파일 가운데 {ignored}개는 .gitignore에 걸립니다. 빼고 점검하려면 --respect-gitignore를 붙이십시오.")


@app.command("audit")
def audit_command(
    path: Path = PathArg,
    output: Path | None = typer.Option(None, "--output", "-o", help="보고서 저장 파일 경로"),
    report_format: ReportFormat = typer.Option(
        ReportFormat.CONSOLE,
        "--format",
        case_sensitive=False,
        help="출력 형식 (console, markdown, json, sarif, prompt, review, gitlab-codequality, mois-report)",
    ),
    limit: int = typer.Option(DEFAULT_LIMIT, "--limit", min=0, help="console/prompt 형식의 최대 지적 수 (0이면 전부)"),
    allow_empty: bool = AllowEmptyOpt,
    config: Path | None = ConfigOpt,
    search_parents: bool = SearchParentsOpt,
    baseline: Path | None = BaselineOpt,
    changed_since: str | None = ChangedSinceOpt,
    impact_since: str | None = ImpactSinceOpt,
    cache_dir: Path | None = CacheDirOpt,
    respect_gitignore: bool | None = GitignoreOpt,
    contract: Path | None = ContractOpt,
    contract_mode: str | None = ContractModeOpt,
    approvals: Path | None = ApprovalsOpt,
    allowed_signers: Path | None = AllowedSignersOpt,
    require_signed_approvals: bool = RequireSignedOpt,
    build_manifest: str | None = BuildManifestOpt,
    require_full_coverage: bool = FullCoverageOpt,
    trusted_ref: str | None = TrustedRefOpt,
    metrics: Path | None = MetricsOpt,
    max_unknown: float | None = MaxUnknownOpt,
    max_unverified: float | None = MaxUnverifiedOpt,
    max_wall_seconds: float | None = MaxWallSecondsOpt,
    package_index: Path | None = PackageIndexOpt,
    triage_model: str | None = TriageOpt,
    standard: str | None = typer.Option(None, "--standard", help="markdown 보고서에 이 기준 팩(예: fin-selfcheck-2026, owasp-top10-2025)의 항목별 현황과 증빙 표를 더합니다"),
    batch: bool = typer.Option(False, "--batch", help="표준 입력의 scan 한 줄마다 같은 대상의 현재 상태를 점검하고 JSON 한 줄을 응답합니다"),
):
    """
    점검을 수행하고 보고서를 발행합니다. markdown 보고서에는 행안부 구현단계 49개 항목별 점검 현황이 포함됩니다.
    """
    inputs = ScanRequest(path, config=config, search_parents=search_parents, baseline=baseline, changed_since=changed_since, respect_gitignore=respect_gitignore, contract=contract, contract_mode=contract_mode, approvals=approvals, gates=_gates(max_unknown, max_unverified), package_index=package_index, max_wall_seconds=max_wall_seconds, allowed_signers=allowed_signers, require_signed_approvals=require_signed_approvals, build_manifest=build_manifest, require_full_coverage=require_full_coverage, trusted_ref=trusted_ref, cache_dir=cache_dir, impact_since=impact_since)
    if batch:
        if report_format is not ReportFormat.JSON or output is not None or standard is not None or triage_model:
            raise typer.BadParameter("--batch는 --format json과 함께 사용합니다. --output, --standard, --triage-model은 지원하지 않습니다", param_hint="--batch")
        _audit_batch(inputs, metrics, allow_empty)
        return
    if standard is not None:
        from iron_laws.standards.pack_registry import all_packs

        if standard not in {p.id for p in all_packs()}:
            err.print(f"[bold red]기준 팩을 찾을 수 없습니다: {escape(standard)} (있는 팩: {', '.join(p.id for p in all_packs())})[/bold red]")
            raise typer.Exit(2)
    scanner = _build_scanner(inputs)
    report = _timed_scan(scanner, metrics, "audit")
    if triage_model:
        from iron_laws.core.triage import TriageError, apply_triage

        try:
            attached = apply_triage(report, path, triage_model, getattr(scanner, "_secrets", set()), lessons=triage_lessons(report))
            err.print(f"[dim]LLM 검토 의견 {attached}건을 붙였습니다(판정은 바꾸지 않았습니다).[/dim]")
        except TriageError as e:
            err.print(f"[yellow]{escape(str(e))} 검토 의견 없이 계속합니다.[/yellow]")
    if report.summary.scan_status == "empty" and not allow_empty:
        _check_completion(report, allow_empty)
    _emit_report(report, scanner, report_format, output, limit, standard)
    if report.summary.scan_status == "incomplete":
        _check_completion(report, allow_empty)
    if report.summary.scan_status == "empty" and allow_empty:
        sys.exit(0)
    sys.exit(0 if report.summary.is_passed else 1)


def _audit_batch(inputs: ScanRequest, metrics: Path | None, allow_empty: bool) -> None:
    from iron_laws.core.scan_files import BatchSourceCache

    sources = BatchSourceCache()
    exit_code = 0
    for request in sys.stdin:
        if request.rstrip("\r\n") != "scan":
            err.print("[red]배치 요청은 한 줄의 scan이어야 합니다.[/red]")
            code, body = 2, "null"
        else:
            try:
                # 기준 ref는 입력 경로를 바꿀 수 있으므로 매번 원래 옵션에서 시작한다.
                scanner = _build_scanner(replace(inputs))
            except typer.Exit as error:
                code, body = error.exit_code, "null"
            else:
                scanner.batch_sources = sources
                report = _timed_scan(scanner, metrics, "audit")
                status = report.summary.scan_status
                if status == "incomplete" or (status == "empty" and not allow_empty):
                    code = 2
                else:
                    code = int(status != "empty" and not report.summary.is_passed)
                body = report.model_dump_json()
                del report, scanner
        print(f'{{"exit_code":{code},"report":{body}}}', flush=True)
        del body
        exit_code = max(exit_code, code)
    raise typer.Exit(exit_code)


@app.command("fix-prompt")
def fix_prompt_command(
    path: Path = PathArg,
    output: Path | None = typer.Option(None, "--output", "-o", help="지시문 저장 파일 경로"),
    limit: int = typer.Option(40, "--limit", min=1, help="지시문에 담을 최대 지적 수"),
    config: Path | None = ConfigOpt,
    search_parents: bool = SearchParentsOpt,
    baseline: Path | None = BaselineOpt,
    changed_since: str | None = ChangedSinceOpt,
    respect_gitignore: bool | None = GitignoreOpt,
    contract: Path | None = ContractOpt,
    contract_mode: str | None = ContractModeOpt,
    approvals: Path | None = ApprovalsOpt,
):
    """
    점검 결과를 코딩 AI에게 그대로 붙여넣을 수정 지시문으로 만듭니다. 지시문 생성이 목적이라 지적이 있어도 종료코드는 0입니다.
    """
    scanner = _build_scanner(ScanRequest(path, config=config, search_parents=search_parents, baseline=baseline, changed_since=changed_since, respect_gitignore=respect_gitignore, contract=contract, contract_mode=contract_mode, approvals=approvals))
    report = scanner.scan()
    if report.summary.scan_status == "empty":
        _check_completion(report, False)
    _write_or_print(generate_fix_prompt(report, limit), output, "수정 지시문")
    if report.summary.scan_status == "incomplete":
        _check_completion(report, False)  # 지시문은 내보내되 불완전한 점검이었음을 종료코드로 알린다


def _pilot_checkout_commit(folder: Path) -> str:
    commit = _git(["rev-parse", "--verify", "HEAD"], folder).decode("ascii").strip()
    if _git(["status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=matching", "--ignore-submodules=none"], folder):
        raise ConfigError("파일럿 검토 묶음은 변경·미추적·무시 파일이 없는 후보 커밋 체크아웃에서 발행하고 재실행하십시오")
    if any(row.startswith(b"S ") or row[:1].islower() for row in _git(["ls-files", "-v", "-z"], folder).split(b"\0")):
        raise ConfigError("파일럿 검토 묶음은 모든 추적 파일을 확인할 수 있는 체크아웃에서 실행하십시오")
    return commit


@app.command("review-bundle")
def review_bundle_command(
    path: Path = PathArg,
    approvals: Path | None = typer.Option(None, "--approvals", help="승인 기록 파일(기본 .iron-laws-approvals.jsonl)"),
    allowed_signers: Path | None = AllowedSignersOpt,
    require_signed_approvals: bool = RequireSignedOpt,
    config: Path | None = ConfigOpt,
    contract: Path | None = ContractOpt,
    baseline: Path | None = BaselineOpt,
    trusted_ref: str | None = TrustedRefOpt,
    changed_since: str | None = ChangedSinceOpt,
    impact_since: str | None = ImpactSinceOpt,
    cache_dir: Path | None = CacheDirOpt,
    fmt: str = typer.Option("markdown", "--format", help="markdown 또는 json"),
    output: Path | None = typer.Option(None, "--output", "-o", help="저장 파일"),
    metrics: Path | None = MetricsOpt,
    pilot_store: Path | None = typer.Option(None, "--pilot-store", help="파일럿 기록 파일. 주면 확인된 오승인·조사 중인 사건이 있을 때 자동 판정 경로를 닫고 필수 행동(종료코드 1)으로 돌립니다"),
    pilot_pr: str | None = typer.Option(None, "--pilot-pr", help="이 PR과 후보 커밋의 묶음 발행 또는 재실행을 파일럿에 기록합니다"),
    pilot_project: str | None = typer.Option(None, "--project", help="파일럿 PR 배정에 사용한 프로젝트 이름표"),
    compare_to: Path | None = typer.Option(None, "--compare-to", help="이전 JSON 검토 묶음과 코드·정책 해시 및 판정 근거를 비교합니다"),
    architecture_history: Path | None = typer.Option(None, "--architecture-history", help="architecture --trend가 남긴 기록과 현 구조를 비교합니다"),
    performance: Path | None = typer.Option(None, "--performance-evidence", help="별도 측정한 처리 시간과 메모리 자료(JSON)를 붙입니다"),
):
    """
    검토자에게 줄 한 묶음: 바뀐 전제, 기존 승인의 유지·무효화·판정 불가와 각 근거, 필수 행동, 남은 공백, 재현 정보.
    종료코드 0은 점검 통과와 필수 행동 없음 또는 비교 재현 성공, 1은 점검 실패·필수 행동 또는 비교 불일치, 2는 점검 불완전·입력 오류입니다.
    """
    from iron_laws.core.review_bundle import (
        build_bundle,
        compare_review_bundle,
        performance_evidence,
        render_markdown,
        replay_command,
    )

    if fmt not in ("markdown", "json"):
        err.print("[bold red]--format은 markdown 또는 json이어야 합니다.[/bold red]")
        raise typer.Exit(2)
    if pilot_pr and (pilot_store is None or fmt != "json"):
        raise typer.BadParameter("--pilot-pr에는 --pilot-store와 --format json이 필요합니다", param_hint="--pilot-pr")
    if pilot_project is not None and not pilot_pr:
        raise typer.BadParameter("--project에는 --pilot-pr가 필요합니다", param_hint="--project")
    if pilot_pr and output is not None and output.resolve() == pilot_store.resolve():
        raise typer.BadParameter("검토 묶음과 파일럿 기록 경로는 달라야 합니다", param_hint="--output")
    pilot_commit = None
    if pilot_pr:
        assignment = _pilot_call(_pilot_store(pilot_store).assignment_of, pilot_pr, project=pilot_project)
        if assignment is None or assignment["arm"] != "bundle":
            raise typer.BadParameter("검토 묶음 조건에 배정된 PR을 지정하십시오", param_hint="--pilot-pr")
        pilot_project = assignment.get("project", "")
        folder = path if path.is_dir() else path.parent
        pilot_commit = _pilot_call(_pilot_checkout_commit, folder)
    store_path = approvals or Path(DEFAULT_APPROVALS_FILE)
    scanner = _build_scanner(ScanRequest(path, config=config, changed_since=changed_since, contract=contract, approvals=store_path, collect_dependencies=True, allowed_signers=allowed_signers, require_signed_approvals=require_signed_approvals, trusted_ref=trusted_ref, baseline=baseline, cache_dir=cache_dir, impact_since=impact_since))
    report = _timed_scan(scanner, metrics, "review-bundle")
    if report.summary.scan_status != "complete":
        err.print("[bold red]점검이 끝까지 이루어지지 않아 검토 묶음이 불완전합니다(미확인을 유지로 보지 않습니다).[/bold red]")
        raise typer.Exit(2)
    args = ["iron-laws", "review-bundle", path.as_posix(), "--format", "json"]
    options = {"--approvals": approvals, "--contract": contract, "--baseline": baseline, "--config": config, "--changed-since": changed_since,
               "--impact-since": impact_since, "--trusted-ref": trusted_ref, "--allowed-signers": allowed_signers,
               "--architecture-history": architecture_history, "--performance-evidence": performance, "--pilot-store": pilot_store,
               "--project": pilot_project, "--pilot-pr": pilot_pr}
    for flag, value in options.items():
        if value is not None:
            args.extend((flag, str(value)))
    if require_signed_approvals:
        args.append("--require-signed-approvals")
    has_approval_record = scanner.approvals is not None and scanner.approvals.path.is_file()
    windows = sys.platform == "win32"
    bundle = build_bundle(report, scanner.approval_rows, changed_files=scanner.changed_files, command=replay_command(args, windows=windows), approvals_path=store_path.as_posix() if has_approval_record else None)
    bundle.reproduction.update(argv=args, command_shell="powershell" if windows else "sh")
    if pilot_commit is not None:
        bundle.reproduction.update(candidate_commit=pilot_commit, pilot_pr=pilot_pr, project=pilot_project)
    try:
        if architecture_history is not None:
            from iron_laws.architecture import diagnose, trend
            from iron_laws.architecture.metrics import collect

            root = path.resolve() if path.is_dir() else path.resolve().parent
            structure = diagnose.evaluate(collect(root, scanner.config))
            after = trend.make_record(root, structure, report)
            before = trend.previous(root, after["branch"], history=architecture_history, ruleset=after["ruleset"])
            comparable = before is not None and changed_since is None and baseline is None
            bundle.supplemental["architecture_trend"] = {
                "prior_commit": (before or {}).get("commit", ""),
                "status": "compared" if comparable else "different_scope_or_rules" if before is not None else "missing_baseline",
                "observations": trend.worsened(before, after, structure) if comparable else [],
            }
        if performance is not None:
            bundle.supplemental["performance"] = performance_evidence(json.loads(performance.read_text(encoding="utf-8")))
    except (AttributeError, ConfigError, OSError, OverflowError, TypeError, ValueError) as error:
        err.print(f"[bold red]검토 자료를 읽지 못했습니다: {escape(str(error))}[/bold red]")
        raise typer.Exit(2) from error
    if pilot_store is not None:
        from iron_laws.core.pilot import summarize

        automation = _pilot_call(summarize, _pilot_store(pilot_store))["automation"]
        if automation != "allowed":
            reason = "파일럿에서 확인된 오승인·위험한 승인 승계가 기록되어" if automation == "manual_review_only" else "파일럿에서 조사 중인 오승인 사건이 있어"
            bundle.actions.append({"kind": "manual_review_required", "target": f"pilot:{automation}", "text": f"{reason} 자동 판정 경로를 수동 검토로 전환하십시오"})
    if compare_to is not None:
        try:
            bundle.replay = compare_review_bundle(bundle, json.loads(compare_to.read_text(encoding="utf-8")))
        except (OSError, ValueError) as error:
            err.print(f"[bold red]검토 묶음을 비교하지 못했습니다: {escape(str(error))}[/bold red]")
            raise typer.Exit(2) from error
    payload = bundle.to_dict()
    if pilot_commit is not None:
        from iron_laws.core.pilot import record_bundle_execution

        if _pilot_call(_pilot_checkout_commit, folder) != pilot_commit:
            err.print("[bold red]점검 도중 후보 커밋이 바뀌었습니다.[/bold red]")
            raise typer.Exit(2)
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n" if fmt == "json" else render_markdown(bundle)
    _write_or_print(text.rstrip("\n"), output, "검토 묶음")
    if pilot_commit is not None:
        _pilot_call(record_bundle_execution, _pilot_store(pilot_store), pilot_pr, pilot_commit, payload, project=pilot_project)
    passed = bundle.replay["reproduced"] if bundle.replay is not None else report.summary.is_passed and not bundle.actions
    raise typer.Exit(0 if passed else 1)
