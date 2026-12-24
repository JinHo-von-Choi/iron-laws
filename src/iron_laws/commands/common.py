"""
오철칙 (Iron Laws) CLI Application
작성자: 최진호
작성일: 2026-10-04
"""

import subprocess
import sys
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

from iron_laws.core.approvals import (
    ApprovalStore,
)
from iron_laws.core.baseline import (
    Baseline,
    load_baseline,
)
from iron_laws.core.config import ConfigError, InputPathError
from iron_laws.core.contract import load_contract
from iron_laws.core.display import display_text
from iron_laws.core.git_safe import run_git
from iron_laws.core.models import AuditReport
from iron_laws.core.scan_options import ScanOptions
from iron_laws.core.scanner import AuditScanner, tool_version
from iron_laws.core.trusted_ref import TrustedRef
from iron_laws.reporters.console import DEFAULT_LIMIT, print_console_report
from iron_laws.reporters.json_reporter import generate_json_report
from iron_laws.reporters.markdown import generate_markdown_report
from iron_laws.reporters.prompt import generate_fix_prompt
from iron_laws.reporters.review import generate_review_report
from iron_laws.reporters.sarif import generate_sarif_report

app = typer.Typer(
    name="iron-laws",
    help="오철칙 (五鐵則) - SI 감리에서 자주 지적되는 항목을 정리한 소스코드 보안·품질 점검 CLI",
    add_completion=False,
)
regression_app = typer.Typer(help="결함을 구별하는 최소 회귀시험: 제안 → 사람이 확인 → 격리 환경에서 원본 실패·후보 통과·mutant 재실패 검증")
approvals_app = typer.Typer(help="사람의 검토 승인 기록: 사유·전제를 남기고, 코드가 승인 전제를 바꾸면 관련 승인만 다시 검토하게 합니다")
baseline_app = typer.Typer(help="기준선(baseline): 이미 알려진 지적을 승인된 부채로 기록하고 새 지적만 걸러 냅니다")
feedback_app = typer.Typer(help="'확인 필요' 지적의 검토 결과(채택·오탐·소요 시간)를 기록하고 모아 봅니다")
pilot_app = typer.Typer(help="파일럿 준비: 조건 교차 배정, 검토 시간·위험 수용 기록, 요약(로컬 파일만 쓰며 외부로 보내지 않습니다)")
evidence_app = typer.Typer(help="근거 검증: 점검 보고서·검증 기록이 서로 모순되지 않는지 엔진과 독립으로 확인하고, 이전 형식 기록을 옮깁니다")
app.add_typer(regression_app, name="regression")
app.add_typer(approvals_app, name="approvals")
app.add_typer(baseline_app, name="baseline")
app.add_typer(feedback_app, name="feedback")
app.add_typer(evidence_app, name="evidence")
app.add_typer(pilot_app, name="pilot")
index_app = typer.Typer(help="오프라인 패키지 색인: 사용자가 받아 둔 레지스트리 이름 목록을 의존성 이름 점검용 색인으로 바꿉니다(네트워크를 쓰지 않습니다)")
app.add_typer(index_app, name="index")
spec_app = typer.Typer(help="사용자 명세: 프로젝트 고유의 소스·싱크·정제 함수 초안을 만들고, 사람이 채운 예제로 확인합니다")
app.add_typer(spec_app, name="spec")
experience_app = typer.Typer(help="교훈 저장소: 채택한 명세와 규칙에 대한 교훈을 남기고 다음 명세·검토에 씁니다")
app.add_typer(experience_app, name="experience")
guidelines_app = typer.Typer(help="지침 강제 대응표: 규칙을 코딩 에이전트 지침으로 내보내고, 지침 문장마다 무엇이 그것을 강제하는지 보여 줍니다")
app.add_typer(guidelines_app, name="guidelines")


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"iron-laws {tool_version()}")
        raise typer.Exit()


@app.callback()
def _main_options(version: bool = typer.Option(False, "--version", callback=_print_version, is_eager=True, help="버전을 출력하고 끝냅니다")) -> None:
    """오철칙 (五鐵則) - SI 감리에서 자주 지적되는 항목을 정리한 소스코드 보안·품질 점검 CLI"""


console = Console()  # 사람이 읽는 본문(표·보고서)은 stdout
err = Console(stderr=True)  # 상태·오류 메시지는 stderr. JSON·SARIF 같은 기계용 stdout을 오염시키지 않는다

BASIS_NONE = "오철칙 자체 품질 규칙 (참고 가이드 항목 외)"
FEEDBACK_FILE = ".iron-laws-feedback.jsonl"
PathArg = typer.Argument(Path("."), help="점검할 프로젝트 디렉터리 또는 파일 경로")
AllowEmptyOpt = typer.Option(
    False, "--allow-empty", help="점검할 파일이 하나도 없어도 오류로 보지 않습니다 (결과에는 '점검 없음'으로 표시)"
)
LimitOpt = typer.Option(DEFAULT_LIMIT, "--limit", min=0, help="화면에 표시할 최대 지적 수 (0이면 전부)")
OnlyOpt = typer.Option(None, "--only", help="이 규칙의 지적만 표시합니다. 쉼표로 여러 개를 적습니다(예: IL-501,IL-504). 통과 여부는 전체 지적으로 정합니다")
ConfigOpt = typer.Option(None, "--config", help="사용할 설정 파일. 지정하면 점검 폴더의 .iron-laws.yml보다 우선합니다")
SearchParentsOpt = typer.Option(
    False, "--search-parents", help="점검 폴더에 설정 파일이 없으면 상위 폴더에서 찾습니다 (기본은 찾지 않음)"
)
BaselineOpt = typer.Option(
    None, "--baseline", help="기준선 파일. 지정하면 기준선에 없던 새 지적과 재검토 대상만 통과·실패에 반영합니다"
)
GitignoreOpt = typer.Option(
    None,
    "--respect-gitignore/--ignore-gitignore",
    help=".gitignore에 걸리는 파일과 폴더를 점검하지 않습니다 (기본은 점검). --ignore-gitignore로 설정의 값을 되돌립니다. 설정의 respect_gitignore와 같습니다",
)
ContractOpt = typer.Option(
    None, "--contract", help="근거 계약 파일(신뢰 정책). 보안 관심 지점에 요구하는 분석 근거를 선언하며, 충족 여부가 보고서에 남습니다"
)
ContractModeOpt = typer.Option(
    None, "--contract-mode", help="계약 모드를 덮어씁니다: report(공백을 모으기만 함) 또는 block(필수 범위 미충족이면 실패)"
)
MetricsOpt = typer.Option(
    None, "--metrics", help="이번 점검의 집계값(건수·시간·식별 해시만)을 이 파일에 한 줄 남깁니다. 경로·코드·메시지는 담지 않으며 기본은 꺼짐입니다"
)
ApprovalsOpt = typer.Option(
    None, "--approvals", help="승인 기록 파일. 지정하면 전제가 유지되는 유효한 승인만 받아들이고, 전제가 바뀐 승인은 다시 검토 대상으로 셉니다"
)
AllowedSignersOpt = typer.Option(
    None, "--allowed-signers", help="승인 서명을 확인할 OpenSSH 허용 서명자 목록. 주면 서명이 틀린 승인은 쓰지 않습니다"
)
BuildManifestOpt = typer.Option(
    None, "--build-manifest", help="분석한 파일과 대조할 외부 파일 목록: auto(git 저장소면 git), git, tsc, go, file:<목록 파일>. 사유 없이 빠진 파일을 알립니다"
)
FullCoverageOpt = typer.Option(
    False, "--require-full-coverage", help="파일 목록 대조에서 사유 없이 빠진 파일이 있거나 대조하지 못하면 점검을 끝내지 못한 것으로 봅니다(종료코드 2)"
)
RequireSignedOpt = typer.Option(
    False, "--require-signed-approvals", help="서명이 없는 승인도 쓰지 않습니다(--allowed-signers 필요)"
)
TriageOpt = typer.Option(
    None, "--triage-model", help="'확인 필요' 지적에 LLM 검토 의견을 붙일 명령(표준 입력으로 지시문을 받아 JSON을 출력). 예: \"claude -p\". 비밀값을 가린 코드 조각을 그 명령에 보냅니다. 판정은 바꾸지 않습니다"
)
PackageIndexOpt = typer.Option(
    None, "--package-index", help="오프라인 패키지 색인 폴더(iron-laws index build로 만든 것). 의존성 이름이 레지스트리에 없거나 최근 게시된 패키지면 확인 필요로 알립니다"
)
TrustedRefOpt = typer.Option(
    None,
    "--trusted-ref",
    help="정책(설정·기준선·승인·계약·.gitignore·억제 주석)을 이 git 기준(예: origin/main)에서 읽습니다. 점검하는 브랜치가 바꾼 정책은 적용하지 않고 차이만 알립니다. PR 점검에 씁니다",
)
ChangedSinceOpt = typer.Option(
    None, "--changed-since", help="이 git 기준(브랜치·커밋)보다 바뀐 파일의 지적만 표시합니다. 전체 점검과 정기적으로 대조하십시오"
)
CacheDirOpt = typer.Option(None, "--cache-dir", help="저장소 밖의 개인 디렉터리에 파일 단위 구조 규칙의 결과를 재사용합니다")
ImpactSinceOpt = typer.Option(None, "--impact-since", help="기준 커밋 이후 변경과 Java 역참조 범위를 보여 줍니다. 통과 여부는 전체 지적으로 판정합니다")


MaxUnknownOpt = typer.Option(
    None,
    "--max-analysis-unknown-rate",
    min=0.0,
    max=1.0,
    help="계약 범위 안 보안 관심 지점 중 해석 미확정·미지원·예산 초과 비율의 상한(0~1). 넘으면 통과가 아니라 재검토로 판정합니다",
)
MaxUnverifiedOpt = typer.Option(
    None,
    "--max-unverified-rule-language-rate",
    min=0.0,
    max=1.0,
    help="이번 점검에 적용된 (규칙, 언어) 조합 중 양성·음성 시험이 모두 있지 않은 조합 비율의 상한(0~1). 넘으면 통과가 아니라 재검토로 판정합니다",
)
MaxWallSecondsOpt = typer.Option(
    None,
    "--max-wall-seconds",
    help="점검 시간 상한(초). 넘으면 점검이 끝까지 되지 않은 것으로 보고 통과로 보지 않습니다. 설정의 limits.max_wall_seconds와 같습니다",
)


def _gates(max_unknown: float | None, max_unverified: float | None) -> dict[str, float] | None:
    gates = {k: v for k, v in (("max_analysis_unknown_rate", max_unknown), ("max_unverified_rule_language_rate", max_unverified)) if v is not None}
    return gates or None


FAMILY_RULE_IDS = frozenset({"IL-501", "IL-502", "IL-503", "IL-504"})


def experience_lessons(rule_id: str = "", families: set[str] | None = None) -> list[str]:
    """남겨 둔 활성 교훈을 읽는다. 기록을 못 읽으면 조용히 넘어가지 않고 알린다."""
    from iron_laws.core.config import ConfigError
    from iron_laws.core.experience import DEFAULT_EXPERIENCE_FILE, STATE_ACTIVE, ExperienceStore
    from iron_laws.rules.catalog import get_active_rules

    try:
        store = ExperienceStore(Path(DEFAULT_EXPERIENCE_FILE))
    except ConfigError as e:
        err.print(f"[yellow]교훈 기록을 읽지 못해 교훈을 쓰지 못했습니다: {escape(str(e))}[/yellow]")
        return []
    versions = {r.rule_id: r.version for r in get_active_rules()}
    lessons: dict[str, None] = {}  # 처음 나온 순서를 지키며 같은 교훈을 한 번만 담는다
    for item in store.entries(rule_versions=versions):
        if item.state != STATE_ACTIVE:
            continue
        if rule_id and item.entry.rule_id != rule_id:
            continue
        if families is not None and item.entry.family not in families and item.entry.rule_id not in FAMILY_RULE_IDS:
            continue
        lessons.setdefault(item.entry.lesson)
    return list(lessons)


def triage_lessons(report) -> dict[str, list[str]]:
    """검토 의견 요청에 붙일 교훈: '확인 필요' 지적의 규칙마다 남겨 둔 활성 교훈(최대 3개)"""
    from iron_laws.core.models import Confidence

    rule_ids = sorted({v.rule_id for v in report.violations if v.confidence is Confidence.REVIEW})
    return {rule_id: experience_lessons(rule_id)[:3] for rule_id in rule_ids}


class ReportFormat(StrEnum):
    CONSOLE = "console"
    MARKDOWN = "markdown"
    JSON = "json"
    SARIF = "sarif"
    PROMPT = "prompt"
    REVIEW = "review"
    GITLAB = "gitlab-codequality"
    MOIS = "mois-report"


def _tool_version() -> str:
    return tool_version()


def _git(args: list[str], cwd: Path) -> bytes:
    try:
        result = run_git(args, cwd, check=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise ConfigError(f"git 명령을 실행하지 못했습니다 (git {' '.join(args)}): {e}") from e
    return result.stdout


def _nul_paths(raw: bytes) -> list[str]:
    """`-z` 출력은 경로를 NUL로 구분하므로 한글·공백·탭·개행·인용부호가 들어 있어도 이스케이프 없이 온전하다."""
    return [chunk.decode("utf-8", errors="surrogateescape") for chunk in raw.split(b"\0") if chunk]


def _changed_files(root: Path, ref: str, *, include_removed: bool = False) -> set[str]:
    """ref 이후 바뀐 파일(추적 중인 변경, 스테이징된 파일, 새 파일)을 점검 루트 기준 상대 경로로 돌려준다."""
    if ref.startswith("-"):
        raise ConfigError(f"--changed-since 값이 옵션처럼 보입니다: {ref!r} (브랜치·커밋 이름을 지정하십시오)")
    folder = root if root.is_dir() else root.parent
    top = Path(_git(["rev-parse", "--show-toplevel"], folder).decode("utf-8", errors="surrogateescape").strip())
    filters = ["--no-renames", "--diff-filter=ACDMRT"] if include_removed else ["--diff-filter=ACMRT"]
    names = _nul_paths(_git(["diff", "--name-only", "-z", *filters, ref, "--"], folder))
    names += _nul_paths(_git(["ls-files", "-z", "--full-name", "--others", "--exclude-standard"], folder))
    base = root.resolve() if root.is_dir() else root.resolve().parent
    changed: set[str] = set()
    for name in names:
        try:
            changed.add((top / name).resolve().relative_to(base).as_posix())
        except ValueError:  # 점검 폴더 밖의 변경은 이번 점검 대상이 아니다  # iron-laws: ignore[IL-301] 점검 폴더 밖의 변경은 이번 점검 대상이 아니다
            continue
    return changed


def _renamed_paths(root: Path, ref: str) -> list[tuple[str, str]]:
    """ref 이후 이름이 바뀐(옮겨진) 파일의 (이전 경로, 새 경로). 점검 루트 기준 상대 경로이며, 둘 다 루트 안에 있을 때만 돌려준다.
    승인·보고서·검토 묶음이 같은 범위 계약을 쓰도록 변경 파일 목록과 함께 보고서에 남긴다."""
    folder = root if root.is_dir() else root.parent
    top = Path(_git(["rev-parse", "--show-toplevel"], folder).decode("utf-8", errors="surrogateescape").strip())
    fields = _nul_paths(_git(["diff", "--name-status", "-z", "-M", "--diff-filter=R", ref, "--"], folder))
    base = root.resolve() if root.is_dir() else root.resolve().parent
    pairs: list[tuple[str, str]] = []
    for index in range(0, len(fields) - 2, 3):  # `R100 이전 새` 세 칸이 한 항목이다
        try:
            old = (top / fields[index + 1]).resolve().relative_to(base).as_posix()
            new = (top / fields[index + 2]).resolve().relative_to(base).as_posix()
        except ValueError:  # iron-laws: ignore[IL-301] 점검 폴더 밖으로 옮긴 파일은 경로 쌍에 넣지 않는다
            continue
        pairs.append((old, new))
    return sorted(pairs)


@dataclass
class ScanRequest:
    """명령행에서 받은 점검 입력. 경로로 받은 기준선·계약·승인 기록은 _build_scanner가 읽는다."""

    path: Path
    config: Path | None = None
    search_parents: bool = False
    baseline: Path | None = None
    changed_since: str | None = None
    respect_gitignore: bool | None = None
    contract: Path | None = None
    contract_mode: str | None = None
    approvals: Path | None = None
    collect_dependencies: bool = False
    gates: dict[str, float] | None = None
    package_index: Path | None = None
    max_wall_seconds: float | None = None
    allowed_signers: Path | None = None
    require_signed_approvals: bool = False
    build_manifest: str | None = None
    require_full_coverage: bool = False
    trusted_ref: str | None = None
    cache_dir: Path | None = None
    impact_since: str | None = None


def _trusted_inputs(inputs: ScanRequest) -> TrustedRef:
    """기준 ref의 정책 파일로 입력을 바꾼다. 바꾼 내용과 적용하지 않은 변경은 표준 오류로 알린다."""
    from iron_laws.core.trusted_ref import prepare

    trusted = prepare(inputs.path, inputs.trusted_ref, _changed_files(inputs.path, inputs.trusted_ref))
    inputs.config = trusted.config_file(inputs.config)
    inputs.search_parents = False
    for name, label in (("baseline", "기준선"), ("contract", "계약 파일"), ("approvals", "승인 기록"), ("allowed_signers", "서명자 목록")):
        value = getattr(inputs, name)
        if value is not None:
            setattr(inputs, name, trusted.policy_file(value, label))
    err.print(f"[dim]기준 ref {escape(inputs.trusted_ref)}의 정책으로 점검합니다.[/dim]")
    return trusted


def _build_scanner(inputs: ScanRequest) -> AuditScanner:
    """명령행 입력으로 점검기를 만든다. 설정·입력 오류는 종료코드 2로 끝낸다."""
    trusted: TrustedRef | None = None
    try:
        if inputs.impact_since and inputs.changed_since:
            raise ConfigError("--impact-since와 --changed-since를 함께 지정할 수 없습니다")
        trusted = _trusted_inputs(inputs) if inputs.trusted_ref else None
        loaded_contract = None
        if inputs.contract is not None:
            loaded_contract, _digest = load_contract(inputs.contract)
        if inputs.contract_mode is not None:
            if inputs.contract_mode not in ("report", "block"):
                raise ConfigError("--contract-mode는 report 또는 block이어야 합니다")
            from iron_laws.core.contract import default_contract

            loaded_contract = loaded_contract or default_contract()
            loaded_contract.mode = "block" if inputs.contract_mode == "block" else "report"
        loaded: Baseline | None = load_baseline(inputs.baseline) if inputs.baseline else None
        changed = _changed_files(inputs.path, inputs.changed_since) if inputs.changed_since else None
        renames = _renamed_paths(inputs.path, inputs.changed_since) if inputs.changed_since else None
        options = ScanOptions(
            root_path=inputs.path,
            config_path=inputs.config,
            search_parents=inputs.search_parents,
            baseline=loaded,
            changed_files=changed,
            changed_since=inputs.changed_since,
            renames=renames,
            gates=inputs.gates,
            respect_gitignore=inputs.respect_gitignore,
            contract=loaded_contract,
            contract_source=(str(inputs.contract) if inputs.contract else "기본값") + (f" (모드 {inputs.contract_mode}는 명령행)" if inputs.contract_mode else ""),
            contract_path=inputs.contract,
            approvals=ApprovalStore(inputs.approvals, inputs.allowed_signers, inputs.require_signed_approvals) if inputs.approvals else None,
            collect_dependencies=inputs.collect_dependencies,
            build_manifest=inputs.build_manifest,
            require_full_coverage=inputs.require_full_coverage,
            trusted_ref=trusted,
        )
        scanner = AuditScanner.from_options(options)
        if inputs.max_wall_seconds is not None:
            scanner.config.limits.max_wall_seconds = inputs.max_wall_seconds  # 명령행 옵션이 설정 파일보다 우선한다
        if inputs.package_index is not None:
            if not (inputs.package_index / "manifest.json").is_file():
                raise ConfigError(f"패키지 색인 폴더에 manifest.json이 없습니다: {inputs.package_index}")
            scanner.config.policies.package_index = str(inputs.package_index)  # 명령행 옵션이 설정 파일보다 우선한다
            if trusted is not None:
                trusted.policy_originals.pop("package_index", None)
                trusted.policy_paths(scanner.config.policies, scanner.root_path)
        if inputs.cache_dir is not None:
            from iron_laws.core.rule_cache import CacheConfig

            stated = trusted.config_for_digest(scanner.config) if trusted is not None else scanner.config  # 기준 ref 사본의 임시 경로로 캐시를 나누지 않는다
            scanner.file_cache = CacheConfig.prepare(inputs.cache_dir, inputs.path, stated)
        if inputs.impact_since:
            from iron_laws.core.impact import read_impact

            folder = inputs.path if inputs.path.is_dir() else inputs.path.parent
            base = _git(["rev-parse", "--verify", "--end-of-options", f"{inputs.impact_since}^{{commit}}"], folder).decode("ascii").strip()
            impact_paths = _changed_files(inputs.path, base, include_removed=True)
            scanner.impact_input = read_impact(inputs.path, base, impact_paths)
        _print_trusted_notes(trusted)
        _warn_stale_index(scanner)
        return scanner
    except ConfigError as e:
        _print_trusted_notes(trusted)
        label = "입력 오류" if isinstance(e, InputPathError) else "설정 오류"
        err.print(f"[bold red]{label}: {escape(str(e))}[/bold red]")
        raise typer.Exit(2) from e


def _print_trusted_notes(trusted: TrustedRef | None) -> None:
    """기준 ref의 정책으로 바꾼 내용과 적용하지 않은 변경을 표준 오류로 알린다."""
    for note in trusted.notes if trusted is not None else []:
        err.print(f"[yellow]- {escape(display_text(note))}[/yellow]")


def _warn_stale_index(scanner: AuditScanner) -> None:
    """색인 수집 시각이 오래되었으면 표준 오류로 알린다. 보고서에는 쓰지 않는다(같은 입력이면 같은 보고서를 유지하려고 실행 날짜를 판정에 쓰지 않는다)."""
    from datetime import date

    from iron_laws.deps.package_index import PackageIndexError, load_index

    location, limit_days = scanner.config.policies.package_index, scanner.config.policies.package_index_max_age_days
    if not location or limit_days == 0:
        return
    try:
        index = load_index(location)
    except PackageIndexError:  # iron-laws: ignore[IL-301] 색인을 읽지 못한 사유는 점검 진단(package_index)이 알린다
        return
    for name, eco in sorted(index.ecosystems.items()):
        age = (date.today() - eco.collected_at).days
        if age > limit_days:
            err.print(f"[yellow]패키지 색인({name})이 {age}일 전에 수집되었습니다. 새로 올라온 패키지를 놓칠 수 있으니 `iron-laws index fetch`로 갱신하십시오.[/yellow]")


def _check_completion(report: AuditReport, allow_empty: bool) -> None:
    """점검이 끝까지 이루어지지 않았으면 통과로 보지 않는다. 경로 오타·제외 설정 실수·규칙 오류를 CI가 놓치지 않게 한다."""
    status = report.summary.scan_status
    if status == "empty":
        if allow_empty:
            report.summary.is_passed = True
            return
        err.print(
            "[bold red]점검한 파일이 없습니다. 경로, 제외 설정, 확장자 설정을 확인하세요. "
            "의도한 경우 --allow-empty를 붙이세요.[/bold red]"
        )
        raise typer.Exit(2)
    if status == "incomplete":
        errors = [d for d in report.diagnostics if d.severity == "error"]
        err.print(f"[bold red]점검이 끝까지 이루어지지 않았습니다 (오류 {len(errors)}건). 통과로 판정하지 않습니다.[/bold red]")
        for d in errors[:10]:
            where = f"{d.file_path}: " if d.file_path else ""
            err.print(f"  - {escape(where + d.message)}")
        raise typer.Exit(2)


def _rule_ids(text: str) -> list[str]:
    """--only에 적은 규칙 ID. 없는 규칙이면 입력 오류로 끝낸다. 오타 때문에 지적이 없는 것처럼 보이지 않게 한다"""
    from iron_laws.rules.catalog import ALL_RULES

    known = {rule.rule_id for rule in ALL_RULES}
    ids = list(dict.fromkeys(part.strip().upper() for part in text.split(",") if part.strip()))
    unknown = [rule_id for rule_id in ids if rule_id not in known]
    if unknown or not ids:
        raise typer.BadParameter(f"없는 규칙입니다: {', '.join(unknown) or '(빈 값)'}. 규칙 ID는 `iron-laws rules`로 봅니다", param_hint="--only")
    return ids


def _show_only(report: AuditReport, ids: list[str]) -> AuditReport:
    """고른 규칙의 지적만 담은 표시용 보고서. 집계와 통과 여부는 전체 지적의 것을 그대로 둔다"""
    shown = [v for v in report.violations if v.rule_id in ids]
    display = {"rules": ids, "shown": len(shown), "hidden": len(report.violations) - len(shown)}
    return report.model_copy(update={"violations": shown, "metadata": {**report.metadata, "display_filter": display}})


def _timed_scan(scanner: AuditScanner, metrics: Path | None, command: str) -> AuditReport:
    """점검을 실행하고, --metrics가 있으면 집계값 한 줄을 로컬 파일에 남긴다(경로·코드·메시지는 담지 않는다)."""
    started = time.monotonic()
    report = scanner.scan()
    if metrics is not None:
        from iron_laws.core.metrics import append_metrics, metrics_record

        try:
            append_metrics(metrics, metrics_record(report, time.monotonic() - started, command))
        except OSError as e:
            err.print(f"[yellow]계측 기록을 쓰지 못했습니다: {escape(str(e))}[/yellow]")
    return report


def _write_or_print(content: str, output: Path | None, label: str) -> None:
    if output:
        output.write_text(content, encoding="utf-8")
        err.print(f"[bold green]{label} 저장 완료: {output}[/bold green]")
    else:
        sys.stdout.write(content + "\n")


def _emit_report(
    report: AuditReport,
    scanner: AuditScanner,
    report_format: ReportFormat,
    output: Path | None,
    limit: int,
    standard: str | None = None,
) -> None:
    if report_format is ReportFormat.CONSOLE:
        print_console_report(report, limit)
        if output:
            output.write_text(generate_markdown_report(report, scanner.rules, standard), encoding="utf-8")
            err.print(f"[bold green]보고서가 파일에 저장되었습니다: {output}[/bold green]")
    elif report_format is ReportFormat.MARKDOWN:
        _write_or_print(generate_markdown_report(report, scanner.rules, standard), output, "보고서")
    elif report_format is ReportFormat.JSON:
        _write_or_print(generate_json_report(report), output, "JSON 보고서")
    elif report_format is ReportFormat.SARIF:
        _write_or_print(generate_sarif_report(report, scanner.rules, _tool_version()), output, "SARIF 보고서")
    elif report_format is ReportFormat.MOIS:
        from iron_laws.reporters.mois_report import (
            generate_mois_report,
            write_mois_docx,
            write_mois_hwpx,
        )

        writers = {".docx": write_mois_docx, ".hwpx": write_mois_hwpx}
        if output is not None and output.suffix.lower() in writers:
            try:
                writers[output.suffix.lower()](report, scanner.rules, output)
            except RuntimeError as e:
                err.print(f"[bold red]{escape(str(e))}[/bold red]")
                raise typer.Exit(2) from e
            err.print(f"[bold green]감리 대응 보고서가 저장되었습니다: {output}[/bold green]")
        else:
            _write_or_print(generate_mois_report(report, scanner.rules), output, "감리 대응 보고서")
    elif report_format is ReportFormat.GITLAB:
        from iron_laws.reporters.gitlab import generate_gitlab_report

        _write_or_print(generate_gitlab_report(report), output, "GitLab Code Quality 보고서")
    elif report_format is ReportFormat.REVIEW:
        _write_or_print(generate_review_report(report, scanner.rules, _tool_version()), output, "검토 의견서")
    else:
        _write_or_print(generate_fix_prompt(report, limit if limit > 0 else 10_000), output, "수정 지시문")
