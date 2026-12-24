"""
코딩 에이전트 훅: 편집 직후, 종료 직전, 세션 시작 세 시점의 입력 해석과 응답 조립.
입력·응답 형식은 에이전트별 공식 훅 문서를 따른다.
- Claude Code: PostToolUse·Stop은 종료코드 2와 표준 오류로 되돌리고, SessionStart는 표준 출력 글을 문맥으로 쓴다.
  막지 않고 알리기만 할 내용은 PostToolUse의 `hookSpecificOutput.additionalContext`로 전한다.
- Codex CLI: PostToolUse·Stop은 종료코드 2와 표준 오류로 되돌리고, SessionStart는 표준 출력 글을 문맥으로 쓴다.
  apply_patch의 `tool_input.command`에 든 패치 본문에서 바뀐 파일을 읽는다.
- Cursor: afterFileEdit는 응답 통로가 없어 편집한 파일만 기록하고, stop이 `followup_message`로, sessionStart가 `additional_context`로 알린다.
작성자: 최진호
작성일: 2026-11-10
"""

import fnmatch
import glob
import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from iron_laws.core.display import UNTRUSTED_NOTE, display_text
from iron_laws.core.git_safe import run_git
from iron_laws.core.hook_protocol import AGENTS as AGENTS
from iron_laws.core.hook_protocol import HookResult as HookResult
from iron_laws.core.models import Confidence, Severity, Violation
from iron_laws.core.safe_files import private_temp_dir, replace_text

if TYPE_CHECKING:
    from iron_laws.core.baseline import Baseline
    from iron_laws.core.config import IronLawsConfig
    from iron_laws.core.models import AuditReport

logger = logging.getLogger(__name__)

EDIT_EVENTS = {"posttooluse", "afterfileedit"}
STOP_EVENTS = {"stop"}
START_EVENTS = {"sessionstart"}
PATCH_FILE_RE = re.compile(r"^\*\*\* (?:Add File|Update File|Move to): (.+?)\s*$", re.MULTILINE)
MAX_RECORDED_FILES = 200
STATE_DAYS = 7
MAX_START_TEXT = 8000
CURSOR_FOLLOWUP_LIMIT = 3
BASELINE_NAME = ".iron-laws-baseline.json"
SEVERITY_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
LOCKED_PROTECTED = (".iron-laws.yml", ".iron-laws.yaml", ".iron-laws-contract.yml", ".iron-laws-approvals*", ".iron-laws-baseline*", ".iron-laws-experience*", ".iron-laws-runner.yml")
DEFAULT_PROTECTED = (
    "CLAUDE.md", "AGENTS.md", ".cursorrules", ".cursor/rules/*", ".cursor/hooks.json",
    ".claude/settings.json", ".claude/settings.local.json", ".claude/hooks/*", ".codex/*", ".mcp.json",
)


@dataclass
class HookEvent:
    kind: str  # edit, stop, start, ignore
    session: str
    cwd: Path
    files: list[Path] = field(default_factory=list)
    continuing: bool = False  # 이 종료가 앞선 훅 응답으로 이어진 것인가


def _event_name(payload: dict, forced: str | None) -> str:
    name = forced or str(payload.get("hook_event_name") or "")
    return name.replace("-", "").replace("_", "").lower()


def _working_dir(payload: dict) -> Path:
    cwd = payload.get("cwd")
    roots = payload.get("workspace_roots")
    if not cwd and isinstance(roots, list) and roots and isinstance(roots[0], str):
        cwd = roots[0]
    return Path(str(cwd)) if cwd else Path(".")


def _patch_files(text: str) -> list[str]:
    return PATCH_FILE_RE.findall(text) if "*** Begin Patch" in text else []


def edited_paths(payload: dict) -> list[str]:
    """편집 입력에서 바뀐 파일 경로를 꺼낸다. 경로를 알 수 없는 입력은 빈 목록이다."""
    tool_input = payload.get("tool_input")
    paths: list[str] = []
    if isinstance(tool_input, dict):
        for key in ("file_path", "path"):
            if isinstance(tool_input.get(key), str) and tool_input[key]:
                paths.append(tool_input[key])
        command = tool_input.get("command")
        if not paths and isinstance(command, str):
            paths.extend(_patch_files(command))
    if not paths and isinstance(payload.get("file_path"), str) and payload["file_path"]:
        paths.append(payload["file_path"])
    return paths


def parse_event(payload: dict, forced: str | None = None) -> HookEvent:
    name = _event_name(payload, forced)
    session = str(payload.get("session_id") or payload.get("conversation_id") or "default")
    cwd = _working_dir(payload)
    if name in START_EVENTS or name == "start":
        return HookEvent("start", session, cwd)
    if name in STOP_EVENTS:
        continuing = bool(payload.get("stop_hook_active")) or int(payload.get("loop_count") or 0) >= CURSOR_FOLLOWUP_LIMIT
        return HookEvent("stop", session, cwd, continuing=continuing)
    if name and name not in EDIT_EVENTS and name != "edit":
        return HookEvent("ignore", session, cwd)
    files = []
    for raw in edited_paths(payload):
        path = Path(raw)
        files.append(path if path.is_absolute() else cwd / path)
    return HookEvent("edit", session, cwd, files)


def _state_dir() -> Path:
    """세션 상태를 두는 임시 폴더. 다른 사용자가 먼저 만들어 둔 폴더면 OSError를 낸다."""
    return private_temp_dir(f"iron-laws-hook-{getattr(os, 'getuid', lambda: 0)()}")


def _state_file(agent: str, session: str) -> Path:
    return _state_dir() / f"{agent}-{hashlib.sha256(session.encode('utf-8')).hexdigest()[:16]}.json"


def _prune_state(directory: Path) -> None:
    """STATE_DAYS일 넘게 쓰지 않은 세션의 상태 파일과 함수 색인을 지운다"""
    limit = time.time() - STATE_DAYS * 86400
    for entry in directory.glob("*.json"):
        try:
            if entry.lstat().st_mtime < limit:
                entry.unlink()
        except OSError as exc:
            logger.debug("오래된 훅 상태 파일을 지우지 못했습니다: %s", exc)


def recorded_files(agent: str, session: str) -> list[Path]:
    try:
        data = json.loads(_state_file(agent, session).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.debug("훅 상태 파일을 읽지 못해 빈 목록으로 처리합니다: %s", exc)
        return []
    return [Path(item) for item in data if isinstance(item, str)] if isinstance(data, list) else []


def record_files(agent: str, session: str, files: list[Path]) -> None:
    """세션에서 편집한 파일을 편집한 순서대로 임시 폴더에 기록한다. 다시 편집한 파일은 끝으로 옮긴다(종료 점검은 마지막 파일들을 본다).
    프로젝트 안에는 아무것도 쓰지 않는다."""
    latest = {f.as_posix() for f in files}
    merged = [p.as_posix() for p in recorded_files(agent, session) if p.as_posix() not in latest] + list(dict.fromkeys(f.as_posix() for f in files))
    try:
        replace_text(_state_file(agent, session), json.dumps(merged[-MAX_RECORDED_FILES:]))
    except OSError as exc:
        logger.debug("훅 상태 파일을 쓰지 못했습니다: %s", exc)
        return


def _git_root(folder: Path) -> Path | None:
    for candidate in (folder, *folder.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def project_root(target: Path, cwd: Path | None = None) -> Path:
    """편집한 파일이 속한 프로젝트 루트. 파일의 폴더에서 위로 올라가며 설정 파일이 있는 첫 폴더를 찾는다.
    올라가는 범위는 git 루트까지(git이 없으면 작업 폴더까지)이며, 설정 파일이 없으면 그 범위의 끝이 루트다."""
    from iron_laws.core.config import CONFIG_NAMES

    folder = target.resolve().parent
    limit = _git_root(folder)
    if limit is None and cwd is not None and folder.is_relative_to(cwd.resolve()):
        limit = cwd.resolve()
    for candidate in (folder, *folder.parents):
        if any((candidate / name).is_file() for name in CONFIG_NAMES):
            return candidate
        if candidate == limit:
            return candidate
    return folder


@dataclass
class EditScan:
    """편집한 파일들의 점검 결과"""

    found: list[tuple[Path, Violation]] = field(default_factory=list)  # 막을 지적
    reviews: list[tuple[Path, Violation]] = field(default_factory=list)  # 기준 심각도 이상이지만 확정이 아니라서 막지 않은 지적
    known: list[tuple[Path, Violation]] = field(default_factory=list)  # 세션 전에 커밋된 내용에도 있어서 막지 않은 지적
    gaps: list[tuple[Path, str]] = field(default_factory=list)  # 점검하지 못한 파일과 사유
    checked_files: list[str] = field(default_factory=list)


def _single_scan(target: Path, rel: Path, config: "IronLawsConfig", baseline: "Baseline | None") -> "AuditReport":
    from iron_laws.core.scanner import AuditScanner

    scanner = AuditScanner(target, config=config, baseline=baseline)
    scanner.single_file_rel = rel
    return scanner.scan()


def _compare_with_commit(report: "AuditReport", target: Path, root: Path, rel: Path, commit: str, config: "IronLawsConfig") -> bool:
    """commit에 든 같은 파일에도 있던 지적에 기준선 상태를 붙인다. 그 커밋에 없던 파일이면 False"""
    from iron_laws.core.baseline import apply_baseline, build_baseline
    from iron_laws.core.scanner import tool_version

    raw = _committed_bytes(root, rel.as_posix(), commit)
    if raw is None:
        return False
    before = report
    if raw != target.read_bytes():
        with tempfile.TemporaryDirectory(prefix="iron-laws-hook-") as folder:
            copy = Path(folder) / rel.name
            copy.write_bytes(raw)
            before = _single_scan(copy, rel, config.model_copy(deep=True), None)
    apply_baseline(report.violations, build_baseline(before, tool_version()), {}, {rel.as_posix()}, None)
    return True


def _scan_in_project(target: Path, cwd: Path | None, commit_of: Callable[[Path], str | None]) -> tuple["AuditReport | None", "IronLawsConfig", bool]:
    """파일 하나를 그 파일이 속한 프로젝트의 설정·기준선·상대 경로로 점검한다. 설정에서 제외한 파일이면 보고서가 None이다.
    기준선 파일이 없으면 commit_of가 알려 준 커밋의 같은 파일을 기준선으로 쓴다. 마지막 값은 그렇게 비교했는지다."""
    from iron_laws.core.baseline import load_baseline
    from iron_laws.core.config import ConfigError, load_config
    from iron_laws.core.scanner import AuditScanner

    root = project_root(target, cwd)
    config, _source = load_config(root)
    rel = target.resolve().relative_to(root)
    if AuditScanner(root, config=config.model_copy(deep=True))._matching_exclude(target.resolve()) is not None:
        return None, config, False
    baseline_path = root / BASELINE_NAME
    if baseline_path.is_file():
        try:
            return _single_scan(target, rel, config, load_baseline(baseline_path)), config, False
        except ConfigError as exc:
            logger.debug("기준선을 읽지 못해 기준선 없이 점검합니다: %s", exc)
    report = _single_scan(target, rel, config, None)
    commit = commit_of(root) if report.violations else None
    return report, config, commit is not None and _compare_with_commit(report, target, root, rel, commit, config)


def scan_edits(files: list[Path], threshold: Severity, cwd: Path | None, commit_of: Callable[[Path], str | None]) -> EditScan:
    """편집한 파일을 점검한다. 막을 지적은 프로젝트 설정의 단계(stage)와 block_review, threshold로 정한다(core/gating.py)"""
    from iron_laws.core.gating import finding_blocks, reaches_threshold, stage_policy

    result = EditScan()
    for target in files:
        if not target.is_file():
            continue
        report, config, against_commit = _scan_in_project(target, cwd, commit_of)
        if report is None:
            continue
        if report.summary.scan_status == "complete" and not any(d.kind == "parse" for d in report.diagnostics):
            result.checked_files.append(target.resolve().as_posix())
        result.gaps.extend((target, d.message) for d in report.diagnostics if d.severity == "error")
        policy = stage_policy(config.stage, threshold.value, config.block_review)
        for v in report.violations:
            blocks = finding_blocks(v, policy)
            if v.baseline_status is not None and v.baseline_status.value not in ("new", "review"):
                if blocks and against_commit:
                    result.known.append((target, v))
            elif blocks:
                result.found.append((target, v))
            elif config.stage != "prototype" and v.confidence is Confidence.REVIEW and reaches_threshold(v.severity.value, policy):
                result.reviews.append((target, v))
    return result


def _session_commit(agent: str, session: str, root: Path) -> str | None:
    """이번 세션이 이 프로젝트의 파일을 처음 고쳤을 때의 커밋. 세션 중에 커밋해도 그대로여서, 커밋한 지적이 원래 있던 지적으로 바뀌지 않는다.
    git 저장소가 아니거나 커밋이 없으면 None"""
    try:
        state = _state_file(agent, session).with_suffix(".commits.json")
    except OSError as exc:
        logger.debug("훅 상태 폴더를 쓰지 못해 커밋과 비교하지 않습니다: %s", exc)
        return None
    try:
        commits = json.loads(state.read_text(encoding="utf-8"))
    except (OSError, ValueError):  # iron-laws: ignore[IL-301] 기록이 없으면 지금 커밋을 처음 커밋으로 적는다
        commits = {}
    if isinstance(commits, dict) and isinstance(commits.get(root.as_posix()), str):
        return commits[root.as_posix()]
    try:
        done = run_git(["rev-parse", "--verify", "HEAD^{commit}"], root, text=True, timeout=10)
        if done.returncode != 0:
            return None
        commit = done.stdout.strip()
        replace_text(state, json.dumps({**(commits if isinstance(commits, dict) else {}), root.as_posix(): commit}))
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("비교할 커밋을 정하지 못했습니다: %s", exc)
        return None
    return commit


def _index_file(agent: str, session: str) -> Path:
    return _state_file(agent, session).with_suffix(".functions.json")


def _project_config(target: Path, cwd: Path | None):
    from iron_laws.core.config import load_config

    root = project_root(target, cwd)
    return root, load_config(root)[0]


def build_session_index(agent: str, session: str, cwd: Path) -> None:
    """세션 시작 때 프로젝트 함수 지문 색인을 임시 폴더에 남긴다(편집 중 새 중복 알림용). 상한을 넘으면 남기지 않는다"""
    from iron_laws.core import hook_index
    from iron_laws.core.config import ConfigError

    try:
        root, config = _project_config(cwd.resolve() / "_", cwd)
    except ConfigError as exc:
        logger.debug("설정을 읽지 못해 함수 색인을 만들지 않습니다: %s", exc)
        return
    _state_file(agent, session).with_suffix(".notes.json").unlink(missing_ok=True)  # 세션을 새로 시작하면 알린 기록과 색인을 새로 쓴다
    _index_file(agent, session).unlink(missing_ok=True)
    index = hook_index.build(root, config)
    if index is not None:
        hook_index.save(_index_file(agent, session), index)


def _first_time(agent: str, session: str, keys: list[str]) -> list[str]:
    """keys 가운데 이번 세션에서 아직 알리지 않은 것. 돌려준 것은 알린 것으로 적어 둔다"""
    try:
        seen_file = _state_file(agent, session).with_suffix(".notes.json")
    except OSError as exc:
        logger.debug("훅 상태 폴더를 쓰지 못해 알린 기록 없이 알립니다: %s", exc)
        return keys
    try:
        seen = set(json.loads(seen_file.read_text(encoding="utf-8")))
    except (OSError, ValueError):  # iron-laws: ignore[IL-301] 알린 기록이 없으면 처음 알리는 것으로 본다
        seen = set()
    fresh = [key for key in keys if key not in seen]
    if fresh:
        try:
            replace_text(seen_file, json.dumps(sorted(seen.union(fresh))))
        except OSError as exc:
            logger.debug("알린 기록을 쓰지 못했습니다: %s", exc)
    return fresh


def review_notes(agent: str, session: str, reviews: list[tuple[Path, Violation]], limit: int) -> str:
    """막지 않은 `확인 필요` 지적. 같은 지적은 세션에서 한 번만 알린다"""
    rows = {f"review:{v.finding_id or f'{v.rule_id}:{v.file_path.as_posix()}:{v.line_number}'}": v for _, v in reviews}
    fresh = [rows[key] for key in _first_time(agent, session, list(rows))]
    if not fresh:
        return ""
    lines = [f"오철칙: 막지 않은 `확인 필요` 지적이 {len(fresh)}건 있습니다. 외부 입력이 실제로 닿는지 보고, 맞으면 고치십시오.", UNTRUSTED_NOTE]
    lines += [f"- {v.rule_id} {v.severity.value} {display_text(v.file_path.as_posix())}:{v.line_number} {display_text(v.message)}" for v in fresh[:limit]]
    if len(fresh) > limit:
        lines.append(f"- … 외 {len(fresh) - limit}건")
    return "\n".join(lines) + "\n"


def known_note(agent: str, session: str, known: list[tuple[Path, Violation]]) -> str:
    """세션 전에 커밋된 내용에도 있던 지적의 건수. 파일마다 세션에서 한 번만 알린다"""
    counts = Counter((target.resolve().as_posix(), v.file_path.as_posix()) for target, v in known)
    fresh = set(_first_time(agent, session, [f"known:{full}" for full, _ in counts]))
    lines = [
        f"오철칙: {display_text(path)}에는 이번 편집 전부터 있던 지적이 {count}건 있습니다. 막지 않았으며, 목록은 `iron-laws check`로 봅니다."
        for (full, path), count in counts.items() if f"known:{full}" in fresh
    ]
    return "\n".join(lines) + "\n" if lines else ""


def duplicate_notes(agent: str, session: str, files: list[Path], threshold: Severity, cwd: Path | None) -> str:
    """이번 세션에 새로 만든 함수가 이미 있는 함수와 거의 같으면 알린다. 단계 정책이 ARC-204를 막을 때(production, 또는 threshold가 MEDIUM 이하)만 알린다.
    같은 알림은 세션에서 한 번만 한다"""
    from iron_laws.core import hook_index
    from iron_laws.core.gating import blocks, stage_policy

    try:
        index = hook_index.load(_index_file(agent, session))
    except OSError as exc:
        logger.debug("훅 상태 폴더를 쓰지 못해 새 중복을 알리지 않습니다: %s", exc)
        return ""
    if index is None:
        return ""
    hints: dict[str, str] = {}
    for target in files:
        root, config = _project_config(target, cwd)
        if not blocks("ARC-204", "MEDIUM", "CONFIRMED", "ARCHITECTURE", stage_policy(config.stage, threshold.value, config.block_review)):
            continue
        for hint in hook_index.new_duplicates(index, target, target.resolve().relative_to(root).as_posix(), config):
            key = f"{hint.path}:{hint.name}:{hint.other_path}:{hint.other_name}"
            hints.setdefault(key, f"- ARC-204 {hint.text()}")
    lines = [hints[key] for key in _first_time(agent, session, list(hints))]
    if not lines:
        return ""
    return "오철칙: 이미 있는 함수와 거의 같은 함수를 새로 만들었습니다.\n" + "\n".join(lines) + "\n"


STRUCTURE_SECONDS = 30.0


def structure_findings(files: list[Path], threshold: Severity, cwd: Path | None) -> list[tuple[Path, Violation]]:
    """종료 직전에 프로젝트 전체로 순환(ARC-203)·계층 위반(ARC-207)을 보고, 이번 세션에 편집한 파일의 지적 가운데 막을 것만 돌려준다"""
    from iron_laws.core.baseline import load_baseline
    from iron_laws.core.config import ConfigError
    from iron_laws.core.gating import finding_blocks, stage_policy
    from iron_laws.core.scanner import AuditScanner

    by_root: dict[Path, list[Path]] = {}
    for target in files:
        if target.is_file():
            by_root.setdefault(project_root(target, cwd), []).append(target)
    found: list[tuple[Path, Violation]] = []
    for root, targets in by_root.items():
        try:
            _root, config = _project_config(targets[0], cwd)
            baseline = load_baseline(root / BASELINE_NAME) if (root / BASELINE_NAME).is_file() else None
        except ConfigError as exc:
            logger.debug("구조 점검을 건너뜁니다: %s", exc)
            continue
        policy = stage_policy(config.stage, threshold.value, config.block_review)
        scoped = config.model_copy(deep=True)
        scoped.enabled_rules = ["ARC-203", "ARC-207"]
        scoped.limits.max_wall_seconds = STRUCTURE_SECONDS
        report = AuditScanner(root, config=scoped, baseline=baseline).scan()
        rels = {t.resolve().relative_to(root).as_posix(): t for t in targets}
        for v in report.violations:
            target = rels.get(v.file_path.as_posix())
            if target is None or (baseline is not None and v.baseline_status is not None and v.baseline_status.value == "existing"):
                continue
            if finding_blocks(v, policy):
                found.append((target, v))
    return found


def gap_text(gaps: list[tuple[Path, str]], limit: int) -> str:
    """점검하지 못한 파일. 지적이 없다는 결과로 보이지 않게 따로 알린다."""
    lines = [f"오철칙: 파일 {len({p for p, _ in gaps})}개를 점검하지 못했습니다. 지적이 없다는 뜻이 아닙니다."]
    lines += [f"- {display_text(p.name)}: {display_text(reason)}" for p, reason in gaps[:limit]]
    return "\n".join(lines) + "\n"


def feedback_text(found: list[tuple[Path, Violation]], threshold: Severity, limit: int, action: str) -> str:
    names = sorted({display_text(target.name) for target, _ in found})
    label = names[0] if len(names) == 1 else f"{names[0]} 외 {len(names) - 1}개 파일"
    lines = [f"오철칙: {label}에 {threshold.value} 이상 지적 {len(found)}건이 있습니다. {action}", UNTRUSTED_NOTE]
    for _, v in found[:limit]:
        lines.append(f"- {v.rule_id} {v.severity.value} {display_text(v.file_path.as_posix())}:{v.line_number} {display_text(v.message)}")
        if v.finding_id:
            lines.append(f"  지적 ID: {v.finding_id}")
        if v.how_to_fix:
            lines.append(f"  고치는 방법: {v.how_to_fix}")
    return "\n".join(lines) + "\n"


def _respond(agent: str, kind: str, text: str, event: HookEvent) -> HookResult:
    """점검 결과 글을 에이전트가 받는 형식으로 바꾼다."""
    if kind == "start":
        if agent == "cursor":
            return HookResult(0, json.dumps({"additional_context": text}, ensure_ascii=False))
        return HookResult(0, text)
    if agent == "cursor":
        return HookResult(0, json.dumps({"followup_message": text}, ensure_ascii=False))
    return HookResult(2, "", text)


def start_text(cwd: Path, threshold: Severity) -> str:
    """프로젝트 언어에 해당하는 규칙만 지침으로 내보낸다. 언어를 알 수 없으면 빈 글이다."""
    from iron_laws.core.guidelines import export_guidelines
    from iron_laws.core.support_matrix import LANG_ORDER
    from iron_laws.engine.languages import detect_language
    from iron_laws.rules.catalog import ALL_RULES

    allowed = {lang.value for lang in LANG_ORDER}
    languages: set[str] = set()
    base = cwd.resolve()
    if not base.is_dir():
        return ""
    skipped = {"node_modules", "venv", "dist", "build", "target", "vendor"}
    for root, dirs, names in os.walk(base):
        depth = len(Path(root).relative_to(base).parts)
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in skipped] if depth < 3 else []
        for name in names:
            lang = detect_language(Path(name))
            if lang is not None and lang.value in allowed:
                languages.add(lang.value)
    if not languages:
        return ""
    from iron_laws.core.config import ConfigError, load_config

    try:
        stage = load_config(project_root(base / "_", base))[0].stage
    except ConfigError as exc:
        logger.debug("설정을 읽지 못해 단계 없이 지침을 만듭니다: %s", exc)
        stage = None
    text = export_guidelines([cls() for cls in ALL_RULES], threshold, languages, Severity.HIGH, stage)
    if len(text) > MAX_START_TEXT:
        text = text[:MAX_START_TEXT].rsplit("\n", 1)[0] + "\n…(이하 생략. 전체는 `iron-laws guidelines export`)\n"
    return text


def handle(agent: str, payload: dict, threshold: Severity, limit: int, forced: str | None = None, *, confine_root: Path | None = None) -> HookResult:
    event = parse_event(payload, forced)
    if event.kind == "ignore":
        return HookResult()
    if event.kind == "start":
        try:
            _prune_state(_state_dir())
            build_session_index(agent, event.session, event.cwd)
            if payload.get("source") != "compact":  # 대화를 줄인 것은 같은 작업의 연속이므로 비교할 커밋을 그대로 둔다
                _state_file(agent, event.session).with_suffix(".commits.json").unlink(missing_ok=True)
            unusable = ""
        except OSError as exc:
            unusable = f"오철칙: 임시 폴더에 세션 상태를 저장하지 못해, 종료 직전 점검과 새 중복 알림을 하지 않습니다({display_text(str(exc))}).\n"
        text = unusable + start_text(event.cwd, threshold)
        return _respond(agent, "start", text, event) if text else HookResult()
    def commit_of(root: Path) -> str | None:
        return _session_commit(agent, event.session, root)

    if event.kind == "stop":
        if event.continuing:
            return HookResult()
        recorded = recorded_files(agent, event.session)[-50:]
        if confine_root is not None:
            recorded = [file for file in recorded if file.resolve().is_relative_to(confine_root)]
        scan = scan_edits(recorded, threshold, event.cwd, commit_of)
        found = scan.found + structure_findings(recorded, threshold, event.cwd)
        parts = [feedback_text(found, threshold, limit, "끝내기 전에 고치십시오.")] if found else []
        parts += [gap_text(scan.gaps, limit)] if scan.gaps else []
        if agent == "cursor":  # 편집 직후에 알릴 수 없었으므로 새 중복도 종료 때 알린다
            notes = duplicate_notes(agent, event.session, recorded, threshold, event.cwd)
            parts += [notes] if notes else []
        if agent == "cursor":  # 편집 직후에 알릴 수 없었으므로 종료 때 보호 경로 변경도 알린다
            root, globs = protected_globs(event.cwd)
            touched = [f for f in recorded if f.is_file() and is_protected(f, root, globs)]
            if touched:
                parts.insert(0, protected_notice(touched, root))
        if not parts:
            return HookResult()
        return _respond(agent, "stop", "".join(parts), event)
    files = [f for f in event.files if f.is_file()]
    if not files:
        return HookResult()
    record_files(agent, event.session, files)
    if agent == "cursor":
        return HookResult()  # afterFileEdit는 응답을 에이전트에 전달하지 못한다. stop에서 알린다
    root, globs = protected_globs(event.cwd)
    touched = [f for f in files if is_protected(f, root, globs)]
    scan = scan_edits(files, threshold, event.cwd, commit_of)
    parts = [protected_notice(touched, root)] if touched else []
    if scan.found:
        parts.append(feedback_text(scan.found, threshold, limit, "고친 뒤 다시 저장하십시오."))
    if scan.gaps:
        parts.append(gap_text(scan.gaps, limit))
    notes = duplicate_notes(agent, event.session, files, threshold, event.cwd)
    if notes:
        parts.append(notes)
    unblocked = known_note(agent, event.session, scan.known) + review_notes(agent, event.session, scan.reviews, limit) if parts or agent == "claude-code" else ""
    if parts:
        result = _respond(agent, "edit", "".join([*parts, unblocked]), event)
    elif unblocked:  # 종료코드 0으로 두고 참고할 내용만 에이전트에 전한다
        result = HookResult(0, json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": unblocked}}, ensure_ascii=False))
    else:
        result = HookResult()
    result.checked_files = scan.checked_files
    return result


def _committed_bytes(root: Path, rel: str, commit: str = "HEAD") -> bytes | None:
    """커밋에 든 파일 내용. git이 없거나 그 커밋에 없는 파일이면 None."""
    try:
        done = run_git(["show", f"{commit}:./{rel}"], root, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("git show를 실행하지 못했습니다: %s", exc)
        return None
    return done.stdout if done.returncode == 0 else None


def _head_text(root: Path, rel: str) -> str | None:
    raw = _committed_bytes(root, rel)
    return raw.decode("utf-8", errors="replace") if raw is not None else None


def _yaml_mapping(text: str | None) -> dict:
    import yaml

    if text is None:
        return {}
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        logger.debug("정책 파일 YAML을 읽지 못했습니다: %s", exc)
        return {}
    return data if isinstance(data, dict) else {}


def _policy_root(cwd: Path) -> tuple[Path, Path | None]:
    from iron_laws.core.config import find_config_file

    config = find_config_file(cwd, None, search_parents=True)
    return (config.parent if config is not None else cwd.resolve()), config


def protected_globs(cwd: Path) -> tuple[Path, tuple[str, ...]]:
    """(프로젝트 폴더, 보호 경로 패턴). 사용자 설정은 마지막 커밋의 내용을 쓴다. 에이전트가 같은 세션에서 설정을 고쳐 보호를 풀지 못하게 한다."""
    root, config = _policy_root(cwd)
    policies: dict = {}
    if config is not None:
        committed = _head_text(root, config.name)
        policies = (_yaml_mapping(committed if committed is not None else config.read_text(encoding="utf-8", errors="replace")).get("policies")) or {}
    extra = [g for g in policies.get("protected_paths", []) if isinstance(g, str)] if isinstance(policies, dict) else []
    excluded = {g for g in policies.get("protected_paths_exclude", []) if isinstance(g, str)} if isinstance(policies, dict) else set()
    return root, (*LOCKED_PROTECTED, *_spec_glob(root, policies), *[g for g in DEFAULT_PROTECTED if g not in excluded], *extra)


def _spec_glob(root: Path, policies) -> list[str]:
    """설정의 사용자 명세 파일(policies.custom_spec). 정제 함수를 더하면 지적이 사라지므로 설정 파일처럼 보호 목록에서 뺄 수 없다.
    상대 경로는 프로젝트 폴더 기준으로 보고, 프로젝트 밖의 파일이면 빈 목록이다."""
    spec = policies.get("custom_spec") if isinstance(policies, dict) else None
    if not isinstance(spec, str) or not spec:
        return []
    try:
        rel = (root / spec).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:  # iron-laws: ignore[IL-301] 프로젝트 밖의 명세는 에이전트 편집 대상이 아니다
        return []
    return [glob.escape(rel)]


def is_protected(path: Path, root: Path, globs: tuple[str, ...]) -> bool:
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError as exc:
        logger.debug("프로젝트 밖 경로라 보호 대상이 아닙니다: %s", exc)
        return False
    return any(fnmatch.fnmatch(rel, g) or ("/" not in g and fnmatch.fnmatch(rel.rsplit("/", 1)[-1], g)) for g in globs)


def policy_changes(path: Path, root: Path) -> list[str]:
    """설정 파일을 마지막 커밋과 비교해 탐지를 약하게 만드는 변경을 적는다. 비교할 수 없으면 빈 목록이다."""
    if path.name not in (".iron-laws.yml", ".iron-laws.yaml"):
        return []
    try:
        rel = path.resolve().relative_to(root.resolve()).as_posix()
        now = _yaml_mapping(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError) as exc:
        logger.debug("설정 파일을 비교하지 못했습니다: %s", exc)
        return []
    before_text = _head_text(root, rel)
    if before_text is None:
        return []
    before = _yaml_mapping(before_text)
    notes: list[str] = []
    order = {s.value: i for i, s in enumerate(SEVERITY_ORDER)}
    old_fail, new_fail = str(before.get("fail_on", "HIGH")).upper(), str(now.get("fail_on", "HIGH")).upper()
    if order.get(new_fail, 0) > order.get(old_fail, 0):
        notes.append(f"fail_on을 {old_fail}에서 {new_fail}로 올렸습니다(차단 기준이 느슨해짐)")
    stages = ("prototype", "launch", "production")
    old_stage, new_stage = before.get("stage"), now.get("stage")
    if old_stage in stages and (new_stage not in stages or stages.index(new_stage) < stages.index(old_stage)):
        notes.append(f"단계를 {old_stage}에서 {new_stage or '(없음)'}로 낮췄습니다(통과를 막는 지적이 줄어듦)")
    if before.get("block_review") and not now.get("block_review"):
        notes.append("block_review를 껐습니다('확인 필요' 지적이 더는 통과를 막지 않음)")
    for key, label in (("excludes", "점검 제외 경로"), ("disabled_rules", "끈 규칙")):
        added = sorted(set(map(str, now.get(key) or [])) - set(map(str, before.get(key) or [])))
        if added:
            notes.append(f"{label} 추가: {', '.join(added)}")
    for key, value in (now.get("limits") or {}).items() if isinstance(now.get("limits"), dict) else []:
        old = (before.get("limits") or {}).get(key) if isinstance(before.get("limits"), dict) else None
        if isinstance(value, (int, float)) and isinstance(old, (int, float)) and value > old and not key.startswith("min"):
            notes.append(f"limits.{key}를 {old}에서 {value}로 올렸습니다")
    old_policies, new_policies = before.get("policies") or {}, now.get("policies") or {}
    if isinstance(old_policies, dict) and isinstance(new_policies, dict):
        lost = sorted(set(map(str, old_policies.get("protected_paths") or [])) - set(map(str, new_policies.get("protected_paths") or [])))
        if lost:
            notes.append(f"보호 경로 제거: {', '.join(lost)}")
        gained = sorted(set(map(str, new_policies.get("protected_paths_exclude") or [])) - set(map(str, old_policies.get("protected_paths_exclude") or [])))
        if gained:
            notes.append(f"보호 경로 제외 추가: {', '.join(gained)}")
    return notes


def protected_notice(files: list[Path], root: Path) -> str:
    lines = ["오철칙: 에이전트가 정책·지침 파일을 고쳤습니다. 사용자가 이 파일을 고치라고 요청한 것이 아니면 되돌리고, 요청한 것이면 변경 내용을 사용자에게 알리십시오."]
    for path in files:
        try:
            rel = path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:  # iron-laws: ignore[IL-301] 점검 폴더 밖의 파일은 상대 경로가 없으니 파일 이름만 알린다
            rel = path.name
        lines.append(f"- {rel}")
        lines.extend(f"  {note}" for note in policy_changes(path, root))
    return "\n".join(lines) + "\n"
