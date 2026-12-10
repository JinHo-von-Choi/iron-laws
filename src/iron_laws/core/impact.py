"""기준·후보 Java 소스에서 검토할 파일의 역참조 범위를 구한다."""

import logging
import re
import subprocess
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from iron_laws.core.config import ConfigError
from iron_laws.core.git_safe import run_git
from iron_laws.engine.languages import Lang, query_nodes
from iron_laws.engine.source import SourceFile

logger = logging.getLogger(__name__)
_TYPES = ("class_declaration", "enum_declaration", "interface_declaration", "record_declaration", "annotation_type_declaration")
_IDENTIFIER = re.compile(r"[\w$]+")
_DYNAMIC = re.compile(r"\b(?:Class\s*\.\s*forName|loadClass|ServiceLoader|Proxy\s*\.\s*newProxyInstance)\s*[.(]")
_MAX_BASE_BLOB = 2_000_000


@dataclass(frozen=True)
class ImpactInput:
    baseline: str
    candidate_head: str
    changed: frozenset[str]
    old_sources: tuple[tuple[str, str], ...]
    missing_baseline: bool = False


def read_impact(root: Path, ref: str, changed: set[str]) -> ImpactInput:
    folder = root if root.is_dir() else root.parent
    try:
        top = Path(run_git(["rev-parse", "--show-toplevel"], folder, check=True, text=True).stdout.strip()).resolve()
        base = run_git(["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"], folder, check=True, text=True).stdout.strip()
        head = run_git(["rev-parse", "--verify", "HEAD"], folder, check=True, text=True).stdout.strip()
    except (OSError, subprocess.SubprocessError) as error:
        raise ConfigError("영향 범위의 기준·후보 커밋을 확인하지 못했습니다") from error
    previous = []
    missing_baseline = False
    for changed_path in sorted(changed):
        if PurePosixPath(changed_path).suffix != ".java":
            continue
        rel = (folder.resolve() / changed_path).relative_to(top).as_posix()
        address = f"{base}:{rel}"
        try:
            size = run_git(["cat-file", "-s", address], top, text=True)
            if size.returncode != 0:
                continue  # 기준 커밋에 없는 새 파일
            if int(size.stdout) > _MAX_BASE_BLOB:
                missing_baseline = True
                continue
            blob = run_git(["cat-file", "blob", address], top, check=True).stdout
            previous.append((changed_path, blob.decode("utf-8")))
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            logger.debug("영향 범위의 기준 파일을 해석하지 못했습니다: %s", type(error).__name__)
            missing_baseline = True
    return ImpactInput(base, head, frozenset(changed), tuple(previous), missing_baseline)


def _declared(src: SourceFile) -> set[str]:
    selected = query_nodes(src.root, Lang.JAVA, _TYPES) if src.root is not None else None
    nodes = selected if selected is not None else (node for node in src.nodes if node.type in _TYPES)
    return {src.text_of(name) for node in nodes if (name := node.child_by_field_name("name")) is not None}


def _fallback_reason(inputs: ImpactInput, sources: list[SourceFile]) -> str | None:
    if inputs.missing_baseline:
        return "baseline_source_unavailable"
    if any(PurePosixPath(path).suffix != ".java" for path in inputs.changed):
        return "policy_resource_or_other_language_changed"
    if any(source.root is None or source.root.has_error for source in sources):
        return "java_parse_gap"
    markers = ("forName", "loadClass", "ServiceLoader", "newProxyInstance")
    if any(any(marker in source.text for marker in markers) and _DYNAMIC.search(source.code_text_without_strings) for source in sources):
        return "dynamic_java_dispatch"
    return None


def impact_scope(inputs: ImpactInput, sources: list[SourceFile]) -> dict:
    result = {"baseline": inputs.baseline, "candidate_head": inputs.candidate_head, "changed_paths": sorted(inputs.changed)}
    if not inputs.changed:
        return {**result, "mode": "java_references", "affected_paths": []}
    java = [src for src in sources if src.lang is Lang.JAVA]
    old = {path: SourceFile(Path(path), text) for path, text in inputs.old_sources}
    new = {src.path.as_posix(): src for src in java}
    starting = {path: _declared(old[path]) if path in old else set() for path in inputs.changed}
    reason = _fallback_reason(inputs, [*java, *old.values()])
    if reason is not None:
        return {**result, "mode": "full", "reason": reason, "affected_paths": []}
    types_by_path: dict[str, set[str]] = {}
    for path, src in new.items():
        types_by_path[path] = _declared(src)
    for path, declared in starting.items():
        declared.update(types_by_path.get(path, ()))
        if not declared:
            return {**result, "mode": "full", "reason": "changed_java_symbols_unavailable", "affected_paths": []}
    previous_types = set().union(*starting.values())
    references: dict[str, set[str]] = defaultdict(set)
    known_types = previous_types | set().union(*types_by_path.values())
    for path, src in new.items():
        # 원문 토큰은 주석·문자열에 나온 이름도 포함하므로 필요한 재검토 범위를 좁히지 않는다.
        for symbol in known_types.intersection(_IDENTIFIER.findall(src.text)):
            references[symbol].add(path)
    affected = set(inputs.changed) & new.keys()
    pending = deque(previous_types)
    seen = set(previous_types)
    while pending:
        symbol = pending.popleft()
        for path in references[symbol] - affected:
            affected.add(path)
            added = types_by_path[path] - seen
            seen.update(added)
            pending.extend(added)
    return {**result, "mode": "java_references", "affected_paths": sorted(affected)}
