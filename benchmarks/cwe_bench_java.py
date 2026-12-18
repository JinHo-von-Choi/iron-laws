"""
CWE-Bench-Java 함수 단위 측정 도구(실제 프로젝트 120개 CVE, 경로 조작·명령 삽입·XSS·코드 삽입)

사용법:
    git clone https://github.com/iris-sast/cwe-bench-java.git
    uv run python benchmarks/cwe_bench_java.py <cwe-bench-java 폴더> <커밋 해시> <프로젝트 작업 폴더> [--fetch] [--public-api] [원시결과.json]

- 데이터셋 사본의 커밋이 인자와 다르면 종료코드 2로 끝난다.
- 프로젝트마다 취약 커밋과 마지막 수정 커밋을 얕게 받아(--fetch) 각각 점검한다. 이미 받은 사본은 다시 받지 않는다.
- 데이터셋의 해시가 40자보다 짧으면 저장소 이력을 파일 내용 없이(--filter=blob:none) 받아,
  그 문자열이 유일한 커밋 접두사인지 확인하고 전체 해시로 받는다. 작업 폴더 이름은 전체 해시의 앞 12자다.
- 위험 쪽: 취약 커밋에서 지목된 제품 코드 메서드(fix_info.csv의 파일·클래스·이름·서명) 안에 CWE에 대응하는 규칙의 확정 지적이 있으면 TP, 없으면 FN.
- 정상 쪽: 수정 커밋의 같은 메서드 안에 같은 지적이 있으면 FP, 없으면 TN.
- 사례마다 두 쪽의 판정 쌍(TP·TN, TP·FP, FN·TN, FN·FP)을 센다.
- 지적이 붙은 줄이 두 커밋 사이에 바뀌지 않았으면 unchanged로 표시한다. 그런 지적은 취약한 쪽에서는 결함을 잡은 근거가 아니고,
  고친 쪽에서는 수정을 인정하지 못한 근거가 아니다.
- 사본 부재(not_fetched), 메서드 부재(method_not_found), 동명 후보 미확정(method_ambiguous), 시험 메서드만 존재(test_methods_only), 분석 공백(coverage_gap)은 분석 불가로 센다.
- --public-api는 공개 함수의 매개변수를 입력으로 보는 모드(policies.entry_points: public_api)로 잰다. 기본 설정 결과와 따로 기록한다.
- cwe_bench_java_notes.json에 적힌 사례(고친 쪽으로 지정한 커밋에 보안 수정이 없는 사례 등)는 판정 쌍 지표에서 따로 센다.
  데이터셋 값은 바꾸지 않는다.
작성자: 최진호
작성일: 2026-10-12
"""

import argparse
import csv
import difflib
import fnmatch
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import zipfile
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, replace
from functools import lru_cache
from pathlib import Path, PurePosixPath
from uuid import uuid4

from tree_sitter import Node

from iron_laws.core.config import SPECIAL_FILE_PATTERNS, IronLawsConfig, Limits, Policies
from iron_laws.core.contract import Contract, FamilyRequirement, PointState
from iron_laws.core.git_safe import git_command, run_git
from iron_laws.core.models import AuditReport
from iron_laws.core.paths import is_test_path
from iron_laws.core.rule_runner import RuleResults
from iron_laws.core.scan_files import _decode
from iron_laws.core.scanner import AuditScanner, tool_version
from iron_laws.engine.ast_tools import Func, iter_functions
from iron_laws.engine.source import SourceFile
from iron_laws.engine.xfile_java import CLASS_TYPES, imports, package_of

if __package__:
    from .bench_common import require_commit
else:
    from bench_common import require_commit

CWE_RULES = {"CWE-022": {"IL-502"}, "CWE-078": {"IL-504"}, "CWE-079": {"IL-505"}, "CWE-094": {"IL-503"}}
CWE_LEDGER_FAMILIES = {"CWE-022": "path", "CWE-078": "command"}
NOTES = Path(__file__).with_name("cwe_bench_java_notes.json")
FULL_HASH = 40
JAVA_LANG_TYPES = frozenset({
    "Appendable", "AutoCloseable", "Boolean", "Byte", "Character", "CharSequence", "Class", "ClassLoader",
    "Cloneable", "Comparable", "Double", "Enum", "Error", "Exception", "Float", "Integer", "Iterable", "Long",
    "Math", "Number", "Object", "Package", "Process", "ProcessBuilder", "Record", "Runnable", "Runtime",
    "RuntimeException", "Short", "StackTraceElement", "String", "StringBuffer", "StringBuilder", "System",
    "Thread", "ThreadLocal", "Throwable", "UnsupportedOperationException", "Void",
})
CWE_JAVA_HOME = "IRON_LAWS_CWE_JAVA_HOME"


def _git(*args: str, cwd: Path) -> bool:
    return run_git(list(args), cwd).returncode == 0


def _git_out(*args: str, cwd: Path) -> str:
    done = run_git(list(args), cwd, text=True, env={"GIT_NO_REPLACE_OBJECTS": "1"})
    return done.stdout.strip() if done.returncode == 0 else ""


def resolve_commit(work: Path, url: str, commit: str, fetch: bool) -> str:
    """짧거나 잘린 해시를 전체 해시로 바꾼다. 유일한 접두사가 아니거나 이력을 받지 못하면 빈 문자열"""
    if not re.fullmatch(r"[0-9a-fA-F]{1,40}", commit):
        return ""
    commit = commit.lower()
    if len(commit) >= FULL_HASH:
        return commit
    history = work / "_history"
    if not (history / "HEAD").is_file():
        if not fetch:
            return ""
        history.parent.mkdir(parents=True, exist_ok=True)
        if not _git("clone", "-q", "--bare", "--filter=blob:none", url, str(history), cwd=history.parent):
            return ""
    return _git_out("rev-parse", "-q", "--verify", f"{commit}^{{commit}}", cwd=history)


def checkout(work: Path, url: str, commit: str, fetch: bool) -> Path | None:
    """점검할 커밋 객체가 있는 로컬 Git 저장소를 찾거나 가져온다."""
    target = work / commit[:12]
    if (target / ".git").is_dir() and _git_out("cat-file", "-t", commit, cwd=target) == "commit":
        return target
    if not fetch:
        return None
    target.mkdir(parents=True, exist_ok=True)
    if not (target / ".git").is_dir() and not (_git("init", "-q", cwd=target) and _git("remote", "add", "origin", url, cwd=target)):
        return None
    for _ in range(3):
        if _git("fetch", "-q", "--depth", "1", "origin", commit, cwd=target) and _git("update-ref", "refs/heads/cached", commit, cwd=target):
            return target
    return None


SNAPSHOT_GIT_ENV = {"GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"}
SNAPSHOT_FILE_LIMIT = "IRON_LAWS_CWE_SNAPSHOT_FILE_BYTES"
SNAPSHOT_TOTAL_LIMIT = "IRON_LAWS_CWE_SNAPSHOT_TOTAL_BYTES"


class SnapshotSizeExceeded(ValueError):
    pass


def _snapshot_entries(repo: Path, commit: str, *, include: Callable[[Path], bool] | None = None,
                      file_limit: int = 0, total_limit: int = 0) -> dict[Path, bytes]:
    sizes = ["-l"] if file_limit or total_limit else []
    tree = run_git(["ls-tree", "--full-tree", "-r", "-z", *sizes, commit], repo, check=True, env=SNAPSHOT_GIT_ENV).stdout
    files = {}
    total = 0
    for row in tree.split(b"\0"):
        if not row:
            continue
        fields, name = row.split(b"\t", 1)
        mode, kind, digest, *size = fields.split()
        if kind != b"blob" or mode == b"120000":
            continue
        rel = PurePosixPath(os.fsdecode(name))
        if rel.is_absolute() or any(part == ".." or part.casefold() == ".git" or Path(part).name != part for part in rel.parts):
            raise ValueError("커밋에 분석 사본으로 옮길 수 없는 파일 경로가 있습니다")
        path = Path(*rel.parts)
        if include is not None and not include(path):
            continue
        if size:
            length = int(size[0])
            total += length
            if file_limit and length > file_limit:
                raise SnapshotSizeExceeded(f"{rel.as_posix()}의 Git 객체가 파일별 사본 한도를 초과했습니다 ({length} > {file_limit} bytes)")
            if total_limit and total > total_limit:
                raise SnapshotSizeExceeded(f"선택한 Git 객체가 전체 사본 한도를 초과했습니다 ({total} > {total_limit} bytes)")
        files[path] = digest
    return files


def _materialize_snapshot(repo: Path, commit: str, root: Path, files: dict[Path, bytes] | None = None) -> None:
    """Git 객체의 바이트를 사본에 옮긴다. 작업 트리, 체크아웃 필터, 하위 저장소는 읽지 않는다."""
    if files is None:
        files = _snapshot_entries(repo, commit)
    env = {**os.environ, **SNAPSHOT_GIT_ENV}
    with subprocess.Popen(git_command(["cat-file", "--batch"], repo), cwd=repo, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as blobs:
        for rel, digest in files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            blobs.stdin.write(digest + b"\n")
            blobs.stdin.flush()
            header = blobs.stdout.readline().split()
            if len(header) != 3 or header[:2] != [digest, b"blob"]:
                raise ValueError("Git이 요청한 커밋의 파일 객체를 반환하지 않았습니다")
            remaining = int(header[2])
            with target.open("xb") as handle:
                while remaining:
                    chunk = blobs.stdout.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        raise ValueError("Git 파일 객체를 끝까지 읽지 못했습니다")
                    handle.write(chunk)
                    remaining -= len(chunk)
            if blobs.stdout.read(1) != b"\n":
                raise ValueError("Git 파일 객체 응답이 끝까지 도달하지 않았습니다")
            target.chmod(0o444)
        blobs.stdin.close()
        if blobs.wait():
            raise ValueError("Git 파일 객체 읽기가 실패했습니다")


def _snapshot_matches(root: Path, files: dict[Path, bytes]) -> bool:
    if root.is_symlink() or not root.is_dir():
        return False
    seen = set()
    for directory, subdirs, names in os.walk(root):
        parent = Path(directory)
        if any((parent / name).is_symlink() for name in subdirs):
            return False
        for name in names:
            path = parent / name
            rel = path.relative_to(root)
            expected = files.get(rel)
            if expected is None or path.is_symlink() or not path.is_file():
                return False
            with path.open("rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                digest = hashlib.sha1(f"blob {size}\0".encode("ascii"), usedforsecurity=False)
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            if digest.hexdigest().encode("ascii") != expected:
                return False
            seen.add(rel)
    return seen == files.keys()


def _verified_snapshot(repo: Path, commit: str, fresh: Path, *, include: Callable[[Path], bool] | None = None,
                       file_limit: int = 0, total_limit: int = 0) -> Path:
    files = _snapshot_entries(repo, commit, include=include, file_limit=file_limit, total_limit=total_limit)
    if include is None:
        cached = repo.parent / "_snapshots" / commit
    else:
        fingerprint = hashlib.sha256(b"\0".join(sorted(os.fsencode(path.as_posix()) for path in files))).hexdigest()
        cached = repo.parent / "_snapshots-selected" / commit / fingerprint
    pointer = cached.with_name(cached.name + ".current")
    if pointer.is_file():
        try:
            generation = pointer.read_text(encoding="ascii").strip()
        except (OSError, UnicodeError) as error:
            print(f"사본 포인터를 읽지 못해 기본 사본을 확인합니다 ({type(error).__name__})", file=sys.stderr)
            generation = ""
        if re.fullmatch(re.escape(cached.name) + r"\.repaired-[0-9a-f]{32}", generation):
            repaired = cached.with_name(generation)
            if _snapshot_matches(repaired, files):
                return repaired
    if _snapshot_matches(cached, files):
        return cached
    fresh.mkdir()
    _materialize_snapshot(repo, commit, fresh, files)
    if not cached.exists():
        cached.parent.mkdir(parents=True, exist_ok=True)
        try:
            return fresh.rename(cached)
        except OSError:
            return fresh  # 다른 실행이 먼저 사본을 발행했거나 작업 경로가 다른 파일 시스템에 있다
    generation = cached.with_name(f"{cached.name}.repaired-{uuid4().hex}")
    staged = generation.with_suffix(generation.suffix + ".tmp")
    try:
        snapshot = fresh.rename(generation)
    except OSError as error:
        print(f"검증한 사본을 발행하지 못해 임시 사본을 사용합니다 ({type(error).__name__})", file=sys.stderr)
        return fresh
    try:
        staged.write_text(generation.name, encoding="ascii")
        staged.replace(pointer)
    except OSError as error:
        print(f"사본 포인터를 갱신하지 못했습니다 ({type(error).__name__})", file=sys.stderr)
    return snapshot


@dataclass(frozen=True)
class MethodTarget:
    file: str
    name: str
    owner: str = ""
    signature: str = ""
    commit: str = ""
    lines: tuple[int, int] | None = None

    @classmethod
    def from_row(cls, row: dict[str, str]) -> "MethodTarget":
        start, end = row["method_start"], row["method_end"]
        lines = (int(start), int(end)) if start.isdecimal() and end.isdecimal() and 0 < int(start) <= int(end) else None
        return cls(row["file"], row["method"], row["class"], row["signature"], row["commit"], lines)


JAVA_TYPE_IGNORED = frozenset({"annotation", "marker_annotation", "type_arguments", "line_comment", "block_comment"})
JAVA_LABEL_TOKENS = re.compile(r'//[^\n]*|/\*.*?\*/|""".*?"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[()<>{}\[\],]', re.DOTALL)
JAVA_PARAMETER_STRUCTURE = {"(": ")", "{": "}", "[": "]", "<": ">"}


def _java_type_text(src: SourceFile, node: Node | None) -> str:
    if node is None or node.type in JAVA_TYPE_IGNORED:
        return ""
    if not node.children:
        return src.text_of(node)
    return "".join(_java_type_text(src, child) for child in node.children)


def _parameter_type(src: SourceFile, param: Node) -> str:
    kind = param.child_by_field_name("type")
    dimensions = _java_type_text(src, param.child_by_field_name("dimensions"))
    if param.type == "spread_parameter":
        kind = next((child for child in param.named_children if child.type not in JAVA_TYPE_IGNORED | {"modifiers", "variable_declarator"}), None)
        dimensions = "[]"
    return _java_type_text(src, kind) + dimensions if kind is not None and not kind.has_error else ""


def _label_parameters(text: str) -> Iterable[str]:
    start = 0
    nesting: list[str] = []
    for token in JAVA_LABEL_TOKENS.finditer(text):
        value = token[0]
        if nesting and value == nesting[-1]:
            nesting.pop()
        elif value in JAVA_PARAMETER_STRUCTURE and (value != "<" or all(end == ">" for end in nesting)):
            nesting.append(JAVA_PARAMETER_STRUCTURE[value])
        elif value == "," and not nesting:
            yield text[start:token.start()]
            start = token.end()
    yield text[start:]


def _signature_types(target: MethodTarget) -> tuple[str, ...] | None:
    parsed = re.search(rf"(?<![\w$]){re.escape(target.name)}\s*\((.*)\)", target.signature, flags=re.DOTALL)
    if parsed is None:
        return None
    types = []
    for parameter in _label_parameters(parsed[1]):
        if not parameter.strip():
            continue
        # 데이터 라벨의 생략된 이름을 구문 트리가 매개변수로 복구할 수 있게 뒤에 선언을 둔다.
        src = SourceFile(Path("Signature.java"), f"class Signature {{ void label({parameter}, int anchor) {{}} }}")
        fn = next(iter_functions(src), None)
        if fn is None:
            return None
        params = [node for node in fn.params if node.type not in {"line_comment", "block_comment"}]
        if len(params) != 2 or src.text_of(params[-1]) != "int anchor":
            return None
        if params[0].type == "receiver_parameter":
            continue
        kind = _parameter_type(src, params[0])
        if not kind:
            return None
        types.append(kind)
    return tuple(types)


def _java_sources(root: Path) -> Iterable[SourceFile]:
    for path in root.rglob("*.java"):
        if path.is_file() and path.resolve().is_relative_to(root):
            content, _ = _decode(path.read_bytes())
            yield SourceFile(path.relative_to(root), content)


def _package_types(sources: Iterable[SourceFile]) -> dict[str, set[str]]:
    packages: dict[str, set[str]] = defaultdict(set)
    for src in sources:
        if src.root is None:
            continue
        names = packages[package_of(src)]
        for node in src.root.named_children:
            if node.type in (*CLASS_TYPES, "annotation_type_declaration") and (name := node.child_by_field_name("name")) is not None:
                names.add(src.text_of(name))
    return packages


@lru_cache(maxsize=1)
def _jdk_modules() -> tuple[Path, ...]:
    override = os.environ.get(CWE_JAVA_HOME) or os.environ.get("JAVA_HOME")
    javac = shutil.which("javac")
    home = Path(override).resolve() if override else Path(javac).resolve().parents[1] if javac else None
    return tuple(sorted((home / "jmods").glob("java.*.jmod"))) if home is not None else ()


@lru_cache(maxsize=2)
def _jdk_packages(modules: tuple[Path, ...]) -> dict[str, set[str]]:
    packages: dict[str, set[str]] = defaultdict(set)
    if not modules:
        packages["java.lang"].update(JAVA_LANG_TYPES)
        return packages
    for module in modules:
        with zipfile.ZipFile(module) as archive:
            for member in archive.namelist():
                package, _, simple = member.removeprefix("classes/").rpartition("/")
                if package and member.startswith("classes/") and simple.endswith(".class") and "$" not in simple:
                    packages[package.replace("/", ".")].add(simple.removesuffix(".class"))
    return packages


def _jdk_type_input() -> dict[str, str]:
    modules = _jdk_modules()
    packages = _jdk_packages(modules)
    names = "\n".join(f"{package}.{name}" for package in sorted(packages) for name in sorted(packages[package]))
    return {"status": "jdk_modules" if modules else "incomplete", "sha256": hashlib.sha256(names.encode()).hexdigest()}


def _declared_type(src: SourceFile, packages: dict[str, set[str]] | None, name: str) -> str:
    if packages is None:
        return name
    base = name.rstrip("[]")
    suffix = name[len(base):]
    head, dot, tail = base.partition(".")
    named, wildcard = imports(src)
    if head in named:
        return named[head] + dot + tail + suffix
    package = package_of(src)
    if head in packages.get(package, ()):
        return f"{package}.{name}" if package else name
    if head[:1].isupper():
        jdk = _jdk_packages(_jdk_modules())
        if any(prefix not in packages and prefix not in jdk for prefix in wildcard):
            return name
        candidates = {prefix for prefix in [*wildcard, "java.lang"]
                      if head in packages.get(prefix, ()) or head in jdk.get(prefix, ())}
        if len(candidates) == 1:
            return f"{candidates.pop()}.{name}"
    return name


def _declared_signature(src: SourceFile, packages: dict[str, set[str]] | None, fn: Func) -> tuple[str, tuple[str, ...]]:
    owner = fn.node.parent
    while owner is not None and owner.type not in (*CLASS_TYPES, "annotation_type_declaration", "object_creation_expression"):
        owner = owner.parent
    name_node = owner.child_by_field_name("name") if owner is not None else None
    name = src.text_of(name_node) if name_node is not None else ""
    params = []
    for param in fn.params:
        if param.type in {"receiver_parameter", "line_comment", "block_comment"}:
            continue
        params.append(_declared_type(src, packages, _parameter_type(src, param)))
    return name, tuple(params)


def _matches_signature(declared: tuple[str, ...], expected: tuple[str, ...], *, allow_omitted_dimensions: bool = False) -> bool:
    if len(declared) != len(expected):
        return False
    for actual, label in zip(declared, expected, strict=True):
        if allow_omitted_dimensions and not label.endswith("[]"):
            actual = actual.rstrip("[]")
        if "." not in label:
            actual = actual.rsplit(".", 1)[-1]
        if actual != label:
            return False
    return True


@dataclass(frozen=True, order=True)
class MethodSpan:
    first: tuple[int, int]
    stop: tuple[int, int]
    nested: tuple[tuple[tuple[int, int], tuple[int, int]], ...] = ()

    @property
    def lines(self) -> tuple[int, int]:
        return self.first[0], self.stop[0] - (self.stop[1] == 1)

    def owns(self, position: tuple[int, int]) -> bool:
        return self.first <= position < self.stop and not any(first <= position < stop for first, stop in self.nested)


def _declaration_spans(functions: list[Func]) -> dict[int, MethodSpan]:
    scopes = {}
    nested = defaultdict(list)
    for fn in functions:
        first, stop = fn.node.start_point, fn.node.end_point
        scopes[fn.node.id] = ((first.row + 1, first.column + 1), (stop.row + 1, stop.column + 1))
    for fn in functions:
        current = fn.node.parent
        while current is not None:
            if current.id in scopes:
                nested[current.id].append(scopes[fn.node.id])
            current = current.parent
    return {key: MethodSpan(*span, tuple(nested[key])) for key, span in scopes.items()}


def method_ranges(root: Path, methods: list[MethodTarget]) -> dict[str, list[tuple[int, int]]]:
    ranges, _ = _method_coverage(root, methods)
    return {path: [span.lines for span in spans] for path, spans in ranges.items()}


def _method_coverage(
    root: Path, methods: list[MethodTarget], commit: str = "", *,
    sources: dict[str, SourceFile] | None = None, canonical: dict[MethodTarget, MethodTarget] | None = None,
) -> tuple[dict[str, list[MethodSpan]], list[dict[str, str]]]:
    root = root.resolve()
    by_file: dict[str, list[MethodTarget]] = defaultdict(list)
    signatures = {target: _signature_types(target) for target in dict.fromkeys(methods)}
    anchored_labels = canonical is not None and any(target.lines and target.commit == commit for target in signatures)
    qualified_types = anchored_labels or any("." in type_name for params in signatures.values() for type_name in (params or ()))
    packages = _package_types(sources.values() if sources is not None else _java_sources(root)) if qualified_types else None
    for target in signatures:
        by_file[target.file].append(target)
    ranges = {}
    missing = []
    for rel, targets in by_file.items():
        path = root / rel
        declarations = defaultdict(list)
        src = sources.get(rel) if sources is not None else None
        if sources is None and path.resolve().is_relative_to(root) and path.is_file():
            content, _ = _decode(path.read_bytes())
            src = SourceFile(Path(rel), content)
        if src is not None:
            names = {target.name for target in targets}
            functions = list(iter_functions(src))
            spans_by_id = _declaration_spans(functions)
            for fn in functions:
                if fn.name in names:
                    owner, params = _declared_signature(src, packages, fn)
                    declarations[fn.name].append((owner, params, spans_by_id[fn.node.id]))
        spans = set()
        for target in targets:
            candidates = [(declared, span) for owner, declared, span in declarations[target.name] if not target.owner or owner == target.owner]
            params = signatures[target]
            invalid_signature = params is None and bool(target.signature.strip())
            anchored = target.lines is not None and bool(target.commit) and target.commit == commit
            if anchored and target.lines is not None:
                first, last = target.lines
                candidates = [(declared, span) for declared, span in candidates if span.lines[0] <= first <= last <= span.lines[1]]
            matches = [span for declared, span in candidates if not invalid_signature and (params is None or _matches_signature(declared, params))]
            if not matches and anchored and params is not None:
                matches = [span for declared, span in candidates if _matches_signature(declared, params, allow_omitted_dimensions=True)]
            if len(matches) == 1:
                if anchored and canonical is not None:
                    declarations_at_match = [(owner, declared) for owner, declared, span in declarations[target.name] if span == matches[0]]
                    if len(declarations_at_match) == 1:
                        owner, declared = declarations_at_match[0]
                        canonical[target] = replace(target, owner=owner, signature=f"{target.name}({','.join(declared)})")
                spans.add(matches[0])
                continue
            issue = {"file": rel, "method": target.name}
            if target.owner:
                issue["class"] = target.owner
            if target.signature:
                issue["signature"] = target.signature
            if invalid_signature:
                issue["reason"] = "invalid_method_signature"
            elif len(matches) > 1:
                issue["reason"] = "method_ambiguous"
            elif anchored and src is not None:
                issue["reason"] = "method_label_conflict"
            elif sources is not None and src is None and path.is_file():
                issue["reason"] = "coverage_gap"
            missing.append(issue)
        if spans:
            ranges[rel] = sorted(spans)
    return ranges, missing


class _MethodScanner(AuditScanner):
    def __init__(self, root: Path, config: IronLawsConfig, methods: list[MethodTarget], commit: str, contract: Contract | None = None):
        super().__init__(root, config, confine_root=root, contract=contract)
        self.methods, self.commit = methods, commit
        self.method_coverage: tuple[dict[str, list[MethodSpan]], list[dict[str, str]]] = {}, []
        self.canonical: dict[MethodTarget, MethodTarget] = {}

    def _run_file_rules(self, sources: list[SourceFile]) -> RuleResults:
        java = {src.path.as_posix(): src for src in sources if src.path.suffix == ".java"}
        self.method_coverage = _method_coverage(self.root_path, self.methods, self.commit, sources=java, canonical=self.canonical)
        return super()._run_file_rules(sources)


def _method_analysis_gap(cwe: str, ranges: dict[str, list[MethodSpan]], report: AuditReport) -> str | None:
    family = CWE_LEDGER_FAMILIES.get(cwe)
    if family is None or report.coverage_ledger is None:
        return None
    states = {
        point.state for point in report.coverage_ledger.points
        if point.family == family and point.state in (PointState.BUDGET_EXCEEDED, PointState.UNSUPPORTED, PointState.UNRESOLVED)
        and any(span.owns((point.line, point.column)) for span in ranges.get(point.path, ()))
    }
    if PointState.BUDGET_EXCEEDED in states:
        return "method_budget_exceeded"
    if PointState.UNSUPPORTED in states:
        return "method_unsupported_point"
    return "method_unresolved_point" if PointState.UNRESOLVED in states else None


def _hits_in_ranges(rules: set[str], ranges: dict[str, list[MethodSpan]], report, include_review: bool) -> tuple[list[tuple[str, int]], bool]:
    hits = set()
    ambiguous = False
    for v in report.violations:
        if v.rule_id not in rules or (not include_review and v.confidence.value != "CONFIRMED"):
            continue
        path, line = v.file_path.as_posix(), v.line_number
        spans = ranges.get(path, ())
        if ("column" not in v.model_fields_set or v.column < 1) and any(span.lines[0] <= line <= span.lines[1] for span in spans):
            ambiguous = True
            continue
        if any(span.owns((line, v.column)) for span in spans):
            hits.add((path, line))
    return sorted(hits), ambiguous


def method_hits(root: Path, rules: set[str], methods: list[MethodTarget], report, include_review: bool = False) -> list[tuple[str, int]] | None:
    """수정된 메서드 안에 있는 지적의 (파일, 줄) 목록. 메서드 집합 전체를 찾지 못하면 None.
    기본은 확정 지적만 센다. include_review면 확인 필요 지적도 센다"""
    ranges, missing = _method_coverage(root, methods)
    if not ranges or missing:
        return None
    hits, ambiguous = _hits_in_ranges(rules, ranges, report, include_review)
    return hits if hits or not ambiguous else None


def method_hit(root: Path, rules: set[str], methods: list[MethodTarget], report, include_review: bool = False) -> bool | None:
    """수정된 메서드 중 하나라도 안에 지적이 있으면 True. 메서드를 하나도 찾지 못하면 None"""
    hits = method_hits(root, rules, methods, report, include_review)
    return None if hits is None else bool(hits)


def unchanged_lines(mine: Path, other: Path) -> set[int]:
    """mine 파일에서 other 파일과 같은 내용으로 남은 줄 번호(1부터). 파일이 한쪽에 없으면 빈 집합"""
    if not mine.is_file() or not other.is_file():
        return set()
    a = mine.read_text(encoding="utf-8", errors="replace").splitlines()
    b = other.read_text(encoding="utf-8", errors="replace").splitlines()
    same: set[int] = set()
    for block in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks():
        same.update(range(block.a + 1, block.a + block.size + 1))
    return same


def mark_unchanged(hits: list[tuple[str, int]], root: Path, other_root: Path | None) -> list[dict]:
    cache: dict[str, set[int]] = {}
    marked = []
    for rel, line in hits:
        if other_root is None:
            marked.append({"file": rel, "line": line, "unchanged": None})
            continue
        if rel not in cache:
            cache[rel] = unchanged_lines(root / rel, other_root / rel)
        marked.append({"file": rel, "line": line, "unchanged": line in cache[rel]})
    return marked


def _rates(k: Counter) -> dict:
    tp, fn, fp, tn = k["TP"], k["FN"], k["FP"], k["TN"]
    return {
        "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        "TPR": round(tp / (tp + fn), 4) if tp + fn else 0.0,
        "FPR": round(fp / (fp + tn), 4) if fp + tn else 0.0,
    }


def load_notes() -> dict[str, dict]:
    if not NOTES.is_file():
        return {}
    return json.loads(NOTES.read_text(encoding="utf-8")).get("cases", {})


def evaluate(project: dict, methods: list[MethodTarget], work: Path, fetch: bool, entry_points: str = "web", scan_workers: int | None = None,
             target_rules_only: bool = False) -> dict:
    """사례 하나의 두 쪽을 점검해 판정, 판정 쌍, 지적 줄의 변경 여부를 돌려준다"""
    with tempfile.TemporaryDirectory(prefix="iron-laws-cwe-", dir=work if work.is_dir() else None) as directory:
        return _evaluate_snapshots(project, methods, work, fetch, entry_points, scan_workers, Path(directory), target_rules_only)


def _evaluate_snapshots(project: dict, methods: list[MethodTarget], work: Path, fetch: bool,
                        entry_points: str, scan_workers: int | None, snapshots: Path, target_rules_only: bool = False, *,
                        save_completed_sides: bool = False) -> dict:
    slug, cwe = project["project_slug"], project["cwe_id"]
    rules = CWE_RULES[cwe]
    url = project["github_url"]
    fixes = [c for c in project["fix_commit_ids"].split(";") if c]
    result: dict = {"cwe": cwe}
    roots: dict[str, Path] = {}
    hits: dict[str, list[tuple[str, int]]] = {}
    test_files = {target.file for target in methods if is_test_path(Path(target.file))}
    production = [target for target in methods if target.file not in test_files]
    config = IronLawsConfig(
        policies=Policies(entry_points=entry_points), limits=Limits(max_workers=scan_workers),
        enabled_rules=sorted(rules) if target_rules_only else None,
    )
    family = CWE_LEDGER_FAMILIES.get(cwe)
    contract = Contract(families={family: FamilyRequirement()} if family else {}) if target_rules_only else None
    required_files = {target.file for target in production} | {".gitignore"}
    file_limit = int(os.environ.get(SNAPSHOT_FILE_LIMIT, "0"))
    total_limit = int(os.environ.get(SNAPSHOT_TOTAL_LIMIT, "0"))

    def snapshot_input(path: Path) -> bool:
        return (path.as_posix() in required_files or path.suffix.lower() in config.include_extensions
                or any(fnmatch.fnmatch(path.name, pattern) for pattern in SPECIAL_FILE_PATTERNS))

    commits = [("buggy", project["buggy_commit_id"]), ("fixed", fixes[-1] if fixes else "")]
    commits.sort(key=lambda side: sum(1 for target in production if side[1] and target.lines and target.commit.startswith(side[1])), reverse=True)
    canonical: dict[MethodTarget, MethodTarget] = {}

    def scan_side(side: str, sha: str) -> None:
        full = resolve_commit(work / slug, url, sha, fetch) if sha else ""
        if full and full != sha:
            result[side + "_commit"] = full
        repo = checkout(work / slug, url, full, fetch) if full else None
        if repo is None:
            result[side] = "unanalyzed"
            result[side + "_reason"] = "not_fetched"
            return
        if test_files:
            result[side + "_test_files"] = sorted(test_files)
        if not production:
            result[side] = "unanalyzed"
            result[side + "_reason"] = "test_methods_only" if test_files else "method_not_found"
            return
        try:
            root = _verified_snapshot(repo, full, snapshots / side, include=snapshot_input if target_rules_only else None,
                                      file_limit=file_limit, total_limit=total_limit)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            result[side] = "unanalyzed"
            result[side + "_reason"] = "snapshot_size_limit" if isinstance(error, SnapshotSizeExceeded) else "snapshot_error"
            result[side + "_detail"] = str(error)
            return
        targets = [canonical.get(target, target) for target in production]
        scanner = _MethodScanner(root, config, targets, full, contract)
        report = scanner.scan()
        if report.summary.scan_status != "complete":
            result[side] = "unanalyzed"
            result[side + "_reason"] = "scan_error"
            result[side + "_scan_status"] = report.summary.scan_status
            errors = [diagnostic for diagnostic in report.diagnostics if diagnostic.severity == "error"]
            result[side + "_scan_error_count"] = len(errors)
            result[side + "_scan_errors"] = [diagnostic.model_dump(mode="json") for diagnostic in errors[:10]]
            return
        ranges, missing = scanner.method_coverage
        canonical.update(scanner.canonical)
        if not ranges:
            result[side] = "unanalyzed"
            result[side + "_reason"] = next((item["reason"] for item in missing if "reason" in item), "method_not_found")
            if missing:
                result[side + "_missing_methods"] = missing
            return
        if missing:
            result[side] = "unanalyzed"
            result[side + "_reason"] = "coverage_gap"
            result[side + "_missing_methods"] = missing
            return
        ledger = report.coverage_ledger
        analyzed = {file.path for file in ledger.files if file.classification == "analyzed"} if ledger is not None else set()
        if not ranges.keys() <= analyzed:
            result[side] = "unanalyzed"
            result[side + "_reason"] = "coverage_gap"
            return
        confirmed, confirmed_ambiguous = _hits_in_ranges(rules, ranges, report, include_review=False)
        with_review, review_ambiguous = _hits_in_ranges(rules, ranges, report, include_review=True)
        coverage_reason = _method_analysis_gap(cwe, ranges, report)
        if coverage_reason == "method_unresolved_point":
            result[side + "_ledger_gap"] = coverage_reason
            if side == "buggy":
                coverage_reason = None
        found, absent = ("TP", "FN") if side == "buggy" else ("FP", "TN")
        if not with_review and (review_ambiguous or coverage_reason):
            result[side + "_all"] = "unanalyzed"
            result[side + "_all_reason"] = "finding_location_ambiguous" if review_ambiguous else coverage_reason
        else:
            result[side + "_all"] = found if with_review else absent
        if not confirmed and (confirmed_ambiguous or coverage_reason):
            result[side] = "unanalyzed"
            result[side + "_reason"] = "finding_location_ambiguous" if confirmed_ambiguous else coverage_reason
            return
        roots[side] = root
        hits[side] = confirmed
        result[side] = found if confirmed else absent

    for side, sha in commits:
        scan_side(side, sha)
        if save_completed_sides:
            completed = {key: value for key, value in result.items() if key == side or key.startswith(side + "_")}
            if hits.get(side):
                completed[side + "_hits"] = mark_unchanged(hits[side], roots[side], None)
            temporary = snapshots / f".{side}-completed.tmp"
            temporary.write_text(json.dumps(completed), encoding="utf-8")
            temporary.replace(snapshots / f"{side}-completed.json")
    for side, other in (("buggy", "fixed"), ("fixed", "buggy")):
        if hits.get(side):
            result[side + "_hits"] = mark_unchanged(hits[side], roots[side], roots.get(other))
    if "buggy" in roots and "fixed" in roots:
        result["pair"] = f"{result['buggy']}/{result['fixed']}"
        marks = result.get("buggy_hits", []) + result.get("fixed_hits", [])
        if marks and all(m["unchanged"] for m in marks):
            result["hits_unchanged"] = True
    return result


def _attach_windows_job() -> None:
    import ctypes
    from ctypes import wintypes

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits),
            ("IoInfo", ctypes.c_ulonglong * 6),  # IO_COUNTERS contains six ULONG64 counters.
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    kernel.SetInformationJobObject.restype = wintypes.BOOL
    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL

    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    limits = ExtendedLimits()
    limits.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    extended_limit_information = 9  # JobObjectExtendedLimitInformation
    configured = kernel.SetInformationJobObject(job, extended_limit_information, ctypes.byref(limits), ctypes.sizeof(limits))
    if not configured or not kernel.AssignProcessToJobObject(job, kernel.GetCurrentProcess()):
        error = ctypes.get_last_error()
        kernel.CloseHandle(job)
        raise ctypes.WinError(error)
    # The non-inheritable handle stays open until the worker exits, which ends its descendants.


_CASE_WORKER = """
import json
import os
import sys
from pathlib import Path
from benchmarks.cwe_bench_java import MethodTarget, _attach_windows_job, _evaluate_snapshots

if os.name == "nt":
    _attach_windows_job()
project, methods, folder, fetch, entry_points, workers, target_rules_only = json.load(sys.stdin)
targets = [MethodTarget(**(row | {"lines": tuple(row["lines"]) if row["lines"] is not None else None})) for row in methods]
print(json.dumps(_evaluate_snapshots(project, targets, Path(folder), fetch, entry_points, workers, Path(sys.argv[1]),
                                    target_rules_only, save_completed_sides=True)))
"""


def _recover_worker_sides(folder: Path, cwe: str, reason: str) -> dict:
    outcome = {"cwe": cwe}
    for side, possible in (("buggy", {"TP", "FN", "unanalyzed"}), ("fixed", {"FP", "TN", "unanalyzed"})):
        outcome[side], outcome[side + "_reason"] = "unanalyzed", reason
        try:
            completed = json.loads((folder / f"{side}-completed.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):  # iron-laws: ignore[IL-301] 아직 끝나지 않은 쪽에는 완성 결과가 없다
            continue
        verdict = completed.get(side) if isinstance(completed, dict) else None
        if not isinstance(verdict, str) or verdict not in possible:
            continue
        if verdict == "unanalyzed" and not isinstance(completed.get(side + "_reason"), str):
            continue
        del outcome[side + "_reason"]
        outcome.update({key: value for key, value in completed.items() if key == side or key.startswith(side + "_")})
    return outcome


def _bounded_case(project: dict, methods: list[MethodTarget], work: Path, fetch: bool, entry_points: str, workers: int | None, timeout: int,
                  target_rules_only: bool = False) -> dict:
    payload = json.dumps([project, [asdict(target) for target in methods], work.resolve().as_posix(), fetch, entry_points, workers, target_rules_only])
    with tempfile.TemporaryDirectory(prefix="iron-laws-cwe-worker-", dir=work if work.is_dir() else None) as temporary, tempfile.TemporaryFile() as inputs, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as stderr:
        command = [sys.executable, "-c", _CASE_WORKER, str(Path(temporary).resolve())]
        inputs.write(payload.encode("utf-8"))
        inputs.seek(0)
        with subprocess.Popen(command, stdin=inputs, stdout=out, stderr=stderr,
                              cwd=Path(__file__).resolve().parents[1], start_new_session=(os.name == "posix")) as process:
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                if os.name == "posix":
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:  # iron-laws: ignore[IL-301] 워커가 먼저 종료됐다
                        pass
                else:
                    process.kill()
                reason = "case_timeout"
            else:
                if process.returncode == 0:
                    try:
                        out.seek(0)
                        return json.load(out)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        detail = "점검 워커가 결과 JSON을 남기지 않았습니다"
                else:
                    size = stderr.seek(0, os.SEEK_END)
                    stderr.seek(max(size - 1600, 0))
                    detail = stderr.read(1600).decode("utf-8", errors="replace")[-400:]
                print(f"{project['project_slug']} 점검 워커 종료 {process.returncode}: {detail}", file=sys.stderr, flush=True)
                reason = "scan_error"
        return _recover_worker_sides(Path(temporary), project["cwe_id"], reason)


def _evaluate_all(projects: list[dict], methods: dict[str, list[MethodTarget]], work: Path, fetch: bool, entry_points: str, jobs: int,
                  scan_workers: int | None, case_timeout: int | None, target_rules_only: bool = False):
    if case_timeout is not None:
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            pending = {pool.submit(_bounded_case, row, methods[row["project_slug"]], work, fetch, entry_points, scan_workers,
                                   case_timeout, target_rules_only): row["project_slug"] for row in projects}
            for future in as_completed(pending):
                yield pending[future], future.result()
        return
    if jobs == 1:
        for row in projects:
            slug = row["project_slug"]
            yield slug, evaluate(row, methods[slug], work, fetch, entry_points, scan_workers, target_rules_only)
        return
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        pending = {pool.submit(evaluate, row, methods[row["project_slug"]], work, fetch, entry_points, scan_workers,
                               target_rules_only): row["project_slug"] for row in projects}
        for future in as_completed(pending):
            yield pending[future], future.result()


def _unanalyzed_by_side(counts: Counter) -> dict:
    reasons = {"buggy": {}, "fixed": {}}
    for key, count in sorted(counts.items()):
        if key.startswith("unanalyzed_"):
            side, _, reason = key.removeprefix("unanalyzed_").partition("_")
            reasons[side][reason] = count
    return reasons


def main(dataset: Path, commit: str, work: Path, fetch: bool, raw_output: Path | None, entry_points: str = "web", *, cwe: str | None = None, jobs: int = 1, scan_workers: int | None = None, case_timeout: int | None = None, target_rules_only: bool = False) -> None:
    require_commit(dataset, commit)
    jdk_type_input = _jdk_type_input()
    if jdk_type_input["status"] != "jdk_modules":
        print("JDK 모듈을 찾지 못했습니다. JDK 와일드카드 타입을 확인할 수 없는 서명은 분석 불가가 될 수 있습니다.", file=sys.stderr)
    with (dataset / "data/project_info.csv").open(encoding="utf-8") as handle:
        projects = [row for row in csv.DictReader(handle) if row["cwe_id"] in CWE_RULES and (cwe is None or row["cwe_id"] == cwe)]
    methods: dict[str, list[MethodTarget]] = defaultdict(list)
    with (dataset / "data/fix_info.csv").open(encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if row["method"]:
                methods[row["project_slug"]].append(MethodTarget.from_row(row))
    notes = load_notes()
    rows: dict[str, Counter] = defaultdict(Counter)
    rows_all: dict[str, Counter] = defaultdict(Counter)  # 확인 필요 지적까지 센 결과
    pairs: dict[str, Counter] = defaultdict(Counter)
    outcomes: dict[str, dict] = {}
    print(f"평가 사례 {len(projects)}개 · 프로젝트 작업자 {jobs}개", flush=True)
    for slug, result in _evaluate_all(projects, methods, work, fetch, entry_points, jobs, scan_workers, case_timeout, target_rules_only):
        category = result["cwe"]
        for side in ("buggy", "fixed"):
            if result[side] == "unanalyzed":
                rows[category][f"unanalyzed_{side}_{result[side + '_reason']}"] += 1
            else:
                rows[category][result[side]] += 1
            review_status = result.get(side + "_all", "unanalyzed")
            if review_status == "unanalyzed":
                reason = result.get(side + "_all_reason") or result[side + "_reason"]
                rows_all[category][f"unanalyzed_{side}_{reason}"] += 1
            else:
                rows_all[category][review_status] += 1
        if "pair" in result:
            bucket = "noted" if slug in notes else "pairs"
            pairs[category][f"{bucket}:{result['pair']}"] += 1
            if result.get("hits_unchanged"):
                pairs[category][f"{bucket}:{result['pair']}:hits_unchanged"] += 1
        else:
            pairs[category]["unpaired"] += 1
        if slug in notes:
            result["note"] = notes[slug]
        outcomes[slug] = result
        print(slug, result, flush=True)
    raw = {
        "tool_version": tool_version(),  # iron-laws: ignore[ARC-205] 보고서 JSON의 필드 이름이다
        "dataset": "CWE-Bench-Java",
        "dataset_commit": commit,
        "command": "benchmarks/cwe_bench_java.py <cwe-bench-java 폴더> <커밋> <작업 폴더>" + (" --fetch" if fetch else "")
        + (" --public-api" if entry_points == "public_api" else "") + (" --target-rules-only" if target_rules_only else ""),
        "entry_points": entry_points,
        "cwe_filter": cwe,
        "project_workers": jobs,
        "scan_workers": scan_workers,
        "method_scope": "production",
        "target_rules_only": target_rules_only,
        "snapshot_max_file_bytes": int(os.environ.get(SNAPSHOT_FILE_LIMIT, "0")) or None,
        "snapshot_max_total_bytes": int(os.environ.get(SNAPSHOT_TOTAL_LIMIT, "0")) or None,
        "jdk_type_input": jdk_type_input,
        "case_timeout_seconds": case_timeout,
        "cwe_rule_map": {c: sorted(r) for c, r in CWE_RULES.items()},
        "categories": {},
        "outcomes": dict(sorted(outcomes.items())),
    }
    for cwe, k in sorted(rows.items()):
        raw["categories"][cwe] = {
            **_rates(k), "unanalyzed": _unanalyzed_by_side(k),
            "with_review": {**_rates(rows_all[cwe]), "unanalyzed": _unanalyzed_by_side(rows_all[cwe])},
            "pairs": dict(sorted(pairs[cwe].items())),
        }
        print(cwe, raw["categories"][cwe])
    if raw_output is not None:
        raw_output.write_text(json.dumps(raw, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("dataset", type=Path)
    parser.add_argument("commit")
    parser.add_argument("work", type=Path)
    parser.add_argument("raw_output", nargs="?", type=Path)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--public-api", action="store_true")
    parser.add_argument("--cwe", choices=sorted(CWE_RULES))
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--scan-workers", type=int)
    parser.add_argument("--case-timeout", type=int, help="사례 전체에 적용할 시간 제한(초). 초과하면 완료되지 않은 쪽을 분석 불가로 집계")
    parser.add_argument("--target-rules-only", action="store_true", help="채점하는 CWE 규칙과 근거 계열만 실행")
    parser.add_argument("--java-home", type=Path, help="타입 해석에 사용할 JDK(jmods 포함)")
    parser.add_argument("--snapshot-max-file-bytes", type=int, help="사본에 넣을 개별 Git 객체 크기 상한")
    parser.add_argument("--snapshot-max-total-bytes", type=int, help="사본에 넣을 Git 객체의 합계 크기 상한")
    args = parser.parse_intermixed_args()
    if any(value is not None and value < 1 for value in (args.jobs, args.scan_workers, args.case_timeout)):
        parser.error("작업자 수와 사례별 시간 제한은 1 이상이어야 합니다")
    for option, key in ((args.snapshot_max_file_bytes, SNAPSHOT_FILE_LIMIT), (args.snapshot_max_total_bytes, SNAPSHOT_TOTAL_LIMIT)):
        if option is not None:
            if option < 1:
                parser.error("사본 크기 상한은 1 이상이어야 합니다")
            os.environ[key] = str(option)
    if args.java_home is not None:
        if not (args.java_home / "jmods" / "java.base.jmod").is_file():
            parser.error("--java-home에 java.base.jmod이 있는 JDK를 지정하십시오")
        os.environ[CWE_JAVA_HOME] = str(args.java_home.resolve())
    scan_workers = args.scan_workers if args.scan_workers is not None else (1 if args.jobs > 1 else None)
    main(args.dataset, args.commit, args.work, args.fetch, args.raw_output, "public_api" if args.public_api else "web",
         cwe=args.cwe, jobs=args.jobs, scan_workers=scan_workers, case_timeout=args.case_timeout, target_rules_only=args.target_rules_only)
