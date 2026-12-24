"""
점검 대상 파일 고르기와 읽기: 제외 규칙·.gitignore·확장자로 파일을 고르고, 크기·이진·인코딩·압축 여부를 보고 읽는다.
외부 파일 목록(build_manifest)과 분석한 파일을 대조한다. AuditScanner가 이 기능을 물려받는다.
작성자: 최진호
작성일: 2026-11-12
"""


import fnmatch
import os
import re
from collections import OrderedDict
from collections.abc import Generator, Iterable
from copy import copy
from functools import lru_cache
from pathlib import Path

from iron_laws.core.build_manifest import classify, exclude_pattern, listed_files
from iron_laws.core.config import DEFAULT_EXCLUDES, SPECIAL_FILE_PATTERNS, ConfigError
from iron_laws.core.models import Diagnostic
from iron_laws.core.paths import is_test_path, looks_vendored_js
from iron_laws.core.safe_files import NotRegularFileError, read_limited
from iron_laws.core.textlines import split_lines
from iron_laws.engine.languages import detect_language
from iron_laws.engine.project import matches_gitignore
from iron_laws.engine.source import MAX_REGEX_LINE, BatchSourceState, SourceFile

BINARY_PROBE_BYTES = 8000
WINDOWS_PATH_LIMIT = 240  # 긴 경로 지원을 켜지 않은 Windows에서 폴더를 열 때 실패하기 시작하는 길이(260자)보다 조금 짧게 잡는다
_OTHER_CONTROL_BYTES = re.compile(rb"[\x01-\x08\x0e-\x1a\x1c-\x1f]")
DEFAULT_EXCLUDE_SET = frozenset(DEFAULT_EXCLUDES)
# 사람이 쓴 코드를 압축해 배포하는 일이 흔한 확장자. 이 밖의 원본 코드는 줄이 길어도 전체를 점검한다
MINIFIED_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".css"})
SKIP_HINT = "생성·압축·제3자 파일이 맞으면 .iron-laws.yml의 excludes에 경로를 넣으십시오"


@lru_cache(maxsize=128)
def _exclude_patterns(patterns: tuple[str, ...]) -> tuple[dict[str, int], dict[str, int], re.Pattern | None]:
    exact: dict[str, int] = {}
    literal: dict[str, int] = {}
    globs = []
    for position, pattern in enumerate(patterns):
        exact.setdefault(pattern, position)
        if any(symbol in pattern for symbol in "*?["):
            globs.append(f"(?P<g{position}>{fnmatch.translate(os.path.normcase(pattern))})")
        else:
            literal.setdefault(os.path.normcase(pattern), position)
    return exact, literal, re.compile("|".join(globs)) if globs else None


def _configured_exclude(relative: Path, patterns: tuple[str, ...]) -> str | None:
    exact, literal, globs = _exclude_patterns(patterns)
    limit = len(patterns)
    path, basename = os.path.normcase(relative.as_posix()), os.path.normcase(relative.name)
    first = min(literal.get(path, limit), literal.get(basename, limit))
    for part in relative.parts:
        first = min(first, exact.get(part, limit))
    if globs is not None:
        match = globs.match(path)
        if match is not None:
            first = min(first, int(match.lastgroup[1:]))
        if path != basename and (match := globs.match(basename)) is not None:
            first = min(first, int(match.lastgroup[1:]))
    return patterns[first] if first < limit else None


def looks_minified(content: str) -> bool:
    """줄이 극단적으로 길어 사람이 쓰지 않은 압축·생성 파일로 보이는지 판정한다."""
    if len(content) < 20_000:
        return False
    lines = content.splitlines() or [content]
    longest = max(len(line) for line in lines)
    return longest > 4_000 or len(content) / len(lines) > 400


def _text_with_nul(path: Path, raw: bytes) -> bool:
    """문자열 안에 NUL 글자를 그대로 적은 원본 코드인가. 이진 파일이나 UTF-16 파일은 다른 제어 문자가 섞이거나 NUL이 많다"""
    if detect_language(path) is None or raw.count(b"\0") > max(8, len(raw) // 100) or _OTHER_CONTROL_BYTES.search(raw):
        return False
    try:
        raw.decode("utf-8-sig")
    except UnicodeDecodeError:  # iron-laws: ignore[IL-301] 해석되지 않으면 호출한 쪽이 점검하지 못한 파일로 남긴다
        return False
    return True


def _decode(raw: bytes) -> tuple[str, str | None]:
    """바이트를 문자열로 바꾼다. UTF-8이 아니면 CP949를 시도하고, 어느 쪽도 아니면 깨진 글자를 대체하며 사유를 돌려준다."""
    try:
        return raw.decode("utf-8-sig"), None
    except UnicodeDecodeError:  # iron-laws: ignore[IL-301] UTF-8이 아니면 다음 인코딩으로 해석을 시도한다
        pass
    try:
        return raw.decode("cp949"), "UTF-8이 아니어서 CP949로 해석했습니다"
    except UnicodeDecodeError:  # iron-laws: ignore[IL-301] CP949도 아니면 다음 단계에서 해석 실패를 진단으로 남긴다
        return raw.decode("utf-8", errors="replace"), "인코딩을 알 수 없어 일부 글자를 대체해 읽었습니다"


class BatchSourceCache:
    """배치 동안 작은 소스의 바이트가 같을 때만 입력과 구문 트리를 재사용한다."""

    MAX_INPUT_BYTES = 128 * 1024
    MAX_FILES = 4096

    def __init__(self) -> None:
        self._files: OrderedDict[Path, tuple[bytes, SourceFile]] = OrderedDict()
        self._bytes = 0

    def lookup(self, path: Path, raw: bytes) -> SourceFile | None:
        item = self._files.pop(path, None)
        if item is None:
            return None
        if item[0] != raw:
            self._bytes -= len(item[0])
            return None
        self._files[path] = item
        return copy(item[1])

    def remember(self, raw: bytes, source: SourceFile) -> None:
        if len(raw) <= self.MAX_INPUT_BYTES and source.lang is not None:
            source.batch_state = BatchSourceState()
            self._files[source.path] = raw, copy(source)
            self._bytes += len(raw)
            while self._bytes > self.MAX_INPUT_BYTES or len(self._files) > self.MAX_FILES:
                _, (expired, _) = self._files.popitem(last=False)
                self._bytes -= len(expired)

    def release_trees(self) -> None:
        for _, source in self._files.values():
            source.batch_state.root = None


class ScanFileReader:
    """AuditScanner의 파일 선택·읽기 부분. root_path·config·confine_root와 집계용 속성은 AuditScanner가 만든다."""

    batch_sources: BatchSourceCache | None = None

    # -- 경로 --
    def _repo_relative_prefix(self) -> str:
        """점검 루트가 저장소(.git이 있는 가장 가까운 상위 폴더) 안에서 차지하는 상대 경로. 저장소 밖이면 빈 문자열"""
        base = self.root_path if self.root_path.is_dir() else self.root_path.parent
        for candidate in (base, *base.parents):
            if (candidate / ".git").exists():
                rel = base.relative_to(candidate).as_posix()
                return "" if rel == "." else rel
        return ""

    def _relative(self, path: Path) -> Path:
        if self._root_is_file:
            # 파일 하나를 점검할 때 프로젝트 안의 위치(single_file_rel)를 알면 그 경로로 판정한다(시험 파일 판정, 제외 패턴, 기준선 지문)
            return getattr(self, "single_file_rel", None) or Path(path.name)
        return path.relative_to(self.root_path)

    def _paths_on_disk(self, candidates: Iterable[str]) -> set[str] | None:
        """기준선·승인 항목의 옛 경로가 지금 디스크에 있는지 대조할 때 쓰는 경로 집합. 폴더를 점검하면 훑은 파일 목록이다.
        파일 하나를 점검하면 훑은 목록이 없다. 그래서 프로젝트 루트를 알 때(single_file_rel)는 항목 경로를 디스크에서 직접 확인하고,
        루트를 모르면 None을 돌려줘 파일 이동으로 승인을 잇지 않게 한다."""
        if not self._root_is_file:
            return set(self._all_paths)
        rel = getattr(self, "single_file_rel", None)
        if rel is None or self.root_path.parts[-len(rel.parts):] != rel.parts:
            return None
        project = self.root_path.parents[len(rel.parts) - 1]
        found = {c for c in candidates if os.path.lexists(project / c)}
        found.add(rel.as_posix())
        return found

    def _matching_exclude(self, path: Path) -> str | None:
        return self._relative_exclude(self._relative(path), tuple(self.config.excludes))

    def _relative_exclude(self, rel: Path, patterns: tuple[str, ...]) -> str | None:
        if self.config.respect_gitignore and matches_gitignore(self._gitignore_patterns, rel.as_posix()):
            return "(.gitignore)"
        return _configured_exclude(rel, patterns)

    def _should_exclude(self, path: Path) -> bool:
        return self._matching_exclude(path) is not None

    def _is_included(self, path: Path) -> bool:
        if path.suffix.lower() in self.config.include_extensions:
            return True
        return any(fnmatch.fnmatchcase(path.name.lower(), pat.lower()) for pat in SPECIAL_FILE_PATTERNS)

    def discover_files(self) -> Generator[Path]:
        for path, _ in self._discover_paths():
            yield path

    def _report_unread_folder(self, error: OSError) -> None:
        """열지 못한 폴더에는 어떤 코드가 있는지 알 수 없으므로 점검 공백으로 남긴다. .gitignore에 걸리는 폴더(DB 자료 폴더 등)는 알리기만 한다."""
        rel = self._relative(Path(error.filename)).as_posix()
        reason = error.strerror or str(error)
        self._skipped.append({"path": rel, "reason": f"폴더 읽기 실패: {reason}", "basis": "error"})
        ignored = matches_gitignore(self._load_gitignore(), rel)
        hint = " Windows에서 경로가 260자를 넘으면 긴 경로 지원(LongPathsEnabled)을 켜야 합니다." if os.name == "nt" and len(str(error.filename)) >= WINDOWS_PATH_LIMIT else ""
        self._diagnostics.append(Diagnostic(
            kind="read", severity="warning" if ignored else "error", file_path=rel,
            message=f"폴더를 열지 못해 안의 파일을 점검하지 못했습니다: {reason}.{hint} 점검할 폴더가 아니면 .iron-laws.yml의 excludes에 경로를 넣으십시오",
        ))

    def _discover_paths(self) -> Generator[tuple[Path, Path]]:
        if self._root_is_file:
            yield self.root_path, self._relative(self.root_path)
            return

        patterns = tuple(self.config.excludes)
        for dirpath, dirnames, filenames in os.walk(self.root_path, onerror=self._report_unread_folder):
            current_dir = Path(dirpath)
            relative_dir = current_dir.relative_to(self.root_path)

            kept = []
            for d in dirnames:
                pattern = self._relative_exclude(relative_dir / d, patterns)
                if pattern is None:
                    kept.append(d)
                else:
                    self._excluded_dirs[pattern] += 1
            dirnames[:] = kept

            for fname in filenames:
                fpath = current_dir / fname
                rel = relative_dir / fname
                self._all_paths.add(rel.as_posix())
                pattern = self._relative_exclude(rel, patterns)
                if pattern is not None:
                    self._excluded_files[pattern] += 1
                    continue
                if self._is_included(fpath):
                    if self.confine_root is not None and fpath.is_symlink() and not fpath.resolve().is_relative_to(self.confine_root):
                        self._skipped.append({"path": rel.as_posix(), "reason": "허용된 폴더 밖을 가리키는 심볼릭 링크"})
                        continue
                    yield fpath, rel
                else:
                    self._unscanned_ext[fpath.suffix.lower() or "(확장자 없음)"] += 1

    def scanned_but_gitignored(self) -> int:
        """마지막 점검에서 읽은 파일 가운데 .gitignore에 걸리는 것의 수. .gitignore를 적용한 점검이면 0이다"""
        if self.config.respect_gitignore:
            return 0
        patterns = self._load_gitignore()
        return sum(1 for path in self.scanned_paths if matches_gitignore(patterns, path))

    def _load_gitignore(self) -> list[str]:
        if getattr(self, "trusted_ref", None) is not None:
            return list(self.trusted_ref.gitignore_lines)  # 점검 대상이 바꾼 .gitignore로 파일을 빼지 못하게 기준 ref의 것을 쓴다
        base = self.root_path if self.root_path.is_dir() else self.root_path.parent
        gitignore = base / ".gitignore"
        if not gitignore.is_file():
            return []
        try:
            return gitignore.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError as e:
            self._skipped.append({"path": ".gitignore", "reason": f"읽기 실패: {e.strerror or e}"})
            return []

    def _check_file_coverage(self, sources: list[SourceFile]) -> dict | None:
        """외부 파일 목록과 분석한 파일을 대조한다. 목록이 없거나 대조하지 못하면 진단으로 밝힌다."""
        if self.build_manifest is None:
            return None
        severity = "error" if self.require_full_coverage else "warning"
        if not self.root_path.is_dir():
            self._diagnostics.append(Diagnostic(kind="coverage", severity=severity, message="파일 하나를 점검할 때는 파일 목록 대조를 하지 않습니다"))
            return None
        try:
            source, paths = listed_files(self.root_path, self.build_manifest)
        except ConfigError as e:
            self._diagnostics.append(Diagnostic(kind="coverage", severity=severity, message=f"파일 목록 대조를 하지 못했습니다: {e}"))
            return None
        coverage = classify(
            self.root_path,
            source,
            paths,
            {s.path.as_posix() for s in sources},
            {x["path"]: x["reason"] for x in self._skipped},
            self._matching_exclude,
            self._is_included,
        )
        if coverage.unexplained:
            shown = ", ".join(coverage.unexplained[:5])
            self._diagnostics.append(
                Diagnostic(kind="coverage", severity=severity, message=f"{source} 목록의 파일 {len(coverage.unexplained)}개가 사유 없이 분석되지 않았습니다: {shown}")
            )
        return coverage.as_dict()

    def _flag_excluded_changes(self, sources: list[SourceFile]) -> None:
        """기준 ref 뒤에 바뀐 원본 코드 파일이 기본 제외 경로에 걸려 점검되지 않았으면 점검 공백으로 남긴다.
        기준 ref의 설정이 그 패턴을 직접 적어 둔 경우는 신뢰된 제외로 본다."""
        trusted = getattr(self, "trusted_ref", None)
        if trusted is None or not self.root_path.is_dir():
            return
        scanned = {s.path.as_posix() for s in sources}
        by_name = {x["path"] for x in self._skipped if x.get("basis") == "path"}
        for rel in sorted(trusted.changed):
            rel_path = Path(rel)
            if rel in scanned or detect_language(rel_path) is None or not (self.root_path / rel_path).is_file():
                continue
            if rel in by_name:
                self._diagnostics.append(Diagnostic(
                    kind="coverage", severity="error", file_path=rel,
                    message="기준 ref 뒤에 바뀐 원본 코드 파일을 라이브러리 배포 파일 이름이라 점검하지 않았습니다. 제외가 맞으면 기준 브랜치의 .iron-laws.yml excludes에 경로를 적으십시오",
                ))
                continue
            pattern = exclude_pattern(self.root_path, rel_path, self._matching_exclude)
            if pattern is None or pattern not in DEFAULT_EXCLUDE_SET or pattern in trusted.explicit_excludes:
                continue
            self._diagnostics.append(Diagnostic(
                kind="coverage", severity="error", file_path=rel,
                message=f"기준 ref 뒤에 바뀐 원본 코드 파일이 기본 제외 경로({pattern})에 있어 점검하지 않았습니다. "
                f"제외가 맞으면 기준 브랜치의 .iron-laws.yml excludes에 경로를 적으십시오",
            ))

    # -- 읽기 --
    def _skip_by_guess(self, rel_path: Path, reason: str) -> bool:
        """내용·크기로 짐작해 건너뛴다. 원본 코드 파일이면 점검 공백(오류 진단)으로 남겨 통과로 끝나지 않게 한다.

        짐작의 근거(긴 줄, 이진 글자, 크기, 라이브러리 이름)는 점검 대상이 맞춰 넣을 수 있다. 원본 코드 파일이 아니면 True를 돌려준다."""
        rel = rel_path.as_posix()
        self._skipped.append({"path": rel, "reason": reason, "basis": "heuristic"})
        if detect_language(rel_path) is None:
            return True
        self._diagnostics.append(Diagnostic(kind="coverage", severity="error", file_path=rel, message=f"원본 코드 파일을 점검하지 못했습니다({reason}). {SKIP_HINT}"))
        return False

    def _read_sources(self) -> list[SourceFile]:
        sources: list[SourceFile] = []
        data_skipped = 0
        max_bytes = self.config.limits.max_file_bytes
        cache = self.batch_sources
        for file_path, rel_path in self._discover_paths():
            rel = rel_path.as_posix()
            try:
                raw = read_limited(file_path, max_bytes)
            except NotRegularFileError:  # iron-laws: ignore[IL-301] 건너뛴 파일 목록에 남기고, 원본 코드 파일이면 점검 공백으로 알린다
                data_skipped += self._skip_by_guess(rel_path, "일반 파일이 아님(장치, FIFO 등)")
                continue
            except OSError as e:
                self._skipped.append({"path": rel, "reason": f"읽기 실패: {e.strerror or e}", "basis": "error"})
                self._diagnostics.append(Diagnostic(kind="read", severity="error", file_path=rel, message=f"파일을 읽지 못해 점검하지 못했습니다: {e.strerror or e}"))
                continue
            if raw is None:
                data_skipped += self._skip_by_guess(rel_path, "파일 크기 한도 초과")
                continue
            if cache is not None and (cached := cache.lookup(rel_path, raw)) is not None:
                sources.append(cached)
                continue
            if b"\0" in raw[:BINARY_PROBE_BYTES] and not _text_with_nul(rel_path, raw):
                data_skipped += self._skip_by_guess(rel_path, "이진 파일로 판단")
                continue
            content, note = _decode(raw)
            content = content.replace("\0", " ")  # 파서는 NUL을 파일의 끝으로 읽을 수 있다. 길이가 같은 공백으로 바꿔 줄과 칸 위치를 지킨다
            if note:
                self._diagnostics.append(Diagnostic(kind="encoding", severity="warning", file_path=rel, message=note))
            if looks_vendored_js(rel_path):
                # 배포 파일 이름은 기본 제외처럼 경로 규칙이다. 평소에는 건너뛰기만 하고, 기준 ref 뒤에 바뀐 파일이면 점검 공백으로 본다
                self._skipped.append({"path": rel, "reason": "제3자 라이브러리 배포 파일 이름", "basis": "path"})
                continue
            if (rel_path.suffix.lower() in MINIFIED_SUFFIXES or detect_language(rel_path) is None) and looks_minified(content):
                data_skipped += self._skip_by_guess(rel_path, "압축·생성된 파일로 판단")
                continue
            long_lines = sum(1 for line in split_lines(content) if len(line) > MAX_REGEX_LINE)
            if long_lines:
                self._diagnostics.append(Diagnostic(
                    kind="long_line", severity="warning", file_path=rel,
                    message=f"{MAX_REGEX_LINE:,}자를 넘는 줄 {long_lines}개는 줄 단위 규칙이 읽지 않았습니다(구문 트리 규칙은 읽었습니다)",
                ))
            source = SourceFile(rel_path, content, is_test=is_test_path(rel_path))
            if cache is not None and note is None and not long_lines:
                cache.remember(raw, source)
            sources.append(source)
        if data_skipped:
            self._diagnostics.append(Diagnostic(kind="skipped", severity="warning", message=f"자료 파일 {data_skipped}개를 크기·이진·압축 여부로 보고 건너뛰었습니다(목록은 skipped_files)"))
        sources.sort(key=lambda f: f.path.as_posix())
        return sources
