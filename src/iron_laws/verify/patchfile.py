"""
오철칙 patch 입력 검사와 적용
patch는 비신뢰 입력이다. 적용 전에 경로·종류·크기를 확인하고, 적용은 후보 작업영역 안에서만 한다.
git 훅이나 설치 스크립트는 실행하지 않는다. (git apply는 훅을 실행하지 않고, 저장소 밖 임시 폴더에서만 쓴다)
작성자: 최진호
작성일: 2026-10-04
"""

import hashlib
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from iron_laws.core.config import ConfigError
from iron_laws.core.git_safe import run_git
from iron_laws.core.textlines import lf_bytes

MAX_PATCH_BYTES = 2_000_000
DIFF_HEADER_RE = re.compile(r"^(?:---|\+\+\+) (?P<path>.+?)(?:\t.*)?$")
GIT_HEADER_RE = re.compile(r"^diff --git (?P<rest>.+)$")
UNQUOTED_PAIR_RE = re.compile(r"^a/(?P<a>.+?) b/(?P<b>.+)$")
HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
QUOTED_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"')
C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}
# 후보 patch가 건드리면 안 되는 저장소 내부·실행 위험 경로
FORBIDDEN_PARTS = (".git", ".githooks", ".husky")


@dataclass
class PatchInfo:
    digest: str
    size: int
    files: list[str] = field(default_factory=list)  # patch가 건드리는 경로
    created: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    renamed: list[tuple[str, str]] = field(default_factory=list)
    binary: bool = False
    problems: list[str] = field(default_factory=list)  # 안전하지 않은 점. 하나라도 있으면 적용하지 않는다


def unquote_path(token: str) -> str:
    """git이 따옴표로 감싼 경로("b/conf\\164est.py")를 git apply와 같은 파일 이름으로 푼다. 따옴표가 없으면 그대로 돌려준다"""
    if len(token) < 2 or token[0] != '"' or token[-1] != '"':
        return token
    body, out, i = token[1:-1], bytearray(), 0
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if re.match(r"[0-7]{3}", body[i + 1 : i + 4]):
                out.append(int(body[i + 1 : i + 4], 8) & 0xFF)
                i += 4
                continue
            if nxt in C_ESCAPES:
                out.append(C_ESCAPES[nxt])
                i += 2
                continue
        out.extend(body[i].encode("utf-8"))
        i += 1
    return out.decode("utf-8", errors="surrogateescape")


def _strip_side(path: str) -> str:
    return path[2:] if path.startswith(("a/", "b/")) else path


def _git_header_paths(rest: str) -> tuple[str, str] | None:
    """diff --git 뒤의 두 경로. 한쪽이나 양쪽이 따옴표로 감싸여 있어도 읽는다"""
    if rest.startswith('"'):
        m = QUOTED_TOKEN_RE.match(rest)
        if m is None:
            return None
        a, b = m.group(0), rest[m.end() :].strip()
    elif rest.endswith('"'):
        start = rest.rfind(' "')
        if start < 0:
            return None
        a, b = rest[:start], rest[start + 1 :]
    else:
        m = UNQUOTED_PAIR_RE.match(rest)
        if m is None:
            return None
        return m.group("a"), m.group("b")
    return _strip_side(unquote_path(a)), _strip_side(unquote_path(b))


def _header_path(line: str) -> str | None:
    """--- / +++ 줄의 경로. 따옴표로 감싼 경로는 풀고, a/·b/ 접두어를 뗀다"""
    rest = line[4:]
    if rest.startswith('"'):
        m = QUOTED_TOKEN_RE.match(rest)
        raw = m.group(0) if m else rest
    else:
        m = DIFF_HEADER_RE.match(line)
        raw = m.group("path") if m else rest
    path = unquote_path(raw)
    return "/dev/null" if path in ("/dev/null", "a/dev/null", "b/dev/null") else _strip_side(path)


def _unsafe_path(path: str) -> str | None:
    if path.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", path):
        return f"절대 경로: {path}"
    parts = Path(path.replace("\\", "/")).parts
    if ".." in parts:
        return f"작업영역 밖으로 나가는 경로: {path}"
    if any(part in FORBIDDEN_PARTS for part in parts):
        return f"저장소 내부·훅 경로: {path}"
    if "\0" in path:
        return "경로에 NUL 문자가 있다"
    return None


def patch_lines(text: str) -> list[tuple[str, bool]]:
    """patch의 줄(줄 끝의 `\\r`은 그대로 둔다)과, 그 줄이 hunk 본문인지. hunk 머리(`@@ -a,b +c,d @@`)에 적힌 줄 수만큼을 본문으로 본다.
    지운 줄 `-- 설명`은 patch에서 `--- 설명`이 되어 파일 머리줄과 모양이 같으므로 줄 수로 가려야 한다."""
    rows: list[tuple[str, bool]] = []
    old = new = 0
    for line in text.removesuffix("\n").split("\n"):
        mark = line[:1].strip()  # 문맥 줄은 빈칸으로 시작하거나, 빈칸까지 지워진 빈 줄이다
        if (old > 0 or new > 0) and mark in ("", "+", "-", "\\"):
            rows.append((line, True))
            old -= mark in ("", "-")
            new -= mark in ("", "+")
            continue
        head = HUNK_HEADER_RE.match(line)
        old, new = (int(head.group(1) or 1), int(head.group(2) or 1)) if head else (0, 0)
        rows.append((line, False))
    return rows


def inspect_patch(patch_path: Path) -> PatchInfo:
    raw = patch_path.read_bytes()
    info = PatchInfo(digest=hashlib.sha256(raw).hexdigest(), size=len(raw))
    if len(raw) > MAX_PATCH_BYTES:
        info.problems.append(f"patch가 너무 크다({len(raw)} bytes)")
        return info
    text = raw.decode("utf-8", errors="replace")
    seen: set[str] = set()
    pending_rename: str | None = None
    for line, in_body in patch_lines(text):
        if in_body:
            continue
        line = line.rstrip("\r")
        if line.startswith("GIT binary patch") or line.startswith("Binary files "):
            info.binary = True
            info.problems.append("바이너리 patch는 지원하지 않는다")
        if line.startswith(("new file mode", "old mode", "new mode")) and "120000" in line:
            info.problems.append("symlink를 만드는 patch는 지원하지 않는다")
        paths: list[str] = []
        if line.startswith(("rename from ", "copy from ")):
            pending_rename = unquote_path(line.split(" ", 2)[2])
            paths.append(pending_rename)
        elif line.startswith(("rename to ", "copy to ")):
            target = unquote_path(line.split(" ", 2)[2])
            paths.append(target)
            if line.startswith("rename to ") and pending_rename is not None:
                info.renamed.append((pending_rename, target))
            pending_rename = None
        m = GIT_HEADER_RE.match(line)
        header_path = _header_path(line) if line.startswith(("--- ", "+++ ")) else None
        if m:
            pair = _git_header_paths(m.group("rest"))
            if pair is not None:  # 읽지 못한 머리줄은 --- / +++ 줄과 적용 뒤 폴더 비교로 경로를 얻는다
                paths.extend(pair)
        elif header_path is not None and header_path != "/dev/null":
            paths.append(header_path)
        for path in paths:
            if path not in seen:
                seen.add(path)
                info.files.append(path)
        if header_path == "/dev/null" and line.startswith("--- "):
            info.created.append("")  # 다음 +++ 줄에서 경로를 채운다
        if line.startswith("+++ ") and info.created and info.created[-1] == "" and header_path not in (None, "/dev/null"):
            info.created[-1] = header_path
        if header_path == "/dev/null" and line.startswith("+++ "):
            info.deleted.append("")
    for path in info.files:
        problem = _unsafe_path(path)
        if problem:
            info.problems.append(problem)
    if not info.files:
        info.problems.append("patch에서 변경된 파일을 찾지 못했다(unified diff 형식이 아니다)")
    info.created = [p for p in info.created if p]
    return info


def apply_env(workdir: Path) -> dict[str, str]:
    """임시 사본에서 git apply를 돌릴 환경: 시스템·사용자 설정을 읽지 않고, 사본 위쪽 폴더의 저장소를 찾아 올라가지 않는다."""
    return {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "HOME": str(workdir),
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        "GIT_CEILING_DIRECTORIES": str(workdir.resolve().parent),
    }


def _match_line_endings(patch_path: Path, workdir: Path) -> bool:
    """patch는 LF인데 대상 파일은 CRLF이면 사본의 대상 파일을 LF로 바꾼다. 바꾼 파일이 있으면 True.
    autocrlf를 켠 저장소(Windows용 git의 기본값)에서 git diff로 만든 patch가 그렇다."""
    if b"\r\n" in patch_path.read_bytes():
        return False
    changed = False
    for name in inspect_patch(patch_path).files:
        target = workdir / name
        if target.is_symlink() or not target.is_file():
            continue
        raw = target.read_bytes()
        if b"\r\n" in raw:
            target.write_bytes(lf_bytes(raw))
            changed = True
    return changed


def apply_patch(patch_path: Path, workdir: Path) -> tuple[bool, str]:
    """workdir 안에서 patch를 적용한다. 저장소가 아닌 임시 폴더이므로 git 훅·설정이 끼어들지 않는다."""
    if shutil.which("git") is None:  # patch가 틀린 것이 아니므로 검증 실패로 판정하지 않는다
        raise ConfigError("patch를 적용할 git을 찾지 못했습니다. git을 설치하고 다시 실행하십시오")
    env = apply_env(workdir)
    check = ["apply", "--check", "--whitespace=nowarn", str(patch_path.resolve())]
    checked = run_git(check, workdir, text=True, env=env, timeout=60)
    if checked.returncode != 0 and _match_line_endings(patch_path, workdir):
        checked = run_git(check, workdir, text=True, env=env, timeout=60)
    if checked.returncode != 0:
        return False, (checked.stderr or checked.stdout).strip()[:500]
    applied = run_git(["apply", "--whitespace=nowarn", str(patch_path.resolve())], workdir, text=True, env=env, timeout=60)
    if applied.returncode != 0:
        return False, (applied.stderr or applied.stdout).strip()[:500]
    return True, ""
