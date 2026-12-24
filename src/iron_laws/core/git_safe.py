"""
점검 대상 저장소에서 git을 실행하는 공용 함수: 저장소 설정이 git에게 명령을 실행시키지 못하게 막는다

- 점검 대상의 `.git/config`는 점검 대상이 정한다. fsmonitor·hooksPath·외부 diff·textconv·서명 확인·하위 모듈 순회처럼
  설정으로 명령을 실행하게 하는 키를 명령행 `-c`로 덮어 끈다.
- 작업 폴더 내용을 읽는 diff는 `.gitattributes`가 고른 clean·process filter를 실행한다. 저장소 범위(local·worktree)
  설정에 정의된 filter 가운데 Git LFS가 아닌 것은 값을 비워 끈다. 끈 filter의 파일은 내용 변환 없이 비교되므로
  바뀐 파일로 더 많이 잡힐 수는 있어도 덜 잡히지는 않는다.
작성자: 최진호
작성일: 2026-11-29
"""

import os
import subprocess
from pathlib import Path

SAFE_CONFIG = (
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    "diff.external=",
    "log.showSignature=false",
    "submodule.recurse=false",
)
# diff 계열 명령에 붙인다: 외부 diff·textconv 프로그램을 부르지 않고 하위 모듈 안으로 들어가지 않는다
DIFF_SAFE_FLAGS = ("--no-ext-diff", "--no-textconv", "--ignore-submodules=all")
# Git LFS가 설치할 때 쓰는 값. 이 값의 filter는 사용자가 설치한 git-lfs를 부르므로 그대로 둔다
ALLOWED_FILTER_VALUES = frozenset({"git-lfs filter-process", "git-lfs clean -- %f", "git-lfs smudge -- %f"})
FILTER_COMMAND_KEYS = ("clean", "smudge", "process")
REPO_SCOPES = frozenset({"local", "worktree"})
DEFAULT_TIMEOUT = 60


def _config_options(extra: tuple[str, ...] = ()) -> list[str]:
    options: list[str] = []
    for item in (*SAFE_CONFIG, *extra):
        options += ["-c", item]
    return options


def _base_env(env: dict[str, str] | None) -> dict[str, str]:
    merged = dict(os.environ)
    merged["GIT_TERMINAL_PROMPT"] = "0"
    if env:
        merged.update(env)
    return merged


def repo_filter_overrides(cwd: Path, env: dict[str, str] | None = None) -> tuple[str, ...]:
    """저장소 범위 설정에 정의된 filter 명령 가운데 LFS가 아닌 것을 비우는 `-c` 값 목록. 설정을 읽기만 하므로 filter를 실행하지 않는다."""
    try:
        done = subprocess.run(  # noqa: S603, S607
            ["git", *_config_options(), "config", "--list", "--show-scope", "--includes", "-z"],
            cwd=cwd, capture_output=True, timeout=DEFAULT_TIMEOUT, env=_base_env(env), check=False,
        )
    except (OSError, subprocess.SubprocessError):  # iron-laws: ignore[IL-301] 설정을 못 읽으면 뒤따르는 git 명령도 실패하며, 그 실패가 호출자에게 그대로 올라간다
        return ()
    if done.returncode != 0:
        return ()
    fields = done.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    overrides: list[str] = []
    for scope, entry in zip(fields[0::2], fields[1::2], strict=False):
        key, _, value = entry.partition("\n")
        parts = key.split(".")
        if scope not in REPO_SCOPES or len(parts) < 3 or parts[0].lower() != "filter" or parts[-1].lower() not in FILTER_COMMAND_KEYS:
            continue
        if value.strip() in ALLOWED_FILTER_VALUES:
            continue
        name = ".".join(parts[1:-1])
        overrides += [f"filter.{name}.{command}=" for command in FILTER_COMMAND_KEYS]
    return tuple(dict.fromkeys(overrides))


def git_command(args: list[str], cwd: Path, env: dict[str, str] | None = None) -> list[str]:
    """안전 설정을 붙인 git 명령 목록. diff 계열이면 외부 프로그램을 끄는 옵션과 저장소 filter를 끄는 설정을 더한다."""
    sub = args[0] if args else ""
    extra = repo_filter_overrides(cwd, env) if sub in ("diff", "status") else ()
    tail = list(args)
    if sub in ("diff", "log", "show"):
        tail = [sub, *DIFF_SAFE_FLAGS, *args[1:]]
    return ["git", "--no-pager", *_config_options(extra), *tail]


def run_git(
    args: list[str],
    cwd: Path,
    *,
    text: bool = False,
    check: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """cwd에서 git을 실행한다. env는 현재 환경에 덧붙인다(호출자가 준 격리 값을 유지한다)."""
    return subprocess.run(  # noqa: S603, S607
        git_command(args, cwd, env), cwd=cwd, capture_output=True, timeout=timeout, env=_base_env(env), check=check,
        encoding="utf-8" if text else None, errors="surrogateescape" if text else None,  # git은 경로를 UTF-8로 낸다. Windows의 기본 인코딩으로 읽으면 한글 경로가 깨진다
    )
