"""
사용자가 옵션으로 준 LLM 명령(예: "claude -p")을 실행하는 공용 함수: 지시문을 표준 입력으로 넣고 표준 출력을 돌려받는다
지시문과 응답은 운영체제의 기본 인코딩과 관계없이 UTF-8로 주고받는다.
작성자: 최진호
작성일: 2026-12-24
"""

import os
import shlex
import shutil
import subprocess

DEFAULT_TIMEOUT = 600


def split_command(command: str, windows: bool = os.name == "nt") -> list[str]:
    """명령 문자열을 인자 목록으로 나눈다. Windows에서는 경로의 역슬래시를 이스케이프로 읽지 않는다."""
    if not windows:
        return shlex.split(command)
    return [part[1:-1] if len(part) > 1 and part[0] == part[-1] and part[0] in "\"'" else part for part in shlex.split(command, posix=False)]


def run_llm(command: str, prompt: str, timeout: int = DEFAULT_TIMEOUT) -> str:
    """명령의 표준 출력. 실행하지 못하면 OSError나 subprocess.SubprocessError가 난다."""
    argv = split_command(command)
    if not argv:
        raise FileNotFoundError("명령이 비어 있습니다")
    # npm으로 설치한 명령은 Windows에서 claude.cmd 같은 이름이라, 확장자까지 찾은 경로로 실행해야 한다
    tool = shutil.which(argv[0]) or argv[0]
    done = subprocess.run([tool, *argv[1:]], input=prompt, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    return done.stdout
