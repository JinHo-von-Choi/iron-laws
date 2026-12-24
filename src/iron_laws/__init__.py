"""
오철칙 (五鐵則 - Iron Laws)
SI 감리에서 자주 지적되는 항목을 정리한 소스코드 보안·품질 점검 CLI

작성자: 최진호
작성일: 2026-10-04
"""

import os
import sys
from importlib import import_module

__version__ = "1.15.2"
__author__ = "최진호"

__all__ = [
    "ALL_RULES",
    "AuditReport",
    "AuditScanner",
    "AuditSummary",
    "CodeFix",
    "GovStandard",
    "IronLaw",
    "Severity",
    "Violation",
    "app",
    "get_active_rules",
    "main",
]

_EXPORT_MODULES = {
    "app": "iron_laws.cli",
    "AuditScanner": "iron_laws.core.scanner",
    "ALL_RULES": "iron_laws.rules.catalog",
    "get_active_rules": "iron_laws.rules.catalog",
    **dict.fromkeys(("AuditReport", "AuditSummary", "CodeFix", "GovStandard", "IronLaw", "Severity", "Violation"), "iron_laws.core.models"),
}


def __getattr__(name: str):
    module = _EXPORT_MODULES.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(module), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(globals().keys() | _EXPORT_MODULES.keys())


def _ensure_utf8_io() -> None:
    # 에이전트가 훅에 보내는 JSON은 UTF-8이다. Windows의 기본 인코딩(cp949 등)으로 읽으면 한글 경로가 깨져 그 파일을 점검하지 못한다
    if (getattr(sys.stdin, "encoding", None) or "utf-8").lower().replace("-", "") != "utf8" and hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if encoding != "utf8" and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def _ignore_programs_in_scanned_folder() -> None:
    # Windows는 git처럼 이름만 준 명령을 PATH보다 현재 폴더에서 먼저 찾는다. 점검 대상 저장소에 든 git.exe를 실행하지 않게 한다
    if os.name == "nt":
        os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"


def main() -> None:
    _ignore_programs_in_scanned_folder()
    _ensure_utf8_io()
    if len(sys.argv) > 1 and sys.argv[1] == "hook":
        from iron_laws.commands.hook_main import run

        run(sys.argv[2:])
        return
    from iron_laws.cli import app

    app()
