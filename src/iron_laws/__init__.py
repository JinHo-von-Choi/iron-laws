"""
오철칙 (五鐵則 - Iron Laws)
SI 감리에서 자주 지적되는 항목을 정리한 소스코드 보안·품질 점검 CLI

작성자: 최진호
작성일: 2026-10-04
"""

import sys
from importlib import import_module

__version__ = "1.15.0"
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


def _ensure_utf8_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if encoding != "utf8" and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def main() -> None:
    _ensure_utf8_output()
    if len(sys.argv) > 1 and sys.argv[1] == "hook":
        from iron_laws.commands.hook_main import run

        run(sys.argv[2:])
        return
    from iron_laws.cli import app

    app()
