"""
소스 전체에서 낱말 표지를 빠르게 찾는다.
대소문자를 가리지 않는 정규식을 프로젝트 전체 본문에 돌리면 글자마다 모든 갈래를 시도해 느리다.
그래서 소문자로 바꾼 본문에 표지의 고정된 글자가 있는지 먼저 보고, 있을 때만 정규식으로 확인한다.
작성자: 최진호
작성일: 2026-12-18
"""

import re

from iron_laws.engine.source import SourceFile, fold_case


class Markers:
    """대소문자를 가리지 않는 표지 모음. 항목은 소문자로 쓴다.
    고정된 낱말이면 문자열 하나로, 모양이 바뀌는 표지면 (반드시 들어가는 글자, 정규식)으로 적는다."""

    def __init__(self, *entries: str | tuple[str, str]):
        self._entries = [(e, None) if isinstance(e, str) else (e[0], re.compile(e[1])) for e in entries]
        for literal, _ in self._entries:
            if literal != literal.lower():
                raise ValueError(f"표지는 소문자로 적어야 합니다: {literal}")

    def in_text(self, text: str) -> bool:
        return self._found(fold_case(text))

    def in_code(self, src: SourceFile) -> bool:
        """주석을 뺀 코드에 표지가 있는지. 원문에 글자가 없으면 구문 분석을 하지 않고 끝낸다."""
        return self.possible_in(src) and self.in_text(src.code_text)

    def possible_in(self, src: SourceFile) -> bool:
        """원문에 표지의 고정된 글자가 있는지. 없으면 주석이나 문자열을 지운 본문에도 없다."""
        return any(literal in src.folded_text for literal, _ in self._entries)

    def _found(self, folded: str) -> bool:
        return any(literal in folded and (pattern is None or pattern.search(folded) is not None) for literal, pattern in self._entries)
