"""
오철칙 언어 식별과 tree-sitter 파서 관리
작성자: 최진호
작성일: 2026-10-04
"""

from enum import StrEnum
from functools import cache
from pathlib import Path

from tree_sitter import Language, Node, Parser, Query, QueryCursor


class Lang(StrEnum):
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    TSX = "tsx"
    JAVA = "java"
    CSHARP = "csharp"
    GO = "go"
    RUST = "rust"
    PHP = "php"
    C = "c"
    CPP = "cpp"
    KOTLIN = "kotlin"


JS_FAMILY = frozenset({Lang.JAVASCRIPT, Lang.TYPESCRIPT, Lang.TSX})
TS_FAMILY = frozenset({Lang.TYPESCRIPT, Lang.TSX})
C_FAMILY = frozenset({Lang.C, Lang.CPP})
ALL_LANGS = frozenset(Lang)

EXTENSION_TO_LANG: dict[str, Lang] = {
    ".py": Lang.PYTHON,
    ".js": Lang.JAVASCRIPT,
    ".jsx": Lang.JAVASCRIPT,
    ".mjs": Lang.JAVASCRIPT,
    ".cjs": Lang.JAVASCRIPT,
    ".ts": Lang.TYPESCRIPT,
    ".mts": Lang.TYPESCRIPT,
    ".cts": Lang.TYPESCRIPT,
    ".tsx": Lang.TSX,
    ".java": Lang.JAVA,
    ".cs": Lang.CSHARP,
    ".go": Lang.GO,
    ".rs": Lang.RUST,
    ".php": Lang.PHP,
    ".c": Lang.C,
    ".h": Lang.C,
    ".cpp": Lang.CPP,
    ".cc": Lang.CPP,
    ".cxx": Lang.CPP,
    ".hpp": Lang.CPP,
    ".hh": Lang.CPP,
    ".kt": Lang.KOTLIN,
    ".kts": Lang.KOTLIN,
}


def detect_language(path: Path) -> Lang | None:
    return EXTENSION_TO_LANG.get(path.suffix.lower())


@cache
def _node_query(lang: Lang, types: tuple[str, ...]) -> Query | None:
    """지정 형식의 노드를 찾는 질의. 이 언어의 문법에 없는 형식은 빼고, 남는 형식이 없으면 None이다."""
    language = get_parser(lang).language
    wanted = set(types)
    parts = set()
    for number in range(language.node_kind_count):
        kind = language.node_kind_for_id(number)
        if kind in wanted and language.node_kind_is_visible(number):
            parts.add(f"({kind})" if language.node_kind_is_named(number) else f'"{kind}"')
    return Query(language, f"[{' '.join(sorted(parts))}] @node") if parts else None


def query_nodes(root: Node, lang: Lang, types: tuple[str, ...]) -> list[Node] | None:
    """지정 형식의 노드를 소스 순서로 반환한다. 구문 또는 질의 한도에 문제가 있으면 호출자가 순회한다."""
    if root.has_error:
        return None
    query = _node_query(lang, types)
    if query is None:
        return []
    cursor = QueryCursor(query)
    captured = cursor.captures(root).get("node", [])
    if cursor.did_exceed_match_limit:
        return None
    return sorted(captured, key=lambda node: (node.start_byte, -node.end_byte))


@cache
def get_parser(lang: Lang) -> Parser:
    import tree_sitter_c
    import tree_sitter_c_sharp
    import tree_sitter_cpp
    import tree_sitter_go
    import tree_sitter_java
    import tree_sitter_javascript
    import tree_sitter_kotlin
    import tree_sitter_php
    import tree_sitter_python
    import tree_sitter_rust
    import tree_sitter_typescript

    factories = {
        Lang.PYTHON: tree_sitter_python.language,
        Lang.JAVASCRIPT: tree_sitter_javascript.language,
        Lang.TYPESCRIPT: tree_sitter_typescript.language_typescript,
        Lang.TSX: tree_sitter_typescript.language_tsx,
        Lang.JAVA: tree_sitter_java.language,
        Lang.KOTLIN: tree_sitter_kotlin.language,
        Lang.CSHARP: tree_sitter_c_sharp.language,
        Lang.GO: tree_sitter_go.language,
        Lang.RUST: tree_sitter_rust.language,
        Lang.PHP: tree_sitter_php.language_php,
        Lang.C: tree_sitter_c.language,
        Lang.CPP: tree_sitter_cpp.language,
    }
    return Parser(Language(factories[lang]()))
