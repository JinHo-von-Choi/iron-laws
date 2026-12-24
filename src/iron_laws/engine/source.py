"""
오철칙 분석 대상 소스 파일 표현
작성자: 최진호
작성일: 2026-10-04
"""

import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from tree_sitter import Node

from iron_laws.core.textlines import split_lines
from iron_laws.engine.languages import Lang, detect_language, get_parser, query_nodes

TEMPLATE_SUFFIXES = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".cshtml", ".razor", ".twig", ".ejs"}
COMMENT_TYPES = ("block_comment", "comment", "doc_comment", "html_comment", "inner_doc_comment_marker", "line_comment", "multiline_comment", "outer_doc_comment_marker")
# 줄바꿈은 남기고 나머지 바이트를 공백으로 바꾸는 표
_BLANK = bytes(b if b in (10, 13) else 32 for b in range(256))
# 대소문자를 가리지 않는 정규식이 i·s와 같은 글자로 보지만 lower()로는 같아지지 않는 글자
_FOLD = {"\u0130": "i", "\u0131": "i", "\u017f": "s"}
STRING_TYPES = ("encapsed_string", "interpreted_string_literal", "raw_string_literal", "string", "string_literal", "template_string", "verbatim_string_literal")
HASH_COMMENT_KINDS = {"shell", "yaml", "env", "properties", "docker", "compose", "actions"}


def detect_kind(rel_path: Path) -> str:
    name = rel_path.name.lower()
    suffix = rel_path.suffix.lower()
    if name == "dockerfile" or name.startswith("dockerfile.") or suffix == ".dockerfile":
        return "docker"
    if name.startswith(("docker-compose", "compose.")) and suffix in {".yml", ".yaml"}:
        return "compose"
    if rel_path.as_posix().find(".github/workflows/") >= 0 and suffix in {".yml", ".yaml"}:
        return "actions"
    if name in (".nvmrc", ".node-version", ".python-version", ".java-version", ".tool-versions"):
        return "version"
    if name == ".env" or name.startswith(".env.") or suffix == ".env":
        return "env"
    if suffix == ".rules":
        return "rules"
    if suffix in {".yml", ".yaml"}:
        return "yaml"
    if suffix == ".json":
        return "json"
    if suffix == ".xml":
        return "xml"
    if suffix in {".properties", ".ini", ".cfg", ".conf"}:
        return "properties"
    if suffix == ".sql":
        return "sql"
    if suffix in {".sh", ".bash"}:
        return "shell"
    if suffix == ".toml":
        return "toml"
    if suffix in {".md", ".mdc"} or name in (".cursorrules", ".windsurfrules"):
        return "doc"
    if suffix == ".gradle":
        return "gradle"
    if suffix in TEMPLATE_SUFFIXES:
        return "template"
    if suffix == ".txt":
        return "text"
    if detect_language(rel_path) is not None:
        return "code"
    return "text"


def fold_case(text: str) -> str:
    """대소문자를 가리지 않고 낱말을 찾을 수 있게 소문자로 바꾼 본문"""
    if not text.isascii():
        for char, plain in _FOLD.items():
            text = text.replace(char, plain)
    return text.lower()


def _blank(data: bytearray, node: Node) -> None:
    data[node.start_byte : node.end_byte] = data[node.start_byte : node.end_byte].translate(_BLANK)


# 줄 단위 정규식 규칙이 읽는 한 줄의 최대 길이. 더 긴 줄은 빈 줄로 보고 구문 트리 규칙만 읽는다
MAX_REGEX_LINE = 2_000


@dataclass(slots=True)
class BatchSourceState:
    root: Node | None = None
    code_data: bytes | None = None
    no_java_calls: bool = False
    rule_namespace: str = ""
    empty_rules: set[tuple[str, int]] = field(default_factory=set)


TEST_ONLY_RE = re.compile(rb"#\[cfg\(\s*(?:test|all\(\s*test\b[^\]]*)\s*\)\s*\]")


@dataclass(eq=False)
class SourceFile:
    path: Path
    text: str
    is_test: bool = False
    lang: Lang | None = field(init=False)
    kind: str = field(init=False)
    batch_state: BatchSourceState | None = field(init=False, default=None, repr=False)

    def __post_init__(self) -> None:
        # Windows용 git은 받은 파일의 줄바꿈을 CRLF로 바꾼다. 같은 커밋의 판정과 지문이 운영체제에 따라 달라지지 않게 LF로 맞춘다
        if "\r\n" in self.text:
            self.text = self.text.replace("\r\n", "\n")
        self.lang = detect_language(self.path)
        self.kind = detect_kind(self.path)

    @cached_property
    def lines(self) -> list[str]:
        """줄 단위 규칙이 읽는 줄. 너무 긴 줄은 빈 줄로 바꿔 줄 번호는 그대로 두고 정규식 시간이 줄 길이에 묶이지 않게 한다."""
        return [line if len(line) <= MAX_REGEX_LINE else "" for line in split_lines(self.text)]

    @cached_property
    def folded_text(self) -> str:
        """소문자로 바꾼 원문. 낱말이 있는지 빠르게 확인할 때 쓴다."""
        return fold_case(self.text)

    @cached_property
    def data(self) -> bytes:
        return self.text.encode("utf-8")

    @cached_property
    def root(self) -> Node | None:
        if self.lang is None:
            return None
        state = self.batch_state
        if state is None:
            return get_parser(self.lang).parse(self.data).root_node
        if state.root is None:
            state.root = get_parser(self.lang).parse(self.data).root_node
        return state.root

    @cached_property
    def nodes(self) -> list[Node]:
        """구문 트리의 모든 노드를 전위 순서로 한 번만 만들어 모든 규칙이 공유한다."""
        if self.root is None:
            return []
        result: list[Node] = []
        stack = [self.root]
        while stack:
            node = stack.pop()
            result.append(node)
            stack.extend(reversed(node.children))
        return result

    def nodes_of(self, *types: str) -> list[Node]:
        """지정 형식의 노드를 소스 순서로 찾는다. 모든 노드 목록이 아직 없으면 만들지 않고 구문 트리에 바로 묻는다."""
        if "nodes" not in self.__dict__ and self.root is not None:
            found = query_nodes(self.root, self.lang, types)
            if found is not None:
                return found
        wanted = frozenset(types)
        return [n for n in self.nodes if n.type in wanted]

    def nodes_within(self, scope: Node, *types: str) -> list[Node]:
        """scope 안(자신 포함)에서 지정 형식의 노드를 소스 순서로 찾는다. 파일 전체에서 한 번 찾아 두고 함수마다 그 구간만 잘라 쓴다."""

        def build() -> tuple[list[Node], list[int]]:
            found = self.nodes_of(*types)
            return found, [n.start_byte for n in found]

        found, starts = self.memo(f"nodes_of:{types}", build)
        low, high, end = bisect_left(starts, scope.start_byte), bisect_right(starts, scope.end_byte), scope.end_byte
        return [n for n in found[low:high] if n.end_byte <= end]

    @cached_property
    def test_module_lines(self) -> list[tuple[int, int]]:
        """Rust 소스 파일 안에서 `#[cfg(test)]`를 붙여 시험할 때만 컴파일하는 부분(대개 `mod tests { … }`)의 첫 줄과 끝 줄"""
        if self.lang is not Lang.RUST or "cfg(" not in self.text:
            return []
        found = []
        for mark in self.nodes_of("attribute_item"):
            if TEST_ONLY_RE.match(mark.text or b"") is None:
                continue
            item = mark.next_named_sibling
            while item is not None and item.type in ("attribute_item", "line_comment", "block_comment"):
                item = item.next_named_sibling
            if item is not None:
                found.append((mark.start_point[0] + 1, item.end_point[0] + 1))
        return found

    def in_test_module(self, line_number: int) -> bool:
        return any(first <= line_number <= last for first, last in self.test_module_lines)

    def memo(self, key: str, compute):
        store = self.__dict__.setdefault("_memo", {})
        if key not in store:
            store[key] = compute()
        return store[key]

    def release(self) -> None:
        """메모리 절약을 위해 구문 트리와 파생 캐시를 버린다. 필요하면 다시 파싱한다."""
        for name in ("root", "nodes", "comment_nodes", "code_data", "_memo", "_taint_cache", "_defs_cache", "_events_cache"):
            self.__dict__.pop(name, None)

    def text_of(self, node: Node) -> str:
        return self.data[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def line_of(self, node: Node) -> int:
        return node.start_point[0] + 1

    def text_of_line_window(self, line_number: int, span: int) -> str:
        start = max(0, line_number - 1)
        return "\n".join(self.lines[start : start + span])

    def snippet_at(self, line_number: int) -> str:
        if 1 <= line_number <= len(self.lines):
            return self.lines[line_number - 1].strip()
        return ""

    @cached_property
    def comment_nodes(self) -> list[Node]:
        return self.nodes_of(*COMMENT_TYPES)

    def _bare_string_statements(self) -> list[Node]:
        """파이썬의 독스트링처럼 값으로 쓰이지 않는 단독 문자열 문장은 주석처럼 취급한다."""
        if self.lang is not Lang.PYTHON:
            return []
        return [
            n
            for n in self.nodes_of("expression_statement")
            if n.named_child_count == 1 and n.named_children[0].type == "string"
        ]

    @cached_property
    def code_data(self) -> bytes | None:
        """구문 분석된 파일의 주석을 공백으로 지운 바이트열. 위치는 원본과 같다."""
        state = self.batch_state
        if state is not None and state.code_data is not None:
            return state.code_data
        if self.root is None:
            return None
        data = bytearray(self.data)
        for node in [*self.comment_nodes, *self._bare_string_statements()]:
            _blank(data, node)
        result = bytes(data)
        if state is not None:
            state.code_data = result
        return result

    def code_of(self, node: Node) -> str:
        """node 범위의 원문에서 주석을 지운 텍스트. 주석에 적힌 낱말이 코드로 오인되지 않게 한다."""
        data = self.code_data
        if data is None:
            return self.text_of(node)
        return data[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    @cached_property
    def code_text(self) -> str:
        """주석을 공백으로 지운 본문. 줄 번호와 위치는 그대로 유지된다."""
        if self.code_data is not None:
            return self.code_data.decode("utf-8", errors="replace")
        if self.kind in HASH_COMMENT_KINDS:
            return "\n".join(re.sub(r"(^|\s)#.*$", r"\1", line) for line in self.lines)
        if self.kind == "sql":
            return "\n".join(re.sub(r"--.*$", "", line) for line in self.lines)
        return self.text

    @cached_property
    def code_text_without_strings(self) -> str:
        """주석과 문자열 리터럴 내용을 공백으로 지운 본문. 줄 번호와 위치는 유지된다."""
        if self.root is None:
            return self.code_text
        data = bytearray(self.code_text.encode("utf-8"))
        for node in self.nodes_of(*STRING_TYPES):
            _blank(data, node)  # 문자열 안에 든 문자열은 바깥 것과 함께 이미 지워졌다
        return data.decode("utf-8", errors="replace")

    @cached_property
    def code_lines(self) -> list[str]:
        return split_lines(self.code_text)

    def code_lines_with(self, *words: str) -> list[tuple[int, str]]:
        """words(소문자) 가운데 하나라도 들어 있는 코드 줄의 (줄 번호, 줄). 대소문자는 가리지 않는다.
        줄마다 정규식을 돌리는 규칙이 맞을 수 없는 줄을 건너뛸 때 쓴다."""
        text, starts = self._folded_code
        numbers: set[int] = set()
        for word in words:
            at = text.find(word)
            while at >= 0:
                number = bisect_right(starts, at)
                numbers.add(number)
                if number >= len(starts):
                    break
                at = text.find(word, starts[number])
        return [(n, self.code_lines[n - 1]) for n in sorted(numbers)]

    @cached_property
    def _folded_code(self) -> tuple[str, list[int]]:
        """소문자로 바꾼 코드 원문과 줄마다 시작하는 위치"""
        starts, at = [], 0
        for part in self.code_text.split("\n"):
            starts.append(at)
            at += len(part) + 1
        return fold_case(self.code_text), starts
