"""
오철칙 주소 식의 모양: 외부 입력이 주소의 어느 자리에 들어가는지 본다(Python·JavaScript)
`f"{BASE}/users/{id}"`는 접속할 호스트를 코드가 정하지만 `f"https://{host}/"`와 `BASE + 입력`은 입력이 호스트를 바꿀 수 있다.
작성자: 최진호
작성일: 2026-12-24
"""

import re

from tree_sitter import Node

from iron_laws.engine.ast_tools import enclosing_function, is_literal
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint import Ctx, is_tainted, reaching_definitions
from iron_laws.engine.xfile_python import qualified_name

# 외부 입력 앞에서 호스트가 끝난 주소: `https://호스트/`, `{기준 주소}/`, 기준 주소에 잇는 `/경로`
HOST_DECIDED = re.compile(r"^(?:[^/?#]*://)?+[^/?#]+[/?#]|^/[^/]")
# 라우트 이름으로 이 서비스의 주소를 만드는 함수. 인자는 경로와 쿼리에 인코딩되어 들어간다
ROUTE_ADDRESS = frozenset({"django.urls.reverse", "django.urls.reverse_lazy", "django.shortcuts.reverse", "rest_framework.reverse.reverse"})
MAX_DEPTH = 3


def host_decided(src: SourceFile, node: Node, depth: int = 0) -> bool:
    """외부 입력보다 앞에 놓인 부분이 호스트를 이미 정했는가"""
    if src.lang is not Lang.PYTHON and src.lang not in JS_FAMILY:
        return False
    if node.type == "identifier" and depth < MAX_DEPTH:
        values = _values(src, node)
        return bool(values) and all(is_literal(v) or host_decided(src, v, depth + 1) for v in values)
    prefix = ""
    for part in _address_parts(src, node):
        if isinstance(part, str):
            prefix += part
        elif is_tainted(src, part, ctx=Ctx.URL):
            return HOST_DECIDED.match(prefix) is not None
        else:
            prefix += "{x}"
    return False


def only_query_tainted(src: SourceFile, node: Node, depth: int = 0) -> bool:
    """호스트와 경로는 코드가 정하고 외부 입력은 `?` 뒤에만 들어가는가. 그러면 접속할 곳도 부르는 API도 바뀌지 않는다"""
    if src.lang is not Lang.PYTHON and src.lang not in JS_FAMILY:
        return False
    if node.type == "identifier" and depth < MAX_DEPTH:
        values = _values(src, node)
        return bool(values) and all(is_literal(v) or only_query_tainted(src, v, depth + 1) for v in values)
    prefix = ""
    for part in _address_parts(src, node):
        if isinstance(part, str):
            prefix += part
        elif is_tainted(src, part, ctx=Ctx.URL):
            return HOST_DECIDED.match(prefix) is not None and "?" in prefix
        else:
            prefix += "{x}"
    return False


def is_route_address(src: SourceFile, node: Node, depth: int = 0) -> bool:
    """Django의 reverse()로 만든 이 서비스의 주소인가"""
    if src.lang is not Lang.PYTHON:
        return False
    if node.type == "identifier" and depth < MAX_DEPTH:
        values = _values(src, node)
        return bool(values) and all(is_literal(v) or is_route_address(src, v, depth + 1) for v in values)
    function = node.child_by_field_name("function") if node.type == "call" else None
    return function is not None and qualified_name(src, src.text_of(function)) in ROUTE_ADDRESS


def _values(src: SourceFile, name: Node) -> list[Node]:
    scope = enclosing_function(name, src.lang) or src.root
    return reaching_definitions(src, scope, src.text_of(name), name.start_byte) if scope is not None else []


def _address_parts(src: SourceFile, node: Node) -> list[str | Node]:
    """주소 식을 왼쪽부터 고정 문자열과 끼워 넣은 식으로 나눈다"""
    if node.type == "parenthesized_expression" and node.named_children:
        return _address_parts(src, node.named_children[0])
    if node.type in ("binary_operator", "binary_expression"):
        left, right, operator = (node.child_by_field_name(f) for f in ("left", "right", "operator"))
        if left is not None and right is not None and operator is not None and src.text_of(operator) == "+":
            return [*_address_parts(src, left), *_address_parts(src, right)]
        return [node]
    if node.type not in ("string", "template_string"):
        return [node]
    parts: list[str | Node] = []
    for child in node.children:
        if child.type in ("interpolation", "template_substitution"):
            parts.append(child)
        elif child.type in ("string_content", "string_fragment", "escape_sequence"):
            parts.append(src.text_of(child))
    return parts
