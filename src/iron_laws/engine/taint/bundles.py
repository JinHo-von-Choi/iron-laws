"""
묶음 값의 칸 나누기: 여러 값을 한 번에 돌려주거나 대입하는 식에서 어느 칸이 어느 이름으로 가는지 본다
작성자: 최진호
작성일: 2026-12-24
"""

from tree_sitter import Node

from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint.nodes import RETURN_TYPES
from iron_laws.engine.taint.paths import _constant_key

_SEQUENCES = frozenset({"tuple", "list", "array", "expression_list"})
_SEQUENCE_PATTERNS = frozenset({"pattern_list", "tuple_pattern", "list_pattern", "array_pattern", "list_literal", "expression_list"})
_NAMES = frozenset({"identifier", "variable_name"})
_NESTED_FUNCTIONS = frozenset({
    "function_definition", "function_declaration", "function_expression", "arrow_function", "method_definition", "lambda", "func_literal",
    "class_definition", "class_declaration", "anonymous_function", "anonymous_function_creation_expression", "generator_function_declaration",
})


def _items(node: Node) -> list[Node] | None:
    """쉼표로 나눈 칸들. 펼치기(`...rest`, `*rest`)나 빈칸(`[, b]`)이 있으면 순서를 정할 수 없어 None"""
    items = [c for c in node.named_children if "comment" not in c.type]
    separators = sum(1 for c in node.children if c.type == ",")
    if any("spread" in c.type or "splat" in c.type or c.type == "rest_pattern" for c in items) or separators not in (len(items) - 1, len(items)):
        return None
    return items


def bundled_values(src: SourceFile, node: Node) -> dict[str, Node] | None:
    """여러 값을 묶은 리터럴의 칸 → 값. 묶음이 아니거나 칸을 정할 수 없으면 None"""
    while node.type in ("parenthesized_expression", "as_expression", "satisfies_expression") and node.named_children:
        node = node.named_children[0]
    items = _items(node) if node.type in _SEQUENCES or node.type in ("object", "dictionary", "array_creation_expression") else None
    if not items:
        return None
    if node.type in _SEQUENCES:
        return {str(i): item for i, item in enumerate(items)} if len(items) > 1 or node.type != "expression_list" else bundled_values(src, items[0])
    values: dict[str, Node] = {}
    for i, item in enumerate(items):
        key, value = _entry(src, item, i)
        if key is None or value is None:
            return None
        values[key] = value
    return values


def _entry(src: SourceFile, item: Node, index: int) -> tuple[str | None, Node | None]:
    if item.type == "shorthand_property_identifier":
        return src.text_of(item), item
    if item.type == "array_element_initializer":  # PHP
        parts = item.named_children
        return (str(index), parts[0]) if len(parts) == 1 else (_constant_key(src, parts[0]), parts[-1])
    if item.type != "pair":
        return None, None
    key = item.child_by_field_name("key")
    name = src.text_of(key) if key is not None and key.type == "property_identifier" else _constant_key(src, key)
    return name, item.child_by_field_name("value")


def pattern_targets(src: SourceFile, left: Node) -> dict[str, str] | None:
    """구조 분해 대입의 이름 → 칸. 단순한 이름만 있을 때만"""
    if left.type == "object_pattern":
        targets: dict[str, str] = {}
        for item in left.named_children:
            if item.type == "shorthand_property_identifier_pattern":
                targets[src.text_of(item)] = src.text_of(item)
                continue
            key, value = item.child_by_field_name("key"), item.child_by_field_name("value")
            if item.type != "pair_pattern" or key is None or value is None or value.type != "identifier":
                return None
            targets[src.text_of(value)] = src.text_of(key).strip("'\"")
        return targets or None
    items = _items(left) if left.type in _SEQUENCE_PATTERNS else None
    if not items or len(items) < 2 or any(i.type not in _NAMES for i in items):
        return None
    return {src.text_of(item).lstrip("$"): str(i) for i, item in enumerate(items)}


def value_path(src: SourceFile, name: str, key: str) -> str:
    """변수에 담은 묶음의 칸을 가리키는 경로. 값을 읽는 식의 경로 표기와 같다"""
    if src.lang in JS_FAMILY:
        return f"{name}.{key}"
    return f"{name}[\x00int:{key}]" if src.lang is Lang.PYTHON and key.isdigit() else f"{name}[{key}]"


def returned_expressions(src: SourceFile, fn: Node) -> list[Node]:
    """함수가 돌려주는 식들. 안쪽 함수의 return은 이 함수의 반환이 아니다"""

    def build() -> list[Node]:
        body = fn.child_by_field_name("body")
        if body is None:
            return []
        if fn.type == "arrow_function" and body.type != "statement_block":
            return [body]
        found = []
        stack = [body]
        while stack:
            node = stack.pop()
            if node.type in RETURN_TYPES:
                found.extend([c for c in node.named_children if "comment" not in c.type][:1])
            elif node.type not in _NESTED_FUNCTIONS:
                stack.extend(node.named_children)
        return found

    return src.memo(f"returned_expressions:{fn.id}", build)
