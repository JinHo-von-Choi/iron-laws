"""
고정값 선택 판정: 외부 입력을 열쇠로만 쓰고 결과는 코드에 적힌 값 가운데 하나인 식을 찾는다.
`COLUMNS[req.query.sort]`처럼 상수만 담은 표에서 꺼낸 값에는 외부 입력이 섞이지 않는다.
작성자: 최진호
작성일: 2026-12-24
"""

import re
from bisect import bisect_left

from tree_sitter import Node

from iron_laws.engine.ast_tools import (
    enclosing_function,
    identifiers_in,
    is_literal,
    iter_calls,
    iter_functions,
)
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint.definitions import definitions, reaching_definitions
from iron_laws.engine.taint.nodes import MUTATING_METHODS, TERNARY_TYPES, ternary_parts
from iron_laws.engine.taint.paths import (
    _FIELD_ACCESS,
    _INDEX_ACCESS,
    ASSIGN_TYPES,
    _target_and_value,
    access_path,
    path_root,
)

CHOICE_LANGS = frozenset({*JS_FAMILY, Lang.PYTHON, Lang.JAVA, Lang.KOTLIN, Lang.CSHARP, Lang.PHP, Lang.GO})
_LITERAL_CONTAINERS = frozenset({"object", "array", "dictionary", "list", "tuple", "set", "array_creation_expression", "composite_literal", "initializer_expression", "collection_expression"})
_ELEMENT_TYPES = frozenset({"pair", "array_element_initializer", "keyed_element", "literal_element", "literal_value", "initializer_expression", "assignment_expression", "element_binding_expression", "infix_expression", "value_argument", "argument"})
# 받은 값만 담은 컬렉션을 만드는 호출과 생성자
_CONTAINER_CALL = re.compile(
    r"^(?:(?:java\.util\.)?(?:Map|Set|List)\.(?:of|ofEntries|entry)|(?:java\.util\.)?Arrays\.asList|(?:Immutable(?:Map|Set|List))\.of|Object\.freeze|"
    r"frozenset|set|tuple|list|dict|(?:mutable|hash|linked)?(?:mapOf|setOf|listOf))$"
)
_CONTAINER_NEW = re.compile(r"^new\s+(?:Set|Map|(?:Sorted)?Dictionary|HashSet|List|(?:java\.util\.)?(?:HashSet|ArrayList|TreeSet|LinkedHashSet))\b")
_WRAPPERS = frozenset({"parenthesized_expression", "as_expression", "satisfies_expression", "expression_list"})
# 받은 컬렉션을 읽기만 하는 함수
_READ_ONLY_CALL = re.compile(
    r"^(?:Object\.(?:keys|values|entries|freeze|hasOwn)|JSON\.stringify|console\.\w+|len|sorted|list|tuple|set|frozenset|dict|str|repr|print|enumerate|any|all|"
    r"in_array|array_key_exists|array_keys|array_values|count|implode|isset|slices\.Contains|String\.join|strings\.Join|Set\.copyOf|List\.copyOf|Map\.copyOf|newSet|new\s*Set)$|\.(?:join|format|concat|includes|contains|containsAll|equals)$"
)
_LOOKUPS = frozenset({"get", "getOrDefault", "GetValueOrDefault"})


def is_constant_table(src: SourceFile, node: Node | None, depth: int = 0) -> bool:
    """코드에 적힌 상수만 담은 목록·집합·사전인가. 변수나 다른 호출이 하나라도 들어 있으면 아니다"""
    if node is None or depth > 6:
        return False
    if node.type in _WRAPPERS and node.named_children:
        return is_constant_table(src, node.named_children[0], depth + 1)
    if node.type in _LITERAL_CONTAINERS:
        body = node.child_by_field_name("body") if node.type == "composite_literal" else node
        return body is not None and _constant_elements(src, body, depth)
    if node.type in ("call", "call_expression", "method_invocation", "invocation_expression"):
        head, arguments = _callee_and_arguments(src, node)
        return arguments is not None and _CONTAINER_CALL.match(head) is not None and _constant_elements(src, arguments, depth)
    if node.type in ("new_expression", "object_creation_expression") and _CONTAINER_NEW.match(src.text_of(node)):
        parts = [p for p in (node.child_by_field_name("arguments"), node.child_by_field_name("initializer")) if p is not None and p.named_children]
        return bool(parts) and all(_constant_elements(src, p, depth) for p in parts)
    return False


def _callee_and_arguments(src: SourceFile, node: Node) -> tuple[str, Node | None]:
    arguments = node.child_by_field_name("arguments") or next((c for c in node.named_children if c.type in ("argument_list", "value_arguments", "call_suffix")), None)
    if arguments is None:
        return "", None
    return src.data[node.start_byte : arguments.start_byte].decode("utf-8", "replace").strip(), arguments


def _constant_elements(src: SourceFile, container: Node, depth: int) -> bool:
    items = [c for c in container.named_children if "comment" not in c.type]
    return bool(items) and all(_constant_element(src, c, depth + 1) for c in items)


def _constant_element(src: SourceFile, node: Node, depth: int) -> bool:
    if depth > 8:
        return False
    if is_literal(node) or node.type in ("true", "false", "null", "none", "nil", "boolean", "boolean_literal", "null_literal"):
        return True
    if node.type == "pair":  # JS·Python의 열쇠는 값으로 나오지 않는다
        value = node.child_by_field_name("value")
        return value is not None and _constant_element(src, value, depth + 1)
    if node.type in _ELEMENT_TYPES:
        items = [c for c in node.named_children if "comment" not in c.type]
        if node.type in ("array_element_initializer", "keyed_element", "assignment_expression"):
            items = items[-1:]
        elif node.type == "infix_expression":  # Kotlin: "a" to "b"
            items = [items[0], items[-1]] if len(items) == 3 and src.text_of(items[1]) == "to" else []
        return bool(items) and all(_constant_element(src, c, depth + 1) for c in items)
    return is_constant_table(src, node, depth + 1)


def constant_tables(src: SourceFile) -> dict[str, Node]:
    """이름 → 상수만 담은 표. 파일 안에서 한 번만 값을 넣고, 매개변수 이름과 겹치지 않으며, 내용을 바꾸는 코드가 없는 이름만"""
    return src.memo("constant_tables", lambda: _find_constant_tables(src)) if src.lang in CHOICE_LANGS and src.root is not None else {}


def _find_constant_tables(src: SourceFile) -> dict[str, Node]:
    tables: dict[str, Node] = {}
    writes: dict[str, int] = {}
    changed = _parameter_names(src)
    for node in src.nodes_of(*ASSIGN_TYPES):
        left, right = _target_and_value(node)
        if left is None:
            continue
        if left.type == "expression_list" and len(left.named_children) == 1:
            left = left.named_children[0]
        if left.type in _FIELD_ACCESS or left.type in _INDEX_ACCESS:
            path = access_path(src, left)
            if path is not None:
                changed.add(path_root(path[0]))
            continue
        for name in identifiers_in(src, left):
            writes[name] = writes.get(name, 0) + 1
        if left.type in ("identifier", "variable_name") and is_constant_table(src, right):
            tables[src.text_of(left).lstrip("$")] = right
    if not tables:
        return {}
    for call in iter_calls(src):
        receiver, _, method = call.callee.rpartition(".")
        if method in MUTATING_METHODS and method not in _LOOKUPS:
            changed.add(receiver.split(".", 1)[0].lstrip("$"))
        if not _READ_ONLY_CALL.search(call.callee):  # 넘겨받은 함수가 내용을 바꿀 수 있다
            changed |= {src.text_of(a).lstrip("$") for a in call.args if a.type in ("identifier", "variable_name")}
    return {name: node for name, node in tables.items() if writes.get(name) == 1 and name not in changed}


def _parameter_names(src: SourceFile) -> set[str]:
    names: set[str] = set()
    for fn in iter_functions(src):
        parameters = fn.node.child_by_field_name("parameters") or fn.node.child_by_field_name("parameter")
        if parameters is not None:
            names |= identifiers_in(src, parameters)
    return names


def _assigned_once(src: SourceFile, name: str) -> bool:
    """파일 안에서 한 번만 값을 넣고 매개변수로는 쓰지 않는 이름인가"""
    return len(definitions(src, src.root, name)) == 1 and name not in src.memo("parameter_names", lambda: _parameter_names(src))


def _table_named(src: SourceFile, node: Node | None) -> bool:
    if node is None:
        return False
    if node.type in ("identifier", "variable_name"):
        return src.text_of(node).lstrip("$") in constant_tables(src)
    return is_constant_table(src, node)


def constant_reads(src: SourceFile) -> list[tuple[int, int]]:
    """상수만 담은 표에서 꺼낸 값과 배열 길이처럼, 외부 입력이 결과에 섞이지 않는 읽기의 바이트 범위(시작 위치 순서)"""
    return src.memo("constant_reads", lambda: _find_constant_reads(src)) if src.lang in CHOICE_LANGS and src.root is not None else []


def _find_constant_reads(src: SourceFile) -> list[tuple[int, int]]:
    found = []
    for node in src.nodes_of(*_INDEX_ACCESS):
        holder = node.child_by_field_name(_INDEX_ACCESS[node.type][0]) or (node.named_children[0] if node.named_children else None)
        if _table_named(src, holder):
            found.append((node.start_byte, node.end_byte))
    for call in iter_calls(src):
        method = call.callee.rsplit(".", 1)[-1]
        if method not in _LOOKUPS or not call.args or not all(is_literal(a) for a in call.args[1:]):
            continue
        function = call.node.child_by_field_name("function")
        holder = call.node.child_by_field_name("object") if function is None else function.child_by_field_name(_FIELD_ACCESS.get(function.type, ("",))[0] or "object")
        if _table_named(src, holder):
            found.append((call.node.start_byte, call.node.end_byte))
    return sorted(found + _lengths(src))


def _lengths(src: SourceFile) -> list[tuple[int, int]]:
    """이 파일에서 `[]`나 문자열로 만든 변수의 길이. 안에 외부 입력을 담았어도 길이는 숫자다"""
    if src.lang not in JS_FAMILY:
        return []
    found = []
    for node in src.nodes_of("member_expression"):
        holder, name = node.child_by_field_name("object"), node.child_by_field_name("property")
        if holder is None or name is None or holder.type != "identifier" or src.text_of(name) != "length":
            continue
        scope = enclosing_function(node, src.lang) or src.root
        defs = definitions(src, scope, src.text_of(holder))
        if defs and all(d.type in ("array", "string", "template_string") for d in defs):
            found.append((node.start_byte, node.end_byte))
    return found


def constant_read_ranges(src: SourceFile, node: Node) -> list[tuple[int, int]]:
    """node 안에서 상수만 담은 표를 읽는 식의 범위"""
    ranges = constant_reads(src)
    found = []
    for start, end in ranges[bisect_left(ranges, (node.start_byte, 0)) :]:
        if start >= node.end_byte:
            break
        if end <= node.end_byte:
            found.append((start, end))
    return found


def is_fixed_choice(src: SourceFile, node: Node | None, depth: int = 0) -> bool:
    """식의 값이 코드에 적힌 값 가운데 하나인가. 상수끼리 이어 붙인 식과, 그런 값만 대입한 지역 변수도 포함한다"""
    if node is None or src.lang not in CHOICE_LANGS or depth > 8:
        return False
    if is_literal(node) or (node.start_byte, node.end_byte) in constant_read_ranges(src, node):
        return True
    if node.type in TERNARY_TYPES:
        parts = ternary_parts(node)
        return parts is not None and all(is_fixed_choice(src, p, depth + 1) for p in parts[1:])
    if node.type in ("identifier", "variable_name"):
        scope = enclosing_function(node, src.lang) or src.root
        name = src.text_of(node).lstrip("$")
        defs = reaching_definitions(src, scope, name, node.start_byte) if scope is not None else []
        if not defs and src.root is not None and _assigned_once(src, name):
            defs = [d for d in definitions(src, src.root, name) if enclosing_function(d, src.lang) is None]  # 파일 맨 위에 둔 상수
        return bool(defs) and all(d.end_byte <= node.start_byte and is_fixed_choice(src, d, depth + 1) for d in defs)
    if node.type in ("parenthesized_expression", "binary_expression", "binary_operator", "boolean_operator", "expression_list", "block", "statements"):
        parts = [c for c in node.named_children if "comment" not in c.type]
        return bool(parts) and all(is_fixed_choice(src, p, depth + 1) for p in parts)
    if node.type in ("template_string", "string", "encapsed_string", "interpolated_string_expression"):
        # 끼워 넣은 식이 모두 고정값이면 만들어진 문자열도 고정값이다
        inserted = [c for c in node.named_children if not re.search(r"string_|content|escape|start|end", c.type)]
        return bool(inserted) and all(
            is_fixed_choice(src, c if c.type in ("variable_name", "identifier") else (c.named_children[0] if c.named_children else None), depth + 1) for c in inserted
        )
    return False
