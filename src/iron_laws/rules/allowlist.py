"""
허용 목록 검사 판정(Python 밖의 언어): 값이 코드에 적힌 목록 안에 있을 때만 지나가는 분기를 찾는다
작성자: 최진호
작성일: 2026-12-24
"""

import re

from tree_sitter import Node

from iron_laws.engine.ast_tools import (
    CALL_TYPES,
    enclosing_function,
    is_literal,
    iter_calls,
)
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint import is_tainted, reaching_definitions
from iron_laws.engine.taint.choices import constant_tables, is_constant_table, is_fixed_choice
from iron_laws.engine.taint.paths import (
    _FIELD_ACCESS,
    _INDEX_ACCESS,
    ASSIGN_TYPES,
    _target_and_value,
)
from iron_laws.rules.guards import (
    _negated,
    _or_terms,
    _unwrap,
    mutated_between,
    runs_before,
    terminates,
)

ALLOWLIST_LANGS = frozenset({*JS_FAMILY, Lang.JAVA, Lang.KOTLIN, Lang.CSHARP, Lang.PHP, Lang.GO})
_MEMBER_METHODS = frozenset({"includes", "has", "contains", "Contains", "containsKey", "ContainsKey", "hasOwnProperty"})
_NUMERIC_TEXT = re.compile(r"""["']\s*[-+]?[\d.]""")
_NOT_FOUND = re.compile(r"^(?:(?P<reject>===?-1|<0)|(?P<accept>!==?-1|>=0|>-1))$")


def _table(src: SourceFile, node: Node | None) -> Node | None:
    """목록 자리의 식이 가리키는, 상수만 담은 목록·집합·사전"""
    if node is None:
        return None
    if node.type in ("identifier", "variable_name"):
        return constant_tables(src).get(src.text_of(node).lstrip("$"))
    if node.type in _FIELD_ACCESS and src.lang in (Lang.JAVA, Lang.CSHARP):
        name = node.child_by_field_name(_FIELD_ACCESS[node.type][1])  # this.ALLOWED, SortColumns.ALLOWED
        return constant_tables(src).get(src.text_of(name)) if name is not None else None
    return node if is_constant_table(src, node) else None


def _call(src: SourceFile, node: Node):
    if node.type not in CALL_TYPES.get(src.lang, set()):
        return None
    return src.memo("call_by_id", lambda: {c.node.id: c for c in iter_calls(src)}).get(node.id)


def _receiver(node: Node) -> Node | None:
    function = node.child_by_field_name("function")
    if function is None or function.type not in _FIELD_ACCESS:
        return node.child_by_field_name("object")
    return function.child_by_field_name(_FIELD_ACCESS[function.type][0])


def membership(src: SourceFile, cond: Node) -> tuple[str, bool] | None:
    """조건이 허용 목록 검사이면 (검사한 식의 원문, 조건이 참일 때 목록 밖인지)"""
    cond = _unwrap(cond)
    inner = _negated(cond)
    if inner is None and cond.type == "unary_op_expression":  # PHP의 `!`
        inner = _unwrap(cond.child_by_field_name("argument")) if cond.child_by_field_name("argument") is not None else None
    if inner is not None:
        found = membership(src, inner)
        return (found[0], not found[1]) if found is not None else None
    if cond.type in _INDEX_ACCESS and src.lang is Lang.GO:  # allowed[x]
        table, key = _table(src, cond.child_by_field_name("operand")), cond.child_by_field_name("index")
        return (_text(src, key), False) if table is not None and key is not None and "false" not in src.text_of(table) else None
    if cond.type == "binary_expression":
        return _compared(src, cond)
    call = _call(src, cond)
    if call is None or not call.args:
        return None
    method = call.callee.rsplit(".", 1)[-1]
    if src.lang is Lang.PHP and method == "in_array" and len(call.args) >= 2:
        table = _table(src, call.args[1])
        # 느슨한 비교에서는 숫자로 시작하는 문자열이 숫자와 같다고 나온다
        exact = len(call.args) == 3 and src.text_of(call.args[2]).lower() == "true"
        return (_text(src, call.args[0]), False) if table is not None and (exact or _plain_words(src, table)) else None
    if src.lang is Lang.PHP and method == "array_key_exists" and len(call.args) == 2:
        return (_text(src, call.args[0]), False) if _table(src, call.args[1]) is not None else None
    if call.callee in ("slices.Contains", "Object.hasOwn") and len(call.args) == 2:
        return (_text(src, call.args[1]), False) if _table(src, call.args[0]) is not None else None
    if method in _MEMBER_METHODS and len(call.args) == 1 and _table(src, _receiver(cond)) is not None:
        return _text(src, call.args[0]), False
    return None


def _compared(src: SourceFile, cond: Node) -> tuple[str, bool] | None:
    left, right, operator = (cond.child_by_field_name(k) for k in ("left", "right", "operator"))
    if left is None or right is None or operator is None:
        return None
    if src.text_of(operator) == "in" and src.lang in JS_FAMILY:
        return (_text(src, left), False) if _table(src, right) is not None else None
    call = _call(src, left)
    found = _NOT_FOUND.match(src.text_of(operator) + src.text_of(right))
    if call is None or found is None or call.callee.rsplit(".", 1)[-1] != "indexOf" or len(call.args) != 1 or _table(src, _receiver(left)) is None:
        return None
    return _text(src, call.args[0]), found.group("reject") is not None


def _plain_words(src: SourceFile, table: Node) -> bool:
    return not _NUMERIC_TEXT.search(src.text_of(table)) and not re.search(r"(?<![\w\"'])\d", src.text_of(table))


def _text(src: SourceFile, node: Node) -> str:
    return src.text_of(_unwrap(node)).lstrip("$")


def _reassigned(src: SourceFile, scope: Node, subject: str, start: int, end: int) -> bool:
    root = re.split(r"[.\[?!]|->", subject, maxsplit=1)[0]
    if mutated_between(src, scope, root, start, end):
        return True
    for node in src.nodes_within(scope, *ASSIGN_TYPES):
        if start <= node.start_byte < end:
            left, _ = _target_and_value(node)
            if left is not None and _text(src, left) == subject:
                return True
    return False


def _checks(src: SourceFile, scope: Node) -> list[tuple[Node, Node, Node, list[tuple[str, bool]]]]:
    """(if 문, 조건, 참일 때 본문, 그 조건에 든 허용 목록 검사)"""

    def build():
        found = []
        for node in src.nodes_within(scope, "if_statement"):
            cond, consequence = node.child_by_field_name("condition"), node.child_by_field_name("consequence") or node.child_by_field_name("body")
            if cond is None or consequence is None:
                continue
            terms = _or_terms(src, cond)
            checks = [m for t in terms if (m := membership(src, t)) is not None and (m[1] or len(terms) == 1)]
            if checks:
                found.append((node, cond, consequence, checks))
        return found

    return src.memo(f"allowlist_checks:{scope.id}", build)


def _guarded(src: SourceFile, scope: Node, subject: str, at: Node) -> bool:
    """at에 닿는 모든 경로에서 subject가 허용 목록 검사를 지났고, 그 뒤로 값이 바뀌지 않았다"""
    for node, cond, consequence, checks in _checks(src, scope):
        for checked, rejects_when_true in checks:
            if checked != subject:
                continue
            if rejects_when_true:
                if node.end_byte <= at.start_byte and terminates(src, consequence) and runs_before(src, node, at, scope) and not _reassigned(src, scope, subject, node.end_byte, at.start_byte):
                    return True
            elif consequence.start_byte <= at.start_byte and at.end_byte <= consequence.end_byte and not _reassigned(src, scope, subject, cond.end_byte, at.start_byte):
                return True
    return False


def _subjects(src: SourceFile, node: Node) -> list[Node]:
    """식에 들어가는 값들. `req.query.sort`처럼 이어진 접근은 통째로 하나로 본다"""
    if node.type in _FIELD_ACCESS or node.type in _INDEX_ACCESS or node.type in ("identifier", "variable_name"):
        return [node]
    return [s for c in node.named_children for s in _subjects(src, c)]


def allowlisted(src: SourceFile, node: Node, at: Node, scope: Node, depth: int = 0) -> bool:
    """식에 들어가는 값이 모두 상수이거나 허용 목록 검사를 지났다. 문자열을 먼저 만들어 변수에 담아 넘기는 코드는 그 대입까지 거슬러 본다"""
    if src.lang not in ALLOWLIST_LANGS or depth > 4:
        return False
    subjects = _subjects(src, node)
    return bool(subjects) and all(_safe_subject(src, s, at, scope, depth) for s in subjects)


def _safe_subject(src: SourceFile, node: Node, at: Node, scope: Node, depth: int) -> bool:
    if _guarded(src, scope, _text(src, node), at):
        return True
    if is_fixed_choice(src, node):
        return not is_tainted(src, node)  # 상수로 시작했어도 다른 함수가 외부 입력을 써넣은 변수는 상수가 아니다
    if node.type not in ("identifier", "variable_name"):
        return False
    defs = reaching_definitions(src, scope, _text(src, node), node.start_byte)
    return bool(defs) and all(
        d.end_byte <= node.start_byte and enclosing_function(d, src.lang) == enclosing_function(node, src.lang) and (is_literal(d) or allowlisted(src, d, d, scope, depth + 1))
        for d in defs
    )
