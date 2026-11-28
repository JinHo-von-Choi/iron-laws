"""
검사가 실패하면 통과시키는 코드(fail-open, CWE-636): 검증·권한 함수가 예외·크기 초과·빈 목록에서 참을 돌려준다

- 검증 함수 이름(verify·validate·check·authorize·is_allowed 등)에서만 본다. 이름이 없는 검사는 범위 밖이다.
- 세 가지 꼴: 예외를 잡은 분기에서 True를 돌려준다 / 길이·크기가 한도를 넘는 분기에서 True를 돌려준다 /
  마지막 판정 `all(...)`이 빈 목록을 막지 않아 검사할 것이 없으면 참이 된다.
- 캐시 적중처럼 정당하게 통과시키는 경우가 있어 모두 '확인 필요'다.
작성자: 최진호
작성일: 2026-11-29
"""

import ast
import re

from tree_sitter import Node

from iron_laws.core.models import Confidence, IronLaw, Severity, Violation
from iron_laws.engine.ast_tools import iter_functions, walk
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.python_ast import parse_python
from iron_laws.engine.source import SourceFile
from iron_laws.rules.base import BaseRule

NAME_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
LEAD_WORDS = frozenset({"verify", "validate", "check", "authorize", "authorise", "authenticate", "permit", "ensure"})
PREDICATE_HEADS = frozenset({"is", "has", "can"})
PREDICATE_WORDS = frozenset({"allowed", "valid", "authorized", "authorised", "permitted", "permission", "permissions", "access", "admin", "owner", "member", "trusted", "safe", "authenticated"})
SIZE_CALLS = frozenset({"len"})
SIZE_ATTRS = frozenset({"size", "length", "st_size"})


def is_guard_name(name: str) -> bool:
    words = [w.lower() for w in NAME_WORD_RE.findall(name)]
    if not words:
        return False
    if words[0] in LEAD_WORDS:
        return True
    return words[0] in PREDICATE_HEADS and any(w in PREDICATE_WORDS for w in words[1:])


def _returns_true(stmt: ast.stmt) -> bool:
    return isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant) and stmt.value.value is True


def _is_size(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id in SIZE_CALLS:
        return True
    return isinstance(expr, ast.Attribute) and expr.attr in SIZE_ATTRS


def _size_over_limit(test: ast.expr) -> bool:
    """`len(x) > 한도`, `x.size >= 한도`, `한도 < len(x)` 꼴"""
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return False
    op, left, right = test.ops[0], test.left, test.comparators[0]
    return (isinstance(op, (ast.Gt, ast.GtE)) and _is_size(left)) or (isinstance(op, (ast.Lt, ast.LtE)) and _is_size(right))


def _guards_empty(fn: ast.AST, name: str) -> bool:
    """함수 안에서 이 이름이 비었는지 따지는 코드가 있는지(if not x, len(x) == 0, if x 등)"""
    for node in ast.walk(fn):
        if isinstance(node, (ast.If, ast.IfExp, ast.Assert, ast.While)):
            test = node.test
            for part in ast.walk(test):
                if isinstance(part, ast.Name) and part.id == name:
                    return True
    return False


class FailOpenCheckRule(BaseRule):
    rule_id = "IL-308"
    name = "검증·권한 검사가 실패하면 통과시키는 코드(fail-open) 탐지"
    iron_law = IronLaw.LAW_3
    severity = Severity.MEDIUM
    gov_standard = None
    languages = frozenset({Lang.PYTHON, Lang.JAVA, *JS_FAMILY})
    plain = (
        "검증 함수가 예외가 나거나, 입력이 너무 크거나, 검사할 항목이 없을 때 '통과'를 돌려주면 공격자는 그 상황을 일부러 만들어 검사를 건너뜁니다. "
        "판단할 수 없을 때는 거절해야 안전합니다. (CWE-636)"
    )
    how_to_fix = "예외·크기 초과·빈 입력에서는 False를 돌려주거나 예외를 던지십시오. 빈 목록이 정상인 경우만 그 사실을 먼저 따로 확인하십시오."

    def check(self, src: SourceFile) -> list[Violation]:
        if src.lang is Lang.PYTHON:
            return self._python(src)
        return self._catch_returns_true(src)

    def _python(self, src: SourceFile) -> list[Violation]:
        tree = parse_python(src).tree
        if tree is None:
            return []
        found: list[Violation] = []
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not is_guard_name(fn.name):
                continue
            for node in ast.walk(fn):
                if isinstance(node, ast.ExceptHandler):
                    for stmt in node.body:
                        if _returns_true(stmt):
                            found.append(self._at(src, stmt.lineno, f"{fn.name}이(가) 예외를 잡은 뒤 통과(True)를 돌려줍니다. 검사가 실패한 상황에서 통과시킵니다."))
                elif isinstance(node, ast.If) and _size_over_limit(node.test) and any(_returns_true(s) for s in node.body):
                    found.append(self._at(src, node.lineno, f"{fn.name}이(가) 입력이 한도보다 클 때 검사 없이 통과(True)를 돌려줍니다."))
            last = fn.body[-1] if fn.body else None
            if isinstance(last, ast.Return) and isinstance(last.value, ast.Call) and isinstance(last.value.func, ast.Name) and last.value.func.id == "all" and last.value.args:
                arg = last.value.args[0]
                iterable = arg.generators[0].iter if isinstance(arg, (ast.GeneratorExp, ast.ListComp)) and arg.generators else arg
                if isinstance(iterable, ast.Name) and not _guards_empty(fn, iterable.id):
                    found.append(self._at(src, last.lineno, f"{fn.name}의 마지막 판정 all(...)은 {iterable.id}이(가) 비어 있으면 참입니다. 검사할 항목이 없을 때 통과시킵니다."))
        return found

    def _catch_returns_true(self, src: SourceFile) -> list[Violation]:
        found: list[Violation] = []
        for fn in iter_functions(src):
            if not is_guard_name(fn.name) or fn.body is None:
                continue
            for node in walk(fn.body):
                if node.type != "catch_clause":
                    continue
                for ret in walk(node):
                    if ret.type == "return_statement" and self._returns_true_node(src, ret):
                        found.append(self.at_node(src, ret, f"{fn.name}이(가) 예외를 잡은 뒤 통과(true)를 돌려줍니다. 검사가 실패한 상황에서 통과시킵니다.", confidence=Confidence.REVIEW))
        return found

    @staticmethod
    def _returns_true_node(src: SourceFile, node: Node) -> bool:
        value = [c for c in node.named_children if c.type != "comment"]
        return len(value) == 1 and src.text_of(value[0]) == "true"

    def _at(self, src: SourceFile, line: int, message: str) -> Violation:
        return self.at_line(src, line, message, confidence=Confidence.REVIEW)
