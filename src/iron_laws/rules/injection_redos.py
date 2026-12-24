"""
정규 표현식 서비스 거부(ReDoS, CWE-1333) 후보: 백트래킹 엔진에서 실패할 때 시간이 폭증하는 정규식 리터럴

- Python re, JavaScript 정규식 리터럴·RegExp, Java Pattern·String 정규식 메서드, PHP preg_* 의 상수 정규식을 읽는다.
- 구조 판정은 engine/regex_ambiguity가 한다. Go(RE2)·Rust(regex)는 입력 길이에 비례하는 엔진이라 보지 않는다.
- 웹 요청 값이 그 정규식에 들어가면 MEDIUM, 아니면 LOW로 낸다. 정적 판정은 오탐이 많다고 알려져 있어 모두 '확인 필요'다.
작성자: 최진호
작성일: 2026-11-29
"""

import ast
import re
import warnings

from tree_sitter import Node

from iron_laws.core.models import Confidence, IronLaw, Severity, Violation
from iron_laws.engine.ast_tools import iter_calls
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.regex_ambiguity import analyze
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint import is_tainted
from iron_laws.rules.base import BaseRule

PY_FUNCS = {"compile": None, "search": 1, "match": 1, "fullmatch": 1, "findall": 1, "finditer": 1, "split": 1, "sub": 2, "subn": 2}
PY_METHODS = {"search": 0, "match": 0, "fullmatch": 0, "findall": 0, "finditer": 0, "split": 0, "sub": 1, "subn": 1}
JAVA_STRING_METHODS = frozenset({"matches", "replaceAll", "replaceFirst", "split"})
PHP_FUNCS = {"preg_match": 1, "preg_match_all": 1, "preg_replace": 2, "preg_replace_callback": 2, "preg_split": 1, "preg_grep": 1}
JS_SUBJECT_METHODS = frozenset({"match", "matchAll", "replace", "replaceAll", "search", "split"})
NAMED_GROUP_JS = re.compile(r"\(\?<(?=[A-Za-z_])")
PHP_BRACKETS = {"(": ")", "[": "]", "{": "}", "<": ">"}


def _literal(src: SourceFile, node: Node | None) -> str | None:
    """보간 없는 문자열 리터럴의 값. 언어마다 다른 이스케이프는 Python 문법으로 풀 수 있는 것만 받는다."""
    if node is None or node.type not in ("string", "string_literal", "encapsed_string"):
        return None
    text = src.text_of(node)
    if any(c.type in ("interpolation", "template_substitution", "variable_name") for c in node.children):
        return None
    if src.lang is Lang.PHP and text.startswith("'") and text.endswith("'"):
        return text[1:-1].replace("\\\\", "\\").replace("\\'", "'")
    if src.lang is Lang.JAVA and text.startswith('"""'):
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)  # Java·JS의 "\s" 같은 이스케이프는 Python 문법 경고를 낸다. 값은 그대로 풀린다
            value = ast.literal_eval(text)
    except (ValueError, SyntaxError):  # iron-laws: ignore[IL-301] 이 언어 고유의 이스케이프라 값을 확정하지 못하면 판정하지 않는다
        return None
    return value if isinstance(value, str) else None


def _php_pattern(raw: str) -> tuple[str, int] | None:
    """'/본문/플래그' 꼴에서 본문과 플래그를 꺼낸다"""
    if len(raw) < 2:
        return None
    opener = raw[0]
    closer = PHP_BRACKETS.get(opener, opener)
    end = raw.rfind(closer)
    if end <= 0:
        return None
    flags = 0
    for ch in raw[end + 1 :]:
        flags |= {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}.get(ch, 0)
    return raw[1:end], flags


class RegexDosRule(BaseRule):
    version = 2
    rule_id = "IL-536"
    name = "정규 표현식 서비스 거부(ReDoS) 후보 탐지"
    iron_law = IronLaw.LAW_5
    severity = Severity.LOW
    gov_standard = None
    languages = frozenset({Lang.PYTHON, Lang.JAVA, Lang.PHP, *JS_FAMILY})
    plain = (
        "정규식이 한 문자열을 여러 방법으로 나눠 맞출 수 있으면, 맞지 않는 입력에서 엔진이 그 방법을 모두 시도하느라 시간이 입력 길이의 거듭제곱이나 지수로 늡니다. "
        "요청 값이 그 정규식에 들어가면 짧은 요청 하나로 서버 스레드를 오래 붙잡을 수 있습니다. (CWE-1333)"
    )
    how_to_fix = (
        "반복 안의 분기가 같은 글자로 시작하지 않게 하고(예: (\\\\.|[^\"\\\\])*), 이웃한 반복이 같은 글자를 나눠 받지 않게 쓰십시오. "
        "소유 수량자(*+, ++)나 원자 그룹((?>...))을 쓰거나, 입력 길이를 먼저 제한하거나, RE2 같은 선형 시간 엔진을 쓰십시오."
    )

    def check(self, src: SourceFile) -> list[Violation]:
        found: list[Violation] = []
        regexes: dict[int, tuple[Node, str, int, list[Node]]] = {}
        for node, pattern, flags, subject in self._regexes(src):  # 한 정규식을 여러 곳에서 쓰면 검사받는 값을 모은다
            entry = regexes.setdefault(node.start_byte, (node, pattern, flags, []))
            if subject is not None:
                entry[3].append(subject)
        for node, pattern, flags, subjects in regexes.values():
            result = analyze(pattern, flags)
            if not result:
                continue
            tainted = any(is_tainted(src, subject) for subject in subjects)
            what = "지수 시간" if result[0].kind == "exponential" else "입력 길이의 세제곱 이상"
            message = f"정규식이 실패할 때 시간이 {what}으로 늘 수 있습니다: {result[0].detail}."
            if tainted:
                message += " 웹 요청 값이 이 정규식에 들어갑니다."
            found.append(self.at_node(src, node, message, severity=Severity.MEDIUM if tainted else Severity.LOW, confidence=Confidence.REVIEW))
        return found

    def _regexes(self, src: SourceFile):
        """(정규식 노드, 정규식, 플래그, 검사받는 값 노드 또는 None)"""
        if src.lang is Lang.PYTHON:
            yield from self._python(src)
        elif src.lang in JS_FAMILY:
            yield from self._javascript(src)
        elif src.lang is Lang.JAVA:
            yield from self._java(src)
        elif src.lang is Lang.PHP:
            yield from self._php(src)

    def _python(self, src: SourceFile):
        compiled: dict[str, tuple[Node, str, int]] = {}
        calls = list(iter_calls(src))
        for call in calls:
            module, _, func = call.callee.rpartition(".")
            if module not in ("re", "regex") or func not in PY_FUNCS or not call.args:
                continue
            pattern = _literal(src, call.args[0])
            if pattern is None:
                continue
            index = PY_FUNCS[func]
            subject = call.args[index] if index is not None and len(call.args) > index else None
            if func == "compile":
                target = self._assigned_name(src, call.node)
                if target:
                    compiled[target] = (call.args[0], pattern, 0)
            yield call.args[0], pattern, 0, subject
        for call in calls:
            name, _, method = call.callee.rpartition(".")
            if name in compiled and method in PY_METHODS and len(call.args) > PY_METHODS[method]:
                node, pattern, flags = compiled[name]
                yield node, pattern, flags, call.args[PY_METHODS[method]]

    @staticmethod
    def _assigned_name(src: SourceFile, node: Node) -> str | None:
        parent = node.parent
        if parent is not None and parent.type == "assignment":
            left = parent.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                return src.text_of(left)
        return None

    def _javascript(self, src: SourceFile):
        subjects: dict[int, Node] = {}
        for call in iter_calls(src):
            receiver, _, method = call.callee.rpartition(".")
            fn = call.node.child_by_field_name("function")
            obj = fn.child_by_field_name("object") if fn is not None and fn.type == "member_expression" else None
            if method in ("test", "exec") and obj is not None and obj.type == "regex" and call.args:
                subjects[obj.start_byte] = call.args[0]
            elif method in JS_SUBJECT_METHODS and call.args and call.args[0].type == "regex" and obj is not None:
                subjects[call.args[0].start_byte] = obj
            if call.callee in ("newRegExp", "RegExp") and call.args:
                pattern = _literal(src, call.args[0])
                if pattern is not None:
                    yield call.args[0], NAMED_GROUP_JS.sub("(?P<", pattern), 0, None
        for node in src.nodes:
            if node.type != "regex":
                continue
            body = node.child_by_field_name("pattern")
            flags_node = node.child_by_field_name("flags")
            if body is None:
                continue
            flag_text = src.text_of(flags_node) if flags_node is not None else ""
            flags = (re.IGNORECASE if "i" in flag_text else 0) | (re.MULTILINE if "m" in flag_text else 0) | (re.DOTALL if "s" in flag_text else 0)
            yield node, NAMED_GROUP_JS.sub("(?P<", src.text_of(body)), flags, subjects.get(node.start_byte)

    def _java(self, src: SourceFile):
        for call in iter_calls(src):
            receiver, _, method = call.callee.rpartition(".")
            if call.callee.endswith("Pattern.compile") and call.args:
                pattern = _literal(src, call.args[0])
                if pattern is not None:
                    parent = call.node.parent
                    subject = None
                    if parent is not None and parent.type == "method_invocation":
                        name = parent.child_by_field_name("name")
                        args = parent.child_by_field_name("arguments")
                        if name is not None and src.text_of(name) == "matcher" and args is not None and args.named_child_count:
                            subject = args.named_children[0]
                    yield call.args[0], NAMED_GROUP_JS.sub("(?P<", pattern), 0, subject
            elif method in JAVA_STRING_METHODS and receiver and call.args:
                pattern = _literal(src, call.args[0])
                if pattern is not None:
                    obj = call.node.child_by_field_name("object")
                    yield call.args[0], NAMED_GROUP_JS.sub("(?P<", pattern), 0, obj

    def _php(self, src: SourceFile):
        for call in iter_calls(src):
            index = PHP_FUNCS.get(call.callee)
            if index is None or not call.args:
                continue
            raw = _literal(src, call.args[0])
            parsed = _php_pattern(raw) if raw is not None else None
            if parsed is None:
                continue
            pattern, flags = parsed
            subject = call.args[index] if len(call.args) > index else None
            yield call.args[0], NAMED_GROUP_JS.sub("(?P<", pattern), flags, subject
