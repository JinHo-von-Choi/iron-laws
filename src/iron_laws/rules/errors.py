"""
제3철칙: 병신같이 덮지 않는다 - 오류 처리와 검증 회피 계열 (행안부 2021 구현단계 4장)
작성자: 최진호
작성일: 2026-10-04
"""

import re

from tree_sitter import Node

from iron_laws.core.models import Confidence, IronLaw, Severity, Violation
from iron_laws.engine.ast_tools import (
    Func,
    body_statements,
    call_index,
    enclosing_function,
    handler_body,
    handler_header,
    has_logging,
    has_throw,
    is_literal,
    iter_calls,
    iter_functions,
    iter_handlers,
    walk_no_nested_functions,
)
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.source import SourceFile
from iron_laws.rules.base import BaseRule
from iron_laws.standards import mois_ref

CLEANUP_CALL_RE = re.compile(r"\.(terminate|cancel|close|destroy|abort|disconnect|end|unref|kill|release|stop|dispose|unlink|rm|rmdir|removeEntry|clean_?up)\(.*\)$", re.DOTALL)
# 참·거짓으로 답하는 함수의 이름(isValidTimezone, commandExists)과 해석해 보는 함수의 이름(tryParse)
PROBE_NAME_RE = re.compile(r"^(?:is|has|can|supports?)(?:_|[A-Z])|(?:_e|E)xists$|^try_?[Pp]arse")
BENIGN_PY_EXCEPTIONS = re.compile(
    r"\b(ImportError|ModuleNotFoundError|StopIteration|StopAsyncIteration|KeyboardInterrupt|CancelledError|queue\.Empty|Empty|BrokenPipeError|GeneratorExit)\b"
)
# 찾는 대상이 없다는 뜻만 가진 예외. try 본문이 길어도 무엇이 실패했는지 알 수 있다
NOT_FOUND_RE = re.compile(r"\b(?:DoesNotExist|NoResultFound)\b")
DEFAULT_VALUE_RE = re.compile(
    r"^\s*+(return|yield)?\s*+(None|null|nil|false|False|true|True|0|-1|\"\"|''|\[\]|\{\}|undefined|\(\)|string\.Empty|default|new\s+\w+(<[^>]*>)?\(\s*\)|Array\.Empty<[^>]*>\(\)|Optional\.empty\(\)|Collections\.empty\w+\(\))\s*;?\s*$"
)

# 이름만 봐서는 무엇이 실패했는지 알 수 없는 포괄적인 예외. 이것을 잡아 기본값으로 바꾸면 예상하지 못한 오류까지 숨는다
BROAD_EXCEPTION_RE = re.compile(r"\b(?:Exception|BaseException|Throwable|RuntimeException|Error|SystemException)\b")
# 입력이 틀리거나 파일이 없는 것이 흔한 결과인 JavaScript 호출. 언어가 예외 종류를 나누지 않아 호출로 구분한다
JS_EXPECTED_FAILURE_RE = re.compile(
    r"\bJSON\.parse\(|\bjwt\.(?:verify|decode)\(|\bjwtVerify\(|\batob\(|\bnew URL\(|\bdecodeURI(?:Component)?\(|\.json\(\s*\)|\bfileURLToPath\(|\bIntl\.\w+\(|\b(?:parse|decode|fromJson)[A-Z]?\w*\(|\b(?:[lf]?stat|access|exists|readFile|readdir|realpath)(?:Sync)?\("
)


def caught_variable(src: SourceFile, handler: Node) -> str | None:
    header = handler_header(src, handler)
    if src.lang is Lang.PYTHON:
        m = re.search(r"\bas\s+(\w+)", header)
        return m.group(1) if m else None
    if src.lang in JS_FAMILY:
        m = re.search(r"catch\s*\(\s*(\w+)", header)
        return m.group(1) if m else None
    if src.lang in (Lang.JAVA, Lang.CSHARP, Lang.PHP):
        # 형식은 "낱말 + 공백" 덩어리를 하나씩 늘려 가며 받고, 남은 마지막 낱말을 변수로 본다. 덩어리끼리 겹치지 않아 백트래킹이 길이의 여러 제곱으로 늘지 않는다
        m = re.search(r"\(\s*+(?:final\s++)?(?:[\w.|\\<>]++\s++)+?\$?(\w+)\s*+\)\s*+$", header.strip())
        if m:
            return m.group(1)
        m = re.search(r"\$(\w+)\s*\)\s*$", header.strip())
        return m.group(1) if m else None
    return None


def uses_name(src: SourceFile, node: Node | None, name: str | None) -> bool:
    if node is None or not name:
        return False
    return re.search(rf"(?<![\w$]){re.escape(name)}(?!\w)", src.text_of(node)) is not None


def records_failure(src: SourceFile, handler: Node, body: Node) -> bool:
    """예외 자체 또는 명시적 실패 진단을 결과에 남기는 처리를 인정한다."""
    var = caught_variable(src, handler)
    text = src.text_of(body)
    if var and re.search(r"\.append\([^\n]*\b" + re.escape(var) + r"\b", text):
        return True
    for node in walk_no_nested_functions(body, src.lang):
        if node.type not in ("call", "call_expression", "invocation_expression"):
            continue
        call_text = src.text_of(node)
        if re.search(r"\.append\(\s*(?:Diagnostic|Problem)\(", call_text) and re.search(r"severity\s*=\s*['\"](?:error|warning)['\"]|undeterminable\s*=\s*True", call_text):
            return True
    return False


FINDING_CALL_RE = re.compile(r"(?:\bself\.)?(?:at_line|at_node|violation|Violation|Problem|Diagnostic)\(")
FAILURE_SINK_RE = re.compile(r"(?i)(?:^|_)(?:problems|errors|failures|missing|diagnostics|issues|warnings|notes)$")


def reports_failure_result(src: SourceFile, handler: Node, body: Node) -> bool:
    """좁은 예외에서 실패를 지적·진단 결과로 돌려주거나, 실패 목록에 담아 함수 밖으로 넘기는 처리를 인정한다."""
    fn = enclosing_function(handler, src.lang)
    after = src.data[handler.end_byte : fn.end_byte].decode("utf-8", errors="replace") if fn is not None else ""
    for stmt in body_statements(body):
        text = src.text_of(stmt).strip()
        if re.match(r"return\b", text) and FINDING_CALL_RE.search(text):
            return True
        m = re.match(r"([\w.]+)\.append\((.*)\)$", text, re.DOTALL)
        if m is None:
            continue
        receiver, arg = m.group(1), m.group(2)
        if FINDING_CALL_RE.match(arg.strip()):
            return True
        if not FAILURE_SINK_RE.search(receiver.rsplit(".", 1)[-1]):
            continue
        # 속성에 담으면 객체를 통해 밖으로 나가고, 지역 목록은 처리 뒤에 다시 쓰여야 기록으로 본다
        if "." in receiver or re.search(rf"(?<![\w.]){re.escape(receiver)}(?!\w)", after):
            return True
    return False


class SwallowedExceptionRule(BaseRule):
    version = 4
    rule_id = "IL-301"
    name = "예외 은폐 (로그도 전파도 없는 오류 처리) 탐지"
    iron_law = IronLaw.LAW_3
    severity = Severity.HIGH
    gov_standard = mois_ref("4-2")
    plain = "오류가 났는데 기록도 하지 않고 조용히 넘어가면, 서비스가 잘못된 결과를 내도 아무도 모르고 원인도 찾을 수 없습니다. AI가 코드를 '일단 돌아가게' 만들 때 자주 이렇게 덮어 둡니다."
    how_to_fix = (
        "예상하지 못한 오류는 다시 던지거나(raise/throw) 최소한 로그로 남기세요. "
        "복구할 수 있는 경우에만 처리하고, 그 이유를 주석과 로그에 남기세요. 예: logger.exception('결제 처리 실패'); raise"
    )
    languages = None

    def check(self, src: SourceFile) -> list[Violation]:
        found: list[Violation] = []
        if src.root is None:
            return found
        for handler in iter_handlers(src):
            v = self._check_handler(src, handler)
            if v is not None:
                found.append(v)
        if src.lang in JS_FAMILY:
            found.extend(self._promise_catch(src))
        if src.lang is Lang.GO:
            found.extend(self._go(src))
        if src.lang is Lang.RUST:
            found.extend(self._rust(src))
        if src.lang is Lang.PYTHON:
            found.extend(self._py_suppress(src))
        if src.lang is Lang.PHP:
            found.extend(self._php_suppress(src))
        return found

    def _check_handler(self, src: SourceFile, handler: Node) -> Violation | None:
        body = handler_body(handler)
        if body is None:
            return None
        header = handler_header(src, handler)
        if src.lang is Lang.PYTHON and BENIGN_PY_EXCEPTIONS.search(header):
            return None
        if has_throw(src, body) or has_logging(src, body) or records_failure(src, handler, body) or reports_failure_result(src, handler, body):
            return None
        if re.search(r"\.interrupt\(\)|Thread\.currentThread", src.text_of(body)):
            return None
        stmts = body_statements(body)
        var = caught_variable(src, handler)
        if uses_name(src, body, var):
            return None
        if var and re.fullmatch(r"(?i)_+|ignored?|unused|expected|nothing|swallowed", var):
            return self.at_node(
                src,
                handler,
                f"예외 변수를 {var}로 이름 붙여 의도적으로 무시합니다. 무시해도 되는 이유를 주석이나 억제 주석으로 남기십시오.",
                severity=Severity.LOW,
                confidence=Confidence.REVIEW,
            )
        try_body = handler.parent.child_by_field_name("body") if handler.parent is not None else None
        if try_body is not None and re.search(r"(localStorage|sessionStorage|document\.cookie)\s*[.\[]", src.text_of(try_body)):
            return self.at_node(
                src,
                handler,
                "브라우저 저장소 접근 실패를 조용히 넘깁니다 (저장소가 막힌 환경 대비). 사용자에게 알릴 필요가 없는지 확인하십시오.",
                severity=Severity.LOW,
                confidence=Confidence.REVIEW,
            )
        documented = any(
            "comment" in c.type
            and handler.start_byte <= c.start_byte < handler.end_byte
            and len(src.text_of(c).strip("/#* \t\n")) >= 3
            for c in src.comment_nodes
        )
        if documented:
            return self.at_node(
                src,
                handler,
                "예외를 무시하는 이유를 주석으로 남겼지만 로그나 전파는 없습니다. 의도한 생략이면 오철칙 억제 주석으로 사유를 명시하십시오.",
                severity=Severity.LOW,
                confidence=Confidence.REVIEW,
            )
        if not stmts or all(s.type in ("pass_statement", "ellipsis", "continue_statement", "break_statement", "empty_statement") for s in stmts):
            if self._narrow_control_flow(src, handler, header):
                return self.at_node(
                    src,
                    handler,
                    "구체적인 예외를 잡고 아무 처리 없이 넘어갑니다. 의도한 흐름 제어라면 사유를 주석이나 억제 주석으로 남기십시오.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.REVIEW,
                )
            return self.at_node(src, handler, "예외를 잡고 아무 처리도 하지 않습니다 (빈 처리). 오류를 기록하거나 다시 던지십시오.")
        if len(stmts) == 1 and stmts[0].type in ("return_statement", "expression_statement"):
            text = src.text_of(stmts[0])
            if stmts[0].type == "return_statement":
                if DEFAULT_VALUE_RE.match(text) or text.strip() in ("return", "return;"):
                    if self._names_exception(src, header) or self._js_expected_failure(src, handler):
                        return self.at_node(
                            src,
                            handler,
                            "구체적인 예외를 잡고 기본값을 반환합니다. 호출하는 쪽이 이 값을 실패로 구분하는지 확인하고, 아니면 기록하거나 다시 던지십시오.",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.REVIEW,
                        )
                    if self._probes(src, handler):
                        return self.at_node(
                            src,
                            handler,
                            "검사하는 함수가 예외를 '아니다'나 '없다'로 답합니다. 검사 자체가 실패한 경우까지 같은 답이 되어도 괜찮은지 확인하고, 아니면 기록하십시오.",
                            severity=Severity.MEDIUM,
                            confidence=Confidence.REVIEW,
                        )
                    return self.at_node(src, handler, "예외를 잡고 기본값을 반환해 오류를 숨깁니다. 기록하거나 다시 던지십시오.")
            elif DEFAULT_VALUE_RE.match(text):
                return self.at_node(src, handler, "예외를 잡고 아무 의미 없는 식만 실행합니다. 기록하거나 다시 던지십시오.")
        return self.at_node(
            src,
            handler,
            "예외를 로그나 전파 없이 처리합니다. 대체 동작이 의도된 것인지 확인하고 최소한 로그를 남기십시오.",
            severity=Severity.MEDIUM,
            confidence=Confidence.REVIEW,
        )

    @staticmethod
    def _probes(src: SourceFile, handler: Node) -> bool:
        """값이 맞는지·있는지만 답하는 짧은 함수인가. 권한을 묻는 함수(canView, hasPermission)는 실패를 숨기면 원인을 알 수 없으므로 뺀다"""
        fn = enclosing_function(handler, src.lang)
        if fn is None or handler.parent is None:
            return False
        named = fn.child_by_field_name("name") or (fn.parent.child_by_field_name("name") if fn.parent is not None and fn.parent.type == "variable_declarator" else None)
        name = src.text_of(named) if named is not None else ""
        body = handler.parent.child_by_field_name("body")
        short = body is not None and len(body_statements(body)) <= 3
        return short and PROBE_NAME_RE.search(name) is not None and re.search(r"(?i)permi|auth|access|role|admin|allow|view|edit", name) is None

    @staticmethod
    def _names_exception(src: SourceFile, header: str) -> bool:
        """잡을 예외를 구체적인 이름으로 적었는가(`except ValueError`, `catch (NumberFormatException e)`). JavaScript의 catch에는 예외 종류가 없다"""
        if src.lang is Lang.CSHARP and re.search(r"\bwhen\s*\(\s*\w+\s+is\s+(?!null\b)\w", header):
            return True  # catch (Exception e) when (e is FormatException)
        if src.lang in JS_FAMILY or BROAD_EXCEPTION_RE.search(header):
            return False
        return re.search(r"except\s*+\*?+\s*+[(\w]|catch\s*+\(\s*+\\?\w", header) is not None

    @staticmethod
    def _js_expected_failure(src: SourceFile, handler: Node) -> bool:
        """try 본문이 한두 줄이고, 실패가 흔한 해석·조회 호출만 감쌌는가"""
        body = handler.parent.child_by_field_name("body") if src.lang in JS_FAMILY and handler.parent is not None else None
        return body is not None and len(body_statements(body)) <= 2 and JS_EXPECTED_FAILURE_RE.search(src.text_of(body)) is not None

    def _narrow_control_flow(self, src: SourceFile, handler: Node, header: str) -> bool:
        """무엇이 실패했는지 알 수 있는 짧은 try 본문의 예외를 넘기는 경우"""
        if self._js_expected_failure(src, handler):
            return True
        if NOT_FOUND_RE.search(header):
            return True
        if not self._names_exception(src, header):
            return False
        parent = handler.parent
        if parent is None:
            return False
        try_body = parent.child_by_field_name("body")
        return try_body is not None and len(body_statements(try_body)) <= 2

    def _promise_catch(self, src: SourceFile) -> list[Violation]:
        found = []
        for call in iter_calls(src):
            if not call.callee.endswith(".catch") or not call.args:
                continue
            fn = call.args[0]
            if fn.type not in ("arrow_function", "function_expression", "function"):
                continue
            body = fn.child_by_field_name("body")
            if body is None:
                continue
            params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
            var = None
            if params is not None:
                m = re.search(r"\w+", src.text_of(params))
                var = m.group(0) if m else None
            if has_logging(src, fn) or has_throw(src, fn) or uses_name(src, body, var):
                continue
            if CLEANUP_CALL_RE.search(call.callee.rsplit(".catch", 1)[0]):
                found.append(self.at_node(src, call.node, "정리(close/cancel 등) 호출의 실패를 조용히 넘깁니다. 최선 노력 정리라면 사유를 남기십시오.", severity=Severity.LOW, confidence=Confidence.REVIEW))
                continue
            if any(fn.start_byte <= c.start_byte < fn.end_byte and len(src.text_of(c).strip("/#* \t\n")) >= 3 for c in src.comment_nodes):
                message = "Promise의 실패를 무시하는 이유를 주석으로 남겼지만 로그나 전파는 없습니다. 의도한 생략이면 오철칙 억제 주석으로 사유를 명시하십시오."
                found.append(self.at_node(src, call.node, message, severity=Severity.LOW, confidence=Confidence.REVIEW))
                continue
            if body.type == "statement_block":
                if body_statements(body) and not all(s.type in ("return_statement", "empty_statement") for s in body_statements(body)):
                    continue
                found.append(self.at_node(src, call.node, "Promise의 .catch가 오류를 기록하거나 다시 던지지 않고 삼킵니다."))
            elif is_literal(body) or body.type in ("identifier", "undefined", "null", "array", "object"):
                found.append(
                    self.at_node(
                        src,
                        call.node,
                        "Promise의 .catch가 기본값만 반환해 오류를 숨깁니다.",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.REVIEW,
                    )
                )
        return found

    def _go(self, src: SourceFile) -> list[Violation]:
        found = []
        assert src.root is not None
        for node in src.nodes:
            if node.type == "if_statement":
                cond = node.child_by_field_name("condition")
                block = node.child_by_field_name("consequence")
                if cond is None or block is None:
                    continue
                if not re.search(r"\berr\w*\s*!=\s*nil", src.text_of(cond)):
                    continue
                if has_throw(src, block) or has_logging(src, block):
                    continue
                expected = self._go_expected(src, cond, node, block)
                if expected is not None:
                    found.append(self.at_node(src, node, expected, severity=Severity.LOW, confidence=Confidence.REVIEW))
                    continue
                stmts = body_statements(block)
                if not stmts:
                    found.append(self.at_node(src, node, "err != nil 분기가 비어 있어 에러를 무시합니다."))
                elif all(s.type in ("return_statement", "continue_statement", "break_statement") for s in stmts):
                    bare = all(
                        not s.named_children or s.type in ("continue_statement", "break_statement") for s in stmts
                    )
                    returns_error = self._go_returns_error(src, node)
                    if returns_error and not bare and self._go_passes_new_error(src, stmts[-1]):
                        continue
                    hides = returns_error and not bare  # 오류를 돌려줄 수 있는 함수가 nil을 돌려주면 호출한 쪽은 성공으로 안다
                    found.append(
                        self.at_node(
                            src,
                            node,
                            "err != nil일 때 에러를 반환·기록하지 않고 빠져나갑니다."
                            if hides or bare
                            else "err != nil일 때 실패를 뜻하는 값만 반환하고 원인은 남기지 않습니다. 호출하는 쪽이 실패를 구분하는지 확인하고, 아니면 error를 반환하거나 기록하십시오.",
                            severity=Severity.HIGH if hides else Severity.MEDIUM,
                            confidence=Confidence.CONFIRMED if hides else Confidence.REVIEW,
                        )
                    )
            elif node.type in ("assignment_statement", "short_var_declaration"):
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is None or right is None:
                    continue
                left_text = src.text_of(left)
                call_text = src.text_of(right)
                if re.fullmatch(r"_\s*", left_text) and "(" in call_text:
                    if re.search(r"(Close|Write|Flush|Remove|Commit|Rollback|Exec|Scan|Decode|Encode|Unmarshal|Marshal|Send|Copy|Read|Seek|Sync|Chmod|Rename)\w*\(", call_text):
                        found.append(self.at_node(src, node, "반환된 에러를 _ 로 버립니다.", severity=Severity.MEDIUM, confidence=Confidence.REVIEW))
                elif re.search(r",\s*_\s*$", left_text) and re.search(r"\b(Open|ReadFile|ReadAll|Atoi|Parse\w*|Unmarshal|Marshal|Decode|Query\w*|Exec\w*|Create|Stat|Dial\w*|WriteFile|ReadDir|Scan)\w*\(", call_text):
                    found.append(self.at_node(src, node, "에러 반환값을 _ 로 버립니다.", severity=Severity.MEDIUM, confidence=Confidence.REVIEW))
        return found

    @staticmethod
    def _go_expected(src: SourceFile, cond: Node, node: Node, block: Node) -> str | None:
        """오류를 넘기는 이유를 주석으로 적었거나, 접속이 끊긴 이용자에게 응답을 쓰다 실패한 경우의 안내"""
        if any(block.start_byte <= c.start_byte and c.end_byte <= block.end_byte and len(src.text_of(c).strip("/* \t\n")) >= 5 for c in src.comment_nodes):
            return "오류를 넘기는 이유를 주석으로 남겼지만 기록이나 전파는 없습니다. 의도한 생략이 맞는지 확인하십시오."
        started = node.child_by_field_name("initializer")
        if started is not None and re.search(r"\b(?:io\.WriteString|fmt\.Fprint\w*)\(\s*w\b|\bw\.Write\w*\(", src.text_of(started)):
            return "응답을 쓰다 난 오류를 넘깁니다. 이용자가 접속을 끊은 경우가 대부분이지만, 다른 원인도 구분해야 하는지 확인하십시오."
        return None

    @staticmethod
    def _go_returns_error(src: SourceFile, node: Node) -> bool:
        """감싼 함수의 마지막 반환 형식이 error인가"""
        fn = enclosing_function(node, src.lang)
        result = fn.child_by_field_name("result") if fn is not None else None
        return result is not None and re.search(r"(?:^|[\s,(])\*?(?:\w+\.)?\w*[eE]rror\s*\)?$", src.text_of(result).strip()) is not None

    @staticmethod
    def _go_passes_new_error(src: SourceFile, stmt: Node) -> bool:
        """반환문의 마지막 값이 nil이 아니면 새로 만든 오류나 미리 정한 오류를 전달하는 것이다"""
        if stmt.type != "return_statement" or not stmt.named_children:
            return False
        values = stmt.named_children[0]
        last = values.named_children[-1] if values.type == "expression_list" and values.named_children else values
        return src.text_of(last).strip() != "nil"

    def _rust(self, src: SourceFile) -> list[Violation]:
        found = []
        assert src.root is not None
        for node in src.nodes:
            if node.type == "let_declaration":
                pattern = node.child_by_field_name("pattern")
                value = node.child_by_field_name("value")
                if pattern is not None and value is not None and src.text_of(pattern) == "_" and value.type in ("call_expression", "await_expression", "try_expression"):
                    if not re.match(r"\s*(drop|std::mem::drop)\(", src.text_of(value)):
                        found.append(self.at_node(src, node, "let _ = 로 Result를 버립니다. 오류를 처리하거나 기록하십시오.", severity=Severity.MEDIUM, confidence=Confidence.REVIEW))
            elif node.type == "expression_statement" and node.named_children:
                expr = node.named_children[0]
                if expr.type == "call_expression" and re.search(r"\.ok\(\)$", src.text_of(expr)):
                    if re.search(r"\.inspect_err\(", src.text_of(expr)) and has_logging(src, expr):
                        continue  # 오류를 기록한 뒤에 버린다
                    found.append(self.at_node(src, node, ".ok()로 Result를 Option으로 바꿔 오류를 버립니다."))
            elif node.type == "match_arm":
                pattern = node.child_by_field_name("pattern")
                value = node.child_by_field_name("value")
                if pattern is None or value is None or not src.text_of(pattern).startswith("Err("):
                    continue
                vtext = src.text_of(value).strip()
                if vtext in ("{}", "()", "{ }") or re.fullmatch(r"\{\s*\}", vtext):
                    if "NotFound" in src.text_of(pattern):
                        found.append(self.at_node(src, node, "대상이 없다는 오류(NotFound)만 골라 넘어갑니다. 없는 것이 정상인지 확인하십시오.", severity=Severity.MEDIUM, confidence=Confidence.REVIEW))
                        continue
                    if re.search(r"Err\(\s*_[a-z]\w*\s*\)", src.text_of(pattern)):
                        found.append(self.at_node(src, node, "오류 변수의 이름으로 넘기는 이유를 밝혔지만 기록은 없습니다. 의도한 생략이 맞는지 확인하십시오.", severity=Severity.LOW, confidence=Confidence.REVIEW))
                        continue
                    if re.search(r"Err\(\s*&?\w+::|\)\s*if\s", src.text_of(pattern)):
                        found.append(self.at_node(src, node, "정해 둔 종류의 오류만 골라 넘어갑니다. 넘겨도 되는 오류인지 확인하십시오.", severity=Severity.MEDIUM, confidence=Confidence.REVIEW))
                        continue
                    found.append(self.at_node(src, node, "Err 분기를 비워 오류를 삼킵니다."))
        for m in re.finditer(r"\.(parse|read_to_string|open|send|write_all|flush|try_into|from_str)\b[^;\n]*\.unwrap_or(_default|_else)?\(", src.code_text):
            line = src.code_text.count("\n", 0, m.start()) + 1
            found.append(self.at_line(src, line, "실패할 수 있는 연산의 오류를 기본값으로 대체합니다.", severity=Severity.MEDIUM, confidence=Confidence.REVIEW))
        return found

    def _py_suppress(self, src: SourceFile) -> list[Violation]:
        found = []
        for call in iter_calls(src):
            if call.callee in ("suppress", "contextlib.suppress"):
                args = " ".join(src.text_of(a) for a in call.args)
                broad = bool(re.search(r"\b(Exception|BaseException)\b", args))
                found.append(
                    self.at_node(
                        src,
                        call.node,
                        "contextlib.suppress로 예외를 조용히 무시합니다.",
                        severity=Severity.HIGH if broad else Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED if broad else Confidence.REVIEW,
                    )
                )
        return found

    def _php_suppress(self, src: SourceFile) -> list[Violation]:
        found = []
        assert src.root is not None
        for node in src.nodes:
            if node.type == "error_suppression_expression":
                found.append(self.at_node(src, node, "@ 연산자로 오류 출력을 억제합니다. 오류를 처리하거나 예외로 던지십시오.", severity=Severity.MEDIUM, confidence=Confidence.REVIEW))
        return found


class BroadExceptionRule(BaseRule):
    version = 2
    rule_id = "IL-304"
    name = "부적절한 예외 처리 (포괄적 예외 처리) 탐지"
    iron_law = IronLaw.LAW_3
    severity = Severity.MEDIUM
    gov_standard = mois_ref("4-3")
    plain = "'모든 오류'를 한꺼번에 잡으면 예상치 못한 진짜 버그까지 같은 방식으로 덮여서 문제를 찾기 어려워집니다."
    how_to_fix = "처리할 수 있는 구체적인 예외 타입만 잡으세요 (예: ValueError, IOException). 최상위 경계(요청 처리기 등)에서만 포괄 처리하고 그때도 로그를 남기고 다시 던지세요."
    broad_header = re.compile(
        r"(?:except\s*:|except\s+(?:BaseException|Exception)\b|catch\s*\(\s*(?:final\s+)?(?:System\.)?(?:Exception|Throwable|Error|RuntimeException)\b|catch\s*\(\s*\\?(?:Exception|Throwable)\b|catch\s*:?\s*\{|catch\s*$)"
    )

    def check(self, src: SourceFile) -> list[Violation]:
        found = []
        if src.lang in JS_FAMILY or src.lang is None:
            return found
        for handler in iter_handlers(src):
            body = handler_body(handler)
            header = handler_header(src, handler).strip()
            if not self.broad_header.search(header + " "):
                continue
            if body is not None and has_throw(src, body):
                continue
            if body is not None and records_failure(src, handler, body):
                match = re.search(r"(?<!\w)(\w+)\.append\(\s*+Diagnostic\(", src.text_of(body))
                fn = enclosing_function(handler, src.lang)
                if match and fn is not None and re.search(r"severity\s*=\s*['\"]error['\"]", src.text_of(body)):
                    name = match.group(1)
                    returns = [n for n in walk_no_nested_functions(fn, src.lang) if n.type == "return_statement"]
                    if any(re.search(r"\b" + re.escape(name) + r"\b", src.text_of(n)) for n in returns):
                        continue
            found.append(self.at_node(src, handler, "포괄적 예외(Exception/Throwable/bare except)를 잡고 있습니다. 구체적인 예외 타입을 지정하십시오.", confidence=Confidence.REVIEW))
        if src.lang is Lang.JAVA and src.root is not None:
            for node in src.nodes:
                if node.type == "throws":
                    if re.search(r"\b(Exception|Throwable)\b", src.text_of(node)) and not re.search(r"(?<!\w)\w+Exception", src.text_of(node).replace("Exception", "", 1)):
                        found.append(self.at_node(src, node, "메서드가 throws Exception/Throwable로 모든 예외를 위임합니다. 구체적인 예외를 선언하십시오.", confidence=Confidence.REVIEW))
        return found


# 사용자 열거: 미등록 아이디와 비밀번호 불일치를 서로 다른 문구로 알리는 로그인 처리
NOT_FOUND_MSG = re.compile(
    r"(?i)(존재하지\s*않는|등록되지\s*않은|없는)\s*(아이디|계정|사용자|회원)|(아이디|계정|사용자|회원)\w*\s*(이|가)?\s*(없습니다|존재하지)|"
    r"\b(user|account|member|login\s*id|username)\s*(not\s*found|does\s*not\s*exist|not\s*exist|unknown)|no\s+such\s+user"
)
BAD_PASSWORD_MSG = re.compile(
    r"(?i)(비밀번호|패스워드)\w*\s*+(가|이|를)?\s*+(틀|일치하지|불일치|잘못|맞지)|\b(wrong|invalid|incorrect|bad)\s+password|\bpassword\s+(mismatch|incorrect|is\s+wrong|does\s+not\s+match)"
)
STRING_TYPES = frozenset({"string", "string_literal", "template_string", "interpreted_string_literal", "raw_string_literal", "verbatim_string_literal", "encapsed_string"})


class ErrorExposureRule(BaseRule):
    version = 2
    rule_id = "IL-305"
    name = "오류 메시지를 통한 정보 노출 탐지"
    iron_law = IronLaw.LAW_3
    severity = Severity.MEDIUM
    gov_standard = mois_ref("4-1")
    plain = "오류 내용(스택, 쿼리, 경로)을 사용자 화면에 그대로 보내면 공격자가 서버 내부 구조를 알아내는 단서로 씁니다."
    how_to_fix = "사용자에게는 '요청을 처리할 수 없습니다' 같은 일반 문구와 오류 추적 ID만 보여 주고, 상세 내용은 서버 로그에만 남기세요."
    handler_patterns = {
        Lang.PYTHON: re.compile(r"(str|repr)\(\s*\w+\s*\)|traceback\.format_exc|\.args\b|exc_info"),
        Lang.JAVA: re.compile(r"(getWriter|sendError|\.body\(|\.entity\(|ResponseEntity)[^\n;]*\b\w+\.(getMessage|toString|getStackTrace|printStackTrace)\b|printStackTrace\(\s*\w*\.?getWriter"),
        Lang.CSHARP: re.compile(r"(Response\.Write|StatusCode|BadRequest|Content|Problem|Json|Ok)\([^;\n]*\b\w+\.(Message|ToString\(\)|StackTrace)"),
        Lang.PHP: re.compile(r"(echo|print|die|exit)\b[^;\n]*\$\w+->(getMessage|getTraceAsString)\(|print_r\(\s*\$e"),
    }
    py_response = re.compile(r"\b(jsonify|Response|HttpResponse|JsonResponse|JSONResponse|make_response|abort|HTTPException|render_template|return)\b")
    js_response = re.compile(r"^(res|response|reply)\..*(send|json|end|write|render)$")

    def check(self, src: SourceFile) -> list[Violation]:
        found = []
        if src.root is None:
            return found
        if src.lang in self.handler_patterns:
            pattern = self.handler_patterns[src.lang]
            for handler in iter_handlers(src):
                body = handler_body(handler)
                if body is None:
                    continue
                for idx in range(body.start_point[0], body.end_point[0] + 1):
                    line = src.lines[idx] if idx < len(src.lines) else ""
                    if not pattern.search(line):
                        continue
                    if src.lang is Lang.PYTHON and not self.py_response.search(line):
                        continue
                    if src.lang is Lang.PYTHON and has_logging_line(line):
                        continue
                    found.append(self.at_line(src, idx + 1, "오류 내용(메시지/스택)을 응답으로 사용자에게 내보냅니다."))
                    break
        if src.lang in JS_FAMILY:
            for handler in iter_handlers(src):
                body = handler_body(handler)
                var = caught_variable(src, handler)
                if body is None or not var:
                    continue
                for call in call_index(src).handlers.get(handler.id, []):
                    if self.js_response.search(call.callee) and any(re.search(rf"\b{re.escape(var)}\.(stack|message)|\b{re.escape(var)}\b\s*$", src.text_of(a)) for a in call.args):
                        found.append(self.at_node(src, call.node, "오류 객체(메시지/스택)를 응답으로 내보냅니다."))
        if src.lang is Lang.GO:
            for call in iter_calls(src):
                if call.callee == "http.Error" and len(call.args) >= 2 and re.search(r"\berr\w*\.Error\(\)|\berr\w*$", src.text_of(call.args[1])):
                    found.append(self.at_node(src, call.node, "err.Error()를 HTTP 응답으로 그대로 내보냅니다.", confidence=Confidence.REVIEW))
        if src.lang is Lang.PHP:
            for idx, line in enumerate(src.code_lines, start=1):
                if re.search(r"ini_set\(\s*['\"]display_errors['\"]\s*,\s*(['\"]?(1|On|true)['\"]?|true)", line, re.IGNORECASE):
                    found.append(self.at_line(src, idx, "display_errors를 켜서 오류를 화면에 출력합니다."))
        found.extend(self._user_enumeration(src))
        return found

    ENUMERATION_FIX = "미등록 아이디와 비밀번호 불일치에 같은 안내 문구(예: '아이디 또는 비밀번호가 올바르지 않습니다')와 같은 상태 코드를 쓰세요."

    def _user_enumeration(self, src: SourceFile) -> list[Violation]:
        found: list[Violation] = []
        for idx, line in enumerate(src.code_lines, start=1):
            if re.search(r"(?:\.|\b)(?:set)?[Hh]ideUserNotFoundExceptions\s*\(\s*false\s*\)", line):
                found.append(self.at_line(src, idx, "미등록 아이디 예외를 숨기지 않아 아이디가 있는지 응답으로 알 수 있습니다.", severity=Severity.LOW, how_to_fix=self.ENUMERATION_FIX))
        for fn in iter_functions(src):
            strings = [n for n in walk_no_nested_functions(fn.node, src.lang) if n.type in STRING_TYPES]
            missing = next((n for n in strings if NOT_FOUND_MSG.search(src.text_of(n))), None)
            if missing is None or not any(BAD_PASSWORD_MSG.search(src.text_of(n)) for n in strings):
                continue
            found.append(
                self.at_node(
                    src, missing, "로그인 실패 안내가 미등록 아이디와 비밀번호 불일치를 서로 다른 문구로 알려 아이디가 있는지 알 수 있습니다.",
                    severity=Severity.LOW, confidence=Confidence.REVIEW, how_to_fix=self.ENUMERATION_FIX,
                )
            )
        return found


def has_logging_line(line: str) -> bool:
    return bool(re.search(r"\b(log|logger|logging)\.", line))


class AuthBypassRule(BaseRule):
    version = 2
    rule_id = "IL-303"
    name = "인증/인가 무력화 및 가짜 통과 코드 탐지"
    iron_law = IronLaw.LAW_3
    severity = Severity.CRITICAL
    gov_standard = mois_ref("2-1", "2-2")
    plain = "로그인·권한 확인 함수가 항상 '통과'를 돌려주면 보호하는 척만 하고 누구나 관리자 기능을 쓸 수 있습니다."
    how_to_fix = "실제 세션/토큰에서 사용자와 권한을 확인해 결과를 계산하세요. 개발 중 임시로 막아 둔 인증은 배포 전에 반드시 복구하세요."
    auth_fn = re.compile(
        r"(?i)^(is_?admin|is_?authenticated|is_?authorized|authenticate\w*|authorize\w*|verify_?token|check_?auth\w*|check_?permission\w*|has_?permission|has_?role|require_?auth\w*|requires?_?login|login_?required|ensure_?auth\w*|protect|is_?logged_?in|validate_?token|verify_?user|isAdmin)$"
    )
    trivial_body = re.compile(r"^\s*+\{?\s*+(?:return\s++(?:True|true|1)|next\(\)|return\s++next\(\)|pass|return|\.\.\.)\s*+;?\s*+\}?\s*+$")
    form_request = re.compile(r"class\s+\w+\s+extends\s+\w*Request\b")
    permit_all = re.compile(r"anyRequest\(\)\s*\.permitAll\(\)|requestMatchers\(\s*\"/\*\*\"\s*\)\s*\.permitAll\(\)|antMatchers\(\s*\"/\*\*\"\s*\)\s*\.permitAll\(\)|AllowAnonymous\]\s*\n?\s*\[?ApiController")

    @staticmethod
    def _declaration_only(src: SourceFile, fn: Func) -> bool:
        """구현은 다른 클래스가 맡고 형식만 적은 함수인가(Protocol, @abstractmethod, @overload)"""
        if src.lang is not Lang.PYTHON:
            return False
        above = "\n".join(src.code_lines[max(0, fn.start_line - 4) : fn.start_line])
        if re.search(r"@(?:\w+\.)*(?:abstractmethod|overload)\b", above):
            return True
        owner = fn.node.parent
        while owner is not None and owner.type != "class_definition":
            owner = owner.parent
        bases = owner.child_by_field_name("superclasses") if owner is not None else None
        return bases is not None and re.search(r"\bProtocol\b", src.text_of(bases)) is not None

    def _form_request(self, src: SourceFile, fn: Func) -> bool:
        """라우트마다 만드는 Laravel 입력 검사 클래스의 authorize()인가"""
        return src.lang is Lang.PHP and fn.name == "authorize" and self.form_request.search(src.code_text) is not None

    def check(self, src: SourceFile) -> list[Violation]:
        found = []
        if src.root is None:
            return found
        for fn in iter_functions(src):
            if not self.auth_fn.match(fn.name) or fn.node.type == "constructor_declaration":
                continue
            body = fn.body
            if body is None:
                text = src.text_of(fn.node)
                arrow = text.split("=>", 1)[-1].strip() if "=>" in text else ""
                if arrow in ("true", "next()", "null"):
                    found.append(self.at_node(src, fn.node, f"{fn.name}이(가) 항상 통과합니다."))
                continue
            stmts = body_statements(body)
            if self._declaration_only(src, fn):
                continue
            if body.type not in ("block", "statement_block", "compound_statement", "declaration_list") and re.match(r"\s*(true|True)\s*$", src.text_of(body)):
                found.append(self.at_node(src, fn.node, f"{fn.name}이(가) 항상 통과합니다."))
            elif 0 < len(stmts) <= 1 and self.trivial_body.match(src.text_of(stmts[0])) and self._form_request(src, fn):
                message = "Laravel FormRequest의 authorize()가 누구에게나 요청을 허용합니다. 라우트의 미들웨어나 정책(Policy)에서 권한을 확인하는지 보십시오."
                found.append(self.at_node(src, fn.node, message, severity=Severity.MEDIUM, confidence=Confidence.REVIEW))
            elif 0 < len(stmts) <= 1 and self.trivial_body.match(src.text_of(stmts[0])):
                found.append(self.at_node(src, fn.node, f"{fn.name}이(가) 검사 없이 항상 통과시킵니다."))
            elif not stmts and src.lang is not Lang.PYTHON:
                found.append(self.at_node(src, fn.node, f"{fn.name}의 본문이 비어 있어 인증이 수행되지 않습니다."))
        for idx, line in enumerate(src.code_lines, start=1):
            if self.permit_all.search(line):
                found.append(self.at_line(src, idx, "모든 요청에 인증 없이 접근을 허용(permitAll)합니다."))
        return found
