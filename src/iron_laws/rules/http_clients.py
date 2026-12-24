"""
오철칙 HTTP 클라이언트 인식(Python): 메서드를 부른 객체가 HTTP 클라이언트인지 만든 곳을 보고 정한다
`c.get(url)`의 c가 httpx·aiohttp·requests의 클라이언트인지는 변수 이름으로 알 수 없다. with, 대입, 매개변수의 형식 표기,
self 속성, 모듈 변수, 같은 파일의 함수가 돌려준 값을 따라가 확인한다.
작성자: 최진호
작성일: 2026-12-24
"""

import re

from tree_sitter import Node

from iron_laws.engine.ast_tools import Call, enclosing_function
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint.framework_params import find_symbol
from iron_laws.engine.xfile_python import qualified_name

CLIENT_TYPES = frozenset({
    "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession", "aiohttp.client.ClientSession",
    "requests.Session", "requests.session", "requests.sessions.Session",
})
CLIENT_LIBRARY = re.compile(r"\b(?:httpx|aiohttp|requests)\b")
REQUEST_METHODS = r"\.(?:get|post|put|patch|delete|head|options|request|stream|ws_connect)$"
CONVENTIONAL_NAME = re.compile(r"^(?:session|client)$")
DOTTED_NAME = re.compile(r"[A-Za-z_][\w.]*")
MAX_DEPTH = 5


def is_http_client(src: SourceFile, call: Call) -> bool:
    """`수신자.get(...)`의 수신자가 HTTP 클라이언트인가. 만든 곳을 찾지 못하면 관용 이름(session·client)만 인정한다"""
    if not CLIENT_LIBRARY.search(src.code_text):
        return False
    function = call.node.child_by_field_name("function")
    receiver = function.child_by_field_name("object") if function is not None else None
    if receiver is None:
        return False
    known = _client(src, receiver, 0)
    return known if known is not None else CONVENTIONAL_NAME.match(src.text_of(receiver)) is not None


def _client(src: SourceFile, node: Node, depth: int) -> bool | None:
    """참·거짓, 만든 곳을 찾지 못하면 None"""
    if depth > MAX_DEPTH:
        return None
    if node.type in ("await", "parenthesized_expression", "as_pattern") and node.named_children:
        return _client(src, node.named_children[0], depth)
    if node.type == "call":
        return _made_by_call(src, node, depth)
    if node.type in ("boolean_operator", "conditional_expression"):  # client or httpx.Client()
        parts = node.named_children if node.type == "boolean_operator" else [node.named_children[0], node.named_children[-1]]
        return _any(_client(src, part, depth + 1) for part in parts)
    if node.type == "identifier":
        return _bound_name(src, node, depth)
    if node.type == "attribute" and src.text_of(node.child_by_field_name("object")) in ("self", "cls"):
        return _bound_attribute(src, node, depth)
    return None


def _any(results) -> bool | None:
    seen = [r for r in results if r is not None]
    return any(seen) if seen else None


def _made_by_call(src: SourceFile, node: Node, depth: int) -> bool | None:
    function = node.child_by_field_name("function")
    if function is None:
        return None
    text = src.text_of(function)
    if qualified_name(src, text) in CLIENT_TYPES:
        return True
    if text.endswith(".__aenter__") or text.endswith(".__enter__"):
        return _client(src, function.child_by_field_name("object"), depth + 1)
    name = text.removeprefix("self.").removeprefix("cls.")
    makers = [fn for fn in src.nodes_of("function_definition") if src.text_of(fn.child_by_field_name("name")) == name]
    if not makers:
        # 외부 패키지의 클래스로 만든 객체(redis.Redis() 등)는 HTTP 클라이언트가 아니다. 이 프로젝트의 클래스는 무엇을 감쌌는지 몰라 단정하지 않는다
        return False if text.rsplit(".", 1)[-1][:1].isupper() and find_symbol(src, text) is None else None
    return _any(_returns_client(src, fn, depth + 1) for fn in makers)


def _returns_client(src: SourceFile, fn: Node, depth: int) -> bool | None:
    declared = fn.child_by_field_name("return_type")
    if declared is not None and _names_client(src, declared):
        return True
    values = [n.named_children[0] for n in src.nodes_within(fn, "return_statement", "yield") if n.named_children]
    return _any(_client(src, value, depth) for value in values)


def _names_client(src: SourceFile, kind: Node) -> bool:
    return any(qualified_name(src, name) in CLIENT_TYPES for name in DOTTED_NAME.findall(src.text_of(kind)))


def _bindings(src: SourceFile, scope: Node, name: str) -> list[Node]:
    """scope 안에서 name에 넣은 값: 대입과 `with 식 as name`"""
    found = []
    for node in src.nodes_within(scope, "assignment", "as_pattern", "named_expression"):
        if node.type == "as_pattern":
            label, value = node.child_by_field_name("alias"), node.named_children[0]
        elif node.type == "named_expression":
            label, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        else:
            label, value = node.child_by_field_name("left"), node.child_by_field_name("right")
        if label is not None and value is not None and src.text_of(label) == name:
            found.append(value)
    return found


def _bound_name(src: SourceFile, node: Node, depth: int) -> bool | None:
    name = src.text_of(node)
    scope = enclosing_function(node, src.lang)
    while scope is not None:
        parameters = scope.child_by_field_name("parameters")
        for param in parameters.named_children if parameters is not None else []:
            kind = param.child_by_field_name("type")
            label = param.child_by_field_name("name") or (param.named_children[0] if param.named_children else param)
            if src.text_of(label) == name:
                return _names_client(src, kind) if kind is not None else None
        values = _bindings(src, scope, name)
        if values:
            return _any(_client(src, value, depth + 1) for value in values)
        scope = enclosing_function(scope, src.lang)
    return _any(_client(src, value, depth + 1) for value in _module_values(src, name))


def _module_values(src: SourceFile, name: str) -> list[Node]:
    """모듈 변수에 넣은 값. 함수 안에서 `global name`으로 선언하고 넣은 값도 포함한다"""
    if src.root is None:
        return []
    values = [v for v in _bindings(src, src.root, name) if enclosing_function(v, src.lang) is None]
    for statement in src.nodes_of("global_statement"):
        owner = enclosing_function(statement, src.lang)
        if owner is not None and any(src.text_of(child) == name for child in statement.named_children):
            values += _bindings(src, owner, name)
    return [v for v in values if v.type != "none"]


def _bound_attribute(src: SourceFile, node: Node, depth: int) -> bool | None:
    owner = node.parent
    while owner is not None and owner.type != "class_definition":
        owner = owner.parent
    if owner is None:
        return None
    text = src.text_of(node)
    attribute = src.text_of(node.child_by_field_name("attribute"))
    results: list[bool | None] = []
    for assigned in src.nodes_within(owner, "assignment"):
        label = src.text_of(assigned.child_by_field_name("left"))
        if label not in (text, attribute):
            continue
        kind, value = assigned.child_by_field_name("type"), assigned.child_by_field_name("right")
        if kind is not None and _names_client(src, kind):
            return True
        if value is not None and value.type != "none":
            results.append(_client(src, value, depth + 1))
    return _any(results)
