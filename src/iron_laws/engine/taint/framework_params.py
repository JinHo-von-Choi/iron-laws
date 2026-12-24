"""
오철칙 웹 프레임워크 입력: 라우트 함수가 매개변수로 받는 외부 입력을 찾는다

- FastAPI: 라우트 데코레이터가 붙은 함수의 매개변수. 의존성(Depends·Security)과 프레임워크 객체(Request 등)는 뺀다.
  Pydantic 모델은 문자열을 담는 필드만 입력으로 본다.
- Flask: 경로의 `<변수>`와 이름이 같은 매개변수.
- Django: urls.py의 path·re_path가 연결한 뷰의 매개변수와 클래스 뷰의 self.kwargs.
- NestJS: @Query·@Param·@Body·@Headers가 붙은 매개변수.
프레임워크가 형식을 검사하는 값(정수, UUID, Enum, Literal, 고정 문자만 허용하는 정규식)은 입력에서 뺀다.
형식을 찾지 못한 매개변수는 입력으로 단정하지 않는다(다른 파일에서 선언한 의존성일 수 있다).
작성자: 최진호
작성일: 2026-12-24
"""

import re
from contextlib import contextmanager
from dataclasses import dataclass

from tree_sitter import Node

from iron_laws.engine import xfile, xfile_python
from iron_laws.engine.ast_tools import identifiers_in, iter_calls, string_value, walk
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.source import SourceFile

WHOLE = "*"  # 값 전체가 입력이다
NOTHING: frozenset[str] = frozenset()
EVERYTHING = frozenset({WHOLE})
MAX_TYPE_DEPTH = 6


@dataclass(frozen=True)
class RouteInputs:
    """seeds: 외부 입력이 든 경로(`name`, `body.title`). segments: 그 가운데 `/`를 받지 않는 경로 변수"""

    seeds: frozenset[str] = NOTHING
    segments: frozenset[str] = NOTHING


NO_INPUTS = RouteInputs()
_IGNORE_SEGMENTS = False


@contextmanager
def ignoring_segments():
    """이 블록 안에서는 `/`를 받지 않는 경로 변수를 입력으로 보지 않는다. 경로 규칙이 그 변수만으로 생긴 지적을 가려낼 때 쓴다."""
    global _IGNORE_SEGMENTS
    saved, _IGNORE_SEGMENTS = _IGNORE_SEGMENTS, True
    try:
        yield
    finally:
        _IGNORE_SEGMENTS = saved


def segments_ignored() -> bool:
    return _IGNORE_SEGMENTS


def route_inputs(src: SourceFile, scope: Node) -> RouteInputs:
    if src.lang is Lang.PYTHON and scope.type == "function_definition":
        return src.memo(f"route_inputs:{scope.id}", lambda: _python_inputs(src, scope))
    if src.lang in JS_FAMILY and scope.type == "method_definition" and "@nestjs/common" in src.text:
        return src.memo(f"route_inputs:{scope.id}", lambda: _nest_inputs(src, scope))
    return NO_INPUTS


def route_seeds(src: SourceFile, scope: Node) -> frozenset[str]:
    found = route_inputs(src, scope)
    return found.seeds - found.segments if _IGNORE_SEGMENTS else found.seeds


# -- Python 매개변수 --


@dataclass(frozen=True)
class _Param:
    name: str
    type: Node | None
    value: Node | None


def _params(src: SourceFile, fn: Node) -> list[_Param]:
    holder = fn.child_by_field_name("parameters")
    found = []
    for node in holder.named_children if holder is not None else []:
        if node.type == "identifier":
            found.append(_Param(src.text_of(node), None, None))
        elif node.type == "typed_parameter":
            name = node.named_children[0]
            if name.type == "identifier":
                found.append(_Param(src.text_of(name), node.child_by_field_name("type"), None))
        elif node.type in ("default_parameter", "typed_default_parameter"):
            name = node.child_by_field_name("name")
            if name is not None:
                found.append(_Param(src.text_of(name), node.child_by_field_name("type"), node.child_by_field_name("value")))
    return found


ROUTE_METHOD = re.compile(r"\.(route|get|post|put|patch|delete|options|head|trace|api_route|websocket)$")
FLASK_VARIABLE = re.compile(r"<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>")
FASTAPI_VARIABLE = re.compile(r"\{(\w+)(?::(\w+))?\}")
# 경로 변수의 형식 → 입력의 성격. 여기에 없는 형식(직접 만든 변환기)은 무엇을 받는지 몰라 입력으로 단정하지 않는다
CONVERTERS = {None: "segment", "string": "segment", "str": "segment", "path": "path"}


def _route_rules(src: SourceFile, fn: Node) -> list[str]:
    """함수에 붙은 라우트 데코레이터의 경로 문자열"""
    holder = fn.parent
    rules = []
    for decorator in holder.named_children if holder is not None and holder.type == "decorated_definition" else []:
        call = decorator.named_children[0] if decorator.type == "decorator" and decorator.named_children else None
        function = call.child_by_field_name("function") if call is not None and call.type == "call" else None
        if call is None or function is None or not ROUTE_METHOD.search(src.text_of(function)):
            continue
        arguments = call.child_by_field_name("arguments")
        for arg in arguments.named_children if arguments is not None else []:
            value = arg.child_by_field_name("value") if arg.type == "keyword_argument" and src.text_of(arg.child_by_field_name("name")) in ("path", "rule") else arg
            if value is not None and value.type == "string":
                rules.append(string_value(src, value))
                break
        else:
            rules.append("")
    return rules


def _python_inputs(src: SourceFile, fn: Node) -> RouteInputs:
    params = _params(src, fn)
    if not params:
        return NO_INPUTS
    names = {p.name for p in params}
    seeds: set[str] = set()
    segments: set[str] = set()
    rules = _route_rules(src, fn)
    for rule in rules:
        for converter, name in FLASK_VARIABLE.findall(rule):
            _add_variable(name, CONVERTERS.get(converter or None), names, seeds, segments)
    if rules and "fastapi" in src.code_text:
        single = {name for rule in rules for name, converter in FASTAPI_VARIABLE.findall(rule) if converter != "path"}
        for param in params:
            if param.type is None and param.name in ("self", "cls"):
                continue  # 클래스로 묶은 라우트의 객체 자신이다. 요청에서 오는 값이 아니다
            for field in _declared_input(src, param.type, param.value, 0):
                path = param.name if field == WHOLE else f"{param.name}.{field}"
                seeds.add(path)
                if param.name in single:
                    segments.add(path)
    for name, kind in _django_variables(src, fn).items():
        _add_variable(name, kind, names, seeds, segments)
    return RouteInputs(frozenset(seeds), frozenset(segments))


def _add_variable(name: str, kind: str | None, names: set[str], seeds: set[str], segments: set[str]) -> None:
    if kind is None or name not in names:
        return
    if kind == "segment" and name not in seeds:
        segments.add(name)
    elif kind == "path":
        segments.discard(name)  # 한 경로라도 `/`를 받으면 한 조각이 아니다
    seeds.add(name)


# -- FastAPI·Pydantic 형식 --

DEPENDENCY = re.compile(r"\b(?:Depends|Security)\s*\(")
CHECKED_TYPES = frozenset({
    "int", "float", "bool", "complex", "UUID", "UUID1", "UUID3", "UUID4", "UUID5", "date", "datetime", "time", "timedelta", "Decimal", "None",
    "PositiveInt", "NonNegativeInt", "NegativeInt", "PositiveFloat", "NonNegativeFloat", "StrictInt", "StrictBool", "StrictFloat",
    "conint", "confloat", "condecimal", "condate", "IPv4Address", "IPv6Address", "IPvAnyAddress",
})
TEXT_TYPES = frozenset({
    "str", "bytes", "Any", "object", "dict", "list", "set", "tuple", "frozenset", "Dict", "List", "Set", "Tuple", "Mapping", "Sequence",
    "EmailStr", "NameEmail", "SecretStr", "StrictStr", "AnyUrl", "AnyHttpUrl", "HttpUrl", "AnyWebsocketUrl", "FilePath", "Path", "Json", "constr",
})
KEYED_TYPES = frozenset({"dict", "Dict", "Mapping", "MutableMapping", "OrderedDict", "defaultdict"})
CONTAINER_TYPES = frozenset({"Optional", "Union", "list", "List", "set", "Set", "tuple", "Tuple", "frozenset", "FrozenSet", "Sequence", "Iterable", "Collection"})
UPLOAD_FIELDS = frozenset({"filename", "content_type", "headers"})
ENUM_BASE = re.compile(r"(?:^|\.)(?:Str|Int)?(?:Enum|Flag)$")
PATTERN_ARGUMENT = re.compile(r"""\b(?:pattern|regex)\s*=\s*[rRuU]?(["'])(.*?)\1""", re.DOTALL)
# 따옴표·공백·점·슬래시·셸 메타문자를 받지 않는 정규식: 낱말 목록(`asc|desc`)이나 영문·숫자·밑줄·하이픈 묶음
SAFE_PATTERN = re.compile(r"\^(?:\(?(?:\?:)?[\w-]+(?:\|[\w-]+)*\)?|(?:\[(?:A-Z|a-z|0-9|\\w|\\d|_|-)+\]|\\w|\\d)(?:[+*]|\{\d+(?:,\d*)?\})?)\$")


def _restricted(text: str) -> bool:
    found = PATTERN_ARGUMENT.search(text)
    return found is not None and SAFE_PATTERN.fullmatch(found.group(2)) is not None


def _declared_input(src: SourceFile, kind: Node | None, value: Node | None, depth: int) -> frozenset[str]:
    """선언한 형식과 기본값으로 정한, 입력이 드는 필드. 값 전체면 WHOLE, 입력이 아니면 빈 집합"""
    if value is not None and value.type == "call":
        text = src.text_of(value)
        if DEPENDENCY.match(text.rsplit(".", 1)[-1] if text.startswith("fastapi.") else text) or _restricted(text):
            return NOTHING
    return EVERYTHING if kind is None else _type_input(src, kind, depth)


def _type_input(src: SourceFile, node: Node, depth: int) -> frozenset[str]:
    if depth > MAX_TYPE_DEPTH:
        return NOTHING
    if node.type in ("type", "parenthesized_expression") and node.named_children:
        return _type_input(src, node.named_children[0], depth)
    if node.type == "binary_operator":  # X | None
        return NOTHING.union(*(_type_input(src, child, depth + 1) for child in node.named_children))
    if node.type in ("generic_type", "subscript"):
        return _generic_input(src, node, depth)
    if node.type == "call":  # constr(pattern=...), conint(...)
        function = node.child_by_field_name("function")
        return NOTHING if function is None or _restricted(src.text_of(node)) else _named_input(src, src.text_of(function), depth)
    if node.type in ("identifier", "attribute"):
        return _named_input(src, src.text_of(node), depth)
    if node.type == "string":  # 뒤에서 정의한 형식을 문자열로 적은 표기
        name = string_value(src, node)
        return _named_input(src, name, depth) if re.fullmatch(r"[\w.]+", name) else NOTHING
    return NOTHING


def _generic_input(src: SourceFile, node: Node, depth: int) -> frozenset[str]:
    children = node.named_children
    if not children:
        return NOTHING
    base = src.text_of(children[0]).rsplit(".", 1)[-1]
    if node.type == "generic_type":
        inner = [c for holder in children[1:] for c in holder.named_children]
    else:
        inner = children[1:]
    if base == "Annotated":
        text = src.text_of(node)
        return NOTHING if DEPENDENCY.search(text) or _restricted(text) or not inner else _type_input(src, inner[0], depth + 1)
    if base == "Literal":
        return NOTHING
    if base in KEYED_TYPES:
        return EVERYTHING  # 키는 언제나 문자열이다
    if base in CONTAINER_TYPES:
        return NOTHING.union(*(_type_input(src, child, depth + 1) for child in inner))
    return _named_input(src, src.text_of(children[0]), depth)


def _named_input(src: SourceFile, name: str, depth: int) -> frozenset[str]:
    last = name.rsplit(".", 1)[-1]
    if last in CHECKED_TYPES:
        return NOTHING
    if last == "UploadFile":
        return UPLOAD_FIELDS
    found = find_symbol(src, name)
    if found is None:
        return EVERYTHING if last in TEXT_TYPES else NOTHING
    owner, node = found
    if node.type == "class_definition":
        return _model_input(owner, node, depth + 1)
    if node.type == "assignment":  # SessionDep = Annotated[Session, Depends(...)]
        right = node.child_by_field_name("right")
        return _type_input(owner, right, depth + 1) if right is not None else NOTHING
    return NOTHING


def _model_input(src: SourceFile, node: Node, depth: int) -> frozenset[str]:
    """Pydantic 모델·데이터 클래스에서 문자열을 담는 필드. Enum은 정해진 값만 받는다"""
    if depth > MAX_TYPE_DEPTH:
        return NOTHING
    holder = node.child_by_field_name("superclasses")
    bases = [src.text_of(c) for c in holder.named_children if c.type in ("identifier", "attribute")] if holder is not None else []
    if any(ENUM_BASE.search(base) for base in bases):
        return NOTHING
    if any(base.rsplit(".", 1)[-1] == "TypedDict" for base in bases):
        return EVERYTHING  # 필드가 아니라 키로 읽는다
    fields: set[str] = set()
    for base in bases:
        found = find_symbol(src, base)
        if found is not None and found[1].type == "class_definition" and found[1].id != node.id:
            inherited = _model_input(*found, depth + 1)
            if WHOLE in inherited:
                return EVERYTHING
            fields |= inherited
    body = node.child_by_field_name("body")
    for statement in body.named_children if body is not None else []:
        field = statement.named_children[0] if statement.type == "expression_statement" and statement.named_children else None
        if field is None or field.type != "assignment":
            continue
        label, kind = field.child_by_field_name("left"), field.child_by_field_name("type")
        if label is None or kind is None or label.type != "identifier":
            continue
        name = src.text_of(label)
        if _declared_input(src, kind, field.child_by_field_name("right"), depth + 1):
            fields.add(name)
        else:
            fields.discard(name)  # 물려받은 필드를 검사하는 형식으로 다시 선언했다
    return frozenset(fields)


# -- 이름 찾기 --


def _top_level(src: SourceFile) -> dict[str, Node]:
    """파일 최상위에서 정의한 클래스·함수·대입"""

    def build() -> dict[str, Node]:
        table: dict[str, Node] = {}
        for node in src.root.named_children if src.root is not None else []:
            target = node.child_by_field_name("definition") if node.type == "decorated_definition" else node
            if target is not None and target.type == "expression_statement" and target.named_children:
                target = target.named_children[0]
            if target is None or target.type not in ("class_definition", "function_definition", "assignment"):
                continue
            label = target.child_by_field_name("left" if target.type == "assignment" else "name")
            if label is not None and label.type == "identifier":
                table[src.text_of(label)] = target
        return table

    return src.memo("top_level_symbols", build)


def find_symbol(src: SourceFile, name: str, depth: int = 0) -> tuple[SourceFile, Node] | None:
    """이름이 가리키는 최상위 정의. import와 `__init__.py`의 재수출을 따라간다"""
    head, _, rest = name.partition(".")
    if not rest:
        local = _top_level(src).get(head)
        if local is not None:
            return src, local
    index = xfile.get_index()
    if index is None or depth > 4:
        return None
    table = xfile_python.imports(src)
    prefix, _, last = name.rpartition(".")
    if prefix in table and table[prefix][1] is None:
        module, symbol = table[prefix][0], last
    elif head in table:
        module, bound = table[head]
        parts = [*([bound] if bound else []), *(rest.split(".") if rest else [])]
        if not parts:
            return None
        module, symbol = ".".join([module, *parts[:-1]]), parts[-1]
    else:
        return None
    path = index.lookup_module(module, src.path.as_posix())
    target = index.files.get(path) if path is not None else None
    return find_symbol(target, symbol, depth + 1) if target is not None and target is not src else None


# -- Django --

DJANGO_CONVERTER = re.compile(r"<(?:(\w+):)?(\w+)>")
DIGITS_GROUP = re.compile(r"(?:\\d|\[0-9\])(?:[+*]|\{[\d,]+\})?")
WORD_GROUP = re.compile(r"(?:\[(?:A-Z|a-z|A-Za-z|0-9|\\w|\\d|_|-)+\]|\\w)(?:[+*]|\{[\d,]+\})?|[\w-]+(?:\|[\w-]+)*")


def _named_groups(pattern: str) -> list[tuple[str, str]]:
    """정규식의 `(?P<이름>본문)`"""
    found = []
    for m in re.finditer(r"\(\?P<(\w+)>", pattern):
        level, at = 1, m.end()
        while at < len(pattern) and level:
            if pattern[at] == "\\":
                at += 1
            elif pattern[at] in "()":
                level += 1 if pattern[at] == "(" else -1
            at += 1
        found.append((m.group(1), pattern[m.end() : at - 1]))
    return found


def _group_kind(body: str) -> str | None:
    if DIGITS_GROUP.fullmatch(body) or WORD_GROUP.fullmatch(body):
        return None
    return "segment" if re.fullmatch(r"\[\^/[^\]]*\](?:[+*]|\{[\d,]+\})?", body) else "path"


def _view_reference(src: SourceFile, node: Node) -> str:
    """path()에 준 뷰의 이름. `F.as_view()`와 `login_required(f)`처럼 감싼 뷰도 본다"""
    while node.type == "call":
        function, arguments = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        text = src.text_of(function) if function is not None else ""
        if text.endswith(".as_view"):
            return text.removesuffix(".as_view")
        if arguments is None or not arguments.named_children:
            return ""
        node = arguments.named_children[0]
    return src.text_of(node) if node.type in ("identifier", "attribute") else ""


def _url_table(index) -> dict[tuple[str, str], dict[str, str]]:
    """(뷰 파일, 뷰 이름) → {경로 변수: segment·path}"""
    if index.url_variables is None:
        table: dict[tuple[str, str], dict[str, str]] = {}
        for src in list(index.files.values()):
            if src.lang is not Lang.PYTHON or "urlpatterns" not in src.text:
                continue
            for call in iter_calls(src):
                if call.callee.rsplit(".", 1)[-1] not in ("path", "re_path", "url") or len(call.args) < 2 or call.args[0].type != "string":
                    continue
                rule = string_value(src, call.args[0])
                if call.callee.rsplit(".", 1)[-1] == "path":
                    variables = [(name, CONVERTERS.get(converter or None)) for converter, name in DJANGO_CONVERTER.findall(rule)]
                else:
                    variables = [(name, _group_kind(body)) for name, body in _named_groups(rule)]
                reference = _view_reference(src, call.args[1]) if any(kind for _, kind in variables) else ""
                found = find_symbol(src, reference) if reference else None
                if found is None:
                    continue
                owner, view = found
                label = view.child_by_field_name("name")
                if label is None:
                    continue
                known = table.setdefault((owner.path.as_posix(), owner.text_of(label)), {})
                for name, kind in variables:
                    if kind is not None and known.get(name) != "path":
                        known[name] = kind
        index.url_variables = table
    return index.url_variables


def _enclosing_class(node: Node) -> Node | None:
    current = node.parent
    while current is not None and current.type not in ("class_definition", "function_definition"):
        current = current.parent
    return current if current is not None and current.type == "class_definition" else None


def _django_variables(src: SourceFile, fn: Node) -> dict[str, str]:
    index = xfile.get_index()
    if index is None:
        return {}
    label = (_enclosing_class(fn) or fn).child_by_field_name("name")
    return _url_table(index).get((src.path.as_posix(), src.text_of(label)), {}) if label is not None else {}


def reads_view_kwargs(src: SourceFile, text: str, at: Node) -> bool:
    """클래스 뷰의 `self.kwargs["이름"]`·`self.kwargs.get("이름")`이 문자열 경로 변수를 읽는가. text는 문자열을 지운 원문일 수 있다"""
    fn = at
    while fn is not None and fn.type != "function_definition":
        fn = fn.parent
    variables = _django_variables(src, fn) if fn is not None else {}
    names = {name for name, kind in variables.items() if not (_IGNORE_SEGMENTS and kind == "segment")}
    if not names:
        return False
    data = text.encode("utf-8")
    for node in walk(at):
        if node.type == "subscript":
            holder, key = node.child_by_field_name("value"), node.child_by_field_name("subscript")
        elif node.type == "call":
            function, arguments = node.child_by_field_name("function"), node.child_by_field_name("arguments")
            if function is None or src.text_of(function) != "self.kwargs.get" or arguments is None or not arguments.named_children:
                continue
            holder, key = function.child_by_field_name("object"), arguments.named_children[0]
        else:
            continue
        if holder is None or key is None or key.type != "string" or src.text_of(holder) != "self.kwargs":
            continue
        start = holder.start_byte - at.start_byte
        if string_value(src, key) in names and data[start : start + len(b"self.kwargs")] == b"self.kwargs":
            return True
    return False


# -- NestJS --

NEST_INPUT = re.compile(r"^@(?:Query|Param|Body|Headers|RawBody|UploadedFiles?|HostParam)\b")
NEST_CHECKED = re.compile(r"\bParse(?:Int|Float|Bool|UUID|Enum|Date)Pipe\b")


def _nest_inputs(src: SourceFile, fn: Node) -> RouteInputs:
    holder = fn.child_by_field_name("parameters")
    names: set[str] = set()
    for param in holder.named_children if holder is not None else []:
        decorators = [src.text_of(c) for c in param.named_children if c.type == "decorator"]
        pattern = param.child_by_field_name("pattern")
        if pattern is not None and any(NEST_INPUT.match(d) and not NEST_CHECKED.search(d) for d in decorators):
            names |= identifiers_in(src, pattern)
    return RouteInputs(frozenset(names))
