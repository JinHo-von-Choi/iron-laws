"""C·C++ 객체형 매크로와 버퍼 식의 바탕 변수 해석."""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from tree_sitter import Node

from iron_laws.engine.languages import C_FAMILY
from iron_laws.engine.source import SourceFile

_INCLUDE_RE = re.compile(r'^[ \t]*#\s*include\s+"([^"]+)"', re.MULTILINE)
_DEFINE_RE = re.compile(r"^[ \t]*#\s*define\s+([A-Za-z_]\w*)[ \t]+([^\n]*?)\s*$", re.MULTILINE)
_ALIAS_RE = re.compile(r"([\s(]*)([A-Za-z_]\w*)([\s)]*)")
_BUFFER_DECLARATORS = frozenset({"array_declarator", "pointer_declarator"})
_PREPROC_BRANCHES = frozenset({"preproc_if", "preproc_ifdef", "preproc_elif", "preproc_elifdef", "preproc_else"})
_C_SCOPES = _PREPROC_BRANCHES | {"compound_statement", "declaration_list", "for_statement", "function_definition", "translation_unit"}


def _header_macros(path: Path, seen: set[Path]) -> dict[str, set[str]]:
    if path in seen or not path.is_file() or len(seen) > 20:
        return {}
    seen.add(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:  # iron-laws: ignore[IL-301] 읽지 못한 헤더의 매크로는 펼치지 않는다(펼치지 않으면 지금처럼 판정한다)
        return {}
    table = _defines(text)
    for name in _INCLUDE_RE.findall(text):
        for key, values in _header_macros(path.parent / name, seen).items():
            table.setdefault(key, set()).update(values)
    return table


def _defines(text: str) -> dict[str, set[str]]:
    table: dict[str, set[str]] = {}
    for name, value in _DEFINE_RE.findall(text):
        value = re.sub(r"/\*.*?\*/|//.*$", "", value).strip()
        if value and "(" not in name:
            table.setdefault(name, set()).add(value)
    return table


def macro_table(src: SourceFile) -> dict[str, set[str]]:
    """이 파일과 이 파일이 따옴표로 포함한 프로젝트 헤더의 객체형 매크로: 이름 → 값들(#ifdef 갈래마다 하나)"""

    def build() -> dict[str, set[str]]:
        from iron_laws.engine import xfile

        table = _defines(src.text)
        index = xfile.get_index()
        root = index.root if index is not None else None
        if root is not None:
            seen: set[Path] = set()
            for name in _INCLUDE_RE.findall(src.text):
                for key, values in _header_macros((root / src.path).parent / name, seen).items():
                    table.setdefault(key, set()).update(values)
        return table

    return src.memo("c_macro_table", build)


def _alias_identifier(value: str) -> str | None:
    match = _ALIAS_RE.fullmatch(value)
    return match[2] if match is not None and match[1].count("(") == match[3].count(")") else None


def expand_name(src: SourceFile, name: str, depth: int = 0) -> set[str]:
    """이름이 객체형 매크로로 가리키는 식별자들(여러 단계를 따라간다). 매크로가 아니면 빈 집합"""
    if src.lang not in C_FAMILY or depth > 4:
        return set()
    found: set[str] = set()
    for value in macro_table(src).get(name, set()):
        alias = _alias_identifier(value)
        if alias is not None:
            found.add(alias)
            found |= expand_name(src, alias, depth + 1)
    return found


def callee_names(src: SourceFile, callee: str) -> set[str]:
    """호출 이름과 매크로를 펼친 이름들"""
    return {callee, *expand_name(src, callee)}


def _alias_targets(table: dict[str, set[str]], name: str, seen: frozenset[str]) -> set[str]:
    values = table.get(name)
    if values is None:
        return {name}
    if len(seen) >= 5 or name in seen:
        return set()
    targets: set[str] = set()
    for value in values:
        alias = _alias_identifier(value)
        if alias is None:
            return set()
        found = _alias_targets(table, alias, seen | {name})
        if not found:
            return set()
        targets.update(found)
    return targets


def buffer_name(src: SourceFile, name: str) -> str:
    targets = _alias_targets(macro_table(src), name, frozenset())
    return next(iter(targets)) if len(targets) == 1 else name


def _unparenthesized(node: Node | None) -> Node | None:
    while node is not None and node.type == "parenthesized_expression":
        node = next((child for child in node.named_children if child.type != "comment"), None)
    return node


@dataclass(frozen=True)
class _Declaration:
    name: Node
    declared_type: Node | None
    is_pointer: bool
    is_alias: bool


def _branch_body(branch: Node) -> list[Node]:
    alternative = branch.child_by_field_name("alternative")
    return [child for child in branch.named_children if child != alternative]


def _scope_members(scope: Node) -> list[Node]:
    if scope.type in _PREPROC_BRANCHES:
        return _branch_body(scope)
    if scope.type != "function_definition":
        return scope.named_children
    declarator = scope.child_by_field_name("declarator")
    while declarator is not None:
        parameters = declarator.child_by_field_name("parameters")
        if parameters is not None:
            return parameters.named_children
        declarator = declarator.child_by_field_name("declarator")
    return []


def _scope_statements(src: SourceFile, scope: Node) -> Iterator[Node]:
    stack = list(reversed(_scope_members(scope)))
    while stack:
        statement = stack.pop()
        if statement.type not in _PREPROC_BRANCHES:
            yield statement
        elif statement.type == "preproc_else":
            stack.extend(reversed(statement.named_children))
        elif statement.type in {"preproc_if", "preproc_elif"}:
            condition = _unparenthesized(statement.child_by_field_name("condition"))
            value = src.text_of(condition) if condition is not None else ""
            if value == "1":
                stack.extend(reversed(_branch_body(statement)))
            elif value == "0":
                alternative = statement.child_by_field_name("alternative")
                if alternative is not None:
                    stack.append(alternative)


def _declarations(src: SourceFile, scope: Node) -> dict[str, list[_Declaration]]:
    def build() -> dict[str, list[_Declaration]]:
        names: dict[str, list[_Declaration]] = {}
        for statement in _scope_statements(src, scope):
            declared_type = statement.child_by_field_name("type")
            if statement.type == "alias_declaration":
                name = statement.child_by_field_name("name")
                if name is not None:
                    names.setdefault(src.text_of(name), []).append(_Declaration(name, declared_type, False, True))
                continue
            if statement.type not in {"declaration", "parameter_declaration", "optional_parameter_declaration", "type_definition"}:
                continue
            is_alias = statement.type == "type_definition"
            for declarator in statement.children_by_field_name("declarator"):
                is_pointer = False
                while declarator is not None and declarator.type not in {"identifier", "type_identifier"}:
                    is_pointer |= declarator.type in _BUFFER_DECLARATORS
                    declarator = declarator.child_by_field_name("declarator")
                if declarator is not None:
                    name = src.text_of(declarator)
                    names.setdefault(name, []).append(_Declaration(declarator, declared_type, is_pointer, is_alias))
        return names

    return src.memo(f"c_declarations:{scope.id}", build)


def _visible_declaration(src: SourceFile, node: Node, name: str) -> _Declaration | None:
    child, scope = node, node.parent
    while scope is not None:
        if scope.type in _C_SCOPES and child != scope.child_by_field_name("alternative"):
            for declaration in reversed(_declarations(src, scope).get(name, ())):
                if declaration.name.start_byte < node.start_byte:
                    return declaration
        child, scope = scope, scope.parent
    return None


def _pointer_type(src: SourceFile, node: Node | None, depth: int = 0) -> bool:
    if node is None or depth >= 8:
        return False
    if node.type == "type_descriptor":
        declarator = node.child_by_field_name("declarator")
        if declarator is not None:
            return declarator.type in {"abstract_pointer_declarator", "abstract_array_declarator"}
        node = node.child_by_field_name("type")
    if node is None or node.type != "type_identifier":
        return False
    alias = _visible_declaration(src, node, src.text_of(node))
    return alias is not None and alias.is_alias and (alias.is_pointer or _pointer_type(src, alias.declared_type, depth + 1))


def _pointer_operand(src: SourceFile, node: Node, depth: int) -> bool:
    node = _unparenthesized(node)
    if node is None:
        return False
    if node.type == "identifier":
        name = buffer_name(src, src.text_of(node))
        declaration = _visible_declaration(src, node, name)
        return declaration is not None and not declaration.is_alias and (declaration.is_pointer or _pointer_type(src, declaration.declared_type))
    if node.type == "cast_expression":
        return _pointer_type(src, node.child_by_field_name("type"))
    if node.type == "pointer_expression":
        return src.text_of(node.child_by_field_name("operator") or node) == "&"
    return node.type == "binary_expression" and pointer_arithmetic(src, node, depth + 1) is not None


def pointer_arithmetic(src: SourceFile, node: Node, depth: int = 0) -> tuple[Node, Node, str] | None:
    """포인터 덧셈·뺄셈의 (포인터, 오프셋 식, 연산자)."""
    op = src.text_of(node.child_by_field_name("operator") or node)
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    if depth >= 12 or op not in ("+", "-") or left is None or right is None:
        return None
    left_pointer = _pointer_operand(src, left, depth)
    right_pointer = _pointer_operand(src, right, depth)
    if left_pointer and not right_pointer:
        return left, right, op
    if right_pointer and not left_pointer and op == "+":
        return right, left, op
    return None


def base_variable(src: SourceFile, node: Node | None, *, include_indirect: bool = True) -> str | None:
    """버퍼 식의 바탕 변수. 요소의 주소와 요소 값을 구분한다."""
    while (node := _unparenthesized(node)) is not None:
        if node.type == "identifier":
            return buffer_name(src, src.text_of(node))
        if node.type == "cast_expression":
            node = node.child_by_field_name("value")
        elif node.type == "pointer_expression":
            argument = _unparenthesized(node.child_by_field_name("argument"))
            if argument is not None and argument.type == "subscript_expression" and src.text_of(node.child_by_field_name("operator") or node) == "&":
                node = argument.child_by_field_name("argument")
            elif include_indirect:
                node = argument
            else:
                return None
        elif include_indirect and node.type == "subscript_expression":
            node = node.child_by_field_name("argument")
        elif node.type == "binary_expression":
            arithmetic = pointer_arithmetic(src, node)
            node = arithmetic[0] if arithmetic is not None else None
        else:
            return None
    return None
