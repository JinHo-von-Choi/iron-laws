"""
오철칙 취약 의존성 도달성: 권고가 영향 함수를 알려 줄 때만 프로젝트 코드가 그 함수를 부르는지 본다

- reachable: 패키지를 가져와 영향 함수를 부르는 호출이 있다(위치를 함께 남긴다).
- no_evidence: 영향 함수 정보는 있지만 그 함수를 부르는 호출을 찾지 못했다. 간접 호출·동적 호출은 찾지 못하므로 '도달하지 않음'이 아니다.
- undetermined: 권고에 영향 함수 정보가 없다.
작성자: 최진호
작성일: 2026-10-12
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from tree_sitter import Node

from iron_laws.deps.manifests import pom_project_coordinate
from iron_laws.engine.ast_tools import iter_calls, walk
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.source import SourceFile
from iron_laws.engine.xfile_java import imports, package_of

UNDETERMINED = "undetermined"
_JAVA_MEMBER = re.compile(r"(?:[A-Za-z_$][\w$]*\.){2,}[A-Za-z_$][\w$]*")
_JAVA_TYPES = frozenset({"class_declaration", "interface_declaration", "enum_declaration", "record_declaration", "annotation_type_declaration"})


def _java_members(body: Node):
    for node in body.named_children:
        if node.type == "enum_body_declarations":
            yield from node.named_children
        else:
            yield node


@dataclass
class Reach:
    status: str
    reason: str
    locations: list[str] = field(default_factory=list)


def _python_module(package: str) -> str:
    return re.sub(r"[-.]", "_", package).lower()


def _aliases(src: SourceFile, ecosystem: str, package: str, symbols: list[str]) -> set[str]:
    """이 파일에서 패키지(또는 그 하위 모듈)를 가리키는 지역 이름. Python은 배포 이름과 import 이름이 다를 수 있어(PyYAML→yaml)
    영향 함수 경로의 첫 부분도 모듈 후보로 쓴다."""
    names: set[str] = set()
    text = src.code_text
    if ecosystem == "PyPI" and src.lang is Lang.PYTHON:
        modules = {_python_module(package)} | {s.split(".", 1)[0] for s in symbols if "." in s}
        for module in sorted(re.escape(m) for m in modules):
            for m in re.finditer(rf"(?m)^[ \t]*import\s+({module}(?:\.\w+)*)(?:\s+as\s+(\w+))?", text):
                names.add(m.group(2) or m.group(1))
            for m in re.finditer(rf"(?m)^[ \t]*from\s+{module}(?:\.\w+)*\s+import\s+(.+)$", text):
                for part in m.group(1).strip("()").split(","):
                    bits = part.strip().split(" as ")
                    if bits[0].strip():
                        names.add((bits[1] if len(bits) > 1 else bits[0]).strip())
    elif ecosystem == "npm" and src.lang in JS_FAMILY:
        quoted = re.escape(package)
        for m in re.finditer(rf"import\s+(?:\*\s+as\s+)?(\w+)?\s*,?\s*(?:\{{([^}}]*)\}})?\s*from\s+['\"]{quoted}(?:/[^'\"]*)?['\"]", text):
            if m.group(1):
                names.add(m.group(1))
            for part in (m.group(2) or "").split(","):
                bits = part.strip().split(" as ")
                if bits[0].strip():
                    names.add((bits[1] if len(bits) > 1 else bits[0]).strip())
        for m in re.finditer(rf"(?:const|let|var)\s+(\w+|\{{[^}}]*\}})\s*=\s*require\(\s*['\"]{quoted}(?:/[^'\"]*)?['\"]\s*\)", text):
            target = m.group(1)
            names |= {t.strip().split(":")[-1].strip() for t in target.strip("{}").split(",") if t.strip()} if target.startswith("{") else {target}
    return names


def reachability(sources: list[SourceFile], ecosystem: str, package: str, symbols: list[str]) -> Reach:
    if ecosystem == "Maven":
        return _maven_reachability(sources, symbols)
    if ecosystem not in ("PyPI", "npm"):
        return Reach(UNDETERMINED, f"{ecosystem} 패키지의 도달성 판정은 지원하지 않는다")
    if not symbols:
        return Reach(UNDETERMINED, "권고에 영향 함수 정보가 없다")
    wanted = {s.rsplit(".", 1)[-1].rsplit("::", 1)[-1] for s in symbols}
    locations: list[str] = []
    imported = False
    for src in sources:
        aliases = _aliases(src, ecosystem, package, symbols)
        if not aliases:
            continue
        imported = True
        for call in iter_calls(src):
            last = call.callee.rsplit(".", 1)[-1]
            head = call.callee.split(".", 1)[0]
            if last in wanted and (head in aliases or call.callee in aliases):
                locations.append(f"{src.path.as_posix()}:{call.line}")
    if locations:
        return Reach("reachable", f"영향 함수({', '.join(sorted(wanted))})를 부르는 호출이 있다", sorted(locations)[:20])
    if imported:
        return Reach("no_evidence", "패키지를 가져오지만 영향 함수를 부르는 호출을 찾지 못했다(간접·동적 호출은 찾지 못한다)")
    return Reach("no_evidence", "코드에서 이 패키지를 가져오는 곳을 찾지 못했다(간접 의존이거나 동적 사용일 수 있다)")


def _java_symbols(symbols: list[str]) -> set[str]:
    targets = {symbol.replace("#", ".").replace("::", ".") for symbol in symbols}
    return {symbol for symbol in targets if _JAVA_MEMBER.fullmatch(symbol)}


@dataclass
class JavaCallIndex:
    direct: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    ambiguous: set[str] = field(default_factory=set)

    def reach(self, symbols: list[str]) -> Reach:
        targets = _java_symbols(symbols)
        if not targets:
            return Reach(UNDETERMINED, "권고에 정규 클래스 이름과 메서드가 함께 지정된 Java 영향 함수 정보가 없다")
        locations = sorted({location for target in targets for location in self.direct.get(target, ())})
        if locations:
            return Reach("reachable", "권고의 정규 Java 클래스·메서드 이름과 일치하는 직접 호출이 있다", locations[:20])
        if self.ambiguous & targets:
            return Reach(UNDETERMINED, "가져오기 또는 상속 계층이 모호해 권고의 Java 영향 함수로 호출이 연결되는지 확정할 수 없다")
        return Reach("no_evidence", "권고의 Java 영향 함수에 대한 직접 호출을 확인하지 못했다(오버로드 서명·간접·동적 호출은 미확인)")


def java_call_index(sources: list[SourceFile], symbols: list[str]) -> JavaCallIndex:
    result = JavaCallIndex()
    targets = _java_symbols(symbols)
    if not targets:
        return result
    java = [src for src in sources if src.lang is Lang.JAVA and src.root is not None]
    modules = {src.path.parent for src in sources if src.path.name in {"pom.xml", "build.gradle", "build.gradle.kts"}}
    by_module: dict[Path, list[SourceFile]] = {}
    for source in java:
        module = next((parent for parent in source.path.parents if parent in modules), Path("."))
        by_module.setdefault(module, []).append(source)
    for module_sources in by_module.values():
        definitions: dict[str, list[tuple[SourceFile, Node]]] = {}
        for src in module_sources:
            queue = [(package_of(src), node) for node in src.root.named_children if node.type in _JAVA_TYPES]
            while queue:
                scope, node = queue.pop()
                name = node.child_by_field_name("name")
                if name is None:
                    continue
                qualified = f"{scope}.{src.text_of(name)}" if scope else src.text_of(name)
                definitions.setdefault(qualified, []).append((src, node))
                body = node.child_by_field_name("body")
                if body is not None:
                    queue.extend((qualified, child) for child in _java_members(body) if child.type in _JAVA_TYPES)
        local_targets = {symbol for symbol in targets if symbol.rsplit(".", 1)[0] not in definitions}
        for source in module_sources:
            _java_call_sites(source, local_targets, definitions, result)
    return result


def _maven_reachability(sources: list[SourceFile], symbols: list[str]) -> Reach:
    return java_call_index(sources, symbols).reach(symbols)


def maven_sources(sources: list[SourceFile], coordinate: tuple[str, str] | None) -> list[SourceFile] | None:
    if coordinate is None:
        return None
    modules = {src.path.parent for src in sources if src.path.name in {"pom.xml", "build.gradle", "build.gradle.kts"}}
    matches = {src.path.parent for src in sources if src.path.name == "pom.xml" and pom_project_coordinate(src.text) == coordinate}
    if len(matches) != 1:
        return None
    module = next(iter(matches))
    found = [src for src in sources if src.lang is Lang.JAVA and next((p for p in src.path.parents if p in modules), None) == module]
    return found or None


def _java_call_sites(src: SourceFile, targets: set[str], definitions: dict[str, list[tuple[SourceFile, Node]]], result: JavaCallIndex) -> None:
    imports_by_name, _ = imports(src)
    static_imports: dict[str, set[str]] = {}
    for node in src.root.named_children if src.root is not None else ():
        if node.type == "import_declaration":
            match = re.fullmatch(r"import\s+static\s+([\w.$]+)\s*;", src.text_of(node))
            if match is not None:
                value = match[1]
                static_imports.setdefault(value.rsplit(".", 1)[-1], set()).add(value)
    for call in iter_calls(src):
        if call.node.type != "method_invocation":
            continue
        receiver, name = call.node.child_by_field_name("object"), call.node.child_by_field_name("name")
        if name is None:
            continue
        member = src.text_of(name)
        if receiver is None:
            imported = static_imports.get(member, set())
            candidates = imported & targets
            if not candidates:
                continue
            shadowed = _java_inherited_shadow(src, call.node, member, definitions, method=True)
            if shadowed is True:
                continue
            if len(imported) != 1 or shadowed is None:
                result.ambiguous.update(candidates)
                continue
            target = next(iter(candidates))
        else:
            parts = _java_receiver_parts(src, receiver)
            if not parts:
                continue
            first, *nested = parts
            qualified = ".".join([imports_by_name.get(first, first), *nested])
            target = f"{qualified}.{member}"
            if target not in targets or _java_shadowed(src, call.node, first):
                continue
            shadowed = _java_inherited_shadow(src, call.node, first, definitions, method=False)
            if shadowed is None:
                result.ambiguous.add(target)
                continue
            if shadowed:
                continue
        result.direct[target].add(f"{src.path.as_posix()}:{call.line}")


def _java_receiver_parts(src: SourceFile, receiver: Node) -> list[str]:
    parts = []
    while receiver.type == "field_access":
        field = receiver.child_by_field_name("field")
        parent = receiver.child_by_field_name("object")
        if field is None or parent is None:
            return []
        parts.append(src.text_of(field))
        receiver = parent
    if receiver.type != "identifier":
        return []
    parts.append(src.text_of(receiver))
    return parts[::-1]


_JAVA_CLASS_BODIES = {"class_body", "interface_body", "enum_body", "enum_body_declarations", "annotation_type_body"}
_JAVA_STATEMENT_BLOCKS = {"block", "constructor_body", "switch_block_statement_group"}
_OBJECT_METHODS = {"clone", "equals", "finalize", "getClass", "hashCode", "notify", "notifyAll", "toString", "wait"}


def _java_inherited_shadow(src: SourceFile, at: Node, name: str, definitions: dict[str, list[tuple[SourceFile, Node]]], *, method: bool) -> bool | None:
    def named(source: SourceFile, declaration: Node) -> bool:
        identifier = declaration.child_by_field_name("name")
        return identifier is not None and source.text_of(identifier) == name

    def inherited(source: SourceFile, owner: Node, seen: frozenset[tuple[SourceFile, int]]) -> bool | None:
        key = (source, owner.start_byte)
        if key in seen or len(seen) >= 32:
            return None
        body = owner.child_by_field_name("body")
        if body is None:
            return None
        for member in _java_members(body):
            if method:
                matches = member.type == "method_declaration" and named(source, member)
            else:
                matches = member.type in {"field_declaration", "constant_declaration"} and any(
                    child.type == "variable_declarator" and named(source, child) for child in member.named_children
                )
            if not matches:
                continue
            if not seen:
                return True
            modifiers = next((child for child in member.named_children if child.type == "modifiers"), None)
            access = {child.type for child in modifiers.children} if modifiers is not None else set()
            interface = owner.type in {"interface_declaration", "annotation_type_declaration"}
            if "private" in access or (interface and method and "static" in access):
                continue
            if interface or access & {"public", "protected"}:
                return True
            if all(package_of(descendant) == package_of(source) for descendant, _ in seen):
                return True
        imported, wildcards = imports(source)
        unresolved = False
        for clause in owner.named_children:
            if clause.type not in {"superclass", "super_interfaces", "extends_interfaces"}:
                continue
            parents = [node for child in clause.named_children
                       for node in (child.named_children if child.type == "type_list" else (child,))]
            for parent in parents:
                base = next(iter(parent.named_children), None) if parent.type == "generic_type" else parent
                if base is None:
                    unresolved = True
                    continue
                reference = source.text_of(base)
                package = package_of(source)
                local = f"{package}.{reference}" if package else reference
                qualified = imported.get(reference, local if local in definitions else reference)
                if qualified == "java.lang.Object" or (qualified == "Object" and qualified not in definitions and not wildcards):
                    continue
                candidates = definitions.get(qualified, ())
                state = inherited(*candidates[0], seen | {key}) if len(candidates) == 1 else None
                if state is True:
                    return True
                unresolved |= state is None
        return None if unresolved else False

    if method and name in _OBJECT_METHODS:
        return True
    parent = at.parent
    unresolved = False
    while parent is not None:
        if parent.type in _JAVA_TYPES:
            state = inherited(src, parent, frozenset())
            if state is True:
                return True
            unresolved |= state is None
        elif parent.type == "object_creation_expression" and any(child.type == "class_body" for child in parent.named_children):
            unresolved = True
        parent = parent.parent
    return None if unresolved else False


def _java_shadowed(src: SourceFile, at: Node, name: str) -> bool:
    def named(node: Node) -> bool:
        identifier = node.child_by_field_name("name")
        return identifier is not None and src.text_of(identifier) == name

    def declares(node: Node) -> bool:
        if node.type in {"field_declaration", "constant_declaration", "local_variable_declaration"}:
            return any(child.type == "variable_declarator" and named(child) for child in node.named_children)
        return node.type in _JAVA_TYPES and named(node)

    child = at
    while (parent := child.parent) is not None:
        if parent.type in _JAVA_CLASS_BODIES:
            if any(declares(node) for node in _java_members(parent)):
                return True
        parameters = parent.child_by_field_name("parameters")
        if parameters is not None:
            candidates = [parameters] if parameters.type == "identifier" else parameters.named_children
            if any(named(node) or (node.type == "identifier" and src.text_of(node) == name)
                   or (node.type == "spread_parameter" and any(named(part) for part in node.named_children))
                   for node in candidates):
                return True
        if parent.type in _JAVA_STATEMENT_BLOCKS or parent.type in {"for_statement", "try_with_resources_statement"}:
            if any(declares(node) for node in parent.named_children if node.start_byte <= child.start_byte):
                return True
        if parent.type == "catch_clause" and any(node.type == "catch_formal_parameter" and named(node) for node in parent.named_children):
            return True
        if parent.type == "enhanced_for_statement" and child == parent.child_by_field_name("body") and named(parent):
            return True
        resources = parent.child_by_field_name("resources")
        if resources is not None and (child == resources or child == parent.child_by_field_name("body")):
            if any(node.type == "resource" and node.start_byte <= at.start_byte and named(node) for node in resources.named_children):
                return True
        if _java_pattern_applies(parent, child, named):
            return True
        if parent.type == "program" and any(declares(node) for node in parent.named_children):
            return True
        child = parent
    return False


def _java_abrupt(statement: Node | None) -> bool:
    if statement is None:
        return False
    if statement.type in {"return_statement", "throw_statement", "break_statement", "continue_statement", "yield_statement"}:
        return True
    if statement.type == "block":
        last = next((node for node in reversed(statement.named_children) if node.type not in {"line_comment", "block_comment"}), None)
        return _java_abrupt(last)
    if statement.type == "if_statement":
        return _java_abrupt(statement.child_by_field_name("consequence")) and _java_abrupt(statement.child_by_field_name("alternative"))
    return False


def _java_pattern_applies(parent: Node, child: Node, named) -> bool:
    def matching(expr: Node | None, truth: bool) -> bool:
        if expr is None:
            return False
        if expr.type == "parenthesized_expression":
            inner = next((n for n in expr.named_children if n.type != "line_comment" and n.type != "block_comment"), None)
            return matching(inner, truth)
        if expr.type == "unary_expression" and any(n.type == "!" for n in expr.children):
            return matching(expr.child_by_field_name("operand"), not truth)
        if expr.type == "instanceof_expression":
            return truth and (named(expr) or any(n.type == "type_pattern" and named(n) for n in walk(expr)))
        if expr.type == "binary_expression":
            operator = expr.child_by_field_name("operator")
            if operator is not None and operator.type == ("&&" if truth else "||"):
                return matching(expr.child_by_field_name("left"), truth) or matching(expr.child_by_field_name("right"), truth)
        return False

    condition = parent.child_by_field_name("condition")
    if parent.type in {"if_statement", "ternary_expression"}:
        if child == parent.child_by_field_name("consequence"):
            return matching(condition, True)
        if child == parent.child_by_field_name("alternative"):
            return matching(condition, False)
    if parent.type in {"while_statement", "for_statement"} and child == parent.child_by_field_name("body"):
        return matching(condition, True)
    if parent.type == "binary_expression" and child == parent.child_by_field_name("right"):
        operator = parent.child_by_field_name("operator")
        if operator is not None and operator.type in {"&&", "||"}:
            return matching(parent.child_by_field_name("left"), operator.type == "&&")
    if parent.type in _JAVA_STATEMENT_BLOCKS:
        for statement in parent.named_children:
            if statement.start_byte >= child.start_byte:
                break
            if statement.type != "if_statement":
                continue
            condition = statement.child_by_field_name("condition")
            stops_if_false = _java_abrupt(statement.child_by_field_name("alternative"))
            stops_if_true = _java_abrupt(statement.child_by_field_name("consequence"))
            if stops_if_false != stops_if_true and matching(condition, stops_if_false):
                return True
    return False
