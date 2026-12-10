"""
오철칙 파일 간 호출 해석: Java
- `Owner.method(...)` static 메서드 호출: Owner는 명시 import, 같은 패키지, 와일드카드 import 순으로 찾는다.
- `field.method(...)`·`this.field.method(...)` 주입 필드 호출: 필드의 선언 형식이 클래스면 그 클래스, 인터페이스면 구현 클래스가
  하나일 때 그 클래스(여럿이면 @Primary가 하나일 때만)의 인스턴스 메서드를 따른다. @Profile이 붙은 구현이 섞이면 실행 설정에 따라
  달라지므로 해석 공백이다. 메서드 안의 지역 변수·매개변수가 필드 이름을 가리면 해석하지 않는다.
- 후보 클래스가 둘 이상이거나 같은 인자 수의 메서드가 둘 이상(형식으로 갈리는 중복 정의)이면 해석 공백으로 남긴다. 시험 소스의 클래스는 후보에서 뺀다.
작성자: 최진호
작성일: 2026-10-12
"""

import re

from tree_sitter import Node

from iron_laws.engine.languages import Lang
from iron_laws.engine.resolve_result import ResolveResult
from iron_laws.engine.source import SourceFile

CLASS_TYPES = ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration")
_QUALIFIED_CLASS = re.compile(r"(?:[a-z_][a-z0-9_]*\.)+[A-Z][\w$]*")
_STANDARD_SERVLET_BASES = frozenset({
    "javax.servlet.http.HttpServlet", "javax.servlet.GenericServlet",
    "jakarta.servlet.http.HttpServlet", "jakarta.servlet.GenericServlet",
})
_STANDARD_SERVLET_METHODS = frozenset({
    "destroy", "doDelete", "doGet", "doHead", "doOptions", "doPatch", "doPost", "doPut", "doQuery", "doTrace",
    "getInitParameter", "getInitParameterNames", "getLastModified", "getServletConfig", "getServletContext",
    "getServletInfo", "getServletName", "init", "log", "service",
})
_OBJECT_METHODS = frozenset({
    "clone", "equals", "finalize", "getClass", "hashCode", "notify", "notifyAll", "toString", "wait",
})
_TYPE_BINDINGS = frozenset({*CLASS_TYPES, "annotation_type_declaration", "type_parameter"})
_BINDING_TYPES = frozenset({
    *_TYPE_BINDINGS, "variable_declarator", "formal_parameter",
    "catch_formal_parameter", "resource", "enhanced_for_statement", "type_pattern", "enum_constant",
})
_TYPE_BODY_SCOPES = frozenset({"class_body", "interface_body", "enum_body", "annotation_type_body"})
_BINDING_SCOPES = frozenset({
    *CLASS_TYPES, *_TYPE_BODY_SCOPES, "annotation_type_declaration", "program", "block", "constructor_body", "for_statement",
    "enhanced_for_statement", "catch_clause", "try_with_resources_statement", "method_declaration",
    "constructor_declaration", "lambda_expression", "switch_block",
})


def qualified_static_name(src: SourceFile, node: Node) -> str | None:
    """표시용 호출 이름에서 생략된 패키지 경로를 구문 트리에서 읽는다."""
    if node.type != "method_invocation":
        return None
    receiver, name = node.child_by_field_name("object"), node.child_by_field_name("name")
    if receiver is None or receiver.type != "field_access" or name is None:
        return None
    parts = []
    while receiver.type == "field_access":
        field = receiver.child_by_field_name("field")
        parent = receiver.child_by_field_name("object")
        if field is None or parent is None:
            return None
        parts.append(src.text_of(field))
        receiver = parent
    if receiver.type != "identifier":
        return None
    parts.append(src.text_of(receiver))
    owner = ".".join(reversed(parts))
    return f"{owner}.{src.text_of(name)}" if _QUALIFIED_CLASS.fullmatch(owner) else None


def static_imports(src: SourceFile) -> dict[str, set[str]]:
    """이름을 명시한 static import. 와일드카드로 가져온 함수는 여기에 넣지 않는다."""
    def find() -> dict[str, set[str]]:
        imported: dict[str, set[str]] = {}
        for node in src.root.named_children if src.root is not None else ():
            if node.type != "import_declaration" or not any(part.type == "static" for part in node.children):
                continue
            if any(part.type == "asterisk" for part in node.children):
                continue
            target = next((part for part in node.named_children if part.type == "scoped_identifier"), None)
            if target is not None:
                value = re.sub(r"\s+", "", src.code_of(target))
                method = value.rsplit(".", 1)[-1]
                imported.setdefault(method, set()).add(value)
        return imported

    return src.memo("java_static_imports", find)


def _package_name_is_bound(src: SourceFile, name: str, at: Node, *, type_only: bool, known_type: Node | None = None) -> bool:
    """패키지나 가져온 타입을 가릴 수 있는 선언을 찾는다."""
    def find() -> dict[str, list[Node]]:
        names: dict[str, list[Node]] = {}
        for node in src.nodes:
            if node.type in _BINDING_TYPES:
                bound = node.child_by_field_name("name")
                if bound is None and node.type == "type_pattern":
                    bound = next((child for child in reversed(node.named_children) if child.type == "identifier"), None)
                if bound is not None:
                    names.setdefault(src.text_of(bound), []).append(node)
            elif node.type == "lambda_expression":
                params = node.child_by_field_name("parameters")
                if params is not None and params.type == "identifier":
                    names.setdefault(src.text_of(params), []).append(params)
                elif params is not None and params.type == "inferred_parameters":
                    for child in params.named_children:
                        if child.type == "identifier":
                            names.setdefault(src.text_of(child), []).append(child)
        return names

    declarations = src.memo("java_package_name_bindings", find).get(name, [])
    for declaration in declarations:
        if declaration == known_type or type_only and declaration.type not in _TYPE_BINDINGS:
            continue
        current = declaration if declaration.type == "enhanced_for_statement" else declaration.parent
        while current is not None and current.type not in _BINDING_SCOPES:
            current = current.parent
        if current is None or not current.start_byte <= at.start_byte < current.end_byte:
            continue
        if current.type in (*CLASS_TYPES, *_TYPE_BODY_SCOPES, "program", "annotation_type_declaration") or declaration.start_byte <= at.start_byte:
            return True
    return False


def _supertypes(declaration: Node) -> list[Node]:
    result = []
    stack = [child for child in declaration.named_children if child.type in ("superclass", "super_interfaces", "extends_interfaces")]
    while stack:
        node = stack.pop()
        if node.type in ("superclass", "super_interfaces", "extends_interfaces", "type_list"):
            stack.extend(child for child in node.named_children if "comment" not in child.type)
        elif node.type == "generic_type" and node.named_children:
            result.append(node.named_children[0])
        else:
            result.append(node)
    return result


def _ancestor_types(index, src: SourceFile, at: Node):
    supers = []
    current = at.parent
    while current is not None:
        if current.type == "class_body" and current.parent is not None and current.parent.type == "object_creation_expression":
            yield None
            return
        if current.type in CLASS_TYPES:
            supers.extend((src, kind) for kind in _supertypes(current))
        current = current.parent
    seen = set()
    while supers:
        origin, kind = supers.pop()
        spelling = re.sub(r"\s+", "", origin.code_of(kind))
        candidates = _owner_candidates(index, origin, spelling) if index is not None else []
        if not candidates:
            named, wildcard = imports(origin)
            external = named.get(spelling, spelling)
            if external in _STANDARD_SERVLET_BASES or external in ("java.lang.Object", "java.lang.Runnable"):
                yield external
                continue
            if not wildcard and external in ("Object", "Runnable"):
                yield "java.lang." + external
                continue
        if len(candidates) != 1 or len(index.java_classes[candidates[0]]) != 1:
            yield None
            return
        owner = candidates[0]
        if owner in seen:
            continue
        seen.add(owner)
        target = index.files[index.java_classes[owner][0]]
        if target.root is None:
            yield None
            return
        simple = owner.rsplit(".", 1)[-1]
        declaring = [
            node for node in target.root.named_children
            if node.type in CLASS_TYPES and (label := node.child_by_field_name("name")) is not None and target.text_of(label) == simple
        ]
        if len(declaring) != 1:
            yield None
            return
        yield target, declaring[0]
        supers.extend((target, kind) for kind in _supertypes(declaring[0]))


def qualified_name_is_bound(index, src: SourceFile, at: Node, name: str, *, type_only: bool = False, known_type: Node | None = None) -> bool:
    """상속받은 필드나 중첩 타입이 정규 이름의 첫 부분을 가릴 수 있는지 확인한다."""
    if _package_name_is_bound(src, name, at, type_only=type_only, known_type=known_type):
        return True
    for ancestor in _ancestor_types(index, src, at):
        if ancestor is None:
            return True
        if isinstance(ancestor, str):
            if ancestor in _STANDARD_SERVLET_BASES and not (name[:1].islower() or name in ("HttpServletRequest", "HttpServletRequestWrapper")):
                return True
        else:
            target, declaration = ancestor
            body = declaration.child_by_field_name("body")
            if body is not None and _package_name_is_bound(
                target, name, body, type_only=type_only, known_type=known_type if target.path == src.path else None,
            ):
                return True
    return False


def inherited_method_may_bind(index, src: SourceFile, at: Node, name: str) -> bool:
    if name in _OBJECT_METHODS:
        return True
    for ancestor in _ancestor_types(index, src, at):
        if ancestor is None:
            return True
        if isinstance(ancestor, str):
            if (ancestor in _STANDARD_SERVLET_BASES and name in _STANDARD_SERVLET_METHODS) or (ancestor == "java.lang.Runnable" and name == "run"):
                return True
        else:
            target, declaration = ancestor
            body = declaration.child_by_field_name("body")
            if body is not None and any(
                method.type == "method_declaration" and (label := method.child_by_field_name("name")) is not None and target.text_of(label) == name
                for method in body.named_children
            ):
                return True
    return False


def method_declared_in_enclosing_type(method: Node, at: Node) -> bool:
    body = method.parent
    return body is not None and body.start_byte <= at.start_byte < body.end_byte


def _annotations(src: SourceFile, node) -> set[str]:
    mods = next((c for c in node.named_children if c.type == "modifiers"), None)
    names = set()
    for a in mods.named_children if mods is not None else []:
        name = a.child_by_field_name("name")
        if name is not None:
            names.add(src.text_of(name).rsplit(".", 1)[-1])
    return names


def build(index, sources: list[SourceFile]) -> None:
    for s in sources:
        if s.lang is not Lang.JAVA or s.is_test:
            continue
        package = package_of(s)
        for node in s.root.named_children if s.root is not None else []:
            if node.type in CLASS_TYPES:
                name = node.child_by_field_name("name")
                if name is None:
                    continue
                fqcn = f"{package}.{s.text_of(name)}" if package else s.text_of(name)
                index.java_classes.setdefault(fqcn, []).append(s.path.as_posix())
                if node.type != "class_declaration":
                    continue
                supers = []
                interfaces = node.child_by_field_name("interfaces")
                superclass = node.child_by_field_name("superclass")
                for holder in (interfaces, superclass):
                    for t in (n for n in _walk_types(holder)):
                        supers.append(s.text_of(t))
                for super_name in supers:
                    index.java_impls.setdefault(super_name, []).append((fqcn, frozenset(_annotations(s, node))))


def _walk_types(node):
    if node is None:
        return
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type == "type_identifier" and (n.parent is None or n.parent.type != "type_arguments"):
            yield n
            continue
        if n.type == "type_arguments":
            continue
        stack.extend(n.named_children)


def package_of(src: SourceFile) -> str:
    def find() -> str:
        for node in src.root.named_children if src.root is not None else []:
            if node.type == "package_declaration":
                for child in node.named_children:
                    if child.type in ("scoped_identifier", "identifier"):
                        return src.text_of(child)
        return ""

    return src.memo("java_package", find)


def imports(src: SourceFile) -> tuple[dict[str, str], list[str]]:
    """(단순 이름 → 정규 이름, 와일드카드로 가져온 패키지 목록). static import는 다루지 않는다."""

    def find() -> tuple[dict[str, str], list[str]]:
        named: dict[str, str] = {}
        wildcard: list[str] = []
        for node in src.root.named_children if src.root is not None else []:
            if node.type != "import_declaration":
                continue
            text = src.text_of(node)
            if " static " in f" {text} ":
                continue
            body = text.removeprefix("import").strip().rstrip(";").strip()
            if body.endswith(".*"):
                wildcard.append(body[:-2])
            elif body:
                named[body.rsplit(".", 1)[-1]] = body
        return named, wildcard

    return src.memo("java_imports", find)


def _owner_candidates(index, src: SourceFile, owner: str) -> list[str]:
    if "." in owner:
        return [owner] if owner in index.java_classes else []
    named, wildcard = imports(src)
    if owner in named:
        return [named[owner]] if named[owner] in index.java_classes else []
    package = package_of(src)
    same = f"{package}.{owner}" if package else owner
    if same in index.java_classes:
        return [same]
    return [f"{p}.{owner}" for p in wildcard if f"{p}.{owner}" in index.java_classes]


def static_receiver_is_bound(index, src: SourceFile, node: Node, spelling: str) -> bool:
    local_type = None
    if "." not in spelling and index is not None and src.root is not None:
        candidates = _owner_candidates(index, src, spelling)
        if len(candidates) == 1 and index.java_classes[candidates[0]] == [src.path.as_posix()]:
            local_type = next((declaration for declaration in src.root.named_children if declaration.type in CLASS_TYPES
                               and (name := declaration.child_by_field_name("name")) is not None and src.text_of(name) == spelling), None)
    return qualified_name_is_bound(index, src, node, spelling.split(".", 1)[0], known_type=local_type)


def static_field_initializer(index, src: SourceFile, node: Node) -> tuple[SourceFile, Node] | None:
    """정확히 식별한 프로젝트 클래스의 static final 스칼라 필드 초기값."""
    if index is None or node.type != "field_access":
        return None
    owner, field = node.child_by_field_name("object"), node.child_by_field_name("field")
    if owner is None or field is None or owner.type not in ("identifier", "field_access"):
        return None
    spelling = re.sub(r"\s+", "", src.code_of(owner))
    if not (spelling[:1].isupper() and owner.type == "identifier" or _QUALIFIED_CLASS.fullmatch(spelling)):
        return None
    candidates = _owner_candidates(index, src, spelling)
    if len(candidates) != 1 or len(index.java_classes[candidates[0]]) != 1:
        return None
    target = index.files[index.java_classes[candidates[0]][0]]
    field_name, class_name = src.text_of(field), candidates[0].rsplit(".", 1)[-1]
    if static_receiver_is_bound(index, src, node, spelling):
        return None
    value = target.memo(f"java_static_final:{class_name}:{field_name}", lambda: _find_static_field(target, class_name, field_name))
    return (target, value) if value is not None else None


def _find_static_field(src: SourceFile, class_name: str, field_name: str) -> Node | None:
    if src.root is None:
        return None
    for declaration in src.root.named_children:
        label, body = declaration.child_by_field_name("name"), declaration.child_by_field_name("body")
        if declaration.type != "class_declaration" or label is None or body is None or src.text_of(label) != class_name:
            continue
        for field in body.named_children:
            if field.type != "field_declaration":
                continue
            kind = field.child_by_field_name("type")
            modifiers = next((child for child in field.named_children if child.type == "modifiers"), None)
            if kind is None or modifiers is None or not {"static", "final"} <= {part.type for part in modifiers.children}:
                continue
            if kind.type not in ("integral_type", "floating_point_type", "boolean_type") and src.text_of(kind) not in ("String", "java.lang.String"):
                continue
            for entry in field.children_by_field_name("declarator"):
                label, value = entry.child_by_field_name("name"), entry.child_by_field_name("value")
                if label is not None and value is not None and src.text_of(label) == field_name and entry.child_by_field_name("dimensions") is None:
                    return value
    return None


def _field_types(src: SourceFile) -> dict[str, set[str]]:
    """파일의 클래스 필드 이름 → 선언 형식(단순 이름)"""

    def find() -> dict[str, set[str]]:
        fields: dict[str, set[str]] = {}
        for node in src.nodes:
            if node.type != "field_declaration":
                continue
            type_node = node.child_by_field_name("type")
            if type_node is None:
                continue
            type_name = src.text_of(type_node).split("<", 1)[0].rsplit(".", 1)[-1]
            for decl in node.children_by_field_name("declarator"):
                name = decl.child_by_field_name("name")
                if name is not None:
                    fields.setdefault(src.text_of(name), set()).add(type_name)
        return fields

    return src.memo("java_field_types", find)


def _shadowing_names(src: SourceFile) -> set[str]:
    """메서드 안의 지역 변수와 (생성자가 아닌) 메서드의 매개변수 이름. 필드 이름을 가리면 그 호출은 필드가 아니다."""

    def find() -> set[str]:
        names: set[str] = set()
        for node in src.nodes:
            if node.type == "local_variable_declaration":
                for decl in node.children_by_field_name("declarator"):
                    name = decl.child_by_field_name("name")
                    if name is not None:
                        names.add(src.text_of(name))
            elif node.type == "formal_parameter" and node.parent is not None and node.parent.parent is not None and node.parent.parent.type == "method_declaration":
                name = node.child_by_field_name("name")
                if name is not None:
                    names.add(src.text_of(name))
        return names

    return src.memo("java_shadowing", find)


def _instance_methods(index, fqcn: str, method: str, argc: int):
    from iron_laws.engine.ast_tools import iter_functions

    paths = index.java_classes.get(fqcn, [])
    if len(paths) != 1:
        return None
    target = index.files[paths[0]]
    simple = fqcn.rsplit(".", 1)[-1]
    bodies = {body.id for n in target.root.named_children if n.type in CLASS_TYPES and target.text_of(n.child_by_field_name("name")) == simple
              if (body := n.child_by_field_name("body")) is not None}
    found = []
    for fn in iter_functions(target):
        if fn.name != method or len(fn.params) != argc or fn.node.parent is None or fn.node.parent.id not in bodies:
            continue
        modifiers = next((n for n in fn.node.named_children if n.type == "modifiers"), None)
        if modifiers is None or "static" not in target.text_of(modifiers).split():
            found.append((target, fn))
    return found


def _resolve_field(index, src: SourceFile, field: str, method: str, argc: int):
    types = _field_types(src).get(field)
    if not types:
        return ResolveResult([])
    if field in _shadowing_names(src):
        return ResolveResult([], "shadowed_field")
    if len(types) > 1:
        return ResolveResult([], "ambiguous_field")
    type_name = next(iter(types))
    declared = _owner_candidates(index, src, type_name)
    if len(declared) > 1:
        return ResolveResult([], "ambiguous_class")
    if not declared:
        return ResolveResult([])  # 라이브러리 형식(JdbcTemplate 등)은 프로젝트 함수가 아니다
    paths = index.java_classes[declared[0]]
    is_interface = len(paths) == 1 and any(
        n.type == "interface_declaration" and index.files[paths[0]].text_of(n.child_by_field_name("name")) == type_name
        for n in index.files[paths[0]].root.named_children
    )
    target_class = declared[0]
    if is_interface:
        impls = index.java_impls.get(type_name, [])
        if not impls:
            return ResolveResult([], "no_implementation")
        if any("Profile" in ann for _, ann in impls) and len(impls) > 1:
            return ResolveResult([], "profile_dependent")
        if len(impls) > 1:
            primary = [fq for fq, ann in impls if "Primary" in ann]
            if len(primary) != 1:
                return ResolveResult([], "ambiguous_implementation")
            target_class = primary[0]
        else:
            target_class = impls[0][0]
    found = _instance_methods(index, target_class, method, argc)
    if found is None:
        return ResolveResult([], "ambiguous_class")
    if len(found) > 1:
        return ResolveResult([], "overloaded")
    return ResolveResult(found)


def resolve(index, src: SourceFile, callee: str, argc: int):
    from iron_laws.engine.ast_tools import iter_functions
    if "." not in callee:
        return ResolveResult([])
    owner, method = callee.rsplit(".", 1)
    field = owner.removeprefix("this.")
    if re.fullmatch(r"[a-z_$][\w$]*", field):
        return _resolve_field(index, src, field, method, argc)
    if not owner.rsplit(".", 1)[-1][:1].isupper():
        return ResolveResult([])  # 그 밖의 소문자 수신자는 정할 수 없는 객체다
    classes = _owner_candidates(index, src, owner)
    if not classes:
        return ResolveResult([])
    paths = {p for c in classes for p in index.java_classes[c]}
    if len(classes) > 1 or len(paths) > 1:
        return ResolveResult([], "ambiguous_class")
    target = index.files[paths.pop()]
    simple = classes[0].rsplit(".", 1)[-1]
    bodies = [
        n.child_by_field_name("body")
        for n in target.root.named_children
        if n.type in ("class_declaration", "interface_declaration", "enum_declaration") and target.text_of(n.child_by_field_name("name")) == simple
    ]
    found = []
    for fn in iter_functions(target):
        if fn.name != method or len(fn.params) != argc or fn.node.parent not in bodies:
            continue
        modifiers = next((n for n in fn.node.named_children if n.type == "modifiers"), None)
        if modifiers is not None and "static" in target.text_of(modifiers).split():
            found.append((target, fn))
    if len(found) > 1:
        return ResolveResult([], "overloaded")
    return ResolveResult(found)


def resolve_method(index, src: SourceFile, type_name: str, method: str, argc: int):
    """`T v = new T(...)`로 만든 지역 객체의 인스턴스 메서드. 클래스가 하나로 정해지고 같은 인자 수의 메서드가 하나일 때만"""
    declared = _owner_candidates(index, src, type_name)
    if len(declared) != 1:
        return []
    found = _instance_methods(index, declared[0], method, argc)
    return found if found is not None and len(found) == 1 else []
