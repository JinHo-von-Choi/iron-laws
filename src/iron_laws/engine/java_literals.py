"""Java에서 코드로 결정되는 값의 근거를 확인한다."""

import re
from collections import defaultdict

from iron_laws.engine import xfile
from iron_laws.engine.ast_tools import (
    call_at,
    calls_within,
    enclosing_function,
    is_literal,
    walk,
    walk_no_nested_functions,
)
from iron_laws.engine.languages import Lang
from iron_laws.engine.taint import definitions, param_name, reaching_definitions
from iron_laws.engine.taint.constants import in_dead_branch, list_get_is_literal
from iron_laws.engine.xfile_java import (
    CLASS_TYPES,
    imports,
    inherited_method_may_bind,
    package_of,
    qualified_name_is_bound,
    qualified_static_name,
    static_field_initializer,
    static_receiver_is_bound,
)

SCALAR_PARAMETER_TYPES = frozenset({"integral_type", "floating_point_type", "boolean_type"})
ARRAY_VALUES = frozenset({'array_creation_expression', 'array_initializer'})
PATH_FACTORY_TYPES = {'Path.of': 'java.nio.file.Path', 'Paths.get': 'java.nio.file.Paths'}
FILE_VALUE_READS = frozenset({'toPath', 'getPath', 'getName', 'getParent', 'getParentFile'})


def is_closed_java(src, node, depth=0, seen=frozenset(), *, parameters=None, arrays=True):
    if src.lang is not Lang.JAVA or depth > 8 or node.id in seen:
        return False
    seen = seen | {node.id}

    def closed(value):
        return is_closed_java(src, value, depth + 1, seen, parameters=parameters, arrays=False)

    if is_literal(node) or node.type == 'null_literal':
        return True
    if arrays and parameters is None and _closed_array_expression(node, closed):
        return True
    if node.type in ('binary_expression', 'parenthesized_expression', 'cast_expression'):
        children = [n for n in node.named_children if n.type not in ('type_identifier', 'integral_type')]
        return bool(children) and all(closed(n) for n in children)
    if node.type == 'ternary_expression':
        choices = [node.child_by_field_name(k) for k in ('consequence', 'alternative')]
        return all(n is not None and closed(n) for n in choices)
    if node.type == 'field_access':
        field = static_field_initializer(xfile.get_index(), src, node)
        return field is not None and is_closed_java(*field, depth + 1, seen, arrays=False)
    scope = enclosing_function(node, src.lang)
    if scope is None:
        return False
    if node.type == 'identifier':
        name = src.text_of(node)
        params = scope.child_by_field_name('parameters')
        if params and any(param_name(src, p) == name for p in params.named_children):
            return parameters is not None and parameters[0] == scope.id and name in parameters[1]
        defs = [d for d in reaching_definitions(src, scope, name, node.start_byte) if d.end_byte <= node.start_byte and not in_dead_branch(src, d)]
        if arrays and parameters is None and defs and all(_closed_array_expression(d, closed) for d in defs):
            return _array_stays_local(src, scope, node, name)
        # 수신자를 조작하거나 외부 호출에 전달한 컬렉션의 상태는 보류한다.
        for call in calls_within(src, scope):
            if call.node.end_byte > node.start_byte or enclosing_function(call.node, src.lang) != scope:
                continue
            if call.callee.startswith(name + '.') and call.callee != name + '.get':
                return False
            if any(src.text_of(arg) == name for arg in call.args):
                return False
        return bool(defs) and all(closed(d) for d in defs)
    if node.type not in ('method_invocation', 'object_creation_expression'):
        return False
    call = call_at(src, node)
    if call is None:
        return False
    if _jdk_path_factory(src, call):
        return bool(call.args) and all(closed(arg) for arg in call.args)
    if node.type != 'method_invocation':
        return False
    member = node.child_by_field_name('name')
    receiver = node.child_by_field_name('object')
    if (member is not None and receiver is not None and not call.args and src.text_of(member) in FILE_VALUE_READS
            and _closed_file_receiver(src, scope, receiver, closed)):
        return True
    if call.callee in ('java.util.List.of', 'List.of'):
        qualified = src.text_of(node).startswith('java.util.List.of(')
        if call.callee == 'List.of' and not qualified and not re.search(r'import\s+java\.util\.List\s*;', src.code_text):
            return False
        if re.search(r'class\s+List\b', src.code_text) or definitions(src, scope, 'List') or any(param_name(src, p) == 'List' for p in (scope.child_by_field_name('parameters').named_children if scope.child_by_field_name('parameters') else [])):
            return False
        return all(closed(arg) for arg in call.args)
    if list_get_is_literal(src, node):
        return True
    if call.callee.endswith('.get'):
        receiver = node.child_by_field_name('object')
        return receiver is not None and closed(receiver) and all(is_literal(a) for a in call.args)
    index = xfile.get_index()
    if index is None:
        return False
    receiver = node.child_by_field_name('object')
    callee = call.callee
    if receiver is not None and receiver.type == 'field_access':
        qualified = qualified_static_name(src, node)
        if qualified is None:
            return False
        callee = qualified
    owner, separator, _ = callee.rpartition('.')
    if not separator or static_receiver_is_bound(index, src, node, owner):
        return False
    helpers = index.resolve_java_static(src, callee, len(call.args))
    if len(helpers) != 1:
        return False
    hsrc, fn = helpers[0]
    if fn.body is None:
        return False
    if inherited_method_may_bind(index, hsrc, fn.node, fn.name):
        return False
    modifiers = next((part for part in fn.node.named_children if part.type == 'modifiers'), None)
    if modifiers is None or not any(part.type == 'static' for part in modifiers.children):
        return False
    names = _closed_parameters(hsrc, fn, call.args, closed)
    returns = [n for n in walk_no_nested_functions(fn.body, hsrc.lang) if n.type == 'return_statement']
    return bool(returns) and all(
        ret.named_children and is_closed_java(hsrc, ret.named_children[0], depth + 1, seen, parameters=(fn.node.id, names))
        for ret in returns
    )


def _jdk_path_factory(src, call):
    node = call.node
    if node.type == 'object_creation_expression':
        owner = node.child_by_field_name('type')
        if call.callee != 'newFile' or owner is None or any(part.type == 'class_body' for part in node.named_children):
            return False
        return _jdk_type(src, owner, 'java.io.File', type_only=True)
    owner = node.child_by_field_name('object')
    expected = PATH_FACTORY_TYPES.get(call.callee)
    return owner is not None and expected is not None and _jdk_type(src, owner, expected)


def _jdk_type(src, owner, expected, *, type_only=False):
    declared = re.sub(r'\s+', '', src.code_of(owner))
    named, wildcard = imports(src)
    resolved = named.get(declared, declared)
    index = xfile.get_index()
    package, _, simple = expected.rpartition('.')
    possible_imports = set(wildcard) - ({'java.util.zip'} if expected == 'java.io.File' else set())
    if resolved == declared == simple and possible_imports == {package} and index is not None:
        local_package = package_of(src)
        same_package = f'{local_package}.{simple}' if local_package else simple
        if same_package not in index.java_classes:
            resolved = expected
    if resolved != expected:
        return False
    return not qualified_name_is_bound(index, src, owner, declared.split('.', 1)[0], type_only=type_only)


def _closed_file_receiver(src, scope, receiver, closed):
    origins = java_file_origins(src, receiver, scope=scope)
    return bool(origins) and all(closed(value) for value in origins)


def java_file_origins(src, receiver, depth=0, *, scope=None):
    """같은 함수의 지역 별칭을 거슬러 모든 값이 JDK File 생성인지 확인한다."""
    if src.lang is not Lang.JAVA or depth > 5:
        return ()
    if receiver.type == 'parenthesized_expression':
        value = next((node for node in receiver.named_children if 'comment' not in node.type), None)
        return java_file_origins(src, value, depth + 1, scope=scope) if value is not None else ()
    if receiver.type == 'object_creation_expression':
        call = call_at(src, receiver)
        return (receiver,) if call is not None and _jdk_path_factory(src, call) else ()
    if receiver.type != 'identifier':
        return ()
    scope = scope if scope is not None else enclosing_function(receiver, src.lang)
    if scope is None:
        return ()
    key = f"java_file_origins:{scope.id}:{receiver.id}:{depth}"
    return src.memo(key, lambda: _local_java_file_origins(src, scope, receiver, depth))


def _local_java_file_origins(src, scope, receiver, depth):
    name = src.text_of(receiver)
    visible = _visible_local_declarations(src, scope, receiver, name)
    if len(visible) != 1:
        return ()
    start, _, _ = visible[0]
    values = [value for value in reaching_definitions(src, scope, name, receiver.start_byte)
              if start <= value.start_byte and value.end_byte <= receiver.start_byte
              and enclosing_function(value, src.lang) == scope and not in_dead_branch(src, value)]
    if not values:
        return ()
    candidates = [java_file_origins(src, value, depth + 1, scope=scope) for value in values]
    return tuple(dict.fromkeys(node for group in candidates for node in group)) if all(candidates) else ()


def _local_declarations(src, scope):
    declarations = defaultdict(list)
    for node in walk_no_nested_functions(scope, src.lang):
        if node.type != 'variable_declarator' or node.parent.type != 'local_variable_declaration':
            continue
        name, block = node.child_by_field_name('name'), node.parent.parent
        if name is not None and block is not None and block.type in ('block', 'constructor_body', 'for_statement'):
            declarations[src.text_of(name)].append((name.start_byte, block.end_byte, node.parent.child_by_field_name('type')))
    return declarations


def _visible_local_declarations(src, scope, receiver, name):
    declarations = src.memo(f"java_file_local_declarations:{scope.id}", lambda: _local_declarations(src, scope))
    return [(start, end, kind) for start, end, kind in declarations.get(name, ()) if start < receiver.start_byte < end]


def java_file_declared_type(src, receiver):
    if src.lang is not Lang.JAVA:
        return False
    scope = enclosing_function(receiver, src.lang)
    if scope is None:
        return False
    if receiver.type == 'identifier':
        name = src.text_of(receiver)
        declarations = _visible_local_declarations(src, scope, receiver, name)
        if declarations:
            kind = declarations[0][2]
            return len(declarations) == 1 and kind is not None and _jdk_type(src, kind, 'java.io.File', type_only=True)
        parameters = scope.child_by_field_name('parameters')
        if parameters is not None:
            for param in parameters.named_children:
                if param.type == 'formal_parameter' and param_name(src, param) == name:
                    kind = param.child_by_field_name('type')
                    return kind is not None and param.child_by_field_name('dimensions') is None and _jdk_type(src, kind, 'java.io.File', type_only=True)
    else:
        owner, field = receiver.child_by_field_name('object'), receiver.child_by_field_name('field')
        if receiver.type != 'field_access' or owner is None or owner.type != 'this' or field is None:
            return False
        name = src.text_of(field)
    current = scope.parent
    while current is not None and current.type not in CLASS_TYPES and current.type != 'class_body':
        current = current.parent
    body = current if current is not None and current.type == 'class_body' else current.child_by_field_name('body') if current is not None else None
    if body is None:
        return False
    for field in body.named_children:
        if field.type != 'field_declaration':
            continue
        for declarator in field.children_by_field_name('declarator'):
            label = declarator.child_by_field_name('name')
            if label is not None and src.text_of(label) == name:
                kind = field.child_by_field_name('type')
                return kind is not None and declarator.child_by_field_name('dimensions') is None and _jdk_type(src, kind, 'java.io.File', type_only=True)
    return False


def _closed_array_expression(node, check_scalar, depth=0):
    if depth > 8:
        return False
    if node.type == 'null_literal':
        return True
    if node.type in ARRAY_VALUES:
        initial = node if node.type == 'array_initializer' else node.child_by_field_name('value')
        return initial is not None and all(check_scalar(item) for item in initial.named_children if 'comment' not in item.type)
    if node.type == 'ternary_expression':
        branches = [node.child_by_field_name(field) for field in ('consequence', 'alternative')]
        return all(part is not None and _closed_array_expression(part, check_scalar, depth + 1) for part in branches)
    if node.type == 'parenthesized_expression':
        children = [child for child in node.named_children if 'comment' not in child.type]
        return len(children) == 1 and _closed_array_expression(children[0], check_scalar, depth + 1)
    return False


def _array_stays_local(src, scope, read, name):
    uses = src.memo(f"java_array_uses:{scope.id}", lambda: _array_uses(src, scope))
    return uses.get(name, set()) <= {read.id}


def _array_uses(src, scope):
    uses = defaultdict(set)
    for node in walk(scope):
        if node.type != 'identifier':
            continue
        parent = node.parent
        if parent.type == 'variable_declarator' and parent.child_by_field_name('name') == node:
            continue
        if parent.type == 'assignment_expression' and parent.child_by_field_name('left') == node:
            operator = parent.child_by_field_name('operator')
            if operator is not None and operator.type == '=':
                continue
        uses[src.text_of(node)].add(node.id)
    return uses


def _closed_parameters(src, fn, args, argument_is_closed):
    names = set()
    updates = {
        src.text_of(child) for node in walk_no_nested_functions(fn.body, src.lang) if node.type == 'update_expression'
        for child in node.named_children if child.type == 'identifier'
    }
    for param, arg in zip(fn.params, args, strict=True):
        kind = param.child_by_field_name('type')
        if kind is None or param.child_by_field_name('dimensions') is not None:
            continue
        if kind.type not in SCALAR_PARAMETER_TYPES and src.text_of(kind) not in ('String', 'java.lang.String'):
            continue
        name = param_name(src, param)
        if name not in updates and not definitions(src, fn.node, name) and argument_is_closed(arg):
            names.add(name)
    return names
