"""
Node.js에서 명령을 실행하는 함수의 출처: exec()라는 이름이 child_process의 함수인지, 정규식이나 다른 객체의 메서드인지 가린다
작성자: 최진호
작성일: 2026-12-24
"""

import re

from iron_laws.engine.ast_tools import Call, enclosing_function
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint import definitions
from iron_laws.engine.xfile_js import imports

SHELL_FUNCTIONS = frozenset({"exec", "execSync"})
_PROCESS_MODULES = frozenset({"child_process", "node:child_process", "shelljs"})
_REQUIRED = re.compile(r"""^require\(\s*["'](?:node:)?(?:child_process|shelljs)["']\s*\)$""")
_PROMISIFY = re.compile(r"""^(?:util\.)?promisify\(\s*([\w$.]+|require\(\s*["'](?:node:)?child_process["']\s*\)\.exec)\s*\)$""")
_REGEX_VALUE = re.compile(r"^(?:/(?!/)|(?:new\s+)?RegExp\s*\()")


def _module_member(src: SourceFile, name: str) -> str | None:
    """이 이름이 child_process(또는 shelljs)에서 온 것이면 가져온 이름. 모듈 전체를 가져왔으면 "*" """
    spec, member = imports(src).get(name, (None, None))
    return ("*" if member == "default" else member) if spec in _PROCESS_MODULES else None


def runs_shell_command(src: SourceFile, call: Call) -> bool:
    """호출한 함수가 셸로 명령을 실행하는 child_process의 exec·execSync인가. 다른 이름으로 가져오거나 promisify로 감싼 것도 포함한다"""
    receiver, _, method = call.callee.rpartition(".")
    if receiver:
        return method in SHELL_FUNCTIONS and (_module_member(src, receiver) == "*" or _REQUIRED.match(receiver) is not None)
    return method in src.memo("shell_command_names", lambda: _shell_command_names(src))


def _shell_command_names(src: SourceFile) -> frozenset[str]:
    names = {name for name in imports(src) if _module_member(src, name) in SHELL_FUNCTIONS}
    for node in src.nodes_of("variable_declarator"):
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        wrapped = _PROMISIFY.match(src.text_of(value).strip()) if name is not None and value is not None else None
        if wrapped is None:
            continue
        target = wrapped.group(1)
        holder, _, method = target.rpartition(".")
        if target in names or method in SHELL_FUNCTIONS and (_REQUIRED.match(holder) or _module_member(src, holder) == "*"):
            names.add(src.text_of(name))
    return frozenset(names)


def matches_text(src: SourceFile, call: Call) -> bool:
    """정규식의 exec()인가: `/a/.exec(s)`, `RE.exec(s)`"""
    function = call.node.child_by_field_name("function")
    receiver = function.child_by_field_name("object") if function is not None and function.type == "member_expression" else None
    if receiver is None:
        return False
    if _REGEX_VALUE.match(src.text_of(receiver)):
        return True
    if receiver.type != "identifier" or src.root is None:
        return False
    scope = enclosing_function(call.node, src.lang)
    name = src.text_of(receiver)
    values = (definitions(src, scope, name) if scope is not None else []) or definitions(src, src.root, name)
    return bool(values) and all(_REGEX_VALUE.match(src.text_of(v)) for v in values)
