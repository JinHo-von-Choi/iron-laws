"""
외부 프로그램을 실행하는 호출에서 명령 인자와 환경 변수를 읽는다(Python subprocess·asyncio, Node child_process·execa, Go os/exec)
작성자: 최진호
작성일: 2026-12-24
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from tree_sitter import Node

from iron_laws.engine.ast_tools import Call, enclosing_function, iter_calls
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint import reaching_definitions
from iron_laws.rules.node_process import runs_shell_command

_PY_LAUNCH = re.compile(r"^(?:asyncio\.(?:subprocess\.)?create_subprocess_(?:exec|shell)|subprocess\.(?:run|Popen|call|check_call|check_output))$")
_PY_IMPORTED = re.compile(r"^(?:run|Popen|call|check_call|check_output|create_subprocess_(?:exec|shell))$")
_JS_LAUNCH = re.compile(r"(?:^|\.)(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)$")
_GO_LAUNCH = re.compile(r"^exec\.Command(?:Context)?$")
_WHOLE_ENV = re.compile(r"\bos\.environ\b(?!\s*(?:\[|\.(?!copy\b)))|\bprocess\.env\b(?!\s*(?:\[|\?|\.))")
_FILTERED = frozenset({"dictionary_comprehension", "generator_expression"})


@dataclass
class Launch:
    call: Call
    command: list[Node]  # 실행할 프로그램과 인자를 담은 식
    env: Node | None  # 환경 변수로 넘긴 식
    options_known: bool = True  # 거짓이면 옵션을 변수로 넘겨 env를 정했는지 알 수 없다


def _imported_from_subprocess(src: SourceFile, name: str) -> bool:
    return re.search(rf"(?m)^[ \t]*from\s+(?:asyncio|subprocess|asyncio\.subprocess)\s+import\s+[^\n]*\b{name}\b", src.code_text) is not None


def _python_launch(src: SourceFile, call: Call) -> Launch | None:
    if not _PY_LAUNCH.match(call.callee) and not (_PY_IMPORTED.match(call.callee) and _imported_from_subprocess(src, call.callee)):
        return None
    launch = Launch(call, [], None)
    for arg in call.args:
        if arg.type == "keyword_argument":
            name, value = arg.child_by_field_name("name"), arg.child_by_field_name("value")
            if name is None or value is None:
                continue
            if src.text_of(name) == "args":
                launch.command.append(value)
            elif src.text_of(name) == "env":
                launch.env = value
        elif arg.type == "dictionary_splat":
            launch.options_known = False
        else:
            launch.command.append(arg)
    return launch


def _js_launch(src: SourceFile, call: Call) -> Launch | None:
    if not _JS_LAUNCH.search(call.callee) and not runs_shell_command(src, call):
        return None
    launch = Launch(call, [], None)
    for position, arg in enumerate(call.args):
        if arg.type == "object":
            pairs = [p for p in arg.named_children if p.type == "pair"]
            launch.env = next((p.child_by_field_name("value") for p in pairs if (key := p.child_by_field_name("key")) is not None and src.text_of(key).strip("'\"") == "env"), None)
            launch.options_known = launch.env is not None or all(p.type in ("pair", "comment") for p in arg.named_children)
        elif arg.type in ("arrow_function", "function_expression"):
            continue
        elif position >= 2 and arg.type != "array":
            launch.options_known = False
        else:
            launch.command.append(arg)
    return launch


def launches(src: SourceFile) -> Iterator[Launch]:
    """파일에서 외부 프로그램을 실행하는 호출"""
    for call in iter_calls(src):
        if src.lang is Lang.PYTHON:
            found = _python_launch(src, call)
        elif src.lang in JS_FAMILY:
            found = _js_launch(src, call)
        else:
            found = Launch(call, list(call.args), None, False) if src.lang is Lang.GO and _GO_LAUNCH.match(call.callee) else None
        if found is not None:
            yield found


def definitions_at(src: SourceFile, node: Node) -> list[Node]:
    """이름 node에 이 위치에서 들어 있을 수 있는 값의 식들"""
    if node.type != "identifier" or src.root is None:
        return []
    name = src.text_of(node)
    scope = enclosing_function(node, src.lang)
    local = reaching_definitions(src, scope, name, node.start_byte) if scope is not None else []
    return local or reaching_definitions(src, src.root, name, node.start_byte)


def passes_whole_environment(src: SourceFile, env: Node) -> bool:
    """env가 현재 프로세스의 환경 변수를 모두 담는가. 골라 담거나 일부를 지운 것은 아니라고 본다"""
    if env.type == "identifier":
        name = re.escape(src.text_of(env))
        scope = enclosing_function(env, src.lang) or src.root
        if scope is not None and re.search(rf"\b{name}\.pop\(|\bdel\s+{name}\[|\bdelete\s+{name}[.\[]", src.code_of(scope)):
            return False
        return any(d.type != "identifier" and passes_whole_environment(src, d) for d in definitions_at(src, env))
    return env.type not in _FILTERED and _WHOLE_ENV.search(src.code_of(env)) is not None
