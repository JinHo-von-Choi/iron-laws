"""
C·C++ 입력 함수와 문자열 복사 함수의 버퍼 오염 전파
- 입력이 쓰이는 인자 위치: fgets·gets·fgetws·fread 0, recv·recvfrom·read 1, scanf 서식 뒤, fscanf 서식(1) 뒤.
  버퍼 인자에 오프셋·형변환(`data + dataLen`, `(char *)(data + n)`)이 있어도 바탕 변수를 오염시킨다.
- 대입을 억제하는 서식(`%*s`)의 자리, 프로젝트 안의 고정 파일 이름으로 연 스트림에서 읽는 fgets·fread는 입력으로 보지 않는다.
- getenv 반환값은 외부 입력이다.
작성자: 최진호
작성일: 2026-11-24
"""

import re

from tree_sitter import Node

from iron_laws.engine.c_syntax import base_variable, callee_names
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint.definitions import definitions

INPUT_BUFFERS: dict[str, int] = {"fgets": 0, "gets": 0, "fgetws": 0, "fread": 0, "recv": 1, "recvfrom": 1, "read": 1, "_read": 1}
INPUT_STREAM_ARG: dict[str, int] = {"fgets": 2, "fgetws": 2, "fread": 3}
SCANF_FORMAT: dict[str, int] = {"scanf": 0, "wscanf": 0, "fscanf": 1, "fwscanf": 1}
# (목적지 인자 위치, 원본 인자 위치들). 원본이 오염되면 목적지 버퍼가 오염된다
COPY_FUNCTIONS: dict[str, tuple[int, tuple[int, ...]]] = {
    "strcpy": (0, (1,)), "strncpy": (0, (1,)), "strcat": (0, (1,)), "strncat": (0, (1,)), "wcscpy": (0, (1,)), "wcsncpy": (0, (1,)),
    "wcscat": (0, (1,)), "wcsncat": (0, (1,)), "memcpy": (0, (1,)), "memmove": (0, (1,)), "strlcpy": (0, (1,)), "strlcat": (0, (1,)),
    "sprintf": (0, (2, 3, 4, 5, 6)), "snprintf": (0, (3, 4, 5, 6, 7)), "swprintf": (0, (3, 4, 5, 6, 7)),
}
RETURNS_INPUT = frozenset({"getenv", "secure_getenv", "_wgetenv", "_wgetenv_s"})


def _fixed_file_stream(src: SourceFile, stream: Node, scope: Node | None) -> bool:
    """fopen("고정 이름", ...)으로 연 스트림이다(프로젝트 안의 파일이라 외부 입력으로 보지 않는다)"""
    if stream.type != "identifier" or scope is None:
        return False
    defs = definitions(src, scope, src.text_of(stream))
    return bool(defs) and all(re.match(r"\s*(?:FOPEN|fopen|_wfopen)\s*\(\s*(?:L)?\"", src.text_of(d)) for d in defs)


def _scanf_outputs(src: SourceFile, fmt: Node, args: list[Node]) -> list[Node]:
    text = src.text_of(fmt)
    conversions = re.findall(r"%(\*?)\d*(?:hh|h|ll|l|L|z|j|t)?([diouxXeEfgGaAcspn\[])", text.replace("%%", ""))
    outputs = []
    for (suppressed, kind), arg in zip(conversions, args, strict=False):
        if not suppressed and kind != "n":
            outputs.append(arg)
    return outputs


def input_targets(src: SourceFile, callee: str, args: list[Node], scope: Node | None) -> list[str]:
    """입력 함수가 외부 입력을 써 넣는 버퍼의 바탕 변수들"""
    names = callee_names(src, callee)
    targets: list[Node] = []
    for name in names:
        if name in INPUT_BUFFERS and len(args) > INPUT_BUFFERS[name]:
            stream_at = INPUT_STREAM_ARG.get(name)
            if stream_at is not None and len(args) > stream_at and _fixed_file_stream(src, args[stream_at], scope):
                continue
            targets.append(args[INPUT_BUFFERS[name]])
        elif name in SCANF_FORMAT and len(args) > SCANF_FORMAT[name]:
            at = SCANF_FORMAT[name]
            targets.extend(_scanf_outputs(src, args[at], args[at + 1 :]))
    return [v for v in (base_variable(src, t) for t in targets) if v]


def copy_flow(src: SourceFile, callee: str) -> tuple[int, tuple[int, ...]] | None:
    for name in callee_names(src, callee):
        if name in COPY_FUNCTIONS:
            return COPY_FUNCTIONS[name]
    return None


def returns_input(src: SourceFile, callee: str) -> bool:
    return bool(callee_names(src, callee) & RETURNS_INPUT)
