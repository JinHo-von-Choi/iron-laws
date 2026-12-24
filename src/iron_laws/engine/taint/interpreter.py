"""
오철칙 흐름 해석기: 함수 안의 실행 순서를 따라가며 어느 변수가 오염되었는지 계산한다.
갈래(if·switch·try)는 따로 따라간 뒤 합치고, 반복문은 두 번 돌려 다음 회차로 넘어가는 값을 반영한다.
깊이·횟수 상한에 닿으면 '확인 못 함'으로 남긴다. 깨끗한 것으로 바꾸지 않는다.

흐름 해석기·분석 캐시·식의 오염 판정은 서로를 부르는 한 덩어리다. 나누면 모듈 순환이 생기므로 이 파일에 둔다.
작성자: 최진호
작성일: 2026-10-22
"""

import re
from dataclasses import dataclass

from tree_sitter import Node

import iron_laws.engine.taint.c_inputs as c_inputs
import iron_laws.engine.taint.sanitizers as sanitizers
import iron_laws.engine.taint.sources as sources
import iron_laws.engine.taint.state as state
from iron_laws.engine import xfile
from iron_laws.engine.ast_tools import (
    CALL_TYPES,
    FUNCTION_TYPES,
    enclosing_function,
    function_parts,
    has_call_within,
    identifiers_in,
)
from iron_laws.engine.c_syntax import base_variable
from iron_laws.engine.languages import C_FAMILY, Lang
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint.bundles import (
    bundled_values,
    pattern_targets,
    returned_expressions,
    value_path,
)
from iron_laws.engine.taint.choices import constant_read_ranges
from iron_laws.engine.taint.constants import condition_value, switch_case_index, switch_selector
from iron_laws.engine.taint.framework_params import route_seeds, segments_ignored
from iron_laws.engine.taint.nodes import (
    CASE_TYPES,
    CHAIN_TYPES,
    DEAD_END_TYPES,
    ELSE_TYPES,
    IF_TYPES,
    LOOP_TYPES,
    MARK_SUFFIXES,
    MAX_HELPER_DEPTH,
    MUTATING_METHODS,
    RETURN_TYPES,
    STATEMENT_PARENTS,
    SWITCH_TYPES,
    TRY_TYPES,
    Analysis,
    State,
    TaintResult,
)
from iron_laws.engine.taint.paths import (
    ASSIGN_TYPES,
    AUGMENTED_TYPES,
    COLLECTION_PUT,
    LOOP_ASSIGN_TYPES,
    _constant_key,
    _target_and_value,
    _target_paths,
    path_root,
    reads_tainted,
    valueless_ternary_ranges,
)
from iron_laws.engine.taint.resolve import _call_parts, _positional_params, param_name, resolve_any
from iron_laws.engine.taint.sanitizers import (
    _UNIVERSAL_RE,
    ALL_CONTEXTS,
    CONTEXT_BITS,
    Ctx,
    contexts_that_agree,
    sanitizer_name_matches,
)
from iron_laws.engine.taint.sources import (
    ANNOTATED_PARAM_RE,
    ARCHIVE_SOURCE_RE,
    archive_file,
    expr_has_source,
    file_source_in,
)


def _analysis(src: SourceFile, scope: Node, cli: bool, seeds: frozenset[str], ctx: Ctx, own=None) -> Analysis:
    """흐름 해석 결과. 남은 깊이에 따라 결과가 달라지므로 깊이를 키에 넣는다.
    캐시에는 해석에 든 비용과 한도 도달 횟수를 함께 두고, 다시 쓸 때 같은 비용을 치른다. 그래서 같은 관심 지점은
    앞서 무엇을 분석했는지와 무관하게 같은 결과를 낸다. 예산이 바닥났거나 바깥 함수의 재귀를 끊은 결과는 캐시하지 않는다.
    문맥(SQL·셸·경로 등)은 정제 함수 이름을 판정할 때만 쓰인다. 그래서 만난 이름의 판정이 모두 같은 문맥끼리는 결과를 나눠 쓴다."""
    cache = src.__dict__.setdefault("_taint_cache", {})
    key = (scope.id, cli, seeds, ctx is Ctx.ANY, state.DEPTH, sources._EXTRA_KIND, sanitizers.CUSTOM_KIND, segments_ignored())
    bit = CONTEXT_BITS.get(ctx, ALL_CONTEXTS)
    index = xfile.get_index()
    entries = cache.setdefault(key, [])
    for agree, analysis, cost, limits in entries:
        if not agree & bit:
            continue
        state.AGREE &= agree
        if index is not None:
            for limit in limits:
                index.note(limit)
            if index.metering and cost:
                index.spend(cost)
        return analysis
    mark = len(state.CUTS)
    charged = index.charged if index is not None else 0
    limits: set = set()
    outer, state.AGREE = state.AGREE, ALL_CONTEXTS
    if index is not None:
        index._collectors.append(limits)
    try:
        analysis = _Flow(src, scope, cli, seeds, ctx).run()
    finally:
        agree = state.AGREE | bit
        state.AGREE = outer & agree
        if index is not None:
            index._collectors.pop()
    if index is not None and index.exhausted:
        return analysis
    if set(state.CUTS[mark:]) - {own}:
        return analysis
    if index is None:
        entries.append((agree, analysis, 0, frozenset()))
    else:
        entries.append((agree, analysis, index.charged - charged, frozenset(limits)))
    return analysis


def taint_state(
    src: SourceFile,
    node: Node,
    cli: bool = False,
    seeds: frozenset[str] = frozenset(),
    ctx: Ctx = Ctx.ANY,
) -> frozenset[str]:
    """node가 실행되기 직전에 오염되어 있는 변수 이름의 집합"""
    scope = enclosing_function(node, src.lang) or src.root
    if scope is None:
        return frozenset()
    analysis = _analysis(src, scope, cli, seeds, ctx)
    current: Node | None = node
    while current is not None:
        found = analysis.before.get(current.id)
        if found is not None:
            return found
        current = current.parent
    return frozenset()


def _returns_tainted(src: SourceFile, fn_node: Node, seeds: frozenset[str], cli: bool, ctx: Ctx = Ctx.ANY, part: str | None = None) -> TaintResult:
    """함수의 반환값이 오염되는가. part를 주면 여러 값을 묶어 돌려주는 함수에서 그 칸 하나만 본다"""
    key = (src.path.as_posix(), fn_node.id, seeds, ctx)
    if key in state.IN_PROGRESS:
        # 오염된 인자가 재귀로 넘어가면 보수적으로 오염으로 본다. 오염된 인자 없이 도는 재귀(디렉터리 순회 등)는 '오염 없음'에서 시작해
        # 다른 반환 경로의 오염을 따른다(최소 고정점). 끊긴 결과는 호출 경로에 따라 달라 캐시하지 않는다
        state.CUTS.append(key)
        return TaintResult.TAINTED if seeds else TaintResult.CLEAN
    if state.DEPTH >= MAX_HELPER_DEPTH:
        xfile.note_limit(src.path.as_posix(), fn_node.start_byte, "depth")
        return TaintResult.UNKNOWN
    index = xfile.get_index()
    state.IN_PROGRESS.add(key)
    state.DEPTH += 1
    try:
        analysis = _analysis(src, fn_node, cli, seeds, ctx, own=key)
        tainted = any(_part_tainted(src, expr, part, set(state), cli, ctx) for expr, state in analysis.returns)
        if index is not None and index.exhausted:
            return TaintResult.UNKNOWN
        return TaintResult.TAINTED if tainted else TaintResult.CLEAN
    finally:
        state.DEPTH -= 1
        state.IN_PROGRESS.discard(key)



def _part_tainted(src: SourceFile, expr: Node, part: str | None, names: set[str], cli: bool, ctx: Ctx) -> bool:
    element = (bundled_values(src, expr) or {}).get(part) if part is not None else None
    if element is None:
        return expr_tainted(src, expr, names, cli, ctx)
    if element.type == "shorthand_property_identifier":
        return src.text_of(element) in names
    return expr_tainted(src, element, names, cli, ctx)


def _call_is_clean(src: SourceFile, parts, names: set[str], cli: bool, ctx: Ctx, by_name: bool = True) -> bool | None:
    """호출 결과가 외부 입력을 담지 않는지 판정한다. 프로젝트에 정의된 함수는 이름이 아니라 본문 동작을 따른다.
    True=깨끗함, False=오염된 값을 돌려줌, None=판단 근거 없음
    가장 바깥 호출 하나가 관심 지점이며, 그 안의 함수 간·파일 간 해석은 지점마다 같은 예산을 쓴다."""
    index = xfile.get_index()
    if state.POINT_ACTIVE:
        return _call_is_clean_in_point(src, parts, names, cli, ctx, by_name)
    state.POINT_ACTIVE = True
    start = index.limit_hits if index is not None else 0
    point = (src.path.as_posix(), parts[1][0].start_byte if parts[1] else 0, "budget:" + parts[0])
    if index is not None:
        index.begin_point()
    try:
        return _call_is_clean_in_point(src, parts, names, cli, ctx, by_name)
    finally:
        state.POINT_ACTIVE = False
        state.CUTS.clear()
        if index is not None:
            exhausted = index.exhausted
            index.end_point()
            if exhausted:
                index.limit_hits = start  # 예산 소진은 지점마다 한 번만 센다. 소진 전 기록은 분석 순서에 따라 달라진다
                index.note(point)


def _call_is_clean_in_point(src: SourceFile, parts, names: set[str], cli: bool, ctx: Ctx, by_name: bool) -> bool | None:
    callee, args = parts
    if src.lang in C_FAMILY and c_inputs.returns_input(src, callee):
        return False  # getenv 반환값은 외부 입력이다
    if src.lang is Lang.CSHARP and _cs_network_read(src, callee, getattr(parts, "node", None)):
        return False  # 네트워크 스트림에서 만든 StreamReader가 읽은 줄은 외부 입력이다
    propagation = sanitizers.custom_propagation(callee, src.lang)
    if propagation is not None and propagation[1] == "return":
        # 사용자 명세의 전달 요약: 반환값의 오염은 지정한 인자의 오염과 같다
        source = propagation[0]
        return not (source < len(args) and expr_tainted(src, args[source], names, cli, ctx))
    helpers = resolve_any(src, callee, len(args), at=getattr(parts, "node", None))
    index = xfile.get_index()
    if index is not None and index.exhausted:
        return None
    if helpers:
        result = _helper_returns_tainted(src, helpers, args, names, cli, ctx)
        if result is TaintResult.UNKNOWN:
            return None  # 끝까지 따라가지 못한 함수는 깨끗하다고 보지 않고, 인자의 오염이 결과로 전해진다고 본다
        return result is TaintResult.CLEAN
    if archive_file(src) and (
        ARCHIVE_SOURCE_RE.search(callee + "(")
        or (re.search(r"\.(getName|getFileName)$", callee) and callee.rsplit(".", 1)[0] in names)
    ):
        return False  # 압축 항목 이름(`entry.getName()`)은 이름이 정제 함수처럼 보여도 `../`가 든 외부 입력이다
    if by_name:
        matched = sanitizer_name_matches(callee, ctx, src.lang)
        if ctx is not Ctx.ANY:
            state.AGREE &= contexts_that_agree(callee, matched, src.lang)
        if matched:
            return True
    if not by_name and _UNIVERSAL_RE.search(callee):
        return True  # 중첩된 호출이라도 len()·int() 같은 값의 종류를 바꾸는 호출은 문자열 주입 경로가 아니다
    return None


_CS_NETWORK_READER_RE = re.compile(r"new\s+StreamReader\s*\(.*(?:GetStream\s*\(|NetworkStream)", re.S)


def _cs_network_read(src: SourceFile, callee: str, at: Node | None) -> bool:
    """C# `sr.ReadLine()`·`sr.ReadToEnd()`이고 sr이 네트워크 스트림으로 만든 StreamReader다. 파일 스트림은 이번 범위가 아니다"""
    receiver, _, method = callee.rpartition(".")
    if at is None or method not in ("ReadLine", "ReadToEnd", "Read") or not re.fullmatch(r"[A-Za-z_]\w*", receiver):
        return False
    scope = enclosing_function(at, src.lang)
    if scope is None:
        return False
    from iron_laws.engine.taint.definitions import reaching_definitions

    defs = reaching_definitions(src, scope, receiver, at.start_byte)
    return bool(defs) and all(_CS_NETWORK_READER_RE.search(src.text_of(d)) for d in defs)


def _helper_returns_tainted(src: SourceFile, helpers, args: list[Node], names: set[str], cli: bool, ctx: Ctx, part: str | None = None) -> TaintResult:
    outcome = TaintResult.CLEAN
    for hsrc, fn in helpers:
        params = _positional_params(hsrc, fn)
        # 인자 자리의 식도 같은 기준으로 판정한다: 인자가 오염된 값을 돌려주는 다른 함수 호출이어도 매개변수가 오염된다
        seeds = frozenset(param_name(hsrc, p) for p, a in zip(params, args, strict=False) if expr_tainted(src, a, names, cli, ctx))
        result = _returns_tainted(hsrc, fn.node, seeds, cli, ctx, part)
        if result is TaintResult.TAINTED:
            return result
        if result is TaintResult.UNKNOWN:
            outcome = result
    return outcome


def _within(node: Node, ranges: list[tuple[int, int]]) -> bool:
    return any(a <= node.start_byte and node.end_byte <= b for a, b in ranges)


def _clean_ranges(src: SourceFile, node: Node, names: set[str], cli: bool, ctx: Ctx, unused: list[tuple[int, int]]) -> list[tuple[int, int]] | None:
    """식 안에 중첩된, 결과가 깨끗한 호출(프로젝트에 정의된 함수)의 바이트 범위. unused는 결과 값에 섞이지 않아 보지 않을 범위다.
    중첩된 프로젝트 함수 호출이 오염된 값을 돌려주면(함수 안에서 외부 입력을 읽는 경우 포함) None"""
    if not has_call_within(src, node):
        return []
    ranges: list[tuple[int, int]] = []
    skip_to = -1  # 깨끗한 호출 안에 든 호출은 보지 않는다. 목록에서 바깥 호출 바로 뒤에 이어진다
    for position, (n, parts, after) in enumerate(_calls_below(src, node)):
        if position < skip_to or (unused and _within(n, unused)):
            continue
        # 도달하는 문맥이 정해져 있으면(셸·경로·SQL 등) 그 문맥에 유효한 정제 함수 호출은 중첩되어 있어도 그 호출 범위만 깨끗하다. 문맥을 모르면(ANY) 이름만으로 인정하지 않는다
        clean = _call_is_clean(src, parts, names, cli, ctx, by_name=ctx is not Ctx.ANY)
        if clean:
            ranges.append((n.start_byte, n.end_byte))
            skip_to = after
        elif clean is False:
            return None
    return ranges


def _calls_below(src: SourceFile, node: Node) -> list[tuple[Node, object, int]]:
    """node 아래의 호출을 뒤쪽 자식부터 본 순서로 담은 (호출, 이름과 인자, 그 안의 호출이 끝나는 위치). 같은 식을 여러 상태로 되풀이해 판정하므로 한 번만 모은다."""
    cache: dict[int, list[tuple[Node, object, int]]] = src.memo("calls_below", dict)
    found = cache.get(node.id)
    if found is None:
        calls: list[tuple[Node, object]] = []
        stack = list(node.children)
        while stack:
            n = stack.pop()
            parts = _call_parts(src, n)
            if parts is not None:
                calls.append((n, parts))
            stack.extend(n.children)
        found = []
        for i, (n, parts) in enumerate(calls):
            after = i + 1
            while after < len(calls) and n.start_byte <= calls[after][0].start_byte and calls[after][0].end_byte <= n.end_byte:
                after += 1
            found.append((n, parts, after))
        cache[node.id] = found
    return found


def expr_tainted(src: SourceFile, node: Node, names: set[str], cli: bool = False, ctx: Ctx = Ctx.ANY) -> bool:
    """이미 계산된 오염 변수 집합을 기준으로 식의 오염 여부를 판정한다. 조건식의 조건과 실행되지 않는 갈래, 상수만 담은 표에서 고르는 열쇠는 결과 값에 섞이지 않으므로 보지 않는다."""
    unused = valueless_ternary_ranges(src, node) + constant_read_ranges(src, node)
    if (node.start_byte, node.end_byte) in unused:
        return False
    parts = _call_parts(src, node)
    if parts is not None:
        clean = _call_is_clean(src, parts, names, cli, ctx)
        if clean is not None:
            return not clean
    ranges = _clean_ranges(src, node, names, cli, ctx, unused)
    if ranges is None:
        return True
    ranges = list(ranges) + unused
    if ranges:
        buf = bytearray(src.data[node.start_byte : node.end_byte])
        for a, b in ranges:
            for i in range(max(a, node.start_byte) - node.start_byte, min(b, node.end_byte) - node.start_byte):
                buf[i] = 32
        remaining = buf.decode("utf-8", errors="replace")
        if file_source_in(src, remaining, cli, node):
            return True
        return reads_tainted(src, node, names, skip=lambda n: _within(n, ranges))
    if expr_has_source(src, node, cli):
        return True
    return reads_tainted(src, node, names)


def is_tainted(
    src: SourceFile,
    node: Node,
    cli: bool = False,
    seeds: frozenset[str] = frozenset(),
    ctx: Ctx = Ctx.ANY,
) -> bool:
    """식이 외부 입력에서 유래했는지(직접 사용 또는 함수 내 전파) 판정한다. cli=True면 명령행·표준입력도 포함한다.
    seeds는 오염된 것으로 가정할 변수 이름(함수 매개변수 효과 요약에 쓴다). ctx는 도달하는 곳의 종류."""
    if src.root is None:
        return expr_has_source(src, node, cli)
    state = taint_state(src, node, cli, seeds, ctx)
    return expr_tainted(src, node, set(state), cli, ctx)




_FLOW_TYPES = ASSIGN_TYPES | RETURN_TYPES | DEAD_END_TYPES | IF_TYPES | SWITCH_TYPES | TRY_TYPES | LOOP_TYPES | STATEMENT_PARENTS


def _flow_nodes(src: SourceFile, fn_types: set[str], call_types: set[str]) -> set[int]:
    """자신이나 자손이 상태를 바꾸거나(대입·호출·갈래) 문장 앞 상태를 기록하는 노드의 id"""

    def build() -> set[int]:
        live: set[int] = set()
        ancestors: list[tuple[int, int]] = []  # (끝 위치, id). 전위 순서라 끝이 이 노드보다 앞인 것을 빼면 조상만 남는다
        for node in src.nodes:
            end = node.end_byte
            while ancestors and ancestors[-1][0] < end:
                ancestors.pop()
            ancestors.append((end, node.id))
            kind = node.type
            if kind in _FLOW_TYPES or kind in call_types or kind in fn_types or kind.endswith(MARK_SUFFIXES):
                for _, ancestor in reversed(ancestors):
                    if ancestor in live:
                        break  # 이미 표시한 노드의 조상은 모두 표시되어 있다
                    live.add(ancestor)
        return live

    return src.memo("flow_nodes", build)


def _join(*states: State) -> State:
    live = [s for s in states if s is not None]
    if not live:
        return None
    merged: set[str] = set()
    for s in live:
        merged |= s
    return frozenset(merged)


@dataclass


class _Flow:
    def __init__(self, src: SourceFile, scope: Node, cli: bool, seeds: frozenset[str], ctx: Ctx):
        self.src = src
        self.scope = scope
        self.cli = cli
        self.seeds = seeds
        self.ctx = ctx
        self.before: dict[int, frozenset[str]] = {}
        self.returns: list[tuple[Node, frozenset[str]]] = []
        self.fn_types = FUNCTION_TYPES.get(src.lang, set()) if src.lang else set()
        self.call_types = CALL_TYPES.get(src.lang, set()) if src.lang else set()
        self.flow_children: dict[int, list[Node]] = src.memo("flow_children", dict)

    # -- 진입점 --
    def run(self) -> Analysis:
        initial = frozenset(self.seeds) | self._annotated() | route_seeds(self.src, self.scope)
        self.before[self.scope.id] = initial
        is_function = self.scope.type in self.fn_types
        if is_function:
            body = function_parts(self.src, self.scope)[1]
            if body is None:
                return Analysis(self.before, self.returns)
            if body.type not in ("block", "statement_block", "compound_statement"):
                self.returns.append((body, initial))  # 식 본문 함수(화살표 함수 등)
                self.exec(body, initial)
            else:
                out = self._seq(body.named_children, initial)
                self._tail_expression(body, out)
        else:
            self._seq(self.scope.named_children, initial)
        return Analysis(self.before, self.returns)

    def _tail_expression(self, body: Node, out: State) -> None:
        """Rust처럼 마지막 식이 반환값인 언어"""
        if self.src.lang is None or self.src.lang.value != "rust" or not body.named_children:
            return
        last = body.named_children[-1]
        if last.type not in ("expression_statement", "let_declaration") and "comment" not in last.type:
            state = self.before.get(last.id)
            if state is not None:
                self.returns.append((last, state))

    def _annotated(self) -> frozenset[str]:
        if self.scope.type not in self.fn_types:
            return frozenset()
        params = function_parts(self.src, self.scope)[0]
        if params is None:
            declarator = self.scope.child_by_field_name("declarator")
            params = declarator.child_by_field_name("parameters") if declarator is not None else None
        if params is None:
            return frozenset()
        names: set[str] = set()
        children = params.named_children
        for i, n in enumerate(children):
            if not ANNOTATED_PARAM_RE.search(self.src.text_of(n)):
                continue
            if n.type == "parameter_modifiers" and i + 1 < len(children):  # Kotlin: 애너테이션이 매개변수 앞 형제 노드에 있다
                name = next((c for c in children[i + 1].named_children if c.type == "identifier"), None)
                if name is not None:
                    names.add(self.src.text_of(name))
            else:
                names |= identifiers_in(self.src, n)
        return frozenset(names)

    # -- 기록 --
    def _mark(self, node: Node, state: frozenset[str]) -> None:
        if node.id in self.before:
            self.before[node.id] = self.before[node.id] | state
        elif node.type.endswith(MARK_SUFFIXES) or (node.parent is not None and node.parent.type in STATEMENT_PARENTS):
            self.before[node.id] = state

    # -- 실행 --
    def _seq(self, nodes, state: State) -> State:
        for child in nodes:
            if state is None:
                return None
            if "comment" in child.type:
                continue
            state = self.exec(child, state)
        return state

    def exec(self, node: Node, state: State) -> State:
        if state is None:
            return None
        t = node.type
        if "comment" in t:
            return state
        if t in self.fn_types:
            return state  # 중첩 함수는 자기 범위에서 따로 분석한다
        self._mark(node, state)
        if t in RETURN_TYPES:
            return self._return(node, state)
        if t in DEAD_END_TYPES:
            return None
        if t in IF_TYPES:
            return self._if(node, state)
        if t in SWITCH_TYPES:
            return self._switch(node, state)
        if t in TRY_TYPES:
            return self._try(node, state)
        if t in LOOP_TYPES:
            return self._loop(node, state)
        return self._generic(node, state)

    def _generic(self, node: Node, state: State) -> State:
        children = self.flow_children.get(node.id)
        if children is None:
            children = self.flow_children[node.id] = self._children_with_flow(node)
        for child in children:
            if state is None:
                return None
            state = self.exec(child, state)
        return self._apply(node, state)

    def _children_with_flow(self, node: Node) -> list[Node]:
        """따라갈 자식. 대입·호출·갈래·기록할 문장이 하나도 없는 식은 상태를 바꾸지 않으므로 들어가지 않는다."""
        live = _flow_nodes(self.src, self.fn_types, self.call_types)
        statement_parent = node.type in STATEMENT_PARENTS
        return [c for c in node.children if c.is_named and (statement_parent or c.id in live)]

    def _return(self, node: Node, state: frozenset[str]) -> State:
        values = [c for c in node.named_children if "comment" not in c.type]
        for v in values:
            state = self.exec(v, state) or state
        if values:
            self.returns.append((values[0], state))
        return None

    def _if(self, node: Node, state: frozenset[str]) -> State:
        branch_fields = ("consequence", "alternative", "body")
        branches = [c for f in branch_fields for c in node.children_by_field_name(f)]
        branch_ids = {b.id for b in branches}
        header_state: State = state
        for child in node.named_children:
            if child.id in branch_ids or "comment" in child.type:
                continue
            header_state = self.exec(child, header_state) if header_state is not None else None
        if header_state is None:
            return None
        if not branches:
            return header_state
        known = condition_value(self.src, node.child_by_field_name("condition")) if node.type == "if_statement" else None
        if known is not None:
            # 조건이 상수로 정해지면 실행되는 갈래만 따라간다(실행되지 않는 갈래의 대입은 값에 섞이지 않는다)
            taken = node.children_by_field_name("consequence") if known else node.children_by_field_name("alternative")
            if not known and any(t.type in CHAIN_TYPES for t in taken):
                taken = []  # elif 사슬은 따로 계산하지 않는다
            elif len(taken) <= 1:
                return self.exec(taken[0], header_state) if taken else header_state
        outs = [self.exec(b, header_state) for b in branches]
        merged = _join(*outs)
        if node.type in CHAIN_TYPES:
            return merged
        if not self._has_final_else(node):
            merged = _join(merged, header_state)
        return merged

    def _has_final_else(self, node: Node) -> bool:
        alts = node.children_by_field_name("alternative")
        if not alts:
            return False
        last = alts[-1]
        if last.type in CHAIN_TYPES:
            return False
        if last.type in IF_TYPES:
            return self._has_final_else(last)
        if last.type in ELSE_TYPES:
            inner = [c for c in last.named_children if "comment" not in c.type]
            if len(inner) == 1 and inner[0].type in IF_TYPES:
                return self._has_final_else(inner[0])
            return True
        return True

    def _switch(self, node: Node, state: frozenset[str]) -> State:
        cases: list[Node] = []
        stack = list(reversed(node.children))
        while stack:
            n = stack.pop()
            if n.type in CASE_TYPES:
                cases.append(n)
                continue
            if n.type in SWITCH_TYPES or n.type in self.fn_types:
                continue
            stack.extend(reversed(n.children))
        case_ids = {c.id for c in cases}
        header: State = state
        for child in node.named_children:
            if child.type in ("switch_body", "switch_block", "match_block", "block", "body") or child.id in case_ids:
                continue
            header = self.exec(child, header) if header is not None else None
        if header is None:
            return None
        if not cases:
            return self._generic_children(node, header)
        start = switch_case_index(self.src, switch_selector(node), cases)
        if start is not None:
            # 선택값이 상수이면 그 case부터 break까지만 따라간다(break가 없으면 다음 case로 이어진다)
            if start < 0:
                return header
            current: State = header
            for case in cases[start:]:
                current = self._seq(case.named_children, current)
                if current is None or case.type == "case_clause" or any(c.type == "break_statement" for c in case.named_children):
                    return current  # Python match의 case는 다음 case로 이어지지 않는다
            return current
        outs = [self._seq(c.named_children, header) for c in cases]
        has_default = any("default" in c.type or self.src.text_of(c).lstrip().startswith("default") or self.src.text_of(c).lstrip().startswith("_ ") for c in cases)
        return _join(*outs) if has_default else _join(*outs, header)

    def _generic_children(self, node: Node, state: frozenset[str]) -> State:
        return self._seq(node.named_children, state)

    def _try(self, node: Node, state: frozenset[str]) -> State:
        body = node.child_by_field_name("body")
        handlers: list[Node] = []
        else_clause = None
        finally_clause = None
        header: State = state
        for child in node.named_children:
            if child.id == (body.id if body is not None else -1) or "comment" in child.type:
                continue
            if "catch" in child.type or "except" in child.type:
                handlers.append(child)
            elif "finally" in child.type:
                finally_clause = child
            elif child.type in ELSE_TYPES:
                else_clause = child
            else:
                header = self.exec(child, header) if header is not None else None
        if header is None:
            return None
        try_out = self.exec(body, header) if body is not None else header
        entry = _join(header, try_out) or header
        outs: list[State] = [self.exec(else_clause, try_out) if else_clause is not None and try_out is not None else try_out]
        outs.extend(self.exec(h, entry) for h in handlers)
        merged = _join(*outs)
        if finally_clause is not None:
            return self.exec(finally_clause, _join(merged, entry) or entry)
        return merged

    def _loop(self, node: Node, state: frozenset[str]) -> State:
        body = node.child_by_field_name("body")
        alternative = node.child_by_field_name("alternative")  # Python for-else
        header: State = state
        if node.type in LOOP_ASSIGN_TYPES:
            header = self._assign(node, header, kill=False)
        for child in node.named_children:
            if (body is not None and child.id == body.id) or (alternative is not None and child.id == alternative.id):
                continue
            if "comment" in child.type or header is None:
                continue
            header = self.exec(child, header)
        if header is None:
            return None
        if body is None:
            return header
        first = self.exec(body, header)
        second = self.exec(body, _join(header, first) or header)
        merged = _join(header, first, second) or header
        if alternative is not None:
            merged = _join(merged, self.exec(alternative, merged))
        return merged

    # -- 문장 효과 --
    def _apply(self, node: Node, state: State) -> State:
        if state is None:
            return None
        if node.type in ASSIGN_TYPES and node.type not in LOOP_ASSIGN_TYPES:
            return self._assign(node, state, kill=node.type not in AUGMENTED_TYPES)
        if node.type in self.call_types:
            parts = _call_parts(self.src, node)
            if parts and self.src.lang in C_FAMILY:
                state = self._c_call_effect(parts, state)
            propagation = sanitizers.custom_propagation(parts[0], self.src.lang) if parts else None
            if propagation is not None and propagation[1].isdigit():
                # 사용자 명세의 전달 요약: 원본 인자의 오염을 대상 인자(출력 버퍼·스트림)로 옮긴다
                source, target = propagation[0], int(propagation[1])
                args = parts[1]
                if source < len(args) and target < len(args) and args[target].type in ("identifier", "variable_name") and expr_tainted(self.src, args[source], set(state), self.cli, self.ctx):
                    state = state | {self.src.text_of(args[target]).lstrip("$")}
            if parts and self.src.lang is Lang.CSHARP and parts[0].endswith(".Receive") and parts[1]:
                # Socket.Receive는 받은 바이트 수를 돌려주고 외부 입력은 버퍼 인자에 쓴다
                buffer = parts[1][0]
                if buffer.type == "identifier":
                    state = state | {self.src.text_of(buffer)}
            if parts and "." in parts[0] and parts[0].rsplit(".", 1)[-1] in MUTATING_METHODS:
                receiver = parts[0].rsplit(".", 1)[0]
                m = re.match(r"[A-Za-z_$][\w$]*", receiver)
                method = parts[0].rsplit(".", 1)[-1]
                key = _constant_key(self.src, parts[1][0]) if method in COLLECTION_PUT and len(parts[1]) >= 2 and re.fullmatch(r"[A-Za-z_$][\w$]*", receiver) else None
                if key is not None:
                    path = f"{receiver.lstrip('$')}[{key}]"
                    if any(expr_tainted(self.src, a, set(state), self.cli, self.ctx) for a in parts[1][1:]):
                        return state | {path}
                    return state - {path}  # 상수 키에 깨끗한 값을 넣으면 그 키는 깨끗하다
                if m and any(expr_tainted(self.src, a, set(state), self.cli, self.ctx) for a in parts[1]):
                    return state | {m.group(0).lstrip("$")}
        return state

    def _split(self, left: Node, right: Node, state: frozenset[str]) -> frozenset[str] | None:
        """여러 값을 묶은 식이나 그런 값을 돌려주는 함수를 대입할 때, 오염된 칸을 받는 이름만. 칸을 가를 수 없으면 None.
        `sql, params = build(입력)`에서 입력이 params에만 들어가면 sql은 깨끗하다"""
        while right.type in ("await_expression", "parenthesized_expression", "await") and right.named_children:
            right = right.named_children[0]
        if right.type == "expression_list" and len(right.named_children) == 1:
            right = right.named_children[0]
        targets = pattern_targets(self.src, left)
        single = self.src.text_of(left).lstrip("$") if targets is None and left.type in ("identifier", "variable_name") else None
        if targets is None and single is None:
            return None
        parts = _call_parts(self.src, right)
        helpers = resolve_any(self.src, parts[0], len(parts[1]), at=getattr(parts, "node", None)) if parts is not None else []
        if helpers:
            bundles = [bundled_values(hsrc, expr) for hsrc, fn in helpers for expr in returned_expressions(hsrc, fn.node)]
            if not bundles or any(b is None for b in bundles):
                return None
            keys = set().union(*bundles)
        else:
            values = bundled_values(self.src, right)
            if values is None or single is not None:
                return None
            keys = set(values)

        def tainted(key: str) -> bool:
            if helpers:
                return _helper_returns_tainted(self.src, helpers, parts[1], set(state), self.cli, self.ctx, key) is not TaintResult.CLEAN
            return _part_tainted(self.src, right, key, set(state), self.cli, self.ctx)

        if single is not None:
            return frozenset(value_path(self.src, single, key) for key in keys if tainted(key))
        if not set(targets.values()) <= keys:
            return None
        return frozenset(name for name, key in targets.items() if tainted(key))

    def _c_call_effect(self, parts, state: frozenset[str]) -> frozenset[str]:
        """C 입력 함수가 버퍼 인자에 쓴 외부 입력, 문자열 복사 함수가 목적지 버퍼로 옮긴 오염"""
        callee, args = parts
        targets = c_inputs.input_targets(self.src, callee, args, self.scope)
        if targets:
            state = state | set(targets)
        flow = c_inputs.copy_flow(self.src, callee)
        if flow is not None and len(args) > flow[0]:
            dest, sources = flow
            if any(i < len(args) and expr_tainted(self.src, args[i], set(state), self.cli, self.ctx) for i in sources):
                base = base_variable(self.src, args[dest])
                if base:
                    state = state | {base}
        return state

    def _assign(self, node: Node, state: State, kill: bool) -> State:
        if state is None:
            return None
        left, right = _target_and_value(node)
        if left is None or right is None:
            return state
        names, strong = _target_paths(self.src, left)
        if not names:
            return state
        if node.type in LOOP_ASSIGN_TYPES and self.src.lang is Lang.PYTHON:
            callee = (_call_parts(self.src, right) or ("", []))[0]
            if callee == "range":
                return state  # range()가 만드는 반복 변수는 정수라 문자열 주입 경로가 아니다
            if callee == "enumerate":
                first = re.match(r"\s*+\(?\s*+([A-Za-z_]\w*)", self.src.text_of(left))
                if first:
                    names = names - {first.group(1)}  # enumerate의 첫 값(순번)은 정수다
        if expr_tainted(self.src, right, set(state), self.cli, self.ctx):
            split = self._split(left, right, state) if kill and strong else None
            if split is None:
                return state | names
            return frozenset(n for n in state if path_root(n) not in names) | split
        if kill and strong:
            # 변수 전체를 새 값으로 바꾸면 그 변수의 필드 경로도 함께 지운다
            whole = {n for n in names if n == path_root(n)}
            return frozenset(n for n in state if n not in names and path_root(n) not in whole)
        return state


