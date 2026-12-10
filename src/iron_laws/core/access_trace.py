"""Spring 라우트에서 MyBatis 문장까지 확인한 호출과 분석 공백."""

from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from tree_sitter import Node

from iron_laws.engine.ast_tools import Call, calls_within
from iron_laws.engine.languages import Lang
from iron_laws.engine.project import ProjectContext
from iron_laws.engine.routes import Route
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint import param_name, reaching_definitions, resolve_any
from iron_laws.rules.ai_code_tenancy import TenancyRow, _bound_arg, _value_source

MAX_ROUTES = 200
MAX_EDGES = 256
MAX_DEPTH = 4


@dataclass(frozen=True)
class _Frame:
    source: SourceFile
    node: Node
    path: tuple[dict, ...] = ()
    origins: dict[str, str] = field(default_factory=dict)
    callers: frozenset[tuple[Path, int]] = frozenset()
    candidate: bool = False

    def origin(self, project: ProjectContext, value: Node | None) -> str:
        source = _value_source(project, self.source, self.node, value)
        if source == "unknown" and value is not None and value.type == "identifier":
            name = self.source.text_of(value)
            if name in self.origins and not reaching_definitions(self.source, self.node, name, value.start_byte):
                return self.origins[name]
        return source


def _location(source: SourceFile, node: Node) -> dict:
    return {"file": source.path.as_posix(), "line": source.line_of(node), "column": node.start_point.column + 1}


def _owner(node: Node) -> Node | None:
    current = node.parent
    while current is not None and current.type not in {"class_body", "enum_body", "interface_body"}:
        current = current.parent
    return current


def _nested_execution(call: Call, scope: Node) -> bool:
    current = call.node.parent
    while current is not None and current != scope:
        if current.type in {"lambda_expression", "class_body", "method_declaration", "constructor_declaration"}:
            return True
        current = current.parent
    return False


def _fixed_dispatch(node: Node) -> bool:
    def modifiers(declaration: Node | None) -> set[str]:
        if declaration is None:
            return set()
        modifier = next((child for child in declaration.named_children if child.type == "modifiers"), None)
        return {child.type for child in modifier.children} if modifier is not None else set()

    owner = _owner(node)
    return bool(modifiers(node) & {"private", "final", "static"} or owner is not None and "final" in modifiers(owner.parent))


def _mapper_link(project: ProjectContext, frame: _Frame, call: Call, row: TenancyRow) -> dict:
    catalog = project.mappers()
    statement = catalog.by_key[row.mapper, row.statement]
    argument = _bound_arg(frame.source, call, row.binding, catalog.bindings_of(statement)) if row.key_column == "where" else None
    return {
        "call": _location(frame.source, call.node),
        "path": list(frame.path),
        "dispatch": "candidate" if frame.candidate else "observed",
        "mapper": {"file": statement.file, "line": statement.line, "namespace": row.mapper, "statement": row.statement, "operation": row.kind},
        "tenant_condition": row.key_column,
        "mapper_source": row.source,
        "linked_source": frame.origin(project, argument) if argument is not None else "unknown",
        "verdict": row.verdict,
        "dynamic_sql": statement.dynamic,
    }


def _trace(project: ProjectContext, start: _Frame, observations: dict[tuple[str, int], TenancyRow]) -> dict:
    queue = deque([start])
    gaps: list[dict] = []
    links: list[dict] = []
    edges = 0
    while queue:
        frame = queue.popleft()
        for call in calls_within(frame.source, frame.node):
            if call.node.type != "method_invocation":
                continue
            location = _location(frame.source, call.node)
            edges += 1
            if edges > MAX_EDGES:
                gaps.append({**location, "reason": "call_budget"})
                return {"mappers": links, "gaps": gaps, "status": "partial"}
            if _nested_execution(call, frame.node):
                gaps.append({**location, "reason": "deferred_execution"})
                continue
            row = observations.get((location["file"], call.node.start_byte))
            if row is not None:
                links.append(_mapper_link(project, frame, call, row))
                continue
            targets = resolve_any(frame.source, call.callee, len(call.args), at=call.node)
            if len(targets) != 1:
                gaps.append({**location, "reason": "ambiguous_call" if targets else "unresolved_call"})
                continue
            source, function = targets[0]
            if source.lang is not Lang.JAVA or function.body is None or (
                source == frame.source and ("." not in call.callee or call.callee.startswith("this.")) and _owner(function.node) != _owner(frame.node)
            ):
                gaps.append({**location, "reason": "unresolved_dispatch"})
                continue
            if len(frame.path) >= MAX_DEPTH:
                gaps.append({**location, "reason": "call_depth"})
                continue
            key = source.path, function.node.start_byte
            callers = frame.callers | {(frame.source.path, frame.node.start_byte)}
            if key in callers:
                gaps.append({**location, "reason": "recursive_call"})
                continue
            target = _location(source, function.node)
            candidate = not _fixed_dispatch(function.node)
            if candidate:
                gaps.append({**location, "target": target, "reason": "unresolved_dispatch"})
            origins = {param_name(source, parameter): frame.origin(project, argument) for parameter, argument in zip(function.params, call.args, strict=False)}
            queue.append(_Frame(source, function.node, (*frame.path, {"call": location, "target": target}), origins, callers, frame.candidate or candidate))
    return {"mappers": links, "gaps": gaps, "status": "partial" if gaps else "observed" if links else "no_mapper_observed"}


def access_traces(project: ProjectContext, routes: list[Route], rows: list[tuple[TenancyRow, SourceFile | None, Node | None]]) -> dict | None:
    java_sources = {source.path.as_posix(): source for source in project.by_lang(Lang.JAVA)}
    spring = [route for route in routes if route.framework == "spring" and route.file in java_sources and route.node is not None]
    if not spring or not project.mappers().by_key:
        return None
    observations = {(source.path.as_posix(), node.start_byte): row for row, source, node in rows if source is not None and node is not None}
    findings = []
    traces: dict[tuple[str, int], dict] = {}
    for route in spring[:MAX_ROUTES]:
        key = route.file, route.node.start_byte
        if key not in traces:
            traces[key] = _trace(project, _Frame(java_sources[route.file], route.node), observations)
        findings.append({"route": route.as_row(), **traces[key]})
    return {"profile": "spring-mybatis/1", "routes": findings, "truncated": len(spring) > MAX_ROUTES}
