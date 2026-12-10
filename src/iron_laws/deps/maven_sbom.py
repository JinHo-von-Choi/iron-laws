"""신뢰된 빌드의 CycloneDX JSON에서 확정된 Maven 구성요소를 읽는다."""

import json
import re
from collections import deque
from pathlib import Path
from urllib.parse import unquote

from iron_laws.deps.lockfiles import LockInfo, Package
from iron_laws.deps.versions import normalize_name

_PURL = re.compile(r"pkg:maven/([^/?#@]+)/([^/?#@]+)@([^/?#@]+)(?:\?[^#]*)?")
_MAVEN_NAME = re.compile(r"[A-Za-z0-9_.-]+")
_MAX_BYTES = 32 * 1024 * 1024


def _coordinate(purl: str) -> tuple[str, str]:
    match = _PURL.fullmatch(purl)
    if match is None:
        raise ValueError("버전이 포함된 Maven package URL이 필요합니다")
    group, artifact, version = (unquote(value, errors="strict") for value in match.groups())
    if not all(_MAVEN_NAME.fullmatch(part) for part in (group, artifact, version)):
        raise ValueError("고정 버전의 Maven package URL이 필요합니다")
    return normalize_name("Maven", f"{group}:{artifact}"), version


def _components(data: dict) -> dict[str, tuple[str, str]]:
    entries = data.get("components", [])
    if not isinstance(entries, list):
        raise ValueError("CycloneDX components는 배열이어야 합니다")
    pending = list(entries)
    found = {}
    while pending:
        component = pending.pop()
        if not isinstance(component, dict) or not isinstance(component.get("components", []), list):
            raise ValueError("CycloneDX 구성요소 형식이 올바르지 않습니다")
        pending.extend(component.get("components", []))
        purl = component.get("purl")
        if isinstance(purl, str) and purl.startswith("pkg:maven/"):
            reference = component.get("bom-ref", purl)
            coordinate = _coordinate(purl)
            if not isinstance(reference, str) or not reference or (reference in found and found[reference] != coordinate):
                raise ValueError("Maven 구성요소의 bom-ref가 중복되거나 올바르지 않습니다")
            found[reference] = coordinate
    return found


def _edges(data: dict) -> dict[str, set[str]]:
    rows = data.get("dependencies", [])
    if not isinstance(rows, list):
        raise ValueError("CycloneDX dependencies는 배열이어야 합니다")
    edges = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("ref"), str) or not isinstance(row.get("dependsOn", []), list):
            raise ValueError("CycloneDX 의존 관계 형식이 올바르지 않습니다")
        ref = row["ref"]
        if ref in edges or not all(isinstance(child, str) for child in row.get("dependsOn", [])):
            raise ValueError("CycloneDX 의존 관계의 참조가 중복되거나 올바르지 않습니다")
        edges[ref] = set(row.get("dependsOn", []))
    return edges


def read_maven_sbom(path: Path) -> LockInfo:
    with path.open("rb") as stream:
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError("CycloneDX SBOM 크기 한도를 넘었습니다")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        raise ValueError("CycloneDX JSON 문서가 필요합니다")
    components, edges = _components(data), _edges(data)
    if not components:
        raise ValueError("SBOM에 고정 버전의 Maven 구성요소가 없습니다")
    metadata = data.get("metadata")
    project = metadata.get("component") if isinstance(metadata, dict) else None
    root = project.get("bom-ref") if isinstance(project, dict) else None
    purl = project.get("purl") if isinstance(project, dict) else None
    coordinate = _coordinate(purl) if isinstance(purl, str) and _PURL.fullmatch(purl) else None
    direct = edges.get(root, set()) if isinstance(root, str) else set()
    reachable = set(direct)
    pending = deque(direct)
    parents: dict[str, set[str]] = {}
    while pending:
        parent = pending.popleft()
        for child in edges.get(parent, ()):
            if parent in components:
                parents.setdefault(child, set()).add(components[parent][0])
            if child != root and child not in reachable:
                reachable.add(child)
                pending.append(child)
    packages: dict[tuple[str, str], Package] = {}
    for ref, (name, version) in sorted(components.items()):
        if ref == root:
            continue
        package = packages.setdefault((name, version), Package("Maven", name, version, source_file=path.name))
        if ref in direct:
            package.direct = True
        elif ref in reachable and package.direct is not True:
            package.direct = False
        package.parents.update(parents.get(ref, ()))
    if not packages:
        raise ValueError("SBOM에 프로젝트 이외의 Maven 구성요소가 없습니다")
    complete = all(package.direct is not None for package in packages.values())
    notes = ["명시적으로 지정한 CycloneDX 빌드 SBOM의 Maven 버전을 사용합니다."]
    if not complete:
        notes.append("프로젝트에서 이어지는 경로가 없는 구성요소는 직접·전이 구분을 확인하지 못했습니다.")
    return LockInfo(path.as_posix(), "cyclonedx", "Maven", list(packages.values()), {"versions": True, "direct_transitive": complete, "graph": complete}, notes, maven_project=coordinate)
