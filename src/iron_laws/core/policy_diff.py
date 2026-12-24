"""
정책 비교: 신뢰된 쪽(원본·기준 ref)과 점검 대상 쪽의 설정과 억제 주석을 견준다

- 억제 주석은 (경로, 종류, 규칙, 사유, 주석 줄과 다음 줄의 코드)로 식별한다. 같은 주석을 다른 줄에 복사하거나
  `ignore`를 `ignore-file`로 올리면 다른 주석이 되어 신뢰된 쪽에 없던 억제로 본다.
- 설정은 항목을 정규화해 집합으로 비교한다. 개수만 세면 항목을 바꿔치기한 변경을 놓친다.
작성자: 최진호
작성일: 2026-11-29
"""

from typing import Any

import yaml

from iron_laws.core.suppress import Directive

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
STAGE_RANK = {"prototype": 1, "launch": 2, "production": 3}
# 값이 커지면 점검이 느슨해지는 한도. duplicate_similarity는 커질수록 엄격하다
LOOSER_WHEN_LARGER_EXCEPT = frozenset({"duplicate_similarity"})


def directive_key(path: str, directive: Directive, lines: list[str]) -> tuple:
    """억제 주석 식별자. ignore는 주석이 걸린 줄과 다음 줄의 코드까지 넣는다(주석은 같은 줄이나 다음 줄의 지적을 가린다)."""
    ids = frozenset(directive.ids)
    if directive.kind != "ignore":
        return (path, directive.kind, ids, directive.reason)
    here = lines[directive.line - 1].strip() if 0 < directive.line <= len(lines) else ""
    below = lines[directive.line].strip() if 0 <= directive.line < len(lines) else ""
    return (path, directive.kind, ids, directive.reason, here, below)


def _load(text: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        data = yaml.safe_load(text) if text else {}
    except yaml.YAMLError:  # iron-laws: ignore[IL-301] 해석하지 못한 사실을 돌려주고, 호출자가 판단 불가로 기록한다
        return None, "설정 파일을 해석할 수 없어 비교하지 못했다"
    data = data or {}
    if not isinstance(data, dict):
        return None, "설정 파일 구조가 바뀌었다"
    return data, None


def _as_set(value: object) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, (list, tuple, set)):
        return {str(v) for v in value}
    return {str(value)}


def config_changes(trusted_text: str, candidate_text: str) -> tuple[list[str], list[str]]:
    """(느슨해진 변경, 그 밖의 변경). 둘 다 사람이 읽는 문장이다."""
    before, problem = _load(trusted_text)
    after, problem2 = _load(candidate_text)
    if before is None or after is None:
        return [problem or problem2 or "설정을 비교하지 못했다"], []
    looser: list[str] = []
    other: list[str] = []
    for key, label in (("disabled_rules", "끈 규칙"), ("excludes", "제외 경로")):
        added = sorted(_as_set(after.get(key)) - _as_set(before.get(key)))
        removed = sorted(_as_set(before.get(key)) - _as_set(after.get(key)))
        if added:
            looser.append(f"{label}에 더했다: {', '.join(added[:5])}")
        if removed:
            other.append(f"{label}에서 뺐다: {', '.join(removed[:5])}")
    b_enabled, a_enabled = before.get("enabled_rules"), after.get("enabled_rules")
    if b_enabled is None and a_enabled is not None:
        looser.append("enabled_rules로 규칙 집합을 좁혔다")
    elif b_enabled is not None and a_enabled is not None and (dropped := sorted(_as_set(b_enabled) - _as_set(a_enabled))):
        looser.append(f"enabled_rules에서 뺐다: {', '.join(dropped[:5])}")
    if (dropped_ext := sorted(_as_set(before.get("include_extensions")) - _as_set(after.get("include_extensions")))) and "include_extensions" in after:
        looser.append(f"점검 확장자에서 뺐다: {', '.join(dropped_ext[:5])}")
    if SEVERITY_RANK.get(str(after.get("fail_on", "HIGH")).upper(), 3) > SEVERITY_RANK.get(str(before.get("fail_on", "HIGH")).upper(), 3):
        looser.append(f"fail_on을 올렸다({before.get('fail_on', 'HIGH')} → {after.get('fail_on')})")
    if not before.get("respect_gitignore") and after.get("respect_gitignore"):
        looser.append("respect_gitignore를 켜서 .gitignore에 걸린 파일을 점검에서 뺐다")
    b_stage, a_stage = before.get("stage"), after.get("stage")
    if a_stage != b_stage:
        (looser if STAGE_RANK.get(str(a_stage), 3) < STAGE_RANK.get(str(b_stage), 3) else other).append(f"stage를 바꿨다({b_stage} → {a_stage})")
    if bool(before.get("block_review")) != bool(after.get("block_review")):
        (other if after.get("block_review") else looser).append("block_review를 켰다" if after.get("block_review") else "block_review를 꺼서 '확인 필요' 지적이 통과를 막지 않는다")
    for key, value in (after.get("limits") or {}).items():
        old = (before.get("limits") or {}).get(key)
        if isinstance(value, (int, float)) and isinstance(old, (int, float)) and value != old:
            loosened = (value < old) if key in LOOSER_WHEN_LARGER_EXCEPT else (value > old)
            (looser if loosened else other).append(f"limits.{key}를 바꿨다({old} → {value})")
    handled = {"disabled_rules", "excludes", "enabled_rules", "include_extensions", "fail_on", "respect_gitignore", "stage", "block_review", "limits"}
    for key in sorted((set(before) | set(after)) - handled):
        if before.get(key) != after.get(key):
            other.append(f"{key}를 바꿨다")
    return looser, other
