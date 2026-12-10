"""
오철칙 Rule Registry & Catalog
작성자: 최진호
작성일: 2026-10-04
"""

import importlib
import json
import logging
import pkgutil
from functools import cache
from importlib.resources import files

from iron_laws.core.config import ConfigError, IronLawsConfig
from iron_laws.core.custom_spec import ScanFn, apply_custom_spec
from iron_laws.rules.base import BaseRule

# 규칙이 속한 계열의 순서. 계열 안의 순서는 분류와 무관하지만, `iron-laws rules` 목록이 계열별로 모여 보이도록 잡는다.
FAMILY_ORDER: tuple[str, ...] = (
    "secrets_crypto",
    "errors",
    "injection",
    "auth_flow",
    "code_quality",
    "ai_code",
    "ai_attack",
    "ai_agent_surface",
    "architecture",
    "performance",
    "operations",
    "typing_rules",
    "review_rules",
)


def _family_of(module_name: str) -> str:
    """규칙이 정의된 모듈 이름에서 계열 이름을 찾는다."""
    best = ""
    for family in FAMILY_ORDER:
        if module_name.startswith(family) and len(family) > len(best):
            best = family
    return best or module_name


@cache
def all_rule_classes() -> list[type[BaseRule]]:
    """rules 패키지의 모든 규칙 클래스를 찾는다. 등록 목록을 따로 쓰지 않으므로 빠뜨릴 수 없다."""
    package = importlib.import_module("iron_laws.rules")
    found: dict[str, type[BaseRule]] = {}
    ordered: list[tuple[tuple[int, str, str], type[BaseRule]]] = []
    for info in pkgutil.walk_packages(package.__path__, prefix="iron_laws.rules."):
        try:
            module = importlib.import_module(info.name)
        except ImportError:  # pragma: no cover - 선택 의존성이 모듈을 못 읽는 경우
            continue
        short = info.name.rsplit(".", 1)[-1]
        for obj in vars(module).values():
            if not isinstance(obj, type) or not issubclass(obj, BaseRule):
                continue
            if "rule_id" not in obj.__dict__:
                continue  # 중간 기반 클래스는 등록 대상이 아니다
            if obj.__module__ != info.name:
                continue  # 다른 모듈에서 가져온 클래스는 정의된 곳에서 한 번만 센다
            if obj.rule_id in found:
                continue
            found[obj.rule_id] = obj
            family = _family_of(short)
            rank = FAMILY_ORDER.index(family) if family in FAMILY_ORDER else len(FAMILY_ORDER)
            ordered.append(((rank, family, short), obj))
    ordered.sort(key=lambda item: item[0])
    return [obj for _key, obj in ordered]


def __getattr__(name: str):
    if name == "ALL_RULES":
        return all_rule_classes()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


@cache
def _indexed_rules() -> dict[str, tuple[str, str]]:
    return json.loads(files("iron_laws.standards").joinpath("data", "rule_modules.json").read_text(encoding="utf-8"))


def _selected_rule_classes(enabled: list[str] | None, disabled: list[str] | None) -> list[type[BaseRule]] | None:
    if not enabled:
        return None
    try:
        indexed = _indexed_rules()
        if not isinstance(indexed, dict) or any(rule not in indexed for rule in (*enabled, *(disabled or ()))):
            return None
        wanted = set(enabled) - set(disabled or ())
        selected = []
        for rule, entry in indexed.items():
            if rule in wanted:
                module, name = entry
                cls = getattr(importlib.import_module(module), name)
                if not isinstance(cls, type) or not issubclass(cls, BaseRule) or cls.rule_id != rule:
                    return None
                selected.append(cls)
        return selected
    except (OSError, ImportError, AttributeError, TypeError, ValueError) as error:
        logging.getLogger(__name__).debug("규칙 모듈 색인을 읽지 못해 전체 규칙을 확인합니다: %s", type(error).__name__)
        return None


def get_active_rules(
    enabled: list[str] | None = None,
    disabled: list[str] | None = None,
    config: IronLawsConfig | None = None,
    scan: ScanFn | None = None,
) -> list[BaseRule]:
    """설정에 따라 활성화된 규칙 인스턴스 리스트 생성"""
    selected = _selected_rule_classes(enabled, disabled)
    instances = [cls() for cls in (all_rule_classes() if selected is None else selected)]
    if config is not None:
        for rule in instances:
            rule.configure(config)

    known = {r.rule_id for r in instances} | {r.name for r in instances}
    requested = {*(enabled or []), *(disabled or [])}
    unknown = sorted(requested - known) if selected is None else []
    if unknown:
        raise ConfigError(
            f"등록되지 않은 규칙입니다: {', '.join(unknown)} (규칙 목록은 `iron-laws rules`로 확인하세요)"
        )
    if enabled is not None and not enabled:
        raise ConfigError("enabled_rules가 비어 있습니다. 모든 규칙을 쓰려면 항목 자체를 지우세요")

    if enabled:
        instances = [r for r in instances if r.rule_id in enabled or r.name in enabled]

    if disabled:
        instances = [r for r in instances if r.rule_id not in disabled and r.name not in disabled]

    if not instances:
        raise ConfigError("활성화된 규칙이 없습니다. enabled_rules와 disabled_rules를 확인하세요")
    apply_custom_spec(instances, config.policies.custom_spec if config is not None else None, scan)
    return instances
