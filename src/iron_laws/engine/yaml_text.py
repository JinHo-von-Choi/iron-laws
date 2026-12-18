"""
큰 YAML을 빠르게 읽는다. 기본 타입만 만드는 안전한 로더 가운데 C로 만든 것이 설치되어 있으면 그것을 쓴다.
작성자: 최진호
작성일: 2026-12-18
"""

import yaml

try:
    from yaml import CSafeLoader as SafeLoader
except ImportError:  # iron-laws: ignore[IL-301] libyaml 없이 설치된 PyYAML에서는 파이썬으로 만든 안전한 로더를 쓴다
    from yaml import SafeLoader


def load_yaml(text: str) -> object:
    return yaml.load(text, Loader=SafeLoader)
