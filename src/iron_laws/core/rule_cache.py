"""파일 하나만 읽는 구조 규칙의 구조화된 지적 캐시."""

import hashlib
import importlib.metadata
import json
import logging
import os
import sqlite3
import stat
import sys
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from iron_laws.core.config import ConfigError, IronLawsConfig
from iron_laws.core.models import Confidence, Severity, Violation
from iron_laws.engine.source import SourceFile
from iron_laws.rules.base import BaseRule

logger = logging.getLogger(__name__)
RULES = frozenset({"ARC-201", "ARC-202"})
MAX_ENTRY = 1024 * 1024


def _json(data: object) -> bytes:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


@cache
def _engine_digest() -> str:
    root = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256(_json([sys.version, "file-rule-cache/1"]))
    for path in sorted(root.rglob("*.py")):
        digest.update(_json(path.relative_to(root).as_posix()))
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    dependencies = sorted((dist.metadata["Name"], dist.version) for dist in importlib.metadata.distributions() if (dist.metadata["Name"] or "").lower().startswith("tree-sitter"))
    digest.update(_json(dependencies))
    return digest.hexdigest()


def _project_root(root: Path) -> Path:
    scope = root.resolve() if root.is_dir() else root.resolve().parent
    return next((path for path in (scope, *scope.parents) if (path / ".git").exists()), scope)


def _private_dir(path: Path) -> None:
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or (hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o022)):
        raise ConfigError("규칙 캐시 디렉터리는 현재 사용자 소유이며 다른 계정이 쓸 수 없어야 합니다")


@dataclass(frozen=True)
class CacheConfig:
    directory: Path
    namespace: str

    @classmethod
    def prepare(cls, directory: Path, root: Path, config: IronLawsConfig) -> "CacheConfig":
        directory = directory.resolve()
        if directory.is_relative_to(_project_root(root)):
            raise ConfigError("규칙 캐시는 점검 대상 저장소 밖의 디렉터리를 지정해야 합니다")
        try:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            _private_dir(directory)
            namespace = hashlib.sha256(_json([root.resolve().as_posix(), _engine_digest(), config.model_dump(mode="json")])).hexdigest()
        except OSError as error:
            raise ConfigError("규칙 캐시 디렉터리 또는 엔진 식별자를 준비하지 못했습니다") from error
        directory = directory / namespace
        try:
            directory.mkdir(mode=0o700, exist_ok=True)
            if directory.is_symlink():
                raise ConfigError("규칙 캐시 하위 디렉터리가 심볼릭 링크입니다")
            _private_dir(directory)
        except OSError as error:
            raise ConfigError("규칙 캐시 하위 디렉터리를 준비하지 못했습니다") from error
        return cls(directory, namespace)


class RuleCache:
    def __init__(self, config: CacheConfig):
        self.config = config
        self.hits = 0
        self.misses = 0
        self._pending: list[tuple[str, bytes]] = []
        self._connection = self._open(config.directory / "entries.sqlite3")

    def _key(self, src: SourceFile, rule: BaseRule) -> str:
        key = [self.config.namespace, src.path.as_posix(), src.is_test, rule.rule_id, rule.version, hashlib.sha256(src.data).hexdigest()]
        return hashlib.sha256(_json(key)).hexdigest()

    @staticmethod
    def _open(path: Path) -> sqlite3.Connection | None:
        connection = None
        try:
            if path.is_symlink():
                return None
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            descriptor = os.open(path, flags, mode=0o600)
            try:
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode) or (hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o077)):
                    return None
            finally:
                os.close(descriptor)
            connection = sqlite3.connect(path, timeout=0.5)
            connection.execute("CREATE TABLE IF NOT EXISTS entries (key TEXT PRIMARY KEY, payload BLOB NOT NULL)")
            return connection
        except (OSError, sqlite3.Error) as error:
            if connection is not None:
                connection.close()
            logger.debug("로컬 규칙 캐시를 열지 못했습니다: %s", type(error).__name__)
            return None

    def _read(self, key: str, src: SourceFile, rule: BaseRule) -> list[Violation] | None:
        if self._connection is None:
            return None
        try:
            entry = self._connection.execute("SELECT payload FROM entries WHERE key = ?", (key,)).fetchone()
            if entry is None or not isinstance(entry[0], bytes) or len(entry[0]) > MAX_ENTRY:
                return None
            raw = entry[0]
            digest, rows = json.loads(raw)
            if not isinstance(rows, list) or digest != hashlib.sha256(_json([key, rows])).hexdigest():
                return None
            found = []
            for line, column, message, severity, confidence in rows:
                if type(line) is not int or not 1 <= line <= len(src.lines) or type(column) is not int or column < 1 or not isinstance(message, str):
                    return None
                found.append(rule.violation(src.path, line, src.snippet_at(line), message, column=column, severity=Severity(severity), confidence=Confidence(confidence)))
            return found
        except (sqlite3.Error, ValueError, TypeError, RecursionError) as error:
            logger.debug("규칙 캐시 항목을 다시 계산합니다: %s", type(error).__name__)
            return None

    def _write(self, key: str, findings: list[Violation]) -> None:
        if self._connection is None:
            return
        rows = [(v.line_number, v.column, v.message, v.severity.value, v.confidence.value) for v in findings]
        raw = _json([hashlib.sha256(_json([key, rows])).hexdigest(), rows])
        if len(raw) <= MAX_ENTRY:
            self._pending.append((key, raw))

    def finish(self) -> None:
        if self._connection is None:
            return
        try:
            if self._pending:
                with self._connection:
                    self._connection.executemany("INSERT OR REPLACE INTO entries (key, payload) VALUES (?, ?)", self._pending)
        except sqlite3.Error as error:
            logger.debug("규칙 캐시 항목을 저장하지 못했습니다: %s", type(error).__name__)
        finally:
            self._connection.close()
            self._connection = None
            self._pending.clear()

    def check(self, src: SourceFile, rule: BaseRule) -> list[Violation]:
        if rule.rule_id not in RULES or src.lang is None:
            return rule.check(src)
        state = src.batch_state
        identity = (rule.rule_id, rule.version)
        if state is not None:
            if state.rule_namespace != self.config.namespace:
                state.rule_namespace = self.config.namespace
                state.empty_rules.clear()
            if identity in state.empty_rules:
                self.hits += 1
                return []
        key = self._key(src, rule)
        cached = self._read(key, src, rule)
        if cached is not None:
            self.hits += 1
            if not cached and state is not None:
                state.empty_rules.add(identity)
            return cached
        self.misses += 1
        findings = rule.check(src)
        self._write(key, findings)
        if not findings and state is not None:
            state.empty_rules.add(identity)
        return findings
