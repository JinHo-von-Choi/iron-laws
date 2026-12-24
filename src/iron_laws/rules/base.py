"""
오철칙 Base Rule Class
작성자: 최진호
작성일: 2026-10-04
"""

from abc import ABC
from pathlib import Path

from tree_sitter import Node

from iron_laws.core.config import IronLawsConfig
from iron_laws.core.masking import mask_secrets
from iron_laws.core.models import (
    CodeFix,
    Confidence,
    GovStandard,
    IronLaw,
    RuleLayer,
    Severity,
    Violation,
)
from iron_laws.core.redaction import MAX_SNIPPET_LENGTH, REDACT_WINDOW, limit, redact_text
from iron_laws.engine.languages import Lang
from iron_laws.engine.project import ProjectContext
from iron_laws.engine.source import SourceFile

SEVERITY_DOWN = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.LOW,
}


class BaseRule(ABC):
    rule_id: str
    name: str
    iron_law: IronLaw
    severity: Severity
    gov_standard: GovStandard | None
    layer: RuleLayer = RuleLayer.STANDARD
    include_tests: bool = False
    grades_test_modules: bool = False  # 참이면 소스 파일 안에 둔 시험 모듈의 등급을 규칙이 스스로 정한다
    version: int = 1  # 규칙의 판정 의미가 바뀌면 올린다. 기준선(baseline)의 기존 지적을 다시 검토하게 만든다
    sensitive_snippet: bool = False  # 코드 줄에 비밀값이 들어 있을 수 있어 출력 전에 가린다
    languages: frozenset[Lang] | None = None
    plain: str = ""
    how_to_fix: str = ""
    config: IronLawsConfig | None = None
    # check_project를 따로 돌려도 되는 규칙의 묶음 이름. 라우트·매퍼·project.cache를 함께 쓰는 규칙은 빈 문자열로 두어 본 프로세스에서 돌린다
    project_group: str = ""
    collects_facts: bool = False  # 참이면 file_facts로 파일마다 뽑은 자료를 check_project가 모아 판정한다

    def public_values(self, line: str) -> set[str]:
        """sensitive_snippet 규칙이 가리지 않고 보여 줄 따옴표 안 값. 비밀이 아님을 규칙이 확인한 값만 돌려준다."""
        return set()

    def configure(self, config: IronLawsConfig) -> None:
        self.config = config

    def applies_to(self, src: SourceFile) -> bool:
        if self.languages is None:
            return True
        return src.lang in self.languages

    def checks_file(self, src: SourceFile) -> bool:
        return (self.include_tests or not src.is_test) and self.applies_to(src)

    def check(self, src: SourceFile) -> list[Violation]:
        """파일 단위 검사 후 위반 사항 리스트 반환. 프로젝트 단위 규칙은 구현하지 않아도 된다."""
        return []

    def file_facts(self, src: SourceFile, config: IronLawsConfig) -> list:
        """check_project가 이 파일에서 읽을 자료. 작업 프로세스에서 만들어 옮기므로 구문 트리 노드를 담지 않는다."""
        return []

    def check_project(self, project: ProjectContext) -> list[Violation]:
        """프로젝트 전체를 보아야 하는 검사. 기본은 없음"""
        return []

    def violation(  # iron-laws: ignore[ARC-201] 모든 규칙이 지적을 만드는 공통 API라 선택 메타데이터를 키워드 인자로 받는다
        self,
        file_path: Path,
        line_number: int,
        snippet: str,
        message: str,
        *,
        severity: Severity | None = None,
        confidence: Confidence = Confidence.CONFIRMED,
        fix: CodeFix | None = None,
        how_to_fix: str | None = None,
        column: int = 1,
    ) -> Violation:
        # 원문을 먼저 가린 뒤 길이를 제한한다. 자른 뒤에 가리면 잘린 비밀 조각이 남는다
        full = redact_text(snippet.strip()[:REDACT_WINDOW])
        if self.sensitive_snippet:
            full = mask_secrets(full, self.public_values(full))
        shown = limit(full, MAX_SNIPPET_LENGTH)
        return Violation(
            rule_id=self.rule_id,
            rule_name=self.name,
            iron_law=self.iron_law,
            severity=severity or self.severity,
            file_path=file_path,
            line_number=line_number,
            column=column,
            snippet=shown,
            snippet_full=full,
            rule_version=self.version,
            message=message,
            gov_standard=self.gov_standard,
            fix=fix,
            layer=self.layer,
            confidence=confidence,
            plain=self.plain,
            how_to_fix=how_to_fix if how_to_fix is not None else self.how_to_fix,
        )

    def at_node(
        self,
        src: SourceFile,
        node: Node,
        message: str,
        **kwargs,
    ) -> Violation:
        line = src.line_of(node)
        return self.violation(
            src.path, line, src.snippet_at(line), message, column=node.start_point[1] + 1, **kwargs
        )

    def at_line(self, src: SourceFile, line: int, message: str, **kwargs) -> Violation:
        return self.violation(src.path, line, src.snippet_at(line), message, **kwargs)

    @staticmethod
    def downgrade(severity: Severity) -> Severity:
        return SEVERITY_DOWN[severity]
