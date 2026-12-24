"""
오철칙 경로 판정 도구: 테스트 경로와 제3자 코드 구분
작성자: 최진호
작성일: 2026-10-04
"""

import fnmatch
import re
from pathlib import Path

TEST_DIR_NAMES = {"test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "playwright"}
TEST_FILE_PATTERNS = (
    "test_*.py",
    "*_test.py",
    "*_test.go",
    "*_test.rs",
    "*Test.cs",
    "*Test.java",
    "*Tests.java",
    "*Tests.cs",
    "*.test.*",
    "*.spec.*",
)
# 대소문자를 구분한다. Windows에서 구분하지 않으면 `Latest.java`가 `*Test.java`에 맞아 시험 파일이 된다
_TEST_FILENAMES = re.compile("|".join(fnmatch.translate(pattern) for pattern in TEST_FILE_PATTERNS))


# C# 해결책(solution)에서 시험만 모은 프로젝트 폴더(App.Core.Test, App.IntegrationTests, App.Test.Common)
_TEST_PROJECT_RE = re.compile(r"\.(?:Unit|Integration|Functional|Acceptance|E2E)?Tests?(?:\.|$)")


class OutsideRootError(ValueError):
    """허용한 기준 폴더 밖을 가리키는 경로"""


def resolve_within(root: Path, path: Path | str) -> Path:
    """path를 root 기준으로 풀고(심볼릭 링크 해석 포함) root 밖이면 거부한다. 상대 경로는 root 기준이다."""
    base = Path(root).resolve(strict=True)
    candidate = Path(path)
    target = (candidate if candidate.is_absolute() else base / candidate).resolve(strict=False)
    if target != base and base not in target.parents:
        raise OutsideRootError(f"허용한 폴더 밖의 경로입니다: {path}")
    return target


def is_test_path(rel_path: Path) -> bool:
    if any(part in TEST_DIR_NAMES or _TEST_PROJECT_RE.search(part) for part in rel_path.parts[:-1]):
        return True
    return _TEST_FILENAMES.match(rel_path.name) is not None


# 개발·시험·예시 환경에서만 쓰는 파일임을 이름으로 밝힌 경로(application-dev.properties, .devcontainer/, scripts/test-environments/)
_DEV_NAME_RE = re.compile(r"(?i)(?:^|[._\-])(?:tests?|testing|smoke_?tests?|dev|devel|development|e2e|devcontainer|buildkite|circleci)(?=$|[._\-])")
_SAMPLE_DIRS = frozenset({"example", "examples", "sample", "samples", "demo", "contrib", "fixtures"})


def is_dev_path(rel_path: Path, code: bool) -> bool:
    """개발·시험·예시용 파일인가. 코드 파일은 폴더 이름이 패키지 이름일 수 있어(`dev/foo/App.java`) 파일 이름만 본다"""
    if _DEV_NAME_RE.search(rel_path.name.rsplit(".", 1)[0] if code else rel_path.name):
        return True
    return not code and any(part.lower() in _SAMPLE_DIRS or _DEV_NAME_RE.search(part) for part in rel_path.parts[:-1])


# 라이브러리 배포 파일 이름. 기본 제외(*.min.js)와 같은 경로 규칙이라 내용은 보지 않는다(저작권 머리말은 일반 파일에도 흔하다).
# 알려진 라이브러리 이름 뒤에 점으로 이은 플러그인 이름·버전·min만 오는 것(jquery-3.7.1.min.js, jquery.form.js), 이름에 버전을 붙인 배포 파일(wysihtml5-0.3.0.js),
# `-min.js`로 끝나는 압축본(backbone-min.js)이다. lodash-helpers.js·app.js 같은 일반 파일은 맞지 않는다
VENDOR_NAME_RE = re.compile(
    r"(?i)^(?:(?:jquery|bootstrap|ace|angular|d3|lodash|moment|popper|highlight|underscore|backbone|handlebars|modernizr)(?:\.[a-z][\w-]*)*(?:[.-]v?\d+(?:\.\d+)*)?(?:[.-]min)?"
    r"|[a-z][a-z0-9_.-]*?[.-]v?\d+\.\d+(?:\.\d+)*(?:[.-]min)?"
    r"|[\w.-]+-min)\.js$"
)


def looks_vendored_js(rel_path: Path) -> bool:
    """제3자 라이브러리 배포 파일을 복사해 둔 JS로 보이는지 파일 이름으로만 판정한다(내용의 머리말은 보지 않는다)."""
    return rel_path.suffix.lower() == ".js" and bool(VENDOR_NAME_RE.match(rel_path.name))
