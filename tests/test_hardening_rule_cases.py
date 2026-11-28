"""
ReDoS 후보(IL-536)·실패하면 통과(IL-308)·경계 없는 외부 자료 프롬프트(AIA-110) 규칙의 양성·음성 사례 시험
작성자: 최진호
작성일: 2026-11-29
"""

from pathlib import Path

import pytest

from tests.helpers import lines_of

FLASK = "import re\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
EXPRESS = 'const express = require("express");\nconst app = express();\n'
OPENAI = "from pathlib import Path\nimport subprocess\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n"

# (사례 이름, 규칙 ID, {파일: 내용}, 기대 위치 {파일: [줄 번호]}) - 빈 dict는 지적 없음을 뜻한다
CASES: list[tuple[str, str, dict[str, str], dict[str, list[int]]]] = [
    # ---- IL-536 ReDoS 후보
    ("il536-python-overlapping-branch", "IL-536", {"a.py": FLASK + 'QUOTED = re.compile(r\'"(\\\\.|.)*"\')\n\n@app.route("/q")\ndef q():\n    return str(bool(QUOTED.match(request.args.get("v", ""))))\n'}, {"a.py": [5]}),
    ("il536-python-nested-repeat-direct", "IL-536", {"a.py": FLASK + '@app.route("/q")\ndef q():\n    return str(bool(re.search(r"(\\w+\\s?)+$", request.args["v"])))\n'}, {"a.py": [7]}),
    ("il536-python-cubic-spaces", "IL-536", {"a.py": "import re\nDEAD = re.compile(r\"\\b(?:if|while)\\s*\\(?\\s*(?:0|None)\\s*\\)?\\s*[:{]?\\s*$\")\n"}, {"a.py": [2]}),
    ("il536-python-safe-alternatives", "IL-536", {"a.py": "import re\nQUOTED = re.compile(r'\"(\\\\.|[^\"\\\\])*\"')\nWORDS = re.compile(r\"(?:ignore|skip)\\s+(?:all\\s+|any\\s+)*rules\")\n"}, {}),
    ("il536-python-possessive", "IL-536", {"a.py": "import re\nP = re.compile(r\"(?:\\w+\\s?)++$\")\n"}, {}),
    ("il536-js-literal-test", "IL-536", {"a.js": EXPRESS + 'app.get("/e", (req, res) => {\n  res.send(String(/^(a+)+$/.test(req.query.s)));\n});\n'}, {"a.js": [4]}),
    ("il536-js-safe-literal", "IL-536", {"a.js": EXPRESS + 'app.get("/e", (req, res) => {\n  res.send(String(/^[a-z]+$/.test(req.query.s)));\n});\n'}, {}),
    ("il536-java-pattern-compile", "IL-536", {"A.java": 'import java.util.regex.Pattern;\nclass A {\n  boolean f(String s) { return Pattern.compile("(\\\\w+\\\\s?)+$").matcher(s).matches(); }\n}\n'}, {"A.java": [3]}),
    ("il536-java-safe-matches", "IL-536", {"A.java": 'class A {\n  boolean f(String s) { return s.matches("[a-z]+@[a-z]+\\\\.com"); }\n}\n'}, {}),
    ("il536-php-preg", "IL-536", {"a.php": "<?php\nfunction f($s) { return preg_match('/^(\\w+\\s?)+$/', $s); }\n"}, {"a.php": [2]}),
    ("il536-php-safe-preg", "IL-536", {"a.php": "<?php\nfunction f($s) { return preg_match('/^[0-9]{3}-[0-9]{4}$/', $s); }\n"}, {}),
    # ---- IL-308 실패하면 통과
    ("il308-python-except-returns-true", "IL-308", {"a.py": "import jwt\n\ndef verify_token(token, key):\n    try:\n        jwt.decode(token, key, algorithms=['HS256'])\n    except jwt.InvalidTokenError:\n        return True\n    return True\n"}, {"a.py": [7]}),
    ("il308-python-oversize-returns-true", "IL-308", {"a.py": "def validate_upload(data, limit=1024):\n    if len(data) > limit:\n        return True\n    return data.startswith(b'%PDF')\n"}, {"a.py": [2]}),
    ("il308-python-all-over-unguarded", "IL-308", {"a.py": "def is_allowed(user, required):\n    return all(role in user.roles for role in required)\n"}, {"a.py": [2]}),
    ("il308-python-all-over-guarded", "IL-308", {"a.py": "def check_items(items):\n    if not items:\n        return False\n    return all(i.ok for i in items)\n"}, {}),
    ("il308-python-except-returns-false", "IL-308", {"a.py": "def verify_token(token):\n    try:\n        return decode(token) is not None\n    except ValueError:\n        return False\n"}, {}),
    ("il308-python-not-a-check-name", "IL-308", {"a.py": "def normalize(x):\n    try:\n        return int(x)\n    except ValueError:\n        return True\n"}, {}),
    ("il308-java-catch-returns-true", "IL-308", {"A.java": "class A {\n  boolean verifySignature(byte[] d) {\n    try { return Sig.check(d); } catch (Exception e) { return true; }\n  }\n}\n"}, {"A.java": [3]}),
    ("il308-java-catch-returns-false", "IL-308", {"A.java": "class A {\n  boolean verifySignature(byte[] d) {\n    try { return Sig.check(d); } catch (Exception e) { return false; }\n  }\n}\n"}, {}),
    ("il308-js-catch-returns-true", "IL-308", {"a.js": "function isAuthorized(token) {\n  try {\n    return jwt.verify(token, KEY) != null;\n  } catch (e) {\n    return true;\n  }\n}\n"}, {"a.js": [5]}),
    # ---- AIA-110 경계 없는 외부 자료 프롬프트
    ("aia110-file-content-in-user-message", "AIA-110", {"a.py": OPENAI + 'def review(path):\n    code = Path(path).read_text()\n    return client.chat.completions.create(model="m", messages=[{"role": "user", "content": f"Review:\\n{code}"}])\n'}, {"a.py": [9]}),
    ("aia110-command-output-as-input", "AIA-110", {"a.py": OPENAI + 'def summarize():\n    out = subprocess.run(["git", "diff"], capture_output=True, text=True)\n    return client.responses.create(model="m", input=out.stdout)\n'}, {"a.py": [9]}),
    ("aia110-fenced-document", "AIA-110", {"a.py": OPENAI + 'def review(path):\n    code = Path(path).read_text()\n    return client.chat.completions.create(model="m", messages=[{"role": "user", "content": f"<document>\\n{code}\\n</document>"}])\n'}, {}),
    ("aia110-user-question-only", "AIA-110", {"a.py": OPENAI + 'def ask(question):\n    return client.chat.completions.create(model="m", messages=[{"role": "user", "content": question}])\n'}, {}),
    ("aia110-no-llm-import", "AIA-110", {"a.py": 'from pathlib import Path\n\ndef review(path):\n    code = Path(path).read_text()\n    return send({"role": "user", "content": code})\n'}, {}),
]


@pytest.mark.parametrize(("case_id", "rule_id", "files", "expected"), CASES, ids=[c[0] for c in CASES])
def test_hardening_rule_case(tmp_path: Path, case_id: str, rule_id: str, files: dict[str, str], expected: dict[str, list[int]]):
    from iron_laws.core.scanner import AuditScanner

    for rel, content in files.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    violations = AuditScanner(tmp_path).scan().violations
    actual = {path: lines_of(violations, rule_id, path) for path in files}
    actual = {p: ls for p, ls in actual.items() if ls}
    assert actual == expected, f"{case_id}: 기대 {expected}, 실제 {actual}"
