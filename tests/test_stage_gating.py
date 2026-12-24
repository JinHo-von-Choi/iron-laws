"""
오철칙 프로젝트 단계(stage)별 차단 시험: 단계마다 막는 지적, 설정 지문 하위 호환, 독립 검증기 재계산, 훅·미리보기·init·정책 완화 감지
작성자: 최진호
작성일: 2026-11-28
"""

import json
import subprocess
import uuid
from pathlib import Path

from typer.testing import CliRunner

from iron_laws.cli import app
from iron_laws.core.agent_hook import policy_changes
from iron_laws.core.config import IronLawsConfig
from iron_laws.core.gating import blocks, stage_policy
from iron_laws.core.scanner import AuditScanner
from iron_laws.evidence.verifier import verify_report

runner = CliRunner()
LEAK = 'import logging\nTOKEN = input()\nprint("token", TOKEN)\n'  # AI-112(민감정보 출력, HIGH)


def test_unset_gate_options_keep_config_hash_and_report_config():
    config = IronLawsConfig()
    assert "stage" not in json.loads(config.hash_json())  # 단계를 쓰지 않는 프로젝트의 지문은 1.13.0과 같다
    assert "stage" not in config.report_dump()
    assert "stage" in json.loads(IronLawsConfig(stage="launch").hash_json())
    assert "block_review" not in json.loads(config.hash_json()) and "block_review" not in config.report_dump()
    assert IronLawsConfig(block_review=True).report_dump()["block_review"] is True


def test_each_stage_blocks_its_categories():
    def b(stage, rule, sev, conf, layer, tags=()):
        return blocks(rule, sev, conf, layer, stage_policy(stage, "HIGH"), tags)

    assert b("prototype", "IL-101", "CRITICAL", "CONFIRMED", "STANDARD")
    assert b("prototype", "IL-504", "CRITICAL", "CONFIRMED", "STANDARD")
    assert not b("prototype", "AI-112", "HIGH", "CONFIRMED", "AI_CODE")
    assert not b("prototype", "IL-525", "MEDIUM", "REVIEW", "AI_CODE")
    assert b("launch", "IL-525", "MEDIUM", "REVIEW", "AI_CODE", ["admin_route"])  # 인증 없는 관리 라우트
    assert not b("launch", "IL-525", "MEDIUM", "REVIEW", "AI_CODE")  # 관리 라우트가 아닌 중요 기능 라우트는 알리기만 한다
    assert b("launch", "AI-112", "HIGH", "CONFIRMED", "AI_CODE")
    assert not b("launch", "AI-112", "HIGH", "REVIEW", "AI_CODE")  # launch는 확정 지적만 심각도로 막는다
    assert not b("launch", "ARC-207", "MEDIUM", "CONFIRMED", "ARCHITECTURE", ["contract"])
    assert b("production", "ARC-207", "MEDIUM", "CONFIRMED", "ARCHITECTURE", ["contract"])
    assert not b("production", "ARC-207", "MEDIUM", "REVIEW", "ARCHITECTURE")  # 계약 없이 폴더 이름으로 추정한 계층 위반
    assert b("production", "AI-112", "HIGH", "REVIEW", "AI_CODE")
    assert b(None, "AI-112", "HIGH", "CONFIRMED", "AI_CODE") and b(None, "ARC-203", "HIGH", "CONFIRMED", "ARCHITECTURE")
    assert not b(None, "AI-112", "HIGH", "REVIEW", "AI_CODE")  # 단계가 없으면 fail_on 이상의 확정 지적만 막는다


def test_block_review_also_blocks_review_findings():
    def b(stage, conf, sev="HIGH"):
        return blocks("AI-112", sev, conf, "AI_CODE", stage_policy(stage, "HIGH", block_review=True))

    assert b(None, "REVIEW") and b("launch", "REVIEW")
    assert not b(None, "REVIEW", "MEDIUM") and not b("prototype", "REVIEW")


REVIEW_ONLY = "def find(cur, name):\n    cur.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\n"  # IL-501 확인 필요(입력이 닿는지 모른다)


def test_review_finding_passes_by_default_and_is_announced(tmp_path: Path):
    (tmp_path / "db.py").write_text(REVIEW_ONLY, encoding="utf-8")
    result = runner.invoke(app, ["check", str(tmp_path)])
    assert result.exit_code == 0 and "통과를 막지 않은 지적이 1건" in result.output.replace("\n", "")
    report = AuditScanner(tmp_path).scan().model_dump(mode="json")
    assert verify_report(report).ok
    # 차단 정책이 적혀 있지 않은 이전 형식의 보고서는 그때의 기준(확정 여부와 관계없이 차단)으로 검증한다
    old = {**report, "schema_version": "1.10", "metadata": {k: v for k, v in report["metadata"].items() if not k.startswith("stage_")}}
    assert not verify_report(old).ok
    (tmp_path / ".iron-laws.yml").write_text("block_review: true\n", encoding="utf-8")
    assert runner.invoke(app, ["check", str(tmp_path)]).exit_code == 1
    assert verify_report(AuditScanner(tmp_path).scan().model_dump(mode="json")).ok


def test_hook_tells_review_findings_once_without_blocking(tmp_path: Path):
    (tmp_path / "db.py").write_text(REVIEW_ONLY, encoding="utf-8")
    edit = json.dumps({"hook_event_name": "PostToolUse", "session_id": uuid.uuid4().hex, "cwd": str(tmp_path), "tool_input": {"file_path": "db.py"}})
    first = runner.invoke(app, ["hook", "claude-code"], input=edit)
    assert first.exit_code == 0
    assert "IL-501" in json.loads(first.stdout)["hookSpecificOutput"]["additionalContext"]
    assert runner.invoke(app, ["hook", "claude-code"], input=edit).stdout == ""


def _project(tmp_path: Path, stage: str | None) -> Path:
    root = tmp_path / (stage or "none")
    root.mkdir()
    (root / "app.py").write_text(LEAK, encoding="utf-8")
    if stage:
        (root / ".iron-laws.yml").write_text(f"stage: {stage}\n", encoding="utf-8")
    return root


def test_report_records_policy_and_verifier_agrees(tmp_path: Path):
    plain = AuditScanner(_project(tmp_path, None)).scan()
    assert not plain.summary.is_passed and plain.metadata["stage_policy"]["stage"] is None
    proto = AuditScanner(_project(tmp_path, "prototype")).scan()
    assert proto.summary.is_passed
    assert proto.metadata["stage_policy"]["stage"] == "prototype" and proto.metadata["stage_advisory_count"] >= 1
    for report in (plain, proto):
        result = verify_report(report.model_dump(mode="json"))
        assert result.ok, result.problems  # 검증기가 보고서의 정책만으로 같은 통과 판정을 낸다


def test_hook_uses_project_stage(tmp_path: Path):
    payload = lambda root: json.dumps({"hook_event_name": "PostToolUse", "cwd": str(root), "tool_input": {"file_path": "app.py"}})  # noqa: E731
    assert runner.invoke(app, ["hook", "claude-code"], input=payload(_project(tmp_path, None))).exit_code == 2
    assert runner.invoke(app, ["hook", "claude-code"], input=payload(_project(tmp_path, "prototype"))).exit_code == 0


def test_stage_preview_lists_newly_blocked(tmp_path: Path):
    root = _project(tmp_path, "prototype")
    result = runner.invoke(app, ["stage", "preview", "launch", str(root)])
    assert result.exit_code == 0, result.output
    assert "새로 막히는 지적 1건" in result.output and "AI-112" in result.output
    assert runner.invoke(app, ["stage", "preview", "beta", str(root)]).exit_code == 2


def test_init_stage_and_existing_yaml(tmp_path: Path):
    assert runner.invoke(app, ["init", str(tmp_path), "--stage", "launch"]).exit_code == 0
    assert "stage: launch" in (tmp_path / ".iron-laws.yml").read_text(encoding="utf-8")
    other = tmp_path / "other"
    other.mkdir()
    (other / ".iron-laws.yaml").write_text("fail_on: LOW\n", encoding="utf-8")
    runner.invoke(app, ["init", str(other)])
    assert not (other / ".iron-laws.yml").exists()  # .yaml이 있어도 새로 만들지 않는다
    assert runner.invoke(app, ["init", str(tmp_path / "x"), "--stage", "beta"]).exit_code == 2


def test_lowering_stage_is_reported_as_weakening(tmp_path: Path):
    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    config = tmp_path / ".iron-laws.yml"
    config.write_text("stage: production\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "c")
    config.write_text("stage: prototype\n", encoding="utf-8")
    assert any("단계를 production에서 prototype로 낮췄습니다" in n for n in policy_changes(config, tmp_path))
    config.write_text("block_review: true\n", encoding="utf-8")
    git("commit", "-qam", "c")
    config.write_text("fail_on: HIGH\n", encoding="utf-8")
    assert any("block_review를 껐습니다" in n for n in policy_changes(config, tmp_path))


def test_launch_blocks_missing_ci_and_readiness_table(tmp_path: Path):
    from iron_laws.architecture.ops import readiness

    root = tmp_path / "svc"
    root.mkdir()
    (root / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n\n@app.route('/items')\ndef items():\n    return 'x'\n", encoding="utf-8")
    (root / ".iron-laws.yml").write_text("stage: prototype\n", encoding="utf-8")
    assert AuditScanner(root).scan().summary.is_passed  # OPS-101(LOW)은 prototype에서 막지 않는다
    (root / ".iron-laws.yml").write_text("stage: launch\n", encoding="utf-8")
    assert not AuditScanner(root).scan().summary.is_passed
    states = {r["rule_id"]: r["state"] for r in readiness(root)}
    assert states["OPS-101"] == "지적 있음" and states["OPS-102"] == "점검함·지적 없음"
    cli = tmp_path / "cli"
    cli.mkdir()
    (cli / "main.py").write_text("import sys\nprint(sys.argv)\n", encoding="utf-8")
    assert {r["rule_id"]: r["state"] for r in readiness(cli)}["OPS-101"] == "해당 없음(웹 라우트 없음)"
