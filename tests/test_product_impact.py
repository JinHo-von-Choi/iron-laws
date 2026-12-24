import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from zipfile import ZipFile

import pytest
from typer.testing import CliRunner

from benchmarks import compare_tools
from benchmarks.product_acceptance import _holdout, _hook
from iron_laws.cli import app
from iron_laws.commands import common
from iron_laws.core.config import ConfigError
from iron_laws.core.pilot import (
    PilotStore,
    assign,
    record_bundle_execution,
    record_review,
    summarize,
)
from iron_laws.core.review_bundle import bundle_digest, compare_review_bundle, replay_command

runner = CliRunner()


def test_competitor_scores_require_target_lines_and_use_a_common_denominator(tmp_path: Path):
    cases = [
        {"dir": "first", "main": "app.py", "rule": "IL-502", "lines": (7, 8), "form": "risky", "split": "holdout"},
        {"dir": "second", "main": "app.py", "helpers": ["helper.py"], "rule": "IL-502", "lines": (7, 8), "form": "risky", "split": "holdout"},
        {"dir": "third", "main": "app.py", "rule": "IL-502", "lines": (7, 8), "form": "benign", "split": "holdout"},
    ]
    archive = tmp_path / "src.zip"
    with ZipFile(archive, "w") as files:
        files.writestr("first/app.py", "")
        files.writestr("second/app.py", "")
        files.writestr("third/app.py", "")
    sarif = tmp_path / "test.sarif"
    sarif.write_text(json.dumps({"runs": [{
        "tool": {"driver": {"rules": [{"id": "path", "properties": {"tags": ["external/cwe/cwe-022"]}}]}},
        "originalUriBaseIds": {
            "%SRCROOT%": {"uri": tmp_path.as_uri() + "/"},
            "third": {"uri": "third/", "uriBaseId": "%SRCROOT%"},
        },
        "results": [
            {"ruleId": "path", "locations": [{"physicalLocation": {
                "artifactLocation": location, "region": {"startLine": first, "endLine": last},
            }}]}
            for location, first, last in [({"uri": "first/app.py"}, 2, 8), ({"uri": "app.py", "uriBaseId": "third"}, 7, 8)]
        ],
    }]}), encoding="utf-8")
    codeql = compare_tools.codeql_findings(tmp_path, tmp_path, cases, archive, sarif)
    assert codeql == {"first": "missed", "second": "unanalyzed", "third": "detected"}
    other = {"first": "missed", "second": "detected", "third": "missed"}
    common = {key for key in other if codeql[key] in compare_tools.ANALYZED}
    assert compare_tools.summarize(cases, other, common)["holdout"]["risky_detected"] == "0/1"
    scores = compare_tools.summarize(cases, codeql, common)["holdout"]
    assert scores["benign_flagged"] == "1/1"
    assert scores["analysis_coverage"] == {"risky": "1/2", "benign": "1/1", "bypass": "0/0"}


def test_semgrep_rule_failure_is_coverage_gap_even_when_file_was_scanned(tmp_path: Path):
    case = {"dir": "project", "main": "app.py", "rule": "IL-502", "lines": (1, 2)}
    data = {"paths": {"scanned": ["app.py"]}, "results": [],
            "errors": [{"type": "Rule parse error", "level": "error"}]}
    assert compare_tools.semgrep_findings(tmp_path, [case], data, rule_cwes={"path": {22}}, source_root=tmp_path / "project") == {"project": "unanalyzed"}


def test_semgrep_requires_the_helper_to_be_analyzed(tmp_path: Path):
    case = {"dir": "project", "main": "app.py", "helpers": ["helper.py"], "rule": "IL-502", "lines": (1, 2)}
    independent = {"dir": "other", "main": "app.py", "rule": "IL-502", "lines": (1, 2)}
    data = {"paths": {"scanned": ["project/app.py", "other/app.py"]}, "results": [],
            "time": {"rules": ["path", "other"], "targets": [
                {"path": "project/app.py", "match_times": [0.1, 0], "parse_times": [0.1, 0]},
                {"path": "other/app.py", "match_times": [0.1, 0], "parse_times": [0.1, 0]},
            ]},
            "errors": [{"type": "Parse error", "level": "error", "path": "project/helper.py"}]}
    cwes = {"path": {22}, "other": {79}}
    assert compare_tools.semgrep_findings(tmp_path, [case, independent], data, rule_cwes=cwes, source_root=tmp_path) == {
        "project": "unanalyzed", "other": "missed",
    }
    data["errors"] = []
    data["paths"]["scanned"].append("project/helper.py")
    assert compare_tools.semgrep_findings(tmp_path, [case, independent], data, rule_cwes=cwes, source_root=tmp_path) == {
        "project": "missed", "other": "missed",
    }
    data["time"]["targets"][1].update(match_times=[0, 0.1], parse_times=[0, 0.1])
    assert compare_tools.semgrep_findings(tmp_path, [case, independent], data, rule_cwes=cwes, source_root=tmp_path) == {
        "project": "missed", "other": "unanalyzed",
    }


def test_competitor_only_counts_ledger_gaps_at_the_target(tmp_path: Path):
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "app.py").write_text("def read(path):\n    return open(path)\n", encoding="utf-8")
    case = {"dir": "project", "main": "app.py", "rule": "IL-502", "lines": (1, 1)}
    hits, _ = compare_tools.run_iron_laws(tmp_path, [case])
    assert hits == {"project": "missed"}
    case["lines"] = (2, 2)
    hits, metadata = compare_tools.run_iron_laws(tmp_path, [case])
    assert hits == {"project": "surfaced"}
    assert metadata["case_evidence"]["project"] == {"review": False, "ledger_gap": True}
    case["rule"] = "IL-501"
    hits, _ = compare_tools.run_iron_laws(tmp_path, [case])
    assert hits == {"project": "missed"}


def test_competitor_semgrep_reuses_pinned_rules_and_continues_after_timeout(tmp_path: Path, monkeypatch):
    import hashlib
    import io

    rules = b"rules: [{id: path, metadata: {cwe: CWE-22}}]\n"
    downloads = []
    invocations = []

    def get_rules(url, *, timeout):
        downloads.append(url)
        return io.BytesIO(rules)

    def run(argv, **kwargs):
        if "--version" in argv:
            return subprocess.CompletedProcess(argv, 0, "test-version", "")
        frozen = Path(argv[argv.index("--config") + 1])
        invocations.append(frozen)
        assert frozen.read_bytes() == rules
        if kwargs["cwd"].name == "first":
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        payload = json.dumps({"paths": {"scanned": ["app.py"]}, "results": [], "errors": [],
                              "time": {"rules": ["path"], "targets": [
                                  {"path": "app.py", "match_times": [0.01], "parse_times": [0]}
                              ]}}).encode()
        return subprocess.CompletedProcess(argv, 0, payload, b"")

    monkeypatch.setattr(compare_tools, "urlopen", get_rules)
    monkeypatch.setattr(compare_tools.subprocess, "run", run)
    cases = [{"dir": name, "main": "app.py", "rule": "IL-502", "lines": (1, 1)} for name in ("first", "second")]
    hits, metadata = compare_tools.run_semgrep(tmp_path, cases, "semgrep")
    assert hits == {"first": "unanalyzed", "second": "missed"}
    assert downloads == [compare_tools.SEMGREP_DEFAULT]
    assert len(invocations) == 2 and invocations[0] == invocations[1]
    assert metadata["config_sha256"] == hashlib.sha256(rules).hexdigest()
    assert (tmp_path / metadata["config_file"]).read_bytes() == rules
    assert metadata["project_timings"]["first"]["failure"] == "timeout"


def test_competitor_cleans_codeql_scratch_after_reading_results(tmp_path: Path, monkeypatch):
    projects = [{"dir": name, "main": "app.py", "lang": "python", "rule": "IL-502", "lines": (1, 1)} for name in ("pass", "fail")]
    scratch = []

    def run(argv, **kwargs):
        if argv[1] == "version":
            return subprocess.CompletedProcess(argv, 0, "test-version", "")
        db = Path(argv[3])
        if argv[2] == "create":
            scratch.append(db.parent)
            db.mkdir()
            with ZipFile(db / "src.zip", "w") as archive:
                archive.writestr("app.py", "pass\n")
            status = int(any(arg.endswith("/fail") for arg in argv if arg.startswith("--source-root=")))
            return subprocess.CompletedProcess(argv, status, "", "")
        sarif = Path(next(value.removeprefix("--output=") for value in argv if value.startswith("--output=")))
        sarif.write_text('{"runs": []}', encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(compare_tools.subprocess, "run", run)
    hits, details = compare_tools.run_codeql(tmp_path, projects, "codeql")
    assert hits == {"pass": "missed", "fail": "unanalyzed"}
    assert details["project_failures"]["fail"]["phase"] == "db_create"
    assert len(scratch) == 2 and all(not directory.exists() for directory in scratch)


def test_competitor_returns_failure_and_preserves_missing_comparison(tmp_path: Path, monkeypatch):
    cases = [{"dir": "one", "split": "holdout", "form": "benign"}]
    monkeypatch.setattr(compare_tools, "materialize", lambda *_: cases)
    monkeypatch.setattr(compare_tools, "run_iron_laws", lambda *_: ({"one": "missed"}, {}))
    monkeypatch.setattr(compare_tools, "run_semgrep", lambda *_: ({"one": "unanalyzed"}, {"failure": "rules_unavailable"}))
    output = tmp_path / "raw.json"
    assert compare_tools.main(tmp_path, "semgrep", None, output) == 2
    result = json.loads(output.read_text())
    assert result["comparison"] == {"status": "no_common_cases", "common_cases": 0}
    assert result["results"]["semgrep"]["failure"] == "rules_unavailable"
    monkeypatch.setattr(compare_tools, "run_iron_laws", lambda *_: ({"one": "unanalyzed"}, {}))
    assert compare_tools.main(tmp_path, None, None, output) == 2
    assert json.loads(output.read_text())["comparison"] == {"status": "no_analyzed_cases", "common_cases": 0}


def test_competitor_reports_time_for_common_cases_without_json(tmp_path: Path, monkeypatch, capsys):
    cases = [
        {"dir": "shared", "split": "holdout", "form": "benign"},
        {"dir": "other", "split": "holdout", "form": "benign"},
    ]
    monkeypatch.setattr(compare_tools, "materialize", lambda *_: cases)
    monkeypatch.setattr(compare_tools, "run_iron_laws", lambda *_: (
        {"shared": "missed", "other": "missed"}, {"project_timings": {"shared": {"analysis_seconds": 1}, "other": {"analysis_seconds": 99}}},
    ))
    monkeypatch.setattr(compare_tools, "run_codeql", lambda *_: (
        {"shared": "missed", "other": "unanalyzed"}, {"project_timings": {"shared": {"analysis_seconds": 2, "db_create_seconds": 3}}},
    ))
    assert compare_tools.main(tmp_path, None, "codeql", None) == 0
    stdout = capsys.readouterr().out
    assert "'analysis_seconds': 2, 'preparation_seconds': 3" in stdout
    assert "99" not in stdout
    cases[1]["form"] = "risky"
    result = tmp_path / "comparison.json"
    assert compare_tools.main(tmp_path, None, "codeql", result) == 2
    assert json.loads(result.read_text())["comparison"] == {
        "status": "incomplete_common_forms", "common_cases": 1, "missing_forms": ["risky"],
        "comparable_cases": 1, "complete_groups": 1, "complete_holdout_groups": 1,
    }


def test_competitor_rejects_mixed_holdout_forms_and_uses_a_fresh_run(tmp_path, monkeypatch):
    cases = [
        {"dir": folder, "id": case, "split": split, "form": form}
        for split, case in [("dev", "control"), ("holdout", "a"), ("holdout", "b")]
        for form in ("risky", "benign") for folder in (f"{case}-{form}",)
    ]
    monkeypatch.setattr(compare_tools, "materialize", lambda *_: cases)
    monkeypatch.setattr(compare_tools, "run_iron_laws", lambda *_: ({case["dir"]: "missed" for case in cases}, {}))
    analyzed = {directory: "missed" for directory in ("control-risky", "control-benign", "a-risky", "b-benign")}
    monkeypatch.setattr(compare_tools, "run_codeql", lambda *_: (analyzed, {}))
    output = tmp_path / "comparison.json"

    assert compare_tools.main(tmp_path, None, "codeql", output) == 2
    report = json.loads(output.read_text())
    assert report["comparison"]["status"] == "no_complete_holdout_groups"
    assert report["comparison"]["comparable_cases"] == 2
    assert report["results"]["iron-laws"]["holdout"]["risky_detected"] == "0/0"
    assert compare_tools.main(tmp_path, None, "codeql", output) == 2
    rerun = json.loads(output.read_text())
    assert (tmp_path / report["run_directory"]).is_dir()
    assert report["run_directory"] != rerun["run_directory"]


def test_competitor_saves_other_results_when_semgrep_version_cannot_run(tmp_path: Path, monkeypatch):
    cases = [{"dir": "one", "split": "holdout", "form": "benign"}]
    monkeypatch.setattr(compare_tools, "materialize", lambda *_: cases)
    monkeypatch.setattr(compare_tools, "run_iron_laws", lambda *_: ({"one": "missed"}, {}))
    output = tmp_path / "raw.json"
    command = f'"{tmp_path / "missing semgrep"}"'
    assert compare_tools.main(tmp_path, command, None, output) == 2
    result = json.loads(output.read_text())["results"]
    assert result["iron-laws"]["per_case"] == {"one": "missed"}
    assert result["semgrep"]["failure"] == "version_unavailable"
    assert result["semgrep"]["failure_reason"] == "execution_error"


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.test", *args],
        cwd=root, check=True, capture_output=True,
    )


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "Store.java").write_text("class Store { int get() { return 1; } }\n")
    (root / "Controller.java").write_text("class Controller { Store store; }\n")
    (root / "Entry.java").write_text("class Entry { Controller controller; }\n")
    (root / "Other.java").write_text("class Other {}\n")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    return root


def test_batch_audit_reloads_source_and_reports_each_exit_code(tmp_path: Path):
    root = _repo(tmp_path)
    config = tmp_path / "rules.yml"
    policy = "enabled_rules: [ARC-201, ARC-202]\nlimits:\n  max_function_lines: 1\n"
    config.write_text(policy, encoding="utf-8")
    command = [sys.executable, "-c", "from iron_laws import main; main()", "audit", str(root),
               "--config", str(config), "--format", "json", "--cache-dir", str(tmp_path / "cache")]
    with subprocess.Popen([*command, "--batch"], text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        def scan():
            process.stdin.write("scan\n")
            process.stdin.flush()
            return json.loads(process.stdout.readline())

        first = scan()
        assert first["exit_code"] == 0
        assert scan()["report"]["metadata"]["incremental"]["hits"] > 0
        source = root / "Store.java"
        original = source.stat()
        source.write_text("class Store { int get() {\nreturn 2; } }\n", encoding="utf-8")
        os.utime(source, ns=(original.st_atime_ns, original.st_mtime_ns))
        assert source.stat().st_size == original.st_size
        config.write_text("limits: invalid\n", encoding="utf-8")
        assert scan() == {"exit_code": 2, "report": None}
        config.write_text(policy, encoding="utf-8")
        second = scan()
        process.stdin.close()
        assert process.wait(timeout=15) == 2
    full = subprocess.run(command, capture_output=True, check=True, text=True)
    expected = json.loads(full.stdout)
    assert second["exit_code"] == 0
    assert first["report"]["execution"]["code_digest"] != second["report"]["execution"]["code_digest"]
    assert any(row["rule_id"] == "ARC-201" and row["file_path"] == "Store.java" for row in second["report"]["violations"])
    for key in ("summary", "violations", "coverage_ledger", "diagnostics", "approval_checks"):
        assert second["report"][key] == expected[key]


def _audit(root: Path, *args: str) -> dict:
    result = runner.invoke(app, ["audit", str(root), "--format", "json", *args])
    assert result.exit_code in (0, 1), result.output
    return json.loads(result.stdout)


def test_impact_walks_removed_and_renamed_classes_and_keeps_the_full_verdict(tmp_path: Path):
    root = _repo(tmp_path)
    _git(root, "mv", "Store.java", "Replacement.java")
    (root / "Replacement.java").write_text("class Replacement { int get() { return 2; } }\n")
    whole = _audit(root)
    impacted = _audit(root, "--impact-since", "HEAD")
    scope = impacted["metadata"]["impact"]
    assert scope["changed_paths"] == ["Replacement.java", "Store.java"]
    assert scope["affected_paths"] == ["Controller.java", "Entry.java", "Replacement.java"]
    assert scope["mode"] == "java_references" and scope["baseline"] == scope["candidate_head"]
    assert impacted["violations"] == whole["violations"] and impacted["summary"] == whole["summary"]
    bundle = runner.invoke(app, ["review-bundle", str(root), "--impact-since", "HEAD", "--format", "json"])
    data = json.loads(bundle.stdout)
    assert {row["subject"] for row in data["changed_premises"] if row["kind"] == "affected_file"} == {"Controller.java", "Entry.java"}
    (root / "pom.xml").write_text("<project/>\n")
    assert _audit(root, "--impact-since", "HEAD")["metadata"]["impact"]["mode"] == "full"


def test_rule_cache_reuses_unchanged_files_and_rebuilds_corrupt_or_changed_entries(tmp_path: Path):
    root = _repo(tmp_path)
    (root / ".iron-laws.yml").write_text("enabled_rules: [ARC-201, ARC-202]\nlimits:\n  max_function_lines: 2\n  parallel_min_files: 1\n  max_workers: 2\n")
    source = root / "Store.java"
    source.write_text("class Store { int get() {\n  int n = 1;\n  return n;\n} }\n")
    directory = tmp_path / "rule cache"
    args = ("--cache-dir", str(directory))
    cold, warm = _audit(root, *args), _audit(root, *args)
    assert cold["metadata"]["incremental"]["misses"] > 0
    assert warm["metadata"]["incremental"]["misses"] == 0 and warm["metadata"]["incremental"]["hits"] > 0
    assert cold["violations"] == warm["violations"] == _audit(root)["violations"]
    assert cold["violations"]
    database, = directory.glob("*/entries.sqlite3")
    with sqlite3.connect(database) as connection:
        changed = connection.execute("UPDATE entries SET payload = ?", (b"broken",))
        assert changed.rowcount > 0
    source.write_text("class Store { int get() { return 4; } }\n")
    repaired = _audit(root, *args)
    assert repaired["metadata"]["incremental"]["misses"] > 0 and repaired["violations"] == _audit(root)["violations"]
    assert runner.invoke(app, ["audit", str(root), "--cache-dir", str(root / "untrusted")]).exit_code == 2


def test_impact_keeps_the_base_commit_when_the_branch_moves(tmp_path: Path, monkeypatch):
    root = _repo(tmp_path)
    baseline = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    _git(root, "branch", "moving-base", baseline)
    (root / "Store.java").write_text("class Store { int get() { return 2; } }\n")
    _git(root, "commit", "-qam", "update store")
    changed_files = common._changed_files

    def move_after_diff(path, ref, *, include_removed=False):
        changed = changed_files(path, ref, include_removed=include_removed)
        _git(root, "branch", "-f", "moving-base", "HEAD")
        return changed

    monkeypatch.setattr(common, "_changed_files", move_after_diff)
    scope = _audit(root, "--impact-since", "moving-base")["metadata"]["impact"]
    assert scope["baseline"] == baseline and scope["changed_paths"] == ["Store.java"]


def test_bundle_replay_checks_policy_and_snapshot(tmp_path: Path):
    root = _repo(tmp_path)
    store_path = tmp_path / "pilot.jsonl"
    store = PilotStore(store_path)
    assignment = assign(store, "team", "one", "normal", 7)
    pr = "one" if assignment["arm"] == "bundle" else "two"
    if pr == "two":
        assert assign(store, "team", pr, "normal", 7)["arm"] == "bundle"
    baseline = tmp_path / "review.json"
    args = ["review-bundle", str(root), "--format", "json", "--impact-since", "HEAD", "--pilot-store", str(store_path)]
    pilot_args = [*args, "--pilot-pr", pr]
    original = runner.invoke(app, pilot_args)
    assert original.exit_code == 0, original.output
    baseline.write_text(original.stdout)
    copied_args = json.loads(original.stdout)["reproduction"]["argv"][1:]
    assert copied_args[-2:] == ["--pilot-pr", pr]
    compared = runner.invoke(app, [*copied_args, "--compare-to", str(baseline)])
    assert compared.exit_code == 0, compared.output
    replay = json.loads(compared.stdout)
    assert replay["replay"] == {"reference_digest": bundle_digest(json.loads(baseline.read_text())), "reproduced": True, "differences": []}
    assert replay["reproduction"]["argv"][2] == str(root)
    assert replay["reproduction"]["candidate_commit"] == subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    replay_path = tmp_path / "replayed.json"
    replay_path.write_text(compared.stdout)
    flags = ["pilot", "record", pr, "--minutes", "5", "--store", str(store_path), "--bundle", str(baseline), "--replay", str(replay_path)]
    assert runner.invoke(app, flags).exit_code == 0
    assert summarize(store)["product_evidence"]["replay"]["verified"] == 1
    (root / "Store.java").write_text("class Store { int get() { return 3; } }\n")
    assert runner.invoke(app, pilot_args).exit_code == 2
    assert runner.invoke(app, [*pilot_args, "--compare-to", str(baseline)]).exit_code == 2
    compared = runner.invoke(app, [*args, "--compare-to", str(baseline)])
    assert compared.exit_code == 1
    assert "code_digest" in json.loads(compared.stdout)["replay"]["differences"]
    _git(root, "commit", "-qam", "candidate moved")
    refused = runner.invoke(app, [*pilot_args, "--compare-to", str(baseline)])
    assert refused.exit_code == 2, refused.output
    assert sum(row["kind"] == "bundle_replayed" for row in store.records()) == 1


def test_pilot_replay_rechecks_current_issue_after_waiting_for_the_writer(tmp_path: Path, monkeypatch):
    writer = PilotStore(tmp_path / "pilot.jsonl")
    reader = PilotStore(writer.path)
    assigned = assign(writer, "team", "one", "normal", 7)
    if assigned["arm"] != "bundle":
        assigned = assign(writer, "team", "two", "normal", 7)
    pr, commit = assigned["pr"], "a" * 40
    original, replacement = {"value": "old"}, {"value": "new"}
    record_bundle_execution(writer, pr, commit, original)
    replayed = {**original, "replay": {"reference_digest": bundle_digest(original), "reproduced": True, "differences": []}}
    writer_ready, release_writer, reader_ready, reader_checked = Event(), Event(), Event(), Event()
    append = writer._append_locked
    read = reader.records

    def delayed_append(row):
        writer_ready.set()
        assert release_writer.wait(5)
        append(row)

    def replay():
        reader_ready.set()
        record_bundle_execution(reader, pr, commit, replayed)

    def observe_read():
        reader_checked.set()
        return read()

    monkeypatch.setattr(writer, "_append_locked", delayed_append)
    monkeypatch.setattr(reader, "records", observe_read)
    with ThreadPoolExecutor(max_workers=2) as pool:
        issued = pool.submit(record_bundle_execution, writer, pr, commit, replacement)
        try:
            assert writer_ready.wait(5)
            replayed_future = pool.submit(replay)
            assert reader_ready.wait(5)
            assert not reader_checked.wait(0.2)
        finally:
            release_writer.set()
        issued.result(timeout=5)
        with pytest.raises(ConfigError, match="원본 검토 묶음"):
            replayed_future.result(timeout=5)
    assert not any(row["kind"] == "bundle_replayed" for row in reader.records())


def test_pilot_rejects_concurrent_duplicate_reviews(tmp_path: Path, monkeypatch):
    first = PilotStore(tmp_path / "reports" / "pilot.jsonl")
    second = PilotStore(first.path)
    assign(first, "team", "pr", "normal", 7)
    ready, release, second_checked = Event(), Event(), Event()
    append, read = first._append_locked, second.records

    def delayed_append(row):
        ready.set()
        assert release.wait(5)
        append(row)

    def observe_read():
        second_checked.set()
        return read()

    monkeypatch.setattr(first, "_append_locked", delayed_append)
    monkeypatch.setattr(second, "records", observe_read)
    with ThreadPoolExecutor(max_workers=2) as pool:
        recorded = pool.submit(record_review, first, "pr", 5)
        try:
            assert ready.wait(5)
            duplicate = pool.submit(record_review, second, "pr", 6)
            assert not second_checked.wait(0.2)
        finally:
            release.set()
        recorded.result(timeout=5)
        with pytest.raises(ConfigError, match="이미 검토 결과"):
            duplicate.result(timeout=5)
    assert len([row for row in first.records() if row["kind"] == "review"]) == 1


def test_pilot_replays_same_number_independently_in_two_projects(tmp_path: Path):
    root = _repo(tmp_path)
    ledger_path = tmp_path / "pilot.jsonl"
    store = PilotStore(ledger_path)
    for project in ("alpha", "beta"):
        assigned = runner.invoke(app, ["pilot", "assign", "42", "--project", project, "--team", "team",
                                       "--stratum", project, "--store", str(ledger_path)])
        assert assigned.exit_code == 0 and assigned.stdout.strip() == "bundle", assigned.output
    base = ["review-bundle", str(root), "--format", "json", "--pilot-store", str(ledger_path), "--pilot-pr", "42"]
    assert runner.invoke(app, base).exit_code == 2
    for project in ("alpha", "beta"):
        initial = runner.invoke(app, [*base, "--project", project])
        assert initial.exit_code == 0, initial.output
        reference = tmp_path / f"{project}.json"
        reference.write_text(initial.stdout, encoding="utf-8")
        bundle = json.loads(initial.stdout)
        replay = runner.invoke(app, [*bundle["reproduction"]["argv"][1:], "--compare-to", str(reference)])
        assert replay.exit_code == 0 and json.loads(replay.stdout)["replay"]["reproduced"], replay.output
        recorded = runner.invoke(app, ["pilot", "record", "42", "--minutes", "5", "--project", project, "--store", str(ledger_path)])
        assert recorded.exit_code == 0, recorded.output
    result = summarize(store)["product_evidence"]
    assert result["projects"] == result["reviews"] == result["replay"]["verified"] == 2


def test_replay_command_keeps_windows_spaces_and_apostrophes_in_one_argument():
    argv = ["iron-laws", "review-bundle", "C:/Team Files/O'Brien"]
    assert replay_command(argv, windows=True) == "& 'iron-laws' 'review-bundle' 'C:/Team Files/O''Brien'"


def test_bundle_replay_detects_different_findings_and_gate_in_an_unchanged_snapshot(tmp_path: Path):
    root = _repo(tmp_path)
    (root / ".iron-laws.yml").write_text("fail_on: LOW\nblock_review: true\nenabled_rules: [ARC-201]\nlimits:\n  max_function_lines: 2\n")
    (root / "Store.java").write_text("class Store { int get() {\n  int first = 1;\n  int second = 2;\n  return first + second;\n} }\n")
    args = ["review-bundle", str(root), "--format", "json"]
    original = runner.invoke(app, args)
    assert original.exit_code == 1, original.output
    reference = json.loads(original.stdout)
    assert reference["reproduction"]["command"].endswith("--format json")
    saved = tmp_path / "reference.json"
    saved.write_text(original.stdout)
    assert runner.invoke(app, [*args, "--compare-to", str(saved)]).exit_code == 0
    assert reference["findings"][0]["rule_id"] == "ARC-201" and reference["findings"][0]["finding_id"]
    finding = reference["findings"][0]
    finding["confidence"] = "CONFIRMED" if finding["confidence"] == "REVIEW" else "REVIEW"
    reference["run"]["is_passed"] = not reference["run"]["is_passed"]
    saved.write_text(json.dumps(reference))
    result = runner.invoke(app, [*args, "--compare-to", str(saved)])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["replay"]["differences"] == ["findings", "is_passed"]


def test_bundle_includes_structure_history_and_external_performance_evidence(tmp_path: Path):
    root = _repo(tmp_path)
    (root / ".iron-laws.yml").write_text("enabled_rules: [ARC-201]\nlimits:\n  max_function_lines: 2\n")
    (root / "Store.java").write_text("class Store { int get() {\n  int first = 1;\n  int second = 2;\n  return first + second;\n} }\n")
    trend = runner.invoke(app, ["architecture", str(root), "--trend"])
    assert trend.exit_code == 0, trend.output
    history = root / ".iron-laws-health.jsonl"
    prior = json.loads(history.read_text())
    with history.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({**prior, "ruleset": "another-ruleset", "commit": "unrelated"}) + "\n")
    metrics = tmp_path / "metrics.json"
    sample = {"p50_seconds": 0.2, "p95_seconds": 0.3, "peak_rss_mb": 20.0}
    metrics.write_text(json.dumps({"runs_per_mode": 3, "verdict_parity": True, "results": {"full": sample, "cache_and_impact": sample}}))
    result = runner.invoke(app, ["review-bundle", str(root), "--format", "json", "--performance-evidence", str(metrics),
                                 "--architecture-history", str(root / ".iron-laws-health.jsonl"), "--impact-since", "HEAD"])
    assert result.exit_code in (0, 1), result.output
    bundle = json.loads(result.stdout)
    assert any(row["rule_id"] == "ARC-201" and row["file"] == "Store.java" for row in bundle["structural_changes"])
    evidence = bundle["supplemental"]
    assert evidence["architecture_trend"]["status"] == "compared"
    assert evidence["architecture_trend"]["prior_commit"] == prior["commit"]
    assert evidence["performance"]["results"]["full"]["p95_seconds"] == 0.3
    metrics.write_text(json.dumps({"runs_per_mode": 3, "verdict_parity": False, "results": {"full": sample, "cache_and_impact": sample}}))
    markdown = runner.invoke(app, ["review-bundle", str(root), "--performance-evidence", str(metrics)])
    assert "판정 불일치" in markdown.stdout


def test_holdout_counts_disabled_and_excluded_cases_as_unanalyzed(tmp_path: Path):
    root = _repo(tmp_path)
    development = tmp_path / "development"
    development.mkdir()
    (development / "Different.java").write_text("class Different {}\n")
    (root / ".iron-laws.yml").write_text("enabled_rules: [ARC-201, AIA-102]\nexcludes: [Other.java]\n")
    manifest = tmp_path / "cases.json"
    manifest.write_text(json.dumps({"cases": [
        {"id": "development", "split": "development", "family": "different", "project": "development"},
        {"id": "safe", "split": "holdout", "family": "store", "pair": "first", "project": "project",
         "file": "Store.java", "vulnerable": False, "rules": ["ARC-201"]},
        {"id": "excluded", "split": "holdout", "family": "store", "pair": "first", "project": "project",
         "file": "Other.java", "vulnerable": True, "rules": ["ARC-201"]},
        {"id": "disabled", "split": "holdout", "family": "store", "pair": "second", "project": "project",
         "file": "Controller.java", "vulnerable": False, "rules": ["ARC-202"]},
        {"id": "inapplicable", "split": "holdout", "family": "store", "pair": "third", "project": "project",
         "file": "Entry.java", "vulnerable": False, "rules": ["AIA-102"]},
    ]}))
    result = _holdout(manifest)
    assert result["outcomes"] == {"safe": "TN", "excluded": "unanalyzed", "disabled": "unanalyzed", "inapplicable": "unanalyzed"}
    assert result["targets_met"] is False


def test_hook_benchmark_requires_the_edit_to_be_checked(tmp_path: Path):
    root = _repo(tmp_path)
    assert _hook(root, "Store.java", runs=1)["hook_exit_code"] == 0
    (root / ".iron-laws.yml").write_text("excludes: [Store.java]\n")
    with pytest.raises(ValueError, match="편집 파일 점검을 완료"):
        _hook(root, "Store.java", runs=1)


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or sys.platform == "win32", reason="Unix 소켓 필요")
def test_warm_hook_checks_the_same_file_and_refuses_other_project_paths(tmp_path: Path):
    root = _repo(tmp_path)
    command = [sys.executable, "-c", "from iron_laws import main; main()", "hook", "claude-code"]
    with tempfile.TemporaryDirectory(prefix="ilw-") as directory:
        endpoint = Path(directory) / "hook.sock"
        server = subprocess.Popen([*command, "--serve", "--worker", str(endpoint), "--idle", "20"], cwd=root)
        try:
            deadline = time.monotonic() + 10
            while not endpoint.exists() and server.poll() is None and time.monotonic() < deadline:
                time.sleep(.02)
            assert endpoint.exists()
            assert _hook(root, "Store.java", 1, endpoint)["hook_exit_code"] == _hook(root, "Store.java", 1)["hook_exit_code"]
            (root / ".iron-laws.yml").write_text("block_review: true\nenabled_rules: [ARC-201]\nlimits:\n  max_function_lines: 2\n")
            (root / "Store.java").write_text("class Store { int get() {\n  int prior = 1;\n  return prior + 2;\n} }\n")
            edited = json.dumps({"cwd": str(root), "tool_input": {"file_path": "Store.java"}})
            cold = subprocess.run([*command, "--fail-on", "LOW"], input=edited, text=True, capture_output=True, check=False)
            warm = subprocess.run([*command, "--fail-on", "LOW", "--worker", str(endpoint)], input=edited, text=True, capture_output=True, check=False)
            assert cold.returncode == warm.returncode == 2 and cold.stderr == warm.stderr
            assert "ARC-201" in warm.stderr
            request = json.dumps({"cwd": str(tmp_path), "tool_input": {"file_path": "outside.java"}})
            response = subprocess.run([*command, "--worker", str(endpoint), "--json-status"], input=request, text=True, capture_output=True, check=False)
            assert response.returncode == 2 and json.loads(response.stdout)["checked_files"] == []
        finally:
            if server.poll() is None:
                server.send_signal(signal.SIGINT)
            server.wait(timeout=10)
        assert not endpoint.exists()


def test_holdout_rejects_overlapping_windows_even_with_different_rule_labels(tmp_path: Path):
    root = _repo(tmp_path)
    (root / "Store.java").write_text("class Store {\n  int get() { return 1; }\n}\n")
    development = tmp_path / "development"
    development.mkdir()
    (development / "Different.java").write_text("class Different {}\n")
    manifest = tmp_path / "cases.json"
    holdout = {"split": "holdout", "family": "store", "project": "project", "file": "Store.java", "vulnerable": True}
    manifest.write_text(json.dumps({"cases": [
        {"id": "dev", "split": "development", "family": "develop", "project": "development"},
        {**holdout, "id": "one", "pair": "first", "rules": ["ARC-201"], "lines": [1, 2]},
        {**holdout, "id": "two", "pair": "second", "rules": ["ARC-202"], "lines": [2, 3]},
    ]}))
    with pytest.raises(ValueError, match="겹치는 줄 범위"):
        _holdout(manifest)


@pytest.mark.parametrize(("variant", "reason"), [
    ("project", "프로젝트 경로"), ("identical", "소스 스냅샷"), ("new-file", "같은 내용의 파일"),
])
def test_holdout_rejects_relabeling_a_development_project(tmp_path: Path, variant: str, reason: str):
    root = _repo(tmp_path)
    if variant != "project":
        shutil.copytree(root, tmp_path / "copied", ignore=shutil.ignore_patterns(".git"))
    if variant == "new-file":
        (tmp_path / "copied" / "Addition.java").write_text("class Addition {}\n")
    manifest = tmp_path / "cases.json"
    manifest.write_text(json.dumps({"cases": [
        {"id": "dev", "split": "development", "family": "dev", "project": "project"},
        {"id": "locked", "split": "holdout", "family": "renamed", "pair": "pair", "project": "project" if variant == "project" else "copied",
         "file": "Store.java", "vulnerable": False, "rules": ["ARC-201"]},
    ]}))
    with pytest.raises(ValueError, match=reason):
        _holdout(manifest)


def test_pilot_product_metrics_require_completed_replays_and_real_project_labels(tmp_path: Path):
    store = PilotStore(tmp_path / "pilot.jsonl")
    plain = PilotStore(tmp_path / "plain.jsonl")
    root = _repo(tmp_path)
    report = runner.invoke(app, ["review-bundle", str(root), "--format", "json"])
    assert report.exit_code == 0, report.output
    template = json.loads(report.stdout)
    for i in range(30):
        pr = str(i)
        assigned = assign(store, f"team-{i % 2}", pr, "normal", 7, project=f"project-{i % 3}")
        assign(plain, f"team-{i % 2}", pr, "normal", 7, project=f"project-{i % 3}")
        bundle = assigned["arm"] == "bundle"
        if bundle:
            original = {**template, "run": {**template["run"], "run_id": pr}}
            replayed = {**original, "replay": compare_review_bundle(original, original)}
            commit = f"{i:040x}"
            record_bundle_execution(store, pr, commit, original)
            record_bundle_execution(store, pr, commit, replayed)
            record_review(store, pr, 7, bundle=original, replayed_bundle=replayed)
            record_review(plain, pr, 7, bundle=original, replayed_bundle=replayed)
        else:
            record_review(store, pr, 12)
            record_review(plain, pr, 12)
    assert summarize(plain)["product_evidence"]["replay"]["verified"] == 0
    assert summarize(plain)["product_evidence"]["status"] == "insufficient"
    evidence = summarize(store)["product_evidence"]
    assert evidence["status"] == "targets_met" and evidence["reviews"] == 30 and evidence["projects"] == 3
    assert evidence["replay"]["rate"] == 1.0
    row = assign(store, "team-3", "open", "normal", 2, project="project-1")
    if row["arm"] == "bundle":
        record_review(store, "open", 8)
    else:
        record_review(store, "open", 12)
        assert assign(store, "team-3", "open-bundle", "normal", 2, project="project-1")["arm"] == "bundle"
        record_review(store, "open-bundle", 8)
    assert summarize(store)["product_evidence"]["status"] == "insufficient"
