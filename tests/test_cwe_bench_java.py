import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from benchmarks import cwe_bench_java as bench
from iron_laws.core.models import InterestPoint, IronLaw, Severity, Violation


def _store_case(tmp_path: Path, source: Path) -> tuple[dict, Path, Path]:
    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-c", "user.name=Test", "-c", "user.email=test@example.test", *args],
                                       cwd=source, text=True).strip()

    git("init", "-q")
    git("add", ".")
    git("commit", "-qm", "fixture")
    sha = git("rev-parse", "HEAD")
    work = tmp_path / "work"
    cache = work / "sample" / sha[:12]
    shutil.copytree(source, cache)
    return {"project_slug": "sample", "cwe_id": "CWE-022", "github_url": "", "buggy_commit_id": sha, "fix_commit_ids": sha}, work, cache


@pytest.mark.parametrize(
    ("labels", "pair", "reason"),
    [
        (["src/main/java/Sample.java", "src/test/java/SampleTest.java"], "FN/TN", None),
        (["src/test/java/SampleTest.java"], None, "test_methods_only"),
        (["src/main/java/Sample.java", "target/Hidden.java"], None, "coverage_gap"),
    ],
)
def test_cwe_java_scores_complete_production_scope(tmp_path: Path, labels, pair, reason):
    root = tmp_path / "repo"
    for label in labels:
        path = root / label
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("class Sample {\n  int first() { return 1; }\n  int second() { return 2; }\n}\n", encoding="utf-8")
    case, work, _ = _store_case(tmp_path, root)
    methods = [bench.MethodTarget(label, method) for label in labels for method in ("first", "second")]
    assert bench.method_ranges(root, methods)[labels[0]] == [(2, 2), (3, 3)]
    result = bench.evaluate(case, methods, work, False, scan_workers=1)
    assert result.get("pair") == pair
    assert result.get("buggy_reason") == result.get("fixed_reason") == reason
    if "src/test/java/SampleTest.java" in labels:
        assert result["buggy_test_files"] == result["fixed_test_files"] == ["src/test/java/SampleTest.java"]


def test_cwe_java_excludes_a_partially_located_method_set(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    source = root / "Sample.java"
    source.write_text("class Sample { int present() { return 1; } }\n", encoding="utf-8")
    case, work, _ = _store_case(tmp_path, root)
    methods = [bench.MethodTarget(source.name, name) for name in ("present", "missing")]
    result = bench.evaluate(case, methods, work, False, scan_workers=1)
    assert "pair" not in result
    assert result["buggy_reason"] == result["fixed_reason"] == "coverage_gap"
    assert result["buggy_missing_methods"] == result["fixed_missing_methods"] == [{"file": "Sample.java", "method": "missing"}]


def test_cwe_java_targets_the_declaring_class_and_overload(tmp_path: Path):
    source = tmp_path / "Sample.java"
    source.write_text("""class Sample {
    void find(int value) {}
    void find(String... names) {}
    void find(@Hint("a,b") java . util . Map<String, Integer> values) {}
}
class Other {
    void find(String... names) {}
}
""", encoding="utf-8")
    targets = [bench.MethodTarget(source.name, "find", "Sample", signature) for signature in (
        "void find(@Hint(\"c,d\") String...)", "void find(final @Hint(\"a,b\") java . util . Map<String, Integer> values)",
    )]
    assert bench.method_ranges(tmp_path, targets) == {source.name: [(3, 3), (4, 4)]}
    for target in (bench.MethodTarget(source.name, "find", "Sample"), bench.MethodTarget(source.name, "find", signature="void find(String...)")):
        ranges, missing = bench._method_coverage(tmp_path, [target])
        assert ranges == {}
        assert missing[0]["reason"] == "method_ambiguous"
    lossy = bench.MethodTarget(source.name, "find", "Sample", "void find(String)", "a" * 40, (3, 3))
    spans, missing = bench._method_coverage(tmp_path, [lossy], "a" * 40)
    assert [s.lines for s in spans[source.name]] == [(3, 3)] and not missing
    assert bench._method_coverage(tmp_path, [lossy], "b" * 40)[0] == {}
    conflict = bench.MethodTarget(source.name, "find", "Sample", "void find(int)", "a" * 40, (3, 3))
    spans, missing = bench._method_coverage(tmp_path, [conflict], "a" * 40)
    assert not spans and missing[0]["reason"] == "method_label_conflict"
    outside = bench.MethodTarget(source.name, "find", "Sample", "void find(int)", "a" * 40, (5, 5))
    spans, missing = bench._method_coverage(tmp_path, [outside], "a" * 40)
    assert not spans and missing[0]["reason"] == "method_label_conflict"
    assert bench._method_coverage(tmp_path, [outside], "b" * 40)[0]


def test_cwe_java_bounded_worker_uses_the_commit_objects(tmp_path: Path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    src = root / "Sample.java"
    src.write_text("class Sample { int present() { return 1; } }\n", encoding="utf-8")
    case, work, cache = _store_case(tmp_path, root)
    (cache / src.name).write_text("class Modified {}\n", encoding="utf-8")
    (cache / "LocalOnly.java").write_text("class LocalOnly {}\n", encoding="utf-8")
    target = bench.MethodTarget(src.name, "present", "Sample", "int present()", case["buggy_commit_id"], (1, 1))
    result = bench._bounded_case(case, [target], work, False, "web", 1, 20)
    assert result["pair"] == "FN/TN"
    assert bench._bounded_case(case, [target], work, False, "web", 1, 20, target_rules_only=True) == result
    published = cache.parent / "_snapshots" / case["buggy_commit_id"]
    with monkeypatch.context() as patches:
        patches.setattr(bench, "_materialize_snapshot", lambda *_: pytest.fail("검증된 사본을 다시 만들었습니다"))
        assert bench._verified_snapshot(cache, case["buggy_commit_id"], tmp_path / "unused") == published
    corrupt = published / src.name
    corrupt.chmod(0o644)
    corrupt.write_text("class Corrupt {}\n", encoding="utf-8")
    clean = bench._verified_snapshot(cache, case["buggy_commit_id"], tmp_path / "fallback")
    assert clean != published and (clean / src.name).read_bytes() == src.read_bytes()
    with monkeypatch.context() as patches:
        patches.setattr(bench, "_materialize_snapshot", lambda *_: pytest.fail("복구 사본을 다시 만들었습니다"))
        assert bench._verified_snapshot(cache, case["buggy_commit_id"], tmp_path / "fallback2") == clean
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    bench._materialize_snapshot(cache, case["buggy_commit_id"], snapshot)
    assert list(snapshot.iterdir()) == [snapshot / src.name]
    assert (snapshot / src.name).read_bytes() == src.read_bytes()


def test_cwe_java_timeout_keeps_the_finished_side(tmp_path: Path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "Sample.java").write_text("class Sample { int present() { return 1; } }", encoding="utf-8")
    case, work, _ = _store_case(tmp_path, root)
    target = bench.MethodTarget("Sample.java", "present")
    output = tmp_path / "checkpoints"
    output.mkdir()
    report = bench._evaluate_snapshots(case, [target], work, False, "web", 1, output, save_completed_sides=True)
    assert report["pair"] == "FN/TN"
    finished = (output / "buggy-completed.json").read_text(encoding="utf-8")
    worker = f"""import sys
from pathlib import Path
from time import sleep
folder = Path(sys.argv[1])
(folder / 'buggy-completed.json').write_text({finished!r}, encoding='utf-8')
(folder / '.fixed-completed.tmp').write_text('{{"fixed":"TN"}}', encoding='utf-8')
sleep(30)
"""
    monkeypatch.setattr(bench, "_CASE_WORKER", worker)
    assert bench._bounded_case(case, [target], work, False, "web", 1, 2) == {
        "cwe": "CWE-022", "buggy": "FN", "buggy_all": "FN", "fixed": "unanalyzed", "fixed_reason": "case_timeout",
    }


def test_cwe_java_reports_the_file_that_blocked_scanning(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "Sample.java").write_text("class Sample { void present() {} }", encoding="utf-8")
    (root / "Large.java").write_text("/*" + " " * 1_000_000 + "*/\nclass Large {}", encoding="utf-8")
    case, work, _ = _store_case(tmp_path, root)

    result = bench.evaluate(case, [bench.MethodTarget("Sample.java", "present")], work, False, "web", 1, True)

    assert result["buggy_reason"] == "scan_error"
    assert result["buggy_scan_status"] == "incomplete"
    assert result["buggy_scan_error_count"] == 1
    errors = result["buggy_scan_errors"]
    assert len(errors) == 1 and errors[0]["file_path"] == "Large.java"
    assert errors[0]["kind"] == "coverage"


def test_cwe_snapshot_selects_files_before_enforcing_size_limits(tmp_path: Path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "Sample.java").write_text("class Sample { void present() {} }", encoding="utf-8")
    (root / ".gitignore").write_text("build/\n", encoding="utf-8")
    (root / "asset.png").write_bytes(bytes(2048))
    case, work, cache = _store_case(tmp_path, root)
    target = bench.MethodTarget("Sample.java", "present")
    monkeypatch.setenv(bench.SNAPSHOT_FILE_LIMIT, "50")
    full = bench.evaluate(case, [target], work, False, scan_workers=1)
    assert full["buggy_reason"] == full["fixed_reason"] == "snapshot_size_limit"
    assert bench.evaluate(case, [target], work, False, scan_workers=1, target_rules_only=True)["pair"] == "FN/TN"
    snapshot, = (cache.parent / "_snapshots-selected" / case["buggy_commit_id"]).iterdir()
    assert sorted(path.name for path in snapshot.iterdir()) == [".gitignore", "Sample.java"]
    monkeypatch.setenv(bench.SNAPSHOT_TOTAL_LIMIT, "35")
    bounded = bench.evaluate(case, [target], work, False, scan_workers=1, target_rules_only=True)
    assert bounded["buggy_reason"] == bounded["fixed_reason"] == "snapshot_size_limit"


def test_cwe_anchored_label_carries_qualified_parameter(tmp_path: Path):
    file = tmp_path / "Sample.java"
    file.write_text("class Sample {\n  void read(a.Key key) {}\n  void read(b.Key key) {}\n}\n", encoding="utf-8")
    fixed = "a" * 40
    target = bench.MethodTarget(file.name, "read", "Sample", "void read(Key)", fixed, (2, 2))
    canonical = {}
    spans, missing = bench._method_coverage(tmp_path, [target], fixed, canonical=canonical)
    assert [span.lines for span in spans[file.name]] == [(2, 2)] and not missing
    assert bench.method_ranges(tmp_path, [canonical[target]]) == {file.name: [(2, 2)]}


def test_cwe_java_reuses_an_anchored_array_signature_in_both_snapshots(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    file = root / "Sample.java"
    file.write_text("class Sample {\n  void read(String[] names) {}\n  void read(String name) {}\n}\n", encoding="utf-8")
    case, work, _ = _store_case(tmp_path, root)
    file.write_text("class Sample {\n\n  void read(String[] names) {}\n  void read(String name) {}\n}\n", encoding="utf-8")
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-qam", "fixture update"], cwd=root, check=True,
    )
    fixed = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    case["fix_commit_ids"] = fixed
    shutil.copytree(root, work / "sample" / fixed[:12])
    label = bench.MethodTarget(file.name, "read", "Sample", "void read (String)", fixed, (3, 3))
    canonical = {}
    spans, missing = bench._method_coverage(root, [label], fixed, canonical=canonical)
    assert [span.lines for span in spans[file.name]] == [(3, 3)] and not missing
    assert canonical[label].signature.endswith("String[])")
    assert bench.evaluate(case, [label], work, False, scan_workers=1)["pair"] == "FN/TN"
    incomplete = bench.MethodTarget(file.name, "read", "Sample", "void read String")
    assert bench._method_coverage(root, [incomplete])[1][0]["reason"] == "invalid_method_signature"


def test_cwe_java_distinguishes_qualified_types_and_columns(tmp_path: Path):
    file = tmp_path / "Sample.java"
    body = "import p.Date; class Sample { void find(Date d) {} void find(q.Date d) {} }"
    file.write_text(f"{body}\n", encoding="utf-8-sig")
    target = bench.MethodTarget(file.name, "find", "Sample", "void find(p.Date)")
    spans, missing = bench._method_coverage(tmp_path, [target])
    assert len(spans[file.name]) == 1 and not missing
    other = body.rindex("void find") + 1
    finding = Violation(rule_id="IL-502", rule_name="test", iron_law=IronLaw.LAW_5, severity=Severity.HIGH,
                        file_path=Path(file.name), line_number=1, column=other, snippet="", message="test")
    report = SimpleNamespace(violations=[finding])
    assert bench._hits_in_ranges({"IL-502"}, spans, report, False) == ([], False)
    report.violations = [finding.model_copy(update={"column": body.index("void find") + 1})]
    assert bench._hits_in_ranges({"IL-502"}, spans, report, False) == ([(file.name, 1)], False)
    payload = finding.model_dump(exclude={"column"})
    report.violations = [Violation.model_validate(payload)]
    assert bench._hits_in_ranges({"IL-502"}, spans, report, False) == ([], True)
    file.write_text("class Sample { void find(q.Date d) {} }\n", encoding="utf-8")
    assert bench.method_ranges(tmp_path, [target]) == {}


def test_cwe_java_unnamed_package_type_shadows_java_lang(tmp_path: Path):
    (tmp_path / "String.java").write_text("class String {}", encoding="utf-8")
    (tmp_path / "Sample.java").write_text("class Sample { void read(String name) {} }", encoding="utf-8")
    label = bench.MethodTarget("Sample.java", "read", "Sample", "void read(java.lang.String)")
    assert bench.method_ranges(tmp_path, [label]) == {}


@pytest.mark.skipif(not bench._jdk_modules(), reason="타입 이름을 찾을 JDK(jmods)가 없습니다. JAVA_HOME을 지정하십시오")
def test_cwe_java_resolves_a_single_wildcard_import(tmp_path: Path):
    source = tmp_path / "Sample.java"
    method = "class Sample { void run(List<String> values, String label) {} }\n"
    target = bench.MethodTarget(source.name, "run", "Sample", "void run(java.util.List<String>, java.lang.String)")
    source.write_text("import java.util.*;\n" + method, encoding="utf-8")
    assert bench.method_ranges(tmp_path, [target]) == {source.name: [(2, 2)]}
    source.write_text("import java.util.*;\nimport other.*;\n" + method, encoding="utf-8")
    assert bench.method_ranges(tmp_path, [target]) == {}
    source.write_text("import java.util.*;\nclass Sample { void run(UnsupportedOperationException error) {} }\n", encoding="utf-8")
    implicit = bench.MethodTarget(source.name, "run", "Sample", "void run(java.lang.UnsupportedOperationException)")
    assert bench.method_ranges(tmp_path, [implicit]) == {source.name: [(2, 2)]}


def test_cwe_java_does_not_score_a_nested_methods_finding_for_its_outer_method(tmp_path: Path):
    source = tmp_path / "Sample.java"
    text = "class Sample { void outer() { class Local { void inner() {} } } }"
    source.write_text(text + "\n", encoding="utf-8")
    outer = bench.MethodTarget(source.name, "outer", "Sample", "void outer()")
    inner = bench.MethodTarget(source.name, "inner", "Local", "void inner()")
    finding = Violation(rule_id="IL-502", rule_name="test", iron_law=IronLaw.LAW_5, severity=Severity.HIGH,
                        file_path=Path(source.name), line_number=1, column=text.index("void inner") + 1,
                        snippet="", message="test")
    report = SimpleNamespace(violations=[finding])
    assert bench.method_hits(tmp_path, {"IL-502"}, [outer], report) == []
    assert bench.method_hits(tmp_path, {"IL-502"}, [outer, inner], report) == [(source.name, 1)]


def test_cwe_java_resolves_nonpublic_type_in_another_package_file(tmp_path: Path):
    file = tmp_path / "Sample.java"
    file.write_text("package p; import q.*; class Sample { void f(Helper argument) {} }\n", encoding="utf-8")
    (tmp_path / "Holder.java").write_text("package p; class Holder {} class Helper {}\n", encoding="utf-8")
    target = bench.MethodTarget(file.name, "f", "Sample", "void f(p.Helper)")
    assert bench.method_ranges(tmp_path, [target]) == {file.name: [(1, 1)]}
    wrong_package = bench.MethodTarget(file.name, "f", "Sample", "void f(q.Helper)")
    assert bench.method_ranges(tmp_path, [wrong_package]) == {}


def test_review_finding_with_missing_column_preserves_confirmed_score(tmp_path: Path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    source = root / "Sample.java"
    source.write_text("class Sample { void check() {} }\n", encoding="utf-8")
    case, work, _ = _store_case(tmp_path, root)
    target = bench.MethodTarget(source.name, "check", "Sample", "void check()")
    confirmed = Violation(rule_id="IL-502", rule_name="test", iron_law=IronLaw.LAW_5, severity=Severity.HIGH,
                          file_path=Path(source.name), line_number=1, column=16, snippet="", message="test")
    review = Violation.model_validate({**confirmed.model_dump(exclude={"column"}), "confidence": "REVIEW"})
    report = SimpleNamespace(summary=SimpleNamespace(scan_status="complete"), violations=[confirmed, review],
                             coverage_ledger=SimpleNamespace(files=[SimpleNamespace(path=source.name, classification="analyzed")], points=[]))

    def scanner(root, _config, methods, commit, _contract):
        return SimpleNamespace(method_coverage=bench._method_coverage(root, methods, commit), canonical={}, scan=lambda: report)

    monkeypatch.setattr(bench, "_MethodScanner", scanner)
    result = bench.evaluate(case, [target], work, False, scan_workers=1)
    assert result["pair"] == "TP/FP"
    assert (result["buggy_all"], result["fixed_all"]) == ("TP", "FP")
    ambiguous_confirmed = Violation.model_validate(confirmed.model_dump(exclude={"column"}))
    report.violations = [ambiguous_confirmed, confirmed]
    result = bench.evaluate(case, [target], work, False, scan_workers=1)
    assert result["pair"] == "TP/FP"
    report.violations = [review]
    result = bench.evaluate(case, [target], work, False, scan_workers=1)
    assert result["pair"] == "FN/TN"
    assert result["buggy_all"] == result["fixed_all"] == "unanalyzed"
    assert result["buggy_all_reason"] == result["fixed_all_reason"] == "finding_location_ambiguous"
    report.violations = []
    point = InterestPoint(id="one", family="sql", path=source.name, line=1, column=16, callee="open", state="budget_exceeded")
    report.coverage_ledger.points = [point, point.model_copy(update={"family": "path", "column": 1})]
    assert bench.evaluate(case, [target], work, False, scan_workers=1)["pair"] == "FN/TN"
    report.coverage_ledger.points.append(point.model_copy(update={"family": "path"}))
    result = bench.evaluate(case, [target], work, False, scan_workers=1)
    assert result["buggy"] == result["fixed"] == "unanalyzed"
    assert result["buggy_reason"] == result["fixed_reason"] == "method_budget_exceeded"
    report.coverage_ledger.points[-1] = point.model_copy(update={"family": "path", "state": "unsupported"})
    result = bench.evaluate(case, [target], work, False, scan_workers=1)
    assert result["buggy"] == result["fixed"] == "unanalyzed"
    assert result["buggy_reason"] == result["fixed_reason"] == "method_unsupported_point"
    report.coverage_ledger.points[-1] = point.model_copy(update={"family": "path", "state": "unresolved"})
    result = bench.evaluate(case, [target], work, False, scan_workers=1)
    assert result["buggy"] == "FN" and result["buggy_ledger_gap"] == "method_unresolved_point"
    assert result["fixed_reason"] == "method_unresolved_point"
    report.violations = [confirmed]
    assert bench.evaluate(case, [target], work, False, scan_workers=1)["pair"] == "TP/FP"


def test_cwe_java_reports_actual_unanalyzed_reasons(tmp_path: Path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    (data / "project_info.csv").write_text("project_slug,cwe_id\nsample,CWE-022\n", encoding="utf-8")
    (data / "fix_info.csv").write_text("project_slug,method\n", encoding="utf-8")
    monkeypatch.setattr(bench, "require_commit", lambda *_: None)
    outcome = {"cwe": "CWE-022", "buggy": "unanalyzed", "fixed": "unanalyzed",
               "buggy_reason": "method_ambiguous", "fixed_reason": "finding_location_ambiguous"}
    monkeypatch.setattr(bench, "_evaluate_all", lambda *_: [("sample", outcome)])
    output = tmp_path / "scores.json"
    bench.main(tmp_path, "fixture", tmp_path, False, output)
    reasons = json.loads(output.read_text(encoding="utf-8"))["categories"]["CWE-022"]["unanalyzed"]
    assert reasons == {"buggy": {"method_ambiguous": 1}, "fixed": {"finding_location_ambiguous": 1}}
