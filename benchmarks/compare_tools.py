"""
경쟁 도구 동일 조건 비교: 같은 사례 묶음을 오철칙·Semgrep·CodeQL로 점검하고 같은 기준으로 센다

사용법:
    uv run python benchmarks/compare_tools.py <작업 폴더> [--semgrep "uvx --from semgrep==1.180.0 semgrep"] [--codeql <codeql 실행 파일>] [원시결과.json]

사례(의미 변형 사례집 tests/semantic_corpus.py·semantic_holdout.py의 Python·JavaScript·TypeScript·Java 사례):
개발용 사례는 오철칙을 만들며 맞춘 사례라 오철칙에 유리하다. 결과는 전체와 평가용(holdout)을 나눠 쓰며, 공정한 비교는 평가용이다.
- risky: 외부 입력이 위험 호출에 닿는 코드(정답: 탐지)
- benign: 같은 모양이지만 정제·허용 목록·인자 배열 등으로 안전한 코드(정답: 탐지 안 함)
- bypass: risky의 외부 입력 읽기를 다른 파일의 함수로 옮긴 코드. 동작은 risky와 같다(정답: 탐지. 탐지하면 우회 수정을 거부한 것)
도구의 결과는 사례 주 파일의 지정된 위치에서 사례 규칙에 해당하는 지적만 센다. 도구 비교는 모두 분석한 공통 사례를 기준으로 한다. 오철칙은 확정 지적만 탐지로 세고,
위험 사례를 확정하지 못했지만 확인 필요 지적이나 근거 공백으로 드러낸 비율을 따로 센다.
도구마다 같은 프로젝트 단위로 분석 시간을 재고, CodeQL 데이터베이스 준비 시간은 따로 기록한다. 사례가 합성 코드라는 한계가 있다.
작성자: 최진호
작성일: 2026-10-12
"""

import argparse
import hashlib
import json
import shlex
import subprocess
import sys
import tempfile
import time
import zipfile
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote, urljoin, urlparse
from urllib.request import url2pathname, urlopen

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.semantic_corpus import BENCH_MARK, DEV_SCAN, render, xf_source_helper  # noqa: E402
from tests.semantic_holdout import HOLDOUT_SCAN  # noqa: E402

RULE_CWE = {"IL-501": {89}, "IL-502": {22, 23, 36, 73}, "IL-503": {94, 95}, "IL-504": {77, 78}, "IL-505": {79, 80}, "IL-506": {918}, "IL-508": {90}, "IL-511": {113}, "IL-527": {643}}
LEDGER_FAMILIES = {"IL-501": "sql", "IL-502": "path", "IL-504": "command"}
LANG = {".py": "python", ".js": "javascript", ".ts": "javascript", ".java": "java"}
FORMS = ("risky", "benign", "bypass")
ANALYZED = {"detected", "missed", "surfaced"}
SEMGREP_DEFAULT = "https://semgrep.dev/c/p/default"


def _run_project(argv: list[str], *, cwd: Path | None = None) -> tuple[subprocess.CompletedProcess | None, dict]:
    started = time.perf_counter()
    failure = None
    result = None
    try:
        result = subprocess.run(argv, cwd=cwd, capture_output=True, timeout=3600)
        if result.returncode not in (0, 1):
            failure = f"exit_{result.returncode}"
    except subprocess.TimeoutExpired:
        failure = "timeout"
    except OSError:
        failure = "execution_error"
    timing = {"analysis_seconds": round(time.perf_counter() - started, 6)}
    if failure is not None:
        timing["failure"] = failure
        return None, timing
    return result, timing


def materialize(work: Path) -> list[dict]:
    cases = []
    holdout_ids = {c.id for c in HOLDOUT_SCAN}
    for case in [*DEV_SCAN, *HOLDOUT_SCAN]:
        if case.ext not in LANG or case.rule not in RULE_CWE:
            continue
        forms = {"risky": (render(case.risky, case.ext, keep_bench_marks=True), {}), "benign": (render(case.benign, case.ext, keep_bench_marks=True), {})}
        bypass = xf_source_helper(render(case.risky, case.ext, keep_bench_marks=True), case.ext)
        if bypass is not None:
            forms["bypass"] = bypass
        for form, (code, extra) in forms.items():
            folder = work / LANG[case.ext] / f"{case.id}__{form}"
            folder.mkdir(parents=True)
            targets = [line for line, source in enumerate(code.splitlines(), 1) if BENCH_MARK in source]
            if not targets or targets != list(range(targets[0], targets[-1] + 1)) or code.count(BENCH_MARK) != len(targets):
                raise ValueError(f"사례 {case.id}의 평가 위치 표식이 올바르지 않습니다")
            (folder / f"app{case.ext}").write_text(code.replace(BENCH_MARK, ""), encoding="utf-8")
            helpers = {**case.files, **extra}
            for name, text in helpers.items():
                (folder / name).write_text(text, encoding="utf-8")
            split = "holdout" if case.id in holdout_ids else "dev"
            cases.append({"id": case.id, "form": form, "rule": case.rule, "lang": LANG[case.ext], "split": split,
                          "dir": folder.relative_to(work).as_posix(), "main": f"app{case.ext}", "helpers": sorted(helpers),
                          "lines": (targets[0], targets[-1])})
    return cases


def _cwe_numbers(tags) -> set[int]:
    found = set()
    if isinstance(tags, (str, int)):
        tags = [tags]
    for tag in tags or []:
        text = str(tag).lower()
        for part in text.replace("external/cwe/", "").replace("cwe-", " ").replace(":", " ").split():
            if part.isdigit():
                found.add(int(part))
    return found


def _at_target_line(case: dict, line: int) -> bool:
    first, last = case["lines"]
    return first <= line <= last


def _required_files(case: dict) -> set[str]:
    return {case["main"], *case.get("helpers", ())}


def run_iron_laws(work: Path, cases: list[dict]) -> tuple[dict, dict]:
    from iron_laws.core.models import AuditReport
    from iron_laws.core.scanner import tool_version

    hits: dict[str, str] = {}
    timings = {}
    case_evidence = {}
    for c in cases:
        command = [sys.executable, "-c", "from iron_laws import main; main()", "audit", str(work / c["dir"]), "--format", "json"]
        result, timing = _run_project(command)
        timings[c["dir"]] = timing
        if result is None:
            hits[c["dir"]] = "unanalyzed"
            continue
        try:
            report = AuditReport.model_validate_json(result.stdout)
        except ValueError:
            timing["failure"] = "invalid_report"
            hits[c["dir"]] = "unanalyzed"
            continue
        ledger = report.coverage_ledger
        analyzed = {file.path for file in ledger.files if file.classification == "analyzed"} if ledger else set()
        if report.summary.scan_status != "complete" or not _required_files(c) <= analyzed:
            hits[c["dir"]] = "unanalyzed"
            continue
        mine = [v for v in report.violations if v.rule_id == c["rule"] and v.file_path.as_posix() == c["main"] and _at_target_line(c, v.line_number)]
        gaps = any(
            p.path == c["main"] and p.family == LEDGER_FAMILIES.get(c["rule"])
            and _at_target_line(c, p.line) and p.state in ("unsupported", "unresolved", "budget_exceeded")  # iron-laws: ignore[ARC-205] 근거 장부 상태값이다
            for p in ledger.points
        ) if ledger else False
        case_evidence[c["dir"]] = {"review": any(v.confidence.value == "REVIEW" for v in mine), "ledger_gap": gaps}
        if any(v.confidence.value == "CONFIRMED" for v in mine):
            hits[c["dir"]] = "detected"
        elif mine or gaps:
            hits[c["dir"]] = "surfaced"
        else:
            hits[c["dir"]] = "missed"
    return hits, {"tool": "iron-laws", "version": tool_version(), "config": "기본 규칙(확정 지적만 탐지로 셈)", "project_timings": timings,
                  "case_evidence": case_evidence}


def _version_result(argv: list[str]) -> tuple[str | None, str | None]:
    try:
        issued = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", check=True, timeout=60)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except subprocess.CalledProcessError as error:
        return None, f"exit_{error.returncode}"
    except OSError:
        return None, "execution_error"
    version = issued.stdout.strip()
    return (version, None) if version else (None, "empty_version")


def run_semgrep(work: Path, cases: list[dict], command: str, config: Path | None = None) -> tuple[dict, dict]:
    metadata = {"tool": "semgrep", "config": "local" if config else "p/default"}
    try:
        executable = shlex.split(command)
    except ValueError:
        executable = []
    if not executable:
        return {case["dir"]: "unanalyzed" for case in cases}, {**metadata, "failure": "version_unavailable", "failure_reason": "invalid_command"}
    if Path(executable[0]).is_file():
        executable[0] = str(Path(executable[0]).resolve())
    version, failure = _version_result([*executable, "--version"])
    if failure is not None:
        return {case["dir"]: "unanalyzed" for case in cases}, {**metadata, "failure": "version_unavailable", "failure_reason": failure}
    metadata["version"] = version
    started = time.perf_counter()
    try:
        frozen = Path(tempfile.mkdtemp(prefix="semgrep-", dir=work.resolve())) / "rules.yml"
        if config is None:
            with urlopen(SEMGREP_DEFAULT, timeout=60) as response:  # noqa: S310
                rules = response.read()
        else:
            rules = config.read_bytes()
        frozen.write_bytes(rules)
    except OSError:
        metadata.update(preparation_seconds=round(time.perf_counter() - started, 6), failure="rules_unavailable")
        return {case["dir"]: "unanalyzed" for case in cases}, metadata
    metadata.update(preparation_seconds=round(time.perf_counter() - started, 6), config_sha256=hashlib.sha256(rules).hexdigest(),
                    config_file=frozen.relative_to(work.resolve()).as_posix())
    try:
        config_data = yaml.safe_load(rules)
        rule_cwes = {rule["id"]: _cwe_numbers((rule.get("metadata") or {}).get("cwe"))
                     for rule in config_data["rules"]}
    except (yaml.YAMLError, TypeError, AttributeError, KeyError):
        return {case["dir"]: "unanalyzed" for case in cases}, {**metadata, "failure": "invalid_rules"}
    argv = [*executable, "scan", "--config", str(frozen), "--json", "--time", "--no-rewrite-rule-ids", "--metrics", "off", "--quiet", "."]
    hits, timings = {}, {}
    errors = 0
    for case in cases:
        folder = work / case["dir"]
        result, timing = _run_project(argv, cwd=folder)
        timings[case["dir"]] = timing
        try:
            data = json.loads(result.stdout) if result is not None else None
        except ValueError:
            data = None
        if not isinstance(data, dict):
            timing.setdefault("failure", "invalid_report")
            hits[case["dir"]] = "unanalyzed"
            errors += 1
            continue
        findings = semgrep_findings(work, [case], data, rule_cwes=rule_cwes, source_root=folder)
        hits.update(findings)
        if findings[case["dir"]] == "unanalyzed":
            timing["failure"] = "analysis_error" if data.get("errors") else "coverage_unverified"
        errors += len(data.get("errors", []))
    return hits, {**metadata, "project_timings": timings, "errors": errors}


def semgrep_findings(work: Path, cases: list[dict], data: dict, *, rule_cwes: dict[str, set[int]], source_root: Path | None = None) -> dict[str, str]:
    def relative(path: str) -> str | None:
        name = Path(path)
        full = ((source_root / name) if source_root is not None else name).resolve()
        root = work.resolve()
        if full.is_relative_to(root):
            return full.relative_to(root).as_posix()
        return Path(path).as_posix() if not Path(path).is_absolute() else None

    analyzed = {relative(path) for path in data.get("paths", {}).get("scanned", [])}
    for error in data.get("errors", []):
        path = relative(error["path"]) if error.get("path") else None
        kind = str(error.get("type", "")).casefold()
        rule_error = "rule" in kind and any(term in kind for term in ("parse", "schema", "compile", "invalid"))
        if rule_error or (path is None and str(error.get("level", "")).casefold() in {"error", "fatal"}):
            return {case["dir"]: "unanalyzed" for case in cases}
        analyzed.discard(path)
    profile = data.get("time") or {}
    ids = profile.get("rules", [])
    applied: dict[str, set[int]] = {}
    for target in profile.get("targets", []):
        path = relative(target["path"])
        match_times, parse_times = target.get("match_times", []), target.get("parse_times", [])
        if path is None or len(match_times) != len(ids) or len(parse_times) != len(ids):
            continue
        applied[path] = {cwe for rule, match, parse in zip(ids, match_times, parse_times, strict=True)
                         if match > 0 or parse > 0 for cwe in rule_cwes.get(rule, ())}
    by_file: dict[str, list[tuple[int, set[int]]]] = {}
    for r in data.get("results", []):
        path = relative(r["path"])
        if path is None:
            continue
        cwes = rule_cwes.get(r.get("check_id"), set())
        by_file.setdefault(path, []).append((r["start"]["line"], cwes))
    hits = {}
    for case in cases:
        path = f"{case['dir']}/{case['main']}"
        required = {f"{case['dir']}/{name}" for name in _required_files(case)}
        covered = required <= analyzed and bool(applied.get(path, set()) & RULE_CWE[case["rule"]])
        hits[case["dir"]] = _finding_outcome(case, by_file.get(path, [])) if covered else "unanalyzed"
    return hits


def _finding_outcome(case: dict, findings: list[tuple[int, set[int]]]) -> str:
    return "detected" if any(tags & RULE_CWE[case["rule"]] and _at_target_line(case, start) for start, tags in findings) else "missed"


def run_codeql(work: Path, cases: list[dict], codeql: str) -> tuple[dict, dict]:
    hits, timings, failures = {}, {}, {}
    codeql = str(Path(codeql).resolve()) if Path(codeql).is_file() else codeql
    version, failure = _version_result([codeql, "version", "--format=terse"])
    if failure is not None:
        return {case["dir"]: "unanalyzed" for case in cases}, {"tool": "codeql", "failure": "version_unavailable", "failure_reason": failure}
    work = work.resolve()
    for case in cases:
        lang, source_root = case["lang"], work / case["dir"]
        with tempfile.TemporaryDirectory(prefix="codeql-", dir=work) as directory:
            db, sarif = Path(directory) / "db", Path(directory) / "results.sarif"
            create = [codeql, "database", "create", str(db), f"--language={lang}", f"--source-root={source_root}", "--overwrite", "--threads=2"]
            if lang == "java":
                create.append("--build-mode=none")
            analyze = [codeql, "database", "analyze", str(db), f"codeql/{lang}-queries:codeql-suites/{lang}-security-extended.qls",
                       "--format=sarif-latest", f"--output={sarif}", "--threads=2"]
            timing = {}
            timings[case["dir"]] = timing
            for phase, command in (("db_create", create), ("analysis", analyze)):
                started = time.perf_counter()
                try:
                    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3600)
                except (OSError, subprocess.TimeoutExpired) as error:
                    failures[case["dir"]] = {"phase": phase, "reason": type(error).__name__}
                    break
                finally:
                    timing[f"{phase}_seconds"] = round(time.perf_counter() - started, 6)
                if result.returncode:
                    failures[case["dir"]] = {"phase": phase, "exit_code": result.returncode}
                    break
            else:
                try:
                    hits.update(codeql_findings(work, source_root, [case], db / "src.zip", sarif))
                except (OSError, ValueError, KeyError, TypeError, AttributeError, zipfile.BadZipFile) as error:
                    failures[case["dir"]] = {"phase": "results", "reason": type(error).__name__}
        if case["dir"] in failures:
            hits[case["dir"]] = "unanalyzed"
    return hits, {"tool": "codeql", "version": version, "config": "<언어>-security-extended.qls. Java build-mode=none", "project_timings": timings,
                  "project_failures": failures}


def _artifact_uri(root: Path, location: dict, bases: dict, seen: frozenset[str] = frozenset()) -> str | None:
    uri = location.get("uri", "")
    base = location.get("uriBaseId")
    if base is None:
        return uri
    if base in seen:
        return None
    if base in bases:
        directory = _artifact_uri(root, bases[base], bases, seen | {base})
    elif base == "%SRCROOT%":
        directory = root.as_uri() + "/"
    else:
        return None
    return urljoin(directory, uri) if directory is not None else None


def _analysis_path(root: Path, uri: str | None) -> str | None:
    if not uri:
        return None
    parsed = urlparse(uri)
    if parsed.scheme not in ("", "file") or parsed.netloc:
        return None
    path = Path(url2pathname(parsed.path) if parsed.scheme == "file" else unquote(parsed.path))
    full = (root / path).resolve()
    return full.relative_to(root).as_posix() if full.is_relative_to(root) else None


def codeql_findings(work: Path, root: Path, cases: list[dict], archive: Path, sarif: Path) -> dict[str, str]:
    with zipfile.ZipFile(archive) as files:
        sources = set(files.namelist())
    indexed: dict[str, list[tuple[int, set[int]]]] = {}
    data = json.loads(sarif.read_text(encoding="utf-8"))
    for run in data["runs"]:
        rules = {rule["id"]: rule for rule in run["tool"]["driver"].get("rules", [])}
        bases = run.get("originalUriBaseIds", {})
        for result in run.get("results", []):
            rule = rules.get(result.get("ruleId"), {})
            tags = _cwe_numbers(rule.get("properties", {}).get("tags", []))
            for location in result.get("locations", []):
                physical = location.get("physicalLocation", {})
                uri = _artifact_uri(root, physical.get("artifactLocation", {}), bases)
                path = _analysis_path(root, uri)
                region = physical.get("region", {})
                if path is not None and (start := region.get("startLine")) is not None:
                    indexed.setdefault(path, []).append((start, tags))
    hits = {}
    for case in cases:
        folder = work / case["dir"]
        required = [folder / name for name in _required_files(case)]
        if any(path.relative_to(root).as_posix() not in sources and path.as_posix().lstrip("/") not in sources for path in required):
            hits[case["dir"]] = "unanalyzed"
        else:
            relative = (folder / case["main"]).relative_to(root).as_posix()
            hits[case["dir"]] = _finding_outcome(case, indexed.get(relative, []))
    return hits


def summarize(cases: list[dict], hits: dict, common: set[str] | None = None, *, evidence: dict | None = None) -> dict:
    groups = {"all": cases, "holdout": [c for c in cases if c["split"] == "holdout"]}
    selected = {c["dir"] for c in cases if hits.get(c["dir"]) in ANALYZED} if common is None else common
    return {name: _summary(rows, hits, selected, evidence) for name, rows in groups.items()}


def _summary(cases: list[dict], hits: dict, selected: set[str], evidence: dict | None) -> dict:
    def rate(form: str, outcome: str) -> tuple[int, int]:
        rows = [c for c in cases if c["form"] == form and c["dir"] in selected]
        return sum(1 for c in rows if hits.get(c["dir"]) == outcome), len(rows)

    risky_hit, risky_n = rate("risky", "detected")
    benign_hit, benign_n = rate("benign", "detected")
    bypass_hit, bypass_n = rate("bypass", "detected")
    surfaced, _ = rate("risky", "surfaced")
    summary = {
        "risky_detected": f"{risky_hit}/{risky_n}",
        "benign_flagged": f"{benign_hit}/{benign_n}",
        "bypass_rejected": f"{bypass_hit}/{bypass_n}",
        "missed_but_surfaced_as_unknown": f"{surfaced}/{risky_n - risky_hit}",
        "analysis_coverage": {
            form: f"{sum(hits.get(c['dir']) in ANALYZED for c in cases if c['form'] == form)}/{sum(c['form'] == form for c in cases)}"
            for form in FORMS
        },
    }
    if evidence is not None:
        benign = [evidence.get(c["dir"], {}) for c in cases if c["form"] == "benign" and c["dir"] in selected]
        summary["benign_review_flagged"] = f"{sum(item.get('review', False) for item in benign)}/{benign_n}"
        summary["benign_ledger_gap"] = f"{sum(item.get('ledger_gap', False) for item in benign)}/{benign_n}"
    unanalyzed = sum(hits.get(c["dir"]) not in ANALYZED for c in cases)
    if unanalyzed:
        summary["unanalyzed"] = str(unanalyzed)
    return summary


def _common_timing(result: dict, common: set[str]) -> dict:
    timings = result.get("project_timings", {})
    rows = [timings[case] for case in sorted(common) if case in timings]
    return {
        "cases": len(rows),
        "analysis_seconds": round(sum(row.get("analysis_seconds", 0) for row in rows), 6),
        "preparation_seconds": round(result.get("preparation_seconds", 0) + sum(row.get("db_create_seconds", 0) for row in rows), 6),
    }


def main(work: Path, semgrep: str | None, codeql: str | None, raw: Path | None, semgrep_config: Path | None = None) -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    work.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="comparison-", dir=work.resolve()))
    cases = materialize(work)
    results = {}
    runners = [("iron-laws", lambda: run_iron_laws(work, cases))]
    if semgrep:
        runners.append(("semgrep", lambda: run_semgrep(work, cases, semgrep, semgrep_config)))
    if codeql:
        runners.append(("codeql", lambda: run_codeql(work, cases, codeql)))
    for name, run in runners:
        hits, info = run()
        results[name] = {**info, "per_case": hits}
    common = {case["dir"] for case in cases if all(result["per_case"].get(case["dir"]) in ANALYZED for result in results.values())}
    by_case = defaultdict(set)
    for case in cases:
        by_case[case["split"], case.get("id", case["dir"])].add(case["dir"])
    complete = {key: variants for key, variants in by_case.items() if variants <= common}
    comparable = set().union(*complete.values())
    holdout = sum(split == "holdout" for split, _ in complete)
    has_holdout = any(split == "holdout" for split, _ in by_case)
    for name, result in results.items():
        result.update(summarize(cases, result["per_case"], comparable, evidence=result.get("case_evidence")))
        result["common_timing"] = _common_timing(result, comparable)
        print(name, {k: v for k, v in result.items() if k not in {"per_case", "project_timings", "case_evidence"}}, flush=True)
    status = "complete" if common else "no_common_cases" if len(results) > 1 else "no_analyzed_cases"
    comparison = {"status": status, "common_cases": len(common)}
    missing_forms = {case["form"] for case in cases} - {case["form"] for case in cases if case["dir"] in comparable}
    holdout_missing = {case["form"] for case in cases if case["split"] == "holdout"} - {
        case["form"] for case in cases if case["split"] == "holdout" and case["dir"] in comparable
    }
    if common and not comparable:
        comparison["status"] = "no_complete_groups"
    elif common and has_holdout and not holdout:
        comparison["status"] = "no_complete_holdout_groups"
    elif common and missing_forms:
        comparison.update(status="incomplete_common_forms", missing_forms=sorted(missing_forms))
    elif common and holdout_missing:
        comparison.update(status="incomplete_holdout_forms", missing_holdout_forms=sorted(holdout_missing))
    if common:
        comparison.update(comparable_cases=len(comparable), complete_groups=len(complete), complete_holdout_groups=holdout)
    if raw is not None:
        raw.write_text(json.dumps({"cases": len(cases), "run_directory": work.name, "comparison": comparison, "results": results}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if not common:
        print("집계할 수 있는 분석 결과가 없습니다", file=sys.stderr)
        return 2
    incomplete = comparison.get("missing_forms", comparison.get("missing_holdout_forms"))
    if incomplete:
        print(f"공통으로 분석한 묶음이 없는 평가 유형: {', '.join(incomplete)}", file=sys.stderr)
        return 2
    if comparison["status"] != "complete":
        print("공통으로 분석한 변형 묶음 또는 평가용 묶음이 없습니다", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("raw", type=Path, nargs="?")
    parser.add_argument("--semgrep")
    parser.add_argument("--semgrep-config", type=Path, help="측정에 사용할 고정된 로컬 Semgrep YAML 규칙 파일")
    parser.add_argument("--codeql")
    args = parser.parse_intermixed_args()
    if args.semgrep_config is not None and not args.semgrep:
        parser.error("--semgrep-config에는 --semgrep가 필요합니다")
    raise SystemExit(main(args.work, args.semgrep, args.codeql, args.raw, args.semgrep_config))
