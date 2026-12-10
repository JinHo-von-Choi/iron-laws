"""오철칙 제품 검증의 판정 일치, 처리 시간과 잠금 평가 세트 집계."""

import argparse
import hashlib
import json
import math
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

from benchmarks.bench_common import Case, score
from iron_laws.core.config import IronLawsConfig, load_config
from iron_laws.core.scanner import AuditScanner


def _measure(path: Path, cache_dir: Path, runs: int, workers: int, ref: str | None, *, batch: bool = False) -> dict:
    config, _ = load_config(path)
    config.limits.max_workers = workers
    cache_dir = cache_dir.resolve()
    root = path.resolve() if path.is_dir() else path.resolve().parent
    if cache_dir.is_relative_to(root):
        raise ValueError("벤치마크 캐시는 프로젝트 밖에 있어야 합니다")
    cache_dir.mkdir(parents=True, exist_ok=True)

    def command(config_path: Path, cache_path: Path, cached: bool) -> list[str]:
        args = [sys.executable, "-c", "from iron_laws import main; main()", "audit", str(path),
                "--format", "json", "--config", str(config_path)]
        if cached:
            args.extend(("--cache-dir", str(cache_path)))
            if ref:
                args.extend(("--impact-since", ref))
        return args

    def observe(report: dict, return_code: int, seconds: float):
        execution, summary = report["execution"], report["summary"]
        if return_code not in (0, 1) or summary["scan_status"] != "complete" or execution is None or execution["cost"] is None:
            raise ValueError("완전한 점검 결과만 성능 비교에 사용할 수 있습니다")
        cost = execution["cost"]
        observation = {"seconds": seconds, "rss_mb": cost["peak_rss_mb"], "workers": cost["workers"],
                       "cache": report["metadata"].get("incremental"), "files": execution["files_scanned"]}
        verdict = (return_code, execution["code_digest"], summary["is_passed"], summary["contract_status"],
                   report["violations"], report["coverage_ledger"], report["approval_checks"], report["diagnostics"])
        return observation, verdict, report["metadata"].get("impact", {})

    def run(config_path: Path, cache_path: Path, cached: bool):
        start = time.perf_counter()
        completed = subprocess.run(command(config_path, cache_path, cached), capture_output=True)
        seconds = time.perf_counter() - start
        if completed.returncode not in (0, 1):
            raise ValueError(f"점검 종료 코드 {completed.returncode}: {completed.stderr.decode(errors='replace')}")
        return observe(json.loads(completed.stdout), completed.returncode, seconds)

    all_runs: dict[str, list[dict]] = {"full": [], "cache_and_impact": []}
    cold_batch = None
    with tempfile.TemporaryDirectory(prefix="product-acceptance-", dir=cache_dir) as tmp:
        temporary = Path(tmp)
        config_path = temporary / "config.yaml"
        config_path.write_text(config.model_dump_json(), encoding="utf-8")
        cache_path = temporary / "cache"
        cold, reference, impact = run(config_path, cache_path, True)
        for repeat in range(runs):
            for use_cache in ((False, True) if repeat % 2 == 0 else (True, False)):
                observation, verdict, _ = run(config_path, cache_path, use_cache)
                if verdict != reference:
                    raise ValueError("전체 검사와 재사용 검사의 지적·근거가 일치하지 않습니다")
                all_runs["cache_and_impact" if use_cache else "full"].append(observation)
        if batch:
            all_runs["warm_batch"] = []
            args = [*command(config_path, cache_path, True), "--batch"]
            started = time.perf_counter()
            with tempfile.TemporaryFile() as errors, subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors) as process:
                for repeat in range(runs + 1):
                    process.stdin.write(b"scan\n")
                    process.stdin.flush()
                    line = process.stdout.readline()
                    seconds = time.perf_counter() - started
                    if not line:
                        raise ValueError("검사 배치 프로세스가 응답을 남기지 않았습니다")
                    receipt = json.loads(line)
                    if receipt["report"] is None:
                        raise ValueError(f"배치 검사 종료 코드 {receipt['exit_code']}")
                    observation, verdict, _ = observe(receipt["report"], receipt["exit_code"], seconds)
                    if verdict != reference:
                        raise ValueError("배치 검사와 전체 검사의 지적·근거가 일치하지 않습니다")
                    if repeat > 0:
                        all_runs["warm_batch"].append(observation)
                    else:
                        cold_batch = observation
                    started = time.perf_counter()
                process.stdin.close()
                if process.wait() not in (0, 1):
                    raise ValueError("배치 검사 프로세스가 오류로 종료했습니다")
    summary = {}
    for name, observations in all_runs.items():
        seconds = sorted(item["seconds"] for item in observations)
        summary[name] = {"p50_seconds": statistics.median(seconds), "p95_seconds": seconds[math.ceil(0.95 * len(seconds)) - 1],
                         "peak_rss_mb": max(item["rss_mb"] for item in observations), "observations": observations}
    report = {"runs_per_mode": runs, "files": all_runs["full"][0]["files"], "baseline_commit": impact.get("baseline"),
              "affected_input_paths": impact.get("changed_paths", []), "verdict_parity": True,
              "cold_cache_and_impact": cold, "results": summary}
    if cold_batch is not None:
        report["first_batch_response"] = cold_batch
    return report


def _wilson(good: int, total: int) -> list[float] | None:
    if total == 0:
        return None
    z = 1.96
    rate = good / total
    denominator = 1 + z ** 2 / total
    center = (rate + z ** 2 / (2 * total)) / denominator
    radius = z * math.sqrt((rate * (1 - rate) + z ** 2 / (4 * total)) / total) / denominator
    return [max(0, center - radius), min(1, center + radius)]


def _hook(project: Path, file: str, runs: int, worker: Path | None = None) -> dict:
    project = project.resolve()
    edited = (project / file).resolve()
    if not edited.is_file() or not edited.is_relative_to(project):
        raise ValueError("훅 시험 파일은 프로젝트 아래의 원본 파일이어야 합니다")
    payload = json.dumps({"hook_event_name": "PostToolUse", "cwd": str(project), "session_id": "iron-laws-product-benchmark", "tool_name": "Write", "tool_input": {"file_path": file}})
    command = [sys.executable, "-c", "from iron_laws import main; main()", "hook", "claude-code", "--json-status"]
    if worker is not None:
        command.extend(("--worker", str(worker.resolve())))
    timings = []
    status = set()
    for _ in range(runs):
        started = time.perf_counter()
        result = subprocess.run(command, cwd=project, input=payload, text=True, capture_output=True, timeout=60)
        elapsed = (time.perf_counter() - started) * 1_000
        try:
            receipt = json.loads(result.stdout)
        except ValueError as error:
            raise ValueError("편집 훅의 점검 완료 기록을 읽지 못했습니다") from error
        if receipt != {"checked_files": [edited.as_posix()], "exit_code": result.returncode} or result.returncode not in (0, 2):
            raise ValueError("편집 파일 점검을 완료했는지 확인할 수 없습니다")
        timings.append(elapsed)
        status.add(result.returncode)
    if len(status) != 1:
        raise ValueError("훅의 응답 코드가 실행마다 일치하지 않습니다")
    return {"runs": runs, "p50_ms": statistics.median(timings), "p95_ms": sorted(timings)[math.ceil(0.95 * runs) - 1],
            "hook_exit_code": next(iter(status)), "warm_worker": worker is not None, "samples_ms": timings}


def _holdout(manifest: Path) -> dict:
    data = json.loads(manifest.read_text(encoding="utf-8"))
    labels = data["cases"]
    development = [row for row in labels if row["split"] == "development"]
    dev_families = {row["family"] for row in development}
    holdout = [row for row in labels if row["split"] == "holdout"]
    if len(development) + len(holdout) != len(labels):
        raise ValueError("평가 구분은 development 또는 holdout이어야 합니다")
    if holdout and not development:
        raise ValueError("프로젝트 중복을 확인할 개발 표본이 필요합니다")
    if any(row["family"] in dev_families for row in holdout):
        raise ValueError("개발과 잠금 평가의 프로젝트 계열이 겹칩니다")
    if len({row["id"] for row in holdout}) != len(holdout):
        raise ValueError("잠금 평가 사례 ID가 중복되었습니다")
    groups: dict[Path, list[Case]] = defaultdict(list)
    pairs: dict[tuple[str, str], list[bool]] = defaultdict(list)
    locations = set()
    base = manifest.resolve().parent
    dev_paths = {_manifest_project(base, row["project"]) for row in development}
    for row in holdout:
        project = _manifest_project(base, row["project"])
        path = (project / row["file"]).resolve()
        if not path.is_relative_to(project) or path == project or type(row["vulnerable"]) is not bool:
            raise ValueError("평가 경로나 정답 형식이 올바르지 않습니다")
        rules = row["rules"]
        if not isinstance(rules, list) or not rules or any(not isinstance(rule, str) or not rule for rule in rules):
            raise ValueError("평가에 사용할 규칙 ID를 하나 이상 지정해야 합니다")
        lines = tuple(row.get("lines", ()))
        if lines and (len(lines) != 2 or not all(type(n) is int and n > 0 for n in lines) or lines[0] > lines[1]):
            raise ValueError("평가 줄 범위가 올바르지 않습니다")
        location = (project, path, lines, frozenset(rules))
        if location in locations:
            raise ValueError("같은 프로젝트의 동일한 평가 위치와 규칙이 중복되었습니다")
        locations.add(location)
        pairs[row["family"], row["pair"]].append(row["vulnerable"])
        groups[project].append(Case(row["id"], path.relative_to(project).as_posix(), row["family"], row["vulnerable"], frozenset(rules), lines=lines or None))
    if any(dev.is_relative_to(project) or project.is_relative_to(dev) for dev in dev_paths for project in groups):
        raise ValueError("개발과 잠금 평가의 프로젝트 경로가 겹칩니다")
    dev_snapshots = [_snapshot(project) for project in dev_paths]
    dev_digests = {digest for digest, _ in dev_snapshots}
    dev_content = {digest for _, files in dev_snapshots for digest in files.values()}
    holdout_locations: dict[str, list[tuple[int, int] | None]] = defaultdict(list)
    for project, cases in groups.items():
        snapshot_digest, files = _snapshot(project)
        if snapshot_digest in dev_digests:
            raise ValueError("개발과 잠금 평가의 소스 스냅샷이 겹칩니다")
        for case in cases:
            digest = files.get(case.path)
            if digest is None:
                continue
            if digest in dev_content:
                raise ValueError("개발 소스와 같은 내용의 파일이 잠금 평가에 있습니다")
            spans = holdout_locations[digest]
            if any(span is None or case.lines is None or max(span[0], case.lines[0]) <= min(span[1], case.lines[1]) for span in spans):
                raise ValueError("같은 소스의 겹치는 줄 범위를 중복 평가할 수 없습니다")
            spans.append(case.lines)
    outcomes = {}
    for project, cases in groups.items():
        scanner = AuditScanner(project, confine_root=project)
        report = scanner.scan()
        if report.summary.scan_status != "complete" or report.coverage_ledger is None or report.execution is None:
            outcomes.update(dict.fromkeys((case.case_id for case in cases), "unanalyzed"))
            continue
        analyzed = {file.path for file in report.coverage_ledger.files if file.classification == "analyzed"}
        source_reader = AuditScanner(project, config=scanner.config, confine_root=project)
        sources = source_reader._read_sources()
        if source_reader._code_digest(sources) != report.execution.code_digest:
            outcomes.update(dict.fromkeys((case.case_id for case in cases), "unanalyzed"))
            continue
        case_paths = {case.path for case in cases} & analyzed
        applicable = {
            src.path.as_posix(): {rule.rule_id for rule in scanner.rules if rule.checks_file(src)}
            for src in sources if src.path.as_posix() in case_paths
        }
        scored = [case for case in cases if case.rules <= applicable.get(case.path, set())]
        outcomes.update(score(scored, report, root=project, confirmed_only=True).outcomes)
        outcomes.update((case.case_id, "unanalyzed") for case in cases if case.case_id not in outcomes)
    counts = Counter(outcomes.values())
    precision_denominator = counts["TP"] + counts["FP"]
    recall_denominator = counts["TP"] + counts["FN"]
    precision = counts["TP"] / precision_denominator if precision_denominator else None
    recall = counts["TP"] / recall_denominator if recall_denominator else None
    paired = sum(sorted(values) == [False, True] for values in pairs.values())
    meets = paired >= 40 and paired == len(pairs) and counts["unanalyzed"] == 0 and precision is not None and recall is not None and precision >= 0.95 and recall >= 0.8
    return {"labeled_pairs": paired, "families": sorted({row["family"] for row in holdout}), "counts": dict(counts), "outcomes": outcomes,
            "precision": precision, "precision_95ci": _wilson(counts["TP"], precision_denominator),
            "recall": recall, "recall_95ci": _wilson(counts["TP"], recall_denominator), "targets_met": meets}


def _manifest_project(base: Path, value: str) -> Path:
    project = (base / value).resolve()
    if not project.is_relative_to(base) or not project.is_dir():
        raise ValueError("평가 프로젝트는 목록 디렉터리 아래에 있어야 합니다")
    return project


def _snapshot(project: Path) -> tuple[str, dict[str, str]]:
    scanner = AuditScanner(project, IronLawsConfig(), confine_root=project)
    sources = scanner._read_sources()
    return scanner._code_digest(sources), {source.path.as_posix(): hashlib.sha256(source.data).hexdigest() for source in sources}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="mode")
    performance = commands.add_parser("performance")
    performance.add_argument("project", type=Path)
    performance.add_argument("--cache-dir", type=Path, required=True)
    performance.add_argument("--impact-since")
    performance.add_argument("--workers", type=int, default=4)
    performance.add_argument("--runs", type=int, default=30)
    performance.add_argument("--batch", action="store_true", help="예열한 audit --batch 요청의 응답 시간도 잽니다")
    accuracy = commands.add_parser("holdout")
    accuracy.add_argument("manifest", type=Path)
    hook = commands.add_parser("hook")
    hook.add_argument("project", type=Path)
    hook.add_argument("file")
    hook.add_argument("--runs", type=int, default=30)
    hook.add_argument("--worker", type=Path)
    args = parser.parse_args()
    if args.mode != "holdout" and (args.runs < 1 or getattr(args, "workers", 1) < 1):
        parser.error("실행 횟수와 작업자는 1 이상이어야 합니다")
    if args.mode == "performance":
        result = _measure(args.project, args.cache_dir, args.runs, args.workers, args.impact_since, batch=args.batch)
    elif args.mode == "hook":
        result = _hook(args.project, args.file, args.runs, args.worker)
    else:
        result = _holdout(args.manifest)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
