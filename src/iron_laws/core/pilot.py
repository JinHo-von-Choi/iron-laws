"""
오철칙 파일럿 준비: 새 검토 묶음이 검토 시간을 줄이는지, 위험한 승인을 늘리지 않는지를 팀 단위로 측정하기 위한 로컬 기록 도구
- 같은 PR을 두 조건에 노출하지 않는다. 조건(기존 방식 baseline / 검토 묶음 bundle)은 팀·난도층별 크기 2 블록으로 순서를 무작위 교차 배정한다.
- 기록은 로컬 JSONL이며 식별자(팀·PR 이름표)와 분 단위 수치만 담는다. 코드·개인정보·원문은 수집하지 않는다. 참여자가 동의한 집계만 공유한다.
- 이 모듈은 측정 도구이지 성과가 아니다. 요약의 기준값(설치 30분, 총 능동시간 중앙값 20% 감소, 75백분위 악화 없음, 확인된 오승인 증가 없음)은 제안 목표이며
  표본이 부족하면 판정하지 않고 '표본 부족'으로 둔다. 작은 표본의 오류 0건은 일반 오류율 0을 뜻하지 않는다.
작성자: 최진호
작성일: 2026-10-05
"""

import json
import os
import random
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from statistics import median
from typing import Any

from iron_laws.core.config import ConfigError
from iron_laws.core.pilot_records import validate_record
from iron_laws.core.textlines import split_lines

PILOT_FILE = ".iron-laws-pilot.jsonl"
ARMS = ("baseline", "bundle")
TARGETS = {"setup_minutes": 30, "median_reduction": 0.20}
RISK_KINDS = ("misaccept", "dangerous_inheritance", "legitimate_exception")
BLOCKING_RISKS = ("misaccept", "dangerous_inheritance")
RISK_STATUS = ("confirmed", "investigating")
SAMPLE = {"teams_min": 3, "teams_max": 5, "per_team_min": 20, "total_min": 60, "total_max": 100}


@dataclass
class PilotStore:
    path: Path

    def records(self) -> list[dict[str, Any]]:  # iron-laws: ignore[ARC-208] 외부 JSON(보고서·기록 파일·프로토콜 메시지)을 읽고 쓰는 경계라 dict를 그대로 다룬다
        if not self.path.is_file():
            return []
        rows = []
        projects_by_pr: dict[str, set[str]] = {}
        for number, line in enumerate(split_lines(self.path.read_text(encoding="utf-8")), start=1):
            if not line.strip():
                continue
            try:
                row = validate_record(json.loads(line), number)
            except json.JSONDecodeError as e:
                raise ConfigError(f"파일럿 기록 {number}번째 줄을 읽을 수 없습니다: {e}") from e
            if row["kind"] == "assign":
                projects_by_pr.setdefault(row["pr"], set()).add(row.get("project", ""))
            elif "pr" in row and "project" not in row:
                prior = projects_by_pr.get(row["pr"], ())
                if len(prior) == 1:
                    row["project"] = next(iter(prior))
            rows.append(row)
        return rows

    def append(self, record: dict[str, Any]) -> None:
        with self._write_lock():
            self._append_locked(record)

    @contextmanager
    def _write_lock(self):
        path = self.path.resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = path.with_name(path.name + ".lock")
        with lock_path.open("a+b") as lock:
            if os.name == "nt":
                import msvcrt

                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl

                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            yield

    def _append_locked(self, record: dict[str, Any]) -> None:
        validate_record(record, 1)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

    def assignment_of(self, pr: str, *, project: str | None = None) -> dict[str, Any] | None:
        records = self.records()
        key = _resolve_pr(records, pr, project)
        return next((r for r in records if r["kind"] == "assign" and _pr_key(r) == key), None)


def _pr_key(row: dict) -> tuple[str, str]:
    return row.get("project", ""), row.get("pr", "")


def _resolve_pr(records: list[dict], pr: str, project: str | None) -> tuple[str, str]:
    if project is not None:
        return project, pr
    projects = {row.get("project", "") for row in records if row.get("pr") == pr}
    if len(projects) > 1:
        raise ConfigError(f"여러 프로젝트에 같은 PR이 있습니다. --project로 프로젝트를 지정하십시오: {pr}")
    return next(iter(projects), ""), pr


def assign(store: PilotStore, team: str, pr: str, stratum: str, seed: int, reviewer: str = "", *, project: str = "") -> dict[str, Any]:
    """PR 하나를 한 번만 조건에 배정한다. 같은 (팀, 난도층) 안에서 두 PR마다 한 번씩 baseline·bundle이 나오고 그 순서만 무작위다."""
    with store._write_lock():
        records = store.records()
        if any(row["kind"] == "assign" and _pr_key(row) == (project, pr) for row in records):
            raise ConfigError(f"이미 배정된 PR입니다(같은 PR을 두 조건에 노출하지 않습니다): {pr}")
        previous = [r for r in records if r["kind"] == "assign" and r["team"] == team and r["stratum"] == stratum]
        block_index, offset = divmod(len(previous), 2)
        order = list(ARMS)
        random.Random(f"{seed}|{team}|{stratum}|{block_index}").shuffle(order)
        record = {"kind": "assign", "team": team, "pr": pr, "stratum": stratum, "arm": order[offset], "block": block_index, "reviewer": reviewer, "seed": seed}
        if project:
            record["project"] = project
        store._append_locked(record)
        return record


def record_bundle_execution(store: PilotStore, pr: str, candidate_commit: str, bundle: dict, *, project: str | None = None) -> None:
    from iron_laws.core.review_bundle import bundle_digest

    digest = bundle_digest(bundle)
    with store._write_lock():
        _record_bundle_locked(store, pr, candidate_commit, bundle, digest, project)


def _record_bundle_locked(store: PilotStore, pr: str, candidate_commit: str, bundle: dict, digest: str, project: str | None) -> None:
    rows = store.records()
    key = _resolve_pr(rows, pr, project)
    if not any(row["kind"] == "assign" and _pr_key(row) == key and row["arm"] == "bundle" for row in rows):
        raise ConfigError("검토 묶음 조건에 배정된 PR에서만 묶음을 연결할 수 있습니다")
    common = {"pr": pr, "project": key[0], "candidate_commit": candidate_commit}
    issued = next((row for row in reversed(rows) if row["kind"] == "bundle_issued" and _pr_key(row) == key), None)
    if "replay" not in bundle:
        if any(row["kind"] == "bundle_issued" and row["bundle_digest"] == digest and _pr_key(row) != key for row in rows):
            raise ConfigError("이미 다른 PR에 연결한 검토 묶음입니다")
        if issued is not None and issued["candidate_commit"] == candidate_commit and issued["bundle_digest"] == digest:
            return
        store._append_locked({"kind": "bundle_issued", **common, "bundle_digest": digest})
        return
    replay = bundle["replay"]
    if issued is None or issued["candidate_commit"] != candidate_commit or issued["bundle_digest"] != replay["reference_digest"]:
        raise ConfigError("이 PR과 후보 커밋에 배포한 원본 검토 묶음이 필요합니다")
    store._append_locked({"kind": "bundle_replayed", **common, "replay": {**replay, "replayed_digest": digest}})


def record_review(store: PilotStore, pr: str, minutes: float, setup_minutes: float = 0.0, overhead_minutes: float = 0.0, outcome: str = "", risk_accepted: bool = False, *, replay_verified: bool | None = None, bundle: dict | None = None, replayed_bundle: dict | None = None, project: str | None = None) -> dict[str, Any]:
    with store._write_lock():
        records = store.records()
        key = _resolve_pr(records, pr, project)
        assignment = next((row for row in records if row["kind"] == "assign" and _pr_key(row) == key), None)
        if assignment is None:
            raise ConfigError(f"배정되지 않은 PR입니다. 먼저 `pilot assign`으로 조건을 배정하십시오: {pr}")
        if any(r["kind"] == "review" and _pr_key(r) == key for r in records):
            raise ConfigError(f"이미 검토 결과가 기록된 PR입니다: {pr}")
        if minutes < 0 or setup_minutes < 0 or overhead_minutes < 0:
            raise ConfigError("시간은 0 이상이어야 합니다")
        record = {"kind": "review", "pr": pr, "project": key[0], "team": assignment["team"], "arm": assignment["arm"], "stratum": assignment["stratum"], "minutes": minutes, "setup_minutes": setup_minutes, "overhead_minutes": overhead_minutes, "outcome": outcome, "risk_accepted": risk_accepted}
        if replay_verified is not None or bundle is not None or replayed_bundle is not None:
            if assignment["arm"] != "bundle":
                raise ConfigError("검토 묶음 조건에 배정된 PR에서만 재현 결과를 기록할 수 있습니다")
            if bundle is None and replayed_bundle is None:
                record["replay_verified"] = replay_verified
            else:
                if bundle is None or replayed_bundle is None:
                    raise ConfigError("원본 검토 묶음과 재생 결과를 함께 지정하십시오")
                from iron_laws.core.review_bundle import bundle_digest, compare_review_bundle

                try:
                    replay = compare_review_bundle(replayed_bundle, bundle)
                    replayed_digest = bundle_digest(replayed_bundle)
                except (TypeError, ValueError) as error:
                    raise ConfigError("검토 묶음과 재생 결과의 형식이 올바르지 않습니다") from error
                if replayed_bundle.get("replay") != replay or (replay_verified is not None and replay_verified != replay["reproduced"]):
                    raise ConfigError("기록한 재생 결과가 두 검토 묶음의 비교와 일치하지 않습니다")
                if any(_pr_key(row) != key and (row.get("replay") or {}).get("reference_digest") == replay["reference_digest"] for row in records):
                    raise ConfigError("이미 다른 PR에 연결한 검토 묶음입니다")
                record["replay"] = {**replay, "replayed_digest": replayed_digest}
        store._append_locked(record)
        return record


def flag_risk(store: PilotStore, pr: str, kind: str, note: str = "", status: str = "confirmed", *, project: str | None = None) -> dict[str, Any]:
    """위험 사건 기록. misaccept·dangerous_inheritance는 확인된 오승인이고, legitimate_exception은 정당한 예외 승인이라 오승인으로 세지 않는다.
    status가 investigating이면 조사 중인 사건이라 성과 판정에 넣지 않고 별도 상태로 남긴다."""
    if kind not in RISK_KINDS:
        raise ConfigError(f"kind는 {', '.join(RISK_KINDS)} 중 하나여야 합니다")
    if status not in RISK_STATUS:
        raise ConfigError(f"status는 {', '.join(RISK_STATUS)} 중 하나여야 합니다")
    with store._write_lock():
        rows = store.records()
        key = _resolve_pr(rows, pr, project)
        assignment = next((r for r in rows if r["kind"] == "assign" and _pr_key(r) == key), {})
        record = {"kind": "risk", "pr": pr, "project": key[0], "risk": kind, "status": status, "note": note[:200],
                  "arm": assignment.get("arm", ""), "team": assignment.get("team", "")}
        store._append_locked(record)
        return record


def close_risk(store: PilotStore, pr: str, kind: str, confirmed: bool, note: str = "", *, project: str | None = None) -> dict[str, Any]:
    """조사 중이던 사건을 확인(오승인 확정) 또는 기각(정당한 예외로 분류)한다. 기록은 지우지 않고 새 기록으로 덧붙인다."""
    with store._write_lock():
        rows = store.records()
        key = _resolve_pr(rows, pr, project)
        risks = [r for r in rows if r["kind"] == "risk" and _pr_key(r) == key]
        opened = sum(1 for r in risks if r["risk"] == kind and r.get("status") == "investigating")
        closed = sum(1 for r in risks if r.get("closes") == kind)
        if opened <= closed:
            raise ConfigError(f"조사 중인 사건이 없습니다: {pr} ({kind})")
        assignment = next((r for r in rows if r["kind"] == "assign" and _pr_key(r) == key), {})
        record = {"kind": "risk", "pr": pr, "project": key[0], "risk": kind if confirmed else "legitimate_exception", "status": "confirmed",
                  "note": (note or ("조사 종료: 확인" if confirmed else "조사 종료: 정당한 예외"))[:200], "closes": kind,
                  "arm": assignment.get("arm", ""), "team": assignment.get("team", "")}
        store._append_locked(record)
        return record


def record_dropout(store: PilotStore, team: str, reason: str) -> dict[str, Any]:
    record = {"kind": "dropout", "team": team, "reason": reason[:200]}
    store.append(record)
    return record


def _p75(values: list[float]) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = 0.75 * (len(ordered) - 1)
    low = int(index)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (index - low)


def _stats(values: list[float]) -> dict[str, Any]:
    return {"n": len(values), "median": round(median(values), 2) if values else None, "p75": round(_p75(values), 2) if values else None, "mean": round(sum(values) / len(values), 2) if values else None}


def _risk_view(rows: list[dict[str, Any]], reviews: list[dict[str, Any]]) -> dict[str, Any]:
    """위험 flag와 검토 기록을 한 집계에 넣는다. 확인된 오승인 / 조사 중 / 정당한 예외를 구분하고, PR당 한 번만 센다."""
    risks = [r for r in rows if r["kind"] == "risk"]
    closes: dict[tuple[str, str, str], int] = {}
    for r in risks:
        if r.get("closes"):
            key = (*_pr_key(r), r["closes"])
            closes[key] = closes.get(key, 0) + 1
    opened: dict[tuple[str, str, str], int] = {}
    confirmed: dict[str, set[tuple[str, str]]] = {arm: set() for arm in ARMS}
    investigating: dict[str, set[tuple[str, str]]] = {arm: set() for arm in ARMS}
    exceptions: dict[str, set[tuple[str, str]]] = {arm: set() for arm in ARMS}
    for r in risks:
        arm = r.get("arm") or ""
        if arm not in ARMS:
            continue
        status = r.get("status", "confirmed")
        pr = _pr_key(r)
        if r["risk"] == "legitimate_exception":
            exceptions[arm].add(pr)
        elif status == "investigating":
            key = (*pr, r["risk"])
            opened[key] = opened.get(key, 0) + 1
            if opened[key] > closes.get(key, 0):
                investigating[arm].add(pr)
        elif r["risk"] in BLOCKING_RISKS:
            confirmed[arm].add(pr)
    for r in reviews:  # 검토 기록의 결과 메모도 같은 집계에 넣는다
        if r.get("outcome") in BLOCKING_RISKS and r["arm"] in ARMS:
            confirmed[r["arm"]].add(_pr_key(r))
    return {"confirmed": confirmed, "investigating": investigating, "exceptions": exceptions}


def _rate(count: int, total: int) -> dict[str, Any]:
    return {"count": count, "of": total, "rate": round(count / total, 4) if total else None}


def summarize(store: PilotStore) -> dict[str, Any]:
    rows = store.records()
    assigns = [r for r in rows if r["kind"] == "assign"]
    reviews = [r for r in rows if r["kind"] == "review"]
    dropouts = [r for r in rows if r["kind"] == "dropout"]
    teams = sorted({r["team"] for r in assigns})
    risk_view = _risk_view(rows, reviews)
    bundle_reviews_by_team: dict[str, int] = {}
    for r in reviews:
        if r["arm"] == "bundle":
            bundle_reviews_by_team[r["team"]] = bundle_reviews_by_team.get(r["team"], 0) + 1
    setup_by_team: dict[str, float] = {}
    for r in reviews:
        if r["arm"] == "bundle":  # 설치·설정 시간은 도구를 쓰는 조건의 비용이다
            setup_by_team[r["team"]] = setup_by_team.get(r["team"], 0.0) + r["setup_minutes"]

    def total_with_setup(r: dict[str, Any]) -> float:
        extra = setup_by_team.get(r["team"], 0.0) / bundle_reviews_by_team[r["team"]] if r["arm"] == "bundle" and bundle_reviews_by_team.get(r["team"]) else 0.0
        return r["minutes"] + r["overhead_minutes"] + extra  # 설치·설정 시간을 그 팀의 bundle 검토 건수로 나눠 상각한 값

    arms: dict[str, Any] = {}
    for arm in ARMS:
        mine = [r for r in reviews if r["arm"] == arm]
        arms[arm] = {
            "review_minutes": _stats([r["minutes"] for r in mine]),  # 보조 지표(순수 검토 시간)
            "total_minutes": _stats([r["minutes"] + r["overhead_minutes"] for r in mine]),  # 주 지표(선별·예외·유지보수 시간을 포함한 총 능동 시간)
            "total_minutes_with_amortized_setup": _stats([total_with_setup(r) for r in mine]),  # 설치 상각 포함(보고용)
            "risk_accepted": sum(1 for r in mine if r["risk_accepted"]),
            "risk_accepted_rate": _rate(sum(1 for r in mine if r["risk_accepted"]), len(mine)),
            "confirmed_misaccepts": _rate(len(risk_view["confirmed"][arm]), len(mine)),
            "legitimate_exceptions": len(risk_view["exceptions"][arm]),
            "investigating": len(risk_view["investigating"][arm]),
            "flagged_risks": len(risk_view["confirmed"][arm]),
        }
    per_team = {t: {"assigned": sum(1 for r in assigns if r["team"] == t), "reviewed": sum(1 for r in reviews if r["team"] == t), "dropouts": sum(1 for r in dropouts if r["team"] == t)} for t in teams}
    setup = list(setup_by_team.values())  # 팀별 설치 시간의 합. 기록을 나눠 적어도 합쳐서 본다
    reasons = _sample_shortfalls(teams, per_team, reviews)
    sufficient = not reasons
    comparison = _compare_arms(arms)
    base_rate, bundle_rate = arms["baseline"]["risk_accepted_rate"]["rate"], arms["bundle"]["risk_accepted_rate"]["rate"]
    checks = {
        "setup_within_30_minutes": (max(setup) <= TARGETS["setup_minutes"]) if setup else None,
        "median_reduction_at_least_20_percent": (comparison["median_reduction"] >= TARGETS["median_reduction"]) if comparison["median_reduction"] is not None else None,
        "p75_not_worse": (comparison["p75_change"] <= 0) if comparison["p75_change"] is not None else None,
        "no_risk_increase": arms["bundle"]["flagged_risks"] == 0 and (bundle_rate is None or base_rate is None or bundle_rate <= base_rate),
    }
    pending = sum(len(v) for v in risk_view["investigating"].values())
    automation, verdict = _verdict(risk_view, pending, sufficient, checks)
    return {
        "teams": per_team,
        "arms": arms,
        "comparison": comparison,
        "checks": checks,
        "product_evidence": _product_evidence(assigns, reviews, _verified_replays(rows), comparison, automation),
        "sample": {"sufficient": sufficient, "reasons": reasons, "reviews": len(reviews), "targets": SAMPLE},
        "dropouts": len(dropouts),
        "automation": automation,
        "investigating": pending,
        "verdict": verdict,
        "notes": [
            "기준값은 제안 목표이며 달성한 결과가 아닙니다. 표본이 부족하면 판정하지 않습니다.",
            "확인된 오승인이나 위험한 승인 승계가 한 건이라도 기록되면 관련 자동 경로를 수동 검토로 돌립니다(automation). 조사 중인 사건은 별도 상태이며 조사가 끝나기 전에는 성과에 포함하지 않습니다.",
            "주 지표는 총 능동 시간(검토+추가 시간)이다. 순수 검토 시간은 보조 지표이고, 설치 시간의 상각값은 보고만 한다.",
            "작은 표본의 오류 0건은 일반 오류율 0을 뜻하지 않습니다.",
        ],
    }


def _verified_replays(rows: list[dict]) -> dict[tuple[str, str], dict]:
    issued, replayed, reviewed = {}, {}, {}
    for row in rows:
        key = _pr_key(row)
        if row["kind"] == "bundle_issued":
            issued[key] = row
            replayed.pop(key, None)
        elif row["kind"] == "bundle_replayed":
            original = issued.get(key)
            if original and original["candidate_commit"] == row["candidate_commit"] and original["bundle_digest"] == row["replay"]["reference_digest"]:
                replayed[key] = row["replay"]
        elif row["kind"] == "review" and (actual := replayed.get(key)) is not None:
            if row.get("replay", actual) == actual:
                reviewed[key] = actual
    return reviewed


def _product_evidence(assignments: list[dict], reviews: list[dict], actual_replays: dict[tuple[str, str], dict], comparison: dict, automation: str) -> dict:
    reviewed = {_pr_key(review) for review in reviews}
    teams = {review["team"] for review in reviews}
    projects = {row["project"] for row in assignments if _pr_key(row) in reviewed and row.get("project")}
    bundle = [review for review in reviews if review["arm"] == "bundle"]
    comparisons = {key: actual_replays[key] for key in map(_pr_key, bundle) if key in actual_replays}
    attempted = len(comparisons)
    replayed = sum(replay["reproduced"] for replay in comparisons.values())
    reduction = comparison["review_only"]["median_reduction"]
    sufficient = len(teams) >= 2 and len(projects) >= 3 and len(reviewed) >= 30 and bool(bundle) and attempted == len(bundle) and reduction is not None
    replay_rate = replayed / len(bundle) if bundle else None
    status = "insufficient"
    if sufficient:
        status = "targets_met" if reduction >= 0.25 and replay_rate >= 0.90 and automation == "allowed" else "targets_not_met"
    return {"status": status, "teams": len(teams), "projects": len(projects), "reviews": len(reviewed), "review_median_reduction": reduction,
            "replay": {"verified": replayed, "attempted": attempted, "eligible": len(bundle), "rate": replay_rate}}


def _sample_shortfalls(teams: list[str], per_team: dict[str, dict[str, int]], reviews: list[dict[str, Any]]) -> list[str]:
    """표본이 목표(SAMPLE)에 못 미치는 이유. 비어 있으면 판정할 수 있는 표본이다."""
    reasons: list[str] = []
    if not (SAMPLE["teams_min"] <= len(teams) <= SAMPLE["teams_max"]):
        reasons.append(f"팀 수 {len(teams)}(목표 {SAMPLE['teams_min']}~{SAMPLE['teams_max']})")
    short = [t for t, v in per_team.items() if v["reviewed"] < SAMPLE["per_team_min"]]
    if short or not teams:
        reasons.append(f"팀별 검토 {SAMPLE['per_team_min']}건 미만: {', '.join(short) or '기록 없음'}")
    if not (SAMPLE["total_min"] <= len(reviews) <= SAMPLE["total_max"]):
        reasons.append(f"전체 검토 {len(reviews)}건(목표 {SAMPLE['total_min']}~{SAMPLE['total_max']})")
    if any(len([r for r in reviews if r["arm"] == a]) == 0 for a in ARMS):
        reasons.append("한 조건의 검토 기록이 없다")
    return reasons


def _compare_arms(arms: dict[str, Any]) -> dict[str, Any]:
    """bundle 조건이 baseline보다 총 능동 시간(주 지표)과 순수 검토 시간(보조 지표)을 얼마나 줄였는지"""
    base, bundle = arms["baseline"]["total_minutes"], arms["bundle"]["total_minutes"]
    comparison: dict[str, Any] = {"basis": "total_minutes", "median_reduction": None, "p75_change": None, "review_only": {"median_reduction": None, "p75_change": None}}
    if base["n"] and bundle["n"] and base["median"]:
        comparison["median_reduction"] = round(1 - bundle["median"] / base["median"], 3)
        comparison["p75_change"] = round(bundle["p75"] - base["p75"], 2)
    rbase, rbundle = arms["baseline"]["review_minutes"], arms["bundle"]["review_minutes"]
    if rbase["n"] and rbundle["n"] and rbase["median"]:
        comparison["review_only"] = {"median_reduction": round(1 - rbundle["median"] / rbase["median"], 3), "p75_change": round(rbundle["p75"] - rbase["p75"], 2)}
    return comparison


def _verdict(risk_view: dict[str, Any], pending: int, sufficient: bool, checks: dict[str, bool | None]) -> tuple[str, str]:
    """(자동 경로 허용 상태, 종합 판정). 조사 중인 사건이 있으면 성과 판정을 미룬다."""
    if risk_view["confirmed"]["bundle"]:
        automation = "manual_review_only"
    elif risk_view["investigating"]["bundle"]:
        automation = "pending_investigation"
    else:
        automation = "allowed"
    if pending:
        verdict = "investigation_pending"  # 조사가 끝나기 전에는 성과에 포함하지 않는다
    elif not sufficient:
        verdict = "insufficient_sample"
    elif all(v for v in checks.values() if v is not None) and all(v is not None for v in checks.values()):
        verdict = "targets_met"
    else:
        verdict = "targets_not_met"
    return automation, verdict
