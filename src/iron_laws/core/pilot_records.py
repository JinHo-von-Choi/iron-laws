"""파일럿 JSONL 레코드의 형식과 수치 경계."""

import math
import re

from iron_laws.core.config import ConfigError

FIELDS = {
    "assign": {"pr": str, "team": str, "stratum": str, "arm": str, "block": int, "seed": int},
    "review": {"pr": str, "team": str, "arm": str, "minutes": float, "risk_accepted": bool},
    "bundle_issued": {"pr": str, "candidate_commit": str, "bundle_digest": str},
    "bundle_replayed": {"pr": str, "candidate_commit": str, "replay": dict},
    "risk": {"pr": str, "risk": str, "arm": str, "team": str},
    "dropout": {"team": str, "reason": str},
}
OPTIONAL = {"reviewer": str, "note": str, "status": str, "closes": str, "stratum": str,
            "setup_minutes": float, "overhead_minutes": float, "outcome": str, "project": str, "replay_verified": bool}
RISK_KINDS = ("misaccept", "dangerous_inheritance", "legitimate_exception")
SHA256 = re.compile(r"[0-9a-f]{64}")


def validate_record(record: object, number: int) -> dict:
    def invalid(field: str) -> None:
        raise ConfigError(f"파일럿 기록 {number}번째 줄의 {field} 필드가 올바르지 않습니다")

    if not isinstance(record, dict) or not isinstance(record.get("kind"), str):
        invalid("kind")
    kind = record["kind"]
    if kind not in FIELDS:
        invalid("kind")
    fields = {**OPTIONAL, **FIELDS[kind]}
    for field, expected in fields.items():
        if field not in record:
            if field in FIELDS[kind]:
                invalid(field)
            continue
        value = record[field]
        if expected is float:
            if type(value) not in (int, float) or value < 0:
                invalid(field)
            try:
                finite = math.isfinite(value)
            except OverflowError:  # iron-laws: ignore[IL-301] 유한수로 볼 수 없는 값은 바로 아래에서 invalid로 기록한다
                finite = False
            if not finite:
                invalid(field)
        elif type(value) is not expected:
            invalid(field)
    if kind in ("assign", "review") and record["arm"] not in ("baseline", "bundle"):
        invalid("arm")
    if kind in ("bundle_issued", "bundle_replayed") and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", record["candidate_commit"]) is None:
        invalid("candidate_commit")
    if kind == "bundle_issued" and SHA256.fullmatch(record["bundle_digest"]) is None:
        invalid("bundle_digest")
    if "replay" in record:
        replay = record["replay"]
        if (kind != "bundle_replayed" and (kind != "review" or record["arm"] != "bundle")) or not isinstance(replay, dict):
            invalid("replay")
        for key in ("reference_digest", "replayed_digest"):
            if not isinstance(replay.get(key), str) or SHA256.fullmatch(replay[key]) is None:
                invalid(f"replay.{key}")
        differences = replay.get("differences")
        if not isinstance(differences, list) or any(not isinstance(value, str) for value in differences) or replay.get("reproduced") is not (not differences):
            invalid("replay.differences")
    if kind == "risk":
        if record["risk"] not in RISK_KINDS or record["arm"] not in ("", "baseline", "bundle"):
            invalid("risk/arm")
        if record.get("status", "confirmed") not in ("confirmed", "investigating"):
            invalid("status")
        if "closes" in record and record["closes"] not in RISK_KINDS:
            invalid("closes")
    return record
