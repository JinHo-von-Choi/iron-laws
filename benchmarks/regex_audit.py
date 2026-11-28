r"""
오철칙 정규식 시간 검사: 점검 대상이 정할 수 있는 입력에서 백트래킹이 길이의 여러 제곱으로 늘어나는 정규식을 찾는다

- 모듈 변수(목록·사전 안 포함)와 클래스 속성의 re.Pattern, 그리고 소스의 `re.compile/search/match/...("상수")` 호출을 모은다.
- 정규식마다 "앞말 + 반복 단위 × N + 끝 글자" 입력을 만든다. 앞말은 정규식 안의 글자 조각, 반복 단위는 정규식이 받는 대표 글자다.
- 길이 N=1,000에서 정해 둔 시간(기본 0.05초)을 넘는 정규식을 N=2,000에서 다시 재어 시간 증가 비율과 함께 낸다.
- 길이 1,000에서는 이차 증가가 드러나지 않으므로, 빈 줄·공백·낱말 같은 흔한 반복 단위로 길이 20,000 입력도 잰다
  (`(?m)^\s*`처럼 줄마다 뒤쪽 빈 줄 전체를 다시 훑는 정규식은 이 단계에서 걸린다).
- 정규식 하나는 별도 프로세스에서 돌리고 제한 시간을 넘으면 끊는다(지수 시간 정규식이 검사 전체를 멈추지 못하게).

사용: uv run python benchmarks/regex_audit.py [--budget 0.05] [--json 결과.json]
종료 코드: 걸린 정규식이 있으면 1
작성자: 최진호
작성일: 2026-11-29
"""

import argparse
import ast
import importlib
import json
import multiprocessing as mp
import pkgutil
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "iron_laws"
RE_FUNCS = {"compile", "search", "match", "fullmatch", "findall", "finditer", "sub", "subn", "split"}
UNITS = (" ", "\t", "\n", "a", "A", "0", "_", ".", ",", "-", "(", ")", "<", "[", "'", '"', "\\", "/", ":", "=", "$", "{", "\\a", "a ", " a", "a,", "a.", "ab", "\\\\")
SUFFIXES = ("", "\x00", "!", "\n")
LONG_UNITS = ("\n", " \n", " ", "a", "a.", "\\a", "0")
LONG_N = 20_000
MAX_PREFIXES = 12
PER_PATTERN_SECONDS = 30.0


def _flags_of(node: ast.expr | None) -> int:
    if node is None:
        return 0
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "re":
        return int(getattr(re, node.attr, 0))
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _flags_of(node.left) | _flags_of(node.right)
    return 0


ANCHORED_FUNCS = frozenset({"match", "fullmatch"})


def inline_patterns() -> dict[tuple[str, int, str], str]:
    """소스에서 상수 문자열을 바로 넘기는 re 호출. (패턴, 플래그, 쓰는 방식 match|search) → 위치.
    re.match·re.fullmatch는 시작 자리가 하나뿐이라 그 방식으로 잰다(search로 재면 없는 이차 증가가 보인다)."""
    found: dict[tuple[str, int, str], str] = {}
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in RE_FUNCS):
                continue
            if not (isinstance(node.func.value, ast.Name) and node.func.value.id == "re" and node.args):
                continue
            first = node.args[0]
            if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
                continue
            flag_pos = {"compile": 1, "search": 2, "match": 2, "fullmatch": 2, "findall": 2, "finditer": 2, "split": 3, "sub": 4, "subn": 4}[node.func.attr]
            flag_node = next((k.value for k in node.keywords if k.arg == "flags"), node.args[flag_pos] if len(node.args) > flag_pos else None)
            mode = "match" if node.func.attr in ANCHORED_FUNCS else "search"
            found.setdefault((first.value, _flags_of(flag_node), mode), f"{path.relative_to(ROOT).as_posix()}:{node.lineno}")
    return found


def module_patterns() -> dict[tuple[str, int, str], str]:
    """모듈 변수의 정규식. 어떻게 쓰는지 모르므로 더 나쁜 쪽인 search로 잰다."""
    found: dict[tuple[str, int, str], str] = {}

    def visit(obj: object, where: str, depth: int = 0) -> None:
        if isinstance(obj, re.Pattern):
            if isinstance(obj.pattern, str):
                found.setdefault((obj.pattern, obj.flags & ~re.UNICODE, "search"), where)
        elif depth < 2 and isinstance(obj, (list, tuple, set, frozenset)):
            for item in obj:
                visit(item, where, depth + 1)
        elif depth < 2 and isinstance(obj, dict):
            for item in obj.values():
                visit(item, where, depth + 1)

    import iron_laws

    for info in pkgutil.walk_packages(iron_laws.__path__, "iron_laws."):
        try:
            module = importlib.import_module(info.name)
        except ImportError as exc:  # iron-laws: ignore[IL-301] 선택 의존성이 없는 모듈은 건너뛰고 이름을 알린다
            print(f"모듈을 읽지 못해 건너뜀: {info.name} ({exc})", file=sys.stderr)
            continue
        for name, value in vars(module).items():
            visit(value, f"{info.name}.{name}")
            if isinstance(value, type) and value.__module__ == module.__name__:
                for attr, member in vars(value).items():
                    visit(member, f"{info.name}.{name}.{attr}")
    return found


def _prefixes(pattern: str) -> list[str]:
    """정규식 안의 글자 조각(이스케이프 풀고 메타 문자 뺀 것)을 앞말 후보로 쓴다."""
    pieces = re.findall(r"(?:\\.|[^\\()\[\]{}|*+?^$.])+", pattern)
    words: dict[str, None] = {"": None}  # 넣은 순서를 지키는 집합
    for piece in pieces:
        text = re.sub(r"\\([^A-Za-z0-9])", r"\1", piece)
        text = re.sub(r"\\[A-Za-z]", "", text)
        if text:
            words.setdefault(text)
    ordered = list(words)
    joined = "".join(ordered[1:4])
    if joined:
        words.setdefault(joined)
    return list(words)[:MAX_PREFIXES]


def _attack(prefix: str, unit: str, suffix: str, n: int) -> str:
    return prefix + unit * max(1, n // len(unit)) + suffix


def _worst(run, prefixes: list[str], n: int, budget: float) -> tuple[float, tuple[str, str, str] | None]:
    """기준 시간을 처음 넘긴 입력에서 멈춘다. 넘긴 입력이 없으면 가장 오래 걸린 시간을 돌려준다."""
    worst, worst_input = 0.0, None
    for prefix in prefixes:
        for unit in UNITS:
            for suffix in SUFFIXES:
                text = _attack(prefix, unit, suffix, n)
                start = time.perf_counter()
                run(text)
                spent = time.perf_counter() - start
                if spent > worst:
                    worst, worst_input = spent, (prefix, unit, suffix)
                if spent > budget:
                    return worst, worst_input
    return worst, worst_input


def _probe(pattern: str, flags: int, mode: str, budget: float, queue) -> None:
    try:
        compiled = re.compile(pattern, flags)
    except re.error as exc:
        queue.put({"error": str(exc)})
        return
    run = compiled.match if mode == "match" else compiled.search
    prefixes = _prefixes(pattern)
    t1, found = _worst(run, prefixes, 1000, budget)
    result = {"seconds_1000": round(t1, 4)}
    if t1 <= budget:
        for prefix in prefixes[:3]:
            for unit in LONG_UNITS:
                for suffix in ("", "!"):
                    start = time.perf_counter()
                    run(_attack(prefix, unit, suffix, LONG_N))
                    spent = time.perf_counter() - start
                    if spent > budget * 4:
                        result.update({"seconds_long": round(spent, 4), "input": f"{prefix!r} + {unit!r} * {LONG_N} + {suffix!r}"})
                        queue.put(result)
                        return
    if found is not None and t1 > budget:
        prefix, unit, suffix = found
        result["input"] = f"{prefix!r} + {unit!r} * N + {suffix!r}"
        queue.put(result)  # 두 배 길이에서 끝나지 않아도 첫 결과는 남긴다
        start = time.perf_counter()
        run(_attack(prefix, unit, suffix, 2000))
        t2 = time.perf_counter() - start
        result["seconds_2000"] = round(t2, 4)
        result["ratio"] = round(t2 / t1, 1) if t1 else None
    queue.put(result)


def audit(budget: float) -> list[dict]:
    patterns = {**module_patterns(), **inline_patterns()}
    flagged: list[dict] = []
    ctx = mp.get_context("fork")
    for (pattern, flags, mode), where in sorted(patterns.items(), key=lambda kv: kv[1]):
        queue = ctx.Queue()
        proc = ctx.Process(target=_probe, args=(pattern, flags, mode, budget, queue))
        proc.start()
        proc.join(PER_PATTERN_SECONDS)
        timed_out = proc.is_alive()
        if timed_out:
            proc.kill()
            proc.join()
        result: dict = {}
        while not queue.empty():
            result = queue.get()
        if timed_out:
            flagged.append({"where": where, "pattern": pattern, **result, "timeout": PER_PATTERN_SECONDS})
            continue
        if not result or "error" in result:
            continue
        if "error" in result:
            continue
        if result["seconds_1000"] > budget or "seconds_long" in result:
            flagged.append({"where": where, "pattern": pattern, **result})
    print(f"정규식 {len(patterns)}개 검사, 시간 기준 {budget}초(N=1,000) 초과 {len(flagged)}개")
    return flagged


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--budget", type=float, default=0.05)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    flagged = audit(args.budget)
    for item in flagged:
        if "seconds_long" in item:
            timing = f"N=1,000 {item['seconds_1000']}초 · N={LONG_N:,} {item['seconds_long']}초"
        elif "timeout" in item:
            timing = f"N=1,000 {item.get('seconds_1000', '?')}초 · N=2,000은 {item['timeout']}초 안에 끝나지 않음"
        else:
            timing = f"N=1,000 {item['seconds_1000']}초 · N=2,000 {item.get('seconds_2000')}초 (×{item.get('ratio')})"
        print(f"- {item['where']}: {timing}\n  입력: {item.get('input', '')}\n  정규식: {item['pattern'][:160]}")
    if args.json:
        args.json.write_text(json.dumps(flagged, ensure_ascii=False, indent=1), encoding="utf-8")
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
