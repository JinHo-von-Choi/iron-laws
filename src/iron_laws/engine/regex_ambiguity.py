"""
정규식 구조로 백트래킹 시간이 폭증할 수 있는지 판정한다(ReDoS 후보)

백트래킹 엔진(Python re, JavaScript, Java, PHP PCRE)은 같은 문자열을 여러 방법으로 나눠 맞출 수 있으면 실패할 때
그 방법을 모두 시도한다. 구조로 찾는 두 가지는 이렇다.

- 지수 시간: 무한 반복 안에서 한 문자열을 반복 몇 번으로 나눌지 정해지지 않는 경우.
  안쪽에 다시 무한 반복이 있고 그 사이를 가르는 필수 글자가 없거나(`(\\w+\\s?)+`), 첫 글자가 겹치는 분기가 있는 경우(`(\\\\.|.)*`).
- 다항 시간(세제곱 이상): 같은 글자를 받을 수 있는 무한 반복이 필수 구분 글자 없이 셋 이상 이어지는 경우(`\\s*\\(?\\s*x\\s*\\)?\\s*`의 뒤쪽).

소유 수량자(`*+`)와 원자 그룹(`(?>...)`)은 되돌아가지 않으므로 판정하지 않는다. 정적 판정이라 실제 입력에서 그 경로에 닿는지는 모른다.
작성자: 최진호
작성일: 2026-11-29
"""

import re
from dataclasses import dataclass
from re import _constants as C  # Python 3.11부터의 내부 모듈 이름(지원 Python은 3.12 이상)
from re import _parser as P

SAMPLE = frozenset(chr(c) for c in range(32, 127)) | frozenset("\t\n\r é가")
CATEGORY_RE = {
    C.CATEGORY_DIGIT: r"\d", C.CATEGORY_NOT_DIGIT: r"\D", C.CATEGORY_SPACE: r"\s", C.CATEGORY_NOT_SPACE: r"\S",
    C.CATEGORY_WORD: r"\w", C.CATEGORY_NOT_WORD: r"\W", C.CATEGORY_LINEBREAK: r"\n", C.CATEGORY_NOT_LINEBREAK: r"[^\n]",
}
UNBOUNDED = (C.MAX_REPEAT, C.MIN_REPEAT)
MAX_PATTERN_LENGTH = 2_000


@dataclass(frozen=True)
class Ambiguity:
    kind: str  # exponential | polynomial
    detail: str


class _Sets:
    def __init__(self, universe: frozenset[str], dotall: bool):
        self.universe = universe
        self.dotall = dotall

    def _category(self, cat) -> frozenset[str]:
        rx = CATEGORY_RE.get(cat)
        return frozenset(c for c in self.universe if rx and re.fullmatch(rx, c)) if rx else self.universe

    def item(self, op, av) -> frozenset[str]:
        """이 요소가 소비할 수 있는 글자(표본 안에서)"""
        if op is C.LITERAL:
            return frozenset({chr(av)})
        if op is C.NOT_LITERAL:
            return self.universe - {chr(av)}
        if op is C.ANY:
            return self.universe if self.dotall else self.universe - {"\n"}
        if op is C.CATEGORY:
            return self._category(av)
        if op is C.IN:
            negate = any(o is C.NEGATE for o, _ in av)
            found: set[str] = set()
            for o, a in av:
                if o is C.LITERAL:
                    found.add(chr(a))
                elif o is C.RANGE:
                    found |= {c for c in self.universe if a[0] <= ord(c) <= a[1]}
                elif o is C.CATEGORY:
                    found |= self._category(a)
            return self.universe - found if negate else frozenset(found)
        if op is C.SUBPATTERN:
            return self.seq(av[-1])
        if op is C.BRANCH:
            return frozenset().union(*(self.seq(b) for b in av[1]))
        if op in (*UNBOUNDED, C.POSSESSIVE_REPEAT):
            return self.seq(av[2])
        if op is C.ATOMIC_GROUP:
            return self.seq(av)
        if op is C.GROUPREF:
            return self.universe
        return frozenset()  # AT, ASSERT, ASSERT_NOT 등 글자를 소비하지 않는 요소

    def seq(self, items) -> frozenset[str]:
        return frozenset().union(*(self.item(op, av) for op, av in items))

    def first(self, items) -> frozenset[str]:
        """이 순서가 첫 글자로 받을 수 있는 글자"""
        found: set[str] = set()
        for op, av in items:
            if op in (C.AT, C.ASSERT, C.ASSERT_NOT):
                continue
            if op is C.SUBPATTERN:
                head = self.first(av[-1])
            elif op is C.BRANCH:
                head = frozenset().union(*(self.first(b) for b in av[1]))
            elif op in (*UNBOUNDED, C.POSSESSIVE_REPEAT):
                head = self.first(av[2])
            elif op is C.ATOMIC_GROUP:
                head = self.first(av)
            else:
                head = self.item(op, av)
            found |= head
            if min_length([(op, av)]) > 0:
                break
        return frozenset(found)


def _literal_prefix(items) -> str:
    prefix = []
    for op, av in items:
        if op is not C.LITERAL:
            break
        prefix.append(chr(av))
    return "".join(prefix)


def _prefixes_compatible(a, b) -> bool:
    pa, pb = _literal_prefix(a), _literal_prefix(b)
    size = min(len(pa), len(pb))
    return pa[:size] == pb[:size]


def min_length(items) -> int:
    total = 0
    for op, av in items:
        if op in (C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN, C.CATEGORY):
            total += 1
        elif op is C.SUBPATTERN:
            total += min_length(av[-1])
        elif op is C.BRANCH:
            total += min((min_length(b) for b in av[1]), default=0)
        elif op in (*UNBOUNDED, C.POSSESSIVE_REPEAT):
            total += av[0] * min_length(av[2])
        elif op is C.ATOMIC_GROUP:
            total += min_length(av)
    return total


def _unwrap(items):
    """괄호 하나만 있는 순서는 그 안의 순서로 본다"""
    while len(items) == 1 and items[0][0] is C.SUBPATTERN:
        items = items[0][1][-1]
    return items


def _top_repeats(items) -> list:
    """순서의 맨 위(괄호 안 포함, 분기·반복 안은 제외)에 있는 무한 반복"""
    found = []
    for op, av in items:
        if op in UNBOUNDED and av[1] == C.MAXREPEAT:
            found.append((op, av))
        elif op is C.SUBPATTERN:
            found += _top_repeats(av[-1])
    return found


class _Analyzer:
    def __init__(self, sets: _Sets):
        self.sets = sets
        self.found: list[Ambiguity] = []

    def walk(self, items) -> None:
        self._chains(items)
        for op, av in items:
            if op is C.SUBPATTERN:
                self.walk(av[-1])
            elif op is C.BRANCH:
                for branch in av[1]:
                    self.walk(branch)
            elif op in UNBOUNDED:
                if av[1] == C.MAXREPEAT:
                    self._repeat(av[2])
                self.walk(av[2])
            # 소유 반복과 원자 그룹 안은 되돌아가지 않으므로 보지 않는다

    def _repeat(self, body) -> None:
        sets = self.sets
        inner = _unwrap(body)
        if len(inner) == 1 and inner[0][0] is C.BRANCH:
            branches = inner[0][1][1]
            whole_first = sets.first(inner)
            for i, a in enumerate(branches):
                for b in branches[i + 1 :]:
                    if not _prefixes_compatible(a, b):
                        continue  # 앞쪽 글자가 서로 다른 고정 글자면(all·any) 두 분기가 같은 문자열을 맞출 수 없다
                    if sets.first(a) & sets.first(b) and self._resplittable(a, whole_first) and self._resplittable(b, whole_first):
                        self.found.append(Ambiguity("exponential", "무한 반복 안의 분기들이 같은 글자로 시작해, 한 문자열을 분기 여러 조합으로 나눠 맞출 수 있습니다"))
                        return
        for _op, av in _top_repeats(inner):
            r2 = sets.seq(av[2])
            others = [(o, a) for o, a in inner if a is not av]
            if all(min_length([(o, a)]) == 0 or sets.item(o, a) <= r2 for o, a in others):
                self.found.append(Ambiguity("exponential", "무한 반복 안에 다시 무한 반복이 있고, 반복 사이를 가르는 필수 글자가 없습니다"))
                return

    def _resplittable(self, branch, whole_first: frozenset[str]) -> bool:
        """이 분기가 맞춘 글자열을 다음 반복들이 나눠 맞출 수 있는지. 한 글자 요소만으로 된 분기는 자리마다,
        그 밖의 분기는 받는 글자 전체로 본다((a|ab)*의 b는 반복의 첫 글자가 될 수 없어 나눌 수 없다)."""
        single = (C.LITERAL, C.NOT_LITERAL, C.ANY, C.IN, C.CATEGORY)
        if all(op in single for op, _ in branch):
            return all(self.sets.item(op, av) & whole_first for op, av in branch)
        return bool(self.sets.seq(branch) & whole_first)

    def _chains(self, items) -> None:
        sets = self.sets
        chain = 0
        common: frozenset[str] | None = None
        for op, av in items:
            if op in UNBOUNDED and av[1] == C.MAXREPEAT and min_length(av[2]) > 0:
                chars = sets.seq(av[2])
                common = chars if common is None else common & chars
                chain = chain + 1 if common else 1
                if not common:
                    common = chars
                if chain >= 3:
                    self.found.append(Ambiguity("polynomial", "같은 글자를 받는 무한 반복이 구분 글자 없이 셋 이상 이어집니다"))
                    return
                continue
            if op in (C.AT, C.ASSERT, C.ASSERT_NOT) or min_length([(op, av)]) == 0:
                continue  # 생략할 수 있는 요소는 앞뒤 반복을 가르지 못한다
            chars = sets.item(op, av)
            if common is not None and chars <= common:
                continue  # 필수 글자이지만 앞뒤 반복도 그 글자를 받으므로 가르지 못한다
            chain, common = 0, None


def analyze(pattern: str, flags: int = 0) -> list[Ambiguity]:
    """정규식의 모호한 반복. 해석할 수 없거나 너무 긴 정규식은 판정하지 않고 빈 목록을 돌려준다."""
    if len(pattern) > MAX_PATTERN_LENGTH:
        return []
    try:
        parsed = P.parse(pattern, flags)
    except (re.error, OverflowError, RecursionError, ValueError):  # iron-laws: ignore[IL-301] 이 엔진이 읽지 못하는 문법(언어별 확장)은 판정하지 않는다
        return []
    literals = frozenset(chr(av) for op, av in _iter_literals(parsed) if 0 <= av < 0x110000)
    sets = _Sets(SAMPLE | literals, bool(parsed.state.flags & re.DOTALL))
    analyzer = _Analyzer(sets)
    try:
        analyzer.walk(list(parsed))
    except RecursionError:  # iron-laws: ignore[IL-301] 깊이가 지나친 정규식은 판정하지 않는다
        return []
    return analyzer.found[:1]


def _iter_literals(items):
    for op, av in items:
        if op in (C.LITERAL, C.NOT_LITERAL):
            yield op, av
        elif op is C.SUBPATTERN:
            yield from _iter_literals(av[-1])
        elif op is C.BRANCH:
            for b in av[1]:
                yield from _iter_literals(b)
        elif op in (*UNBOUNDED, C.POSSESSIVE_REPEAT):
            yield from _iter_literals(av[2])
        elif op is C.ATOMIC_GROUP:
            yield from _iter_literals(av)
        elif op is C.IN:
            for o, a in av:
                if o is C.LITERAL:
                    yield o, a
