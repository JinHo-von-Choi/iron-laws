"""
점검 작업을 프로세스 여러 개로 나눠 실행한다.
작업 프로세스는 fork로 만들어 소스·규칙·파일 간 색인을 그대로 물려받는다. 그래서 작업을 맡길 때는 번호만 보내고,
결과는 번호 순서로 다시 모아 작업 프로세스 수와 관계없이 같은 보고서를 만든다.
작성자: 최진호
작성일: 2026-12-18
"""

import gc
import multiprocessing
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ProcessPoolExecutor
from contextlib import contextmanager

CHUNKS_PER_WORKER = 8  # 작업을 잘게 나눠 오래 걸리는 파일 하나가 다른 파일을 붙잡지 않게 한다
WORKER_GC_THRESHOLD = 100_000  # 구문 트리 노드를 많이 만들어 기본값이면 쓰레기 수집이 지나치게 자주 돈다

# 작업 프로세스가 fork 순간에 물려받는 값. 부모는 풀을 만드는 동안에만 채운다
_SHARED: object | None = None


def shared() -> object:
    """작업 프로세스 안에서 부모가 넘긴 값을 읽는다."""
    return _SHARED


def _start_worker() -> None:
    gc.freeze()  # 물려받은 객체를 수집 대상에서 빼 메모리 쪽 복사를 줄인다
    gc.set_threshold(WORKER_GC_THRESHOLD)


@contextmanager
def fewer_collections() -> Iterator[None]:
    """이 블록 안에서는 쓰레기 수집을 드물게 돌린다. 끝나면 호출한 쪽의 설정으로 되돌린다."""
    saved = gc.get_threshold()
    if 0 < saved[0] < WORKER_GC_THRESHOLD:
        gc.set_threshold(WORKER_GC_THRESHOLD, *saved[1:])
    try:
        yield
    finally:
        gc.set_threshold(*saved)


@contextmanager
def fork_pool(value: object, workers: int) -> Iterator[Callable[..., Future]]:
    """value를 물려받는 작업 프로세스 풀. 작업을 맡기는 함수를 돌려준다."""
    global _SHARED
    saved = _SHARED
    _SHARED = value
    try:
        with ProcessPoolExecutor(max_workers=workers, mp_context=multiprocessing.get_context("fork"), initializer=_start_worker) as pool:
            try:
                yield pool.submit
            except BaseException:
                pool.shutdown(wait=False, cancel_futures=True)  # 남은 작업을 기다리지 않고 원인을 바로 올린다
                raise
    finally:
        _SHARED = saved


def balanced_chunks(weights: list[int], workers: int) -> list[list[int]]:
    """번호를 무게가 비슷한 묶음으로 나눈다. 무거운 묶음이 먼저 온다."""
    target = max(1, sum(weights) // (workers * CHUNKS_PER_WORKER))
    chunks: list[list[int]] = []
    current: list[int] = []
    filled = 0
    for number in sorted(range(len(weights)), key=lambda i: (-weights[i], i)):
        current.append(number)
        filled += weights[number]
        if filled >= target:
            chunks.append(current)
            current, filled = [], 0
    if current:
        chunks.append(current)
    return chunks
