"""편집 훅 진입점과 로컬 워커 선택."""

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from iron_laws.core.hook_protocol import AGENTS, send


@dataclass(frozen=True)
class HookOptions:
    agent: str
    fail_on: str
    limit: int
    event: str | None
    json_status: bool
    worker: Path | None
    serve: bool
    idle: int


def execute(options: HookOptions) -> int:
    if options.agent not in AGENTS:
        print(f"지원하는 에이전트: {', '.join(AGENTS)}", file=sys.stderr)
        return 2
    if options.serve:
        if options.worker is None:
            print("워커 소켓을 --worker로 지정하십시오.", file=sys.stderr)
            return 2
        from iron_laws.core.hook_worker import serve

        try:
            serve(options.worker, Path.cwd(), options.agent, options.idle)
        except KeyboardInterrupt:  # iron-laws: ignore[IL-301] 사용자가 중단하면 소켓을 정리한 뒤 정상 종료한다
            return 0
        except (OSError, ValueError) as error:
            print(f"편집 훅 워커 오류: {error}", file=sys.stderr)
            return 2
        return 0

    severity = options.fail_on.upper()
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        if not isinstance(payload, dict):
            raise ValueError("훅 입력은 JSON 객체여야 합니다")
        if severity not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError("심각도는 LOW, MEDIUM, HIGH, CRITICAL 가운데 선택하십시오")
    except ValueError as error:
        print(f"입력 오류: {error}", file=sys.stderr)
        return 2

    if options.worker is not None:
        try:
            result = send(options.worker, options.agent, payload, severity, options.limit, options.event)
        except (OSError, ValueError, RecursionError) as error:
            print(f"편집 훅 워커 오류: {error}", file=sys.stderr)
            return 2
    else:
        from iron_laws.core.agent_hook import handle
        from iron_laws.core.models import Severity

        result = handle(options.agent, payload, Severity(severity), options.limit, options.event)
    if options.json_status:
        print(json.dumps({"checked_files": result.checked_files, "exit_code": result.exit_code}, ensure_ascii=False))
    else:
        if result.stdout:
            sys.stdout.write(result.stdout if result.stdout.endswith("\n") else result.stdout + "\n")
        if result.stderr:
            sys.stderr.write(result.stderr)
    return result.exit_code


def run(args: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="iron-laws hook", allow_abbrev=False, description="코딩 에이전트의 편집·종료·시작 이벤트를 점검합니다.")
    parser.add_argument("agent", help="claude-code, codex, cursor")
    parser.add_argument("--fail-on", default="HIGH", help="이 심각도 이상에서 훅이 지적을 반환합니다")
    parser.add_argument("--limit", default=10, type=int, help="반환할 최대 지적 수")
    parser.add_argument("--event", help="입력에 시점이 없을 때 edit, stop, start 지정")
    parser.add_argument("--json-status", action="store_true", help="점검 완료 파일과 종료코드를 JSON으로 출력")
    parser.add_argument("--worker", type=Path, help="프로젝트 전용 로컬 워커 소켓")
    parser.add_argument("--serve", action="store_true", help="현재 프로젝트의 워커를 실행")
    parser.add_argument("--idle", default=300, type=int, help="워커가 요청을 기다리는 시간(초)")
    options = HookOptions(**vars(parser.parse_args(args)))
    if options.limit < 1 or options.idle < 1:
        parser.error("--limit와 --idle은 1 이상이어야 합니다")
    raise SystemExit(execute(options))
