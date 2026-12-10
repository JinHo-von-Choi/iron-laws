"""전체 CLI에 편집 훅을 연결한다."""

from pathlib import Path

import typer

from iron_laws.commands.hook_main import HookOptions, execute


def hook_command(
    agent: str = typer.Argument(..., help="claude-code, codex, cursor"),
    fail_on: str = typer.Option("HIGH", "--fail-on", help="이 심각도 이상 지적이 있으면 에이전트에게 되돌립니다(CRITICAL, HIGH, MEDIUM, LOW)"),
    limit: int = typer.Option(10, "--limit", min=1, help="되돌릴 최대 지적 수"),
    event: str | None = typer.Option(None, "--event", help="입력에 hook_event_name이 없을 때 시점을 지정합니다(edit, stop, start)"),
    json_status: bool = typer.Option(False, "--json-status", help="편집 훅의 점검 완료 파일과 종료코드를 JSON으로 출력합니다"),
    worker: Path | None = typer.Option(None, "--worker", help="프로젝트 전용 로컬 워커 소켓"),
    serve: bool = typer.Option(False, "--serve", help="현재 디렉터리의 편집 훅을 처리할 로컬 워커를 실행합니다"),
    idle: int = typer.Option(300, "--idle", min=1, help="워커가 요청 없이 기다리는 시간(초)"),
):
    """
    코딩 에이전트 훅. 표준 입력의 훅 JSON에서 시점(편집 직후·종료 직전·세션 시작)을 읽어 처리합니다.
    편집 직후는 바뀐 파일을, 종료 직전은 세션에서 편집한 파일을 점검해 기준 이상 지적이 있으면 에이전트에게 되돌립니다.
    세션 시작은 프로젝트 언어에 해당하는 규칙을 지침으로 넘깁니다. 에이전트별 입력·응답 형식은 docs/AGENT_INTEGRATION.md를 보십시오.
    """
    raise typer.Exit(execute(HookOptions(agent, fail_on, limit, event, json_status, worker, serve, idle)))
