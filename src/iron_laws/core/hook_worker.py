"""프로젝트 하나의 편집 훅을 같은 프로세스에서 처리하는 로컬 워커."""

import hashlib
import logging
import socket
from dataclasses import asdict
from pathlib import Path

from iron_laws.core.agent_hook import handle, parse_event, project_root
from iron_laws.core.hook_protocol import HookResult, _private_socket_path, _read, _write
from iron_laws.core.models import Severity

logger = logging.getLogger(__name__)


def _handle_request(root: Path, agent: str, request: dict) -> HookResult:
    payload, forced = request.get("payload"), request.get("event")
    limit, severity = request.get("limit"), request.get("severity")
    if request.get("agent") != agent or not isinstance(payload, dict) or (forced is not None and not isinstance(forced, str)) or type(limit) is not int or limit < 1:
        raise ValueError("워커 요청 형식이 올바르지 않습니다")
    event = parse_event(payload, forced)
    cwd = event.cwd.resolve()
    files = [file.resolve() for file in event.files]
    if not cwd.is_relative_to(root) or any(not file.is_relative_to(root) for file in files):
        raise ValueError("편집 훅 워커의 프로젝트 범위를 벗어났습니다")
    targets = [cwd / "_", *files]
    if any(not project_root(file, cwd).is_relative_to(root) for file in targets):
        raise ValueError("편집 훅 워커의 설정 검색 범위를 벗어났습니다")
    session = hashlib.sha256(f"{root}:{agent}:{event.session}".encode()).hexdigest()
    return handle(agent, {**payload, "session_id": f"worker-{session}"}, Severity(severity), limit, forced, confine_root=root)


def serve(path: Path, root: Path, agent: str, idle_seconds: int) -> None:
    address = _private_socket_path(path)
    root = root.resolve(strict=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(address))
        identity = address.lstat()
        try:
            address.chmod(0o600)
            server.listen(8)
            server.settimeout(idle_seconds)
            while True:
                try:
                    connection, _ = server.accept()
                except TimeoutError:  # iron-laws: ignore[IL-301] 유휴 시간이 끝나면 워커가 정상 종료된다
                    break
                with connection:
                    connection.settimeout(15)
                    try:
                        request = _read(connection)
                        result = _handle_request(root, agent, request)
                        _write(connection, asdict(result))
                    except (OSError, ValueError, TypeError, RecursionError) as error:
                        logger.debug("편집 훅 워커 요청 실패: %s", type(error).__name__)
                        try:
                            _write(connection, asdict(HookResult(2, stderr="편집 훅 워커가 요청을 처리하지 못했습니다.\n")))
                        except OSError as write_error:
                            logger.debug("편집 훅 워커 응답 실패: %s", type(write_error).__name__)
        finally:
            if address.exists():
                latest = address.lstat()
                if (latest.st_dev, latest.st_ino) == (identity.st_dev, identity.st_ino):
                    address.unlink()
