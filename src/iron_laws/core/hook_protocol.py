"""편집 훅의 응답과 로컬 워커 메시지."""

import json
import os
import socket
import stat
from dataclasses import dataclass, field
from pathlib import Path

AGENTS = ("claude-code", "codex", "cursor")
MAX_MESSAGE = 1024 * 1024


@dataclass
class HookResult:
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    checked_files: list[str] = field(default_factory=list)


def _private_socket_path(path: Path) -> Path:
    if not hasattr(socket, "AF_UNIX") or not hasattr(os, "getuid"):
        raise ValueError("편집 훅 워커는 Unix 소켓이 있는 환경에서 사용할 수 있습니다")
    parent = path.parent.resolve(strict=True)
    permissions = parent.stat()
    if not stat.S_ISDIR(permissions.st_mode) or permissions.st_uid != os.getuid() or permissions.st_mode & 0o077:
        raise ValueError("워커 소켓 디렉터리는 현재 사용자 전용이어야 합니다")
    return parent / path.name


def _read(connection: socket.socket) -> dict:
    with connection.makefile("rb") as stream:
        message = stream.readline(MAX_MESSAGE + 1)
    if len(message) > MAX_MESSAGE or not message.endswith(b"\n"):
        raise ValueError("워커 메시지 크기나 형식이 올바르지 않습니다")
    data = json.loads(message)
    if not isinstance(data, dict):
        raise ValueError("워커 메시지는 JSON 객체여야 합니다")
    return data


def _write(connection: socket.socket, data: dict) -> None:
    message = json.dumps(data, ensure_ascii=False).encode("utf-8") + b"\n"
    if len(message) > MAX_MESSAGE:
        raise ValueError("워커 메시지 크기 한도를 넘었습니다")
    connection.sendall(message)


def send(path: Path, agent: str, payload: dict, severity: str, limit: int, event: str | None) -> HookResult:
    address = _private_socket_path(path)
    info = address.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("현재 사용자 전용 편집 훅 워커 소켓이 필요합니다")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(15)
        connection.connect(str(address))
        _write(connection, {"agent": agent, "payload": payload, "severity": severity, "limit": limit, "event": event})
        result = _read(connection)
    checked = result.get("checked_files")
    if (result.get("exit_code") not in (0, 2) or not isinstance(result.get("stdout"), str) or not isinstance(result.get("stderr"), str)
            or not isinstance(checked, list) or any(not isinstance(item, str) for item in checked)):
        raise ValueError("편집 훅 워커가 올바른 점검 결과를 보내지 않았습니다")
    return HookResult(result["exit_code"], result["stdout"], result["stderr"], checked)
