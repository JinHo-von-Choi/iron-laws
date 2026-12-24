"""
점검 대상 저장소와 공용 임시 폴더의 파일을 다루는 공통 함수.

저장소를 만든 사람이나 같은 컴퓨터의 다른 사용자는 파일 자리에 심볼릭 링크나 장치 파일을 미리 넣어 둘 수 있다.
그대로 열면 끝나지 않는 파일을 읽거나 엉뚱한 파일을 덮어쓰므로, 열어 놓은 파일의 종류를 확인한 뒤에 읽고 쓴다.
작성자: 최진호
작성일: 2026-12-24
"""

import os
import stat
import tempfile
from pathlib import Path

# 읽는 쪽이 없는 FIFO에서 멈추지 않게 O_NONBLOCK으로 연다. Windows에서 줄 끝 문자가 바뀌지 않게 O_BINARY를 쓴다
_COMMON_FLAGS = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
_NO_LINK = getattr(os, "O_NOFOLLOW", 0)


class NotRegularFileError(OSError):
    """일반 파일이 아니라서(장치, FIFO, 소켓, 폴더) 열지 않았다"""


def read_limited(path: Path, limit: int) -> bytes | None:
    """일반 파일을 limit바이트까지 읽는다. 더 크면 None이다. 링크는 따라가되 링크가 가리키는 대상도 일반 파일이어야 한다."""
    fd = os.open(path, os.O_RDONLY | _COMMON_FLAGS)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotRegularFileError(f"일반 파일이 아닙니다: {path.name}")
        data = fh.read(limit + 1)
    return None if len(data) > limit else data


def _reject_link(path: Path) -> None:
    if path.is_symlink():
        raise OSError(f"{path.name}이 심볼릭 링크라 쓰지 않았습니다. 링크를 지우고 다시 실행하십시오.")


def append_text(path: Path, text: str) -> None:
    """파일 끝에 붙인다. 링크이거나 일반 파일이 아니거나 다른 이름으로도 연결된(하드 링크) 파일이면 쓰지 않고 OSError를 낸다."""
    _reject_link(path)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _NO_LINK | _COMMON_FLAGS, 0o644)
    except OSError as exc:  # 확인 뒤 링크로 바뀐 경우(O_NOFOLLOW)나 읽는 쪽 없는 FIFO(O_NONBLOCK)도 여기서 막힌다
        raise OSError(f"{path.name}을 열 수 없어 기록하지 않았습니다: {exc.strerror or exc}") from exc
    with os.fdopen(fd, "ab") as fh:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
            raise NotRegularFileError(f"{path.name}이 일반 파일이 아니거나 하드 링크로 다른 파일과 이어져 있어 기록하지 않았습니다.")
        fh.write(text.encode("utf-8"))


def replace_text(path: Path, text: str) -> None:
    """파일 전체를 바꾼다. 같은 폴더의 임시 파일에 다 쓴 뒤 이름을 바꾸므로, 중간에 멈춰도 이전 내용이나 새 내용 중 하나가 온전히 남는다.
    링크이거나 일반 파일이 아니면 쓰지 않고 OSError를 낸다."""
    _reject_link(path)
    mode = 0o644
    if path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise NotRegularFileError(f"{path.name}이 일반 파일이 아니라 쓰지 않았습니다.")
        mode = stat.S_IMODE(info.st_mode)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        temporary.chmod(mode)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def private_temp_dir(name: str) -> Path:
    """임시 폴더 아래에 현재 사용자만 쓰는 폴더를 만들어 돌려준다. 이미 있는 폴더가 링크이거나, 다른 사용자의 것이거나,
    다른 사용자에게 열려 있으면 OSError를 낸다."""
    directory = Path(tempfile.gettempdir()) / name
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise OSError(f"{directory}이 폴더가 아니라 링크나 파일입니다")
    if hasattr(os, "getuid") and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise OSError(f"{directory}이 다른 사용자의 폴더이거나 다른 사용자에게 열려 있습니다")
    return directory
