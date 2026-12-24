"""
오철칙 검증 기록(Receipt)·승인 기록 서명: OpenSSH 서명(ssh-keygen -Y)으로 파일 옆의 `<파일>.sig`나 기록 안의 서명 문자열을 남기고, 허용 서명자 목록으로 확인한다
서명 이름공간은 용도마다 고정한다(검증 기록 iron-laws-receipt, 승인 기록 iron-laws-approval). 다른 용도로 만든 서명을 받아들이지 않는다.
작성자: 최진호
작성일: 2026-10-12
"""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import BinaryIO

NAMESPACE = "iron-laws-receipt"
APPROVAL_NAMESPACE = "iron-laws-approval"
SIGN_TIMEOUT = 60  # 키에 암호가 걸려 있으면 사용자가 입력하는 시간이 들어간다
VERIFY_TIMEOUT = 20


class SigningError(Exception):
    """서명하거나 확인할 수 없다"""


def _ssh_keygen() -> str:
    tool = _git_for_windows_keygen() or shutil.which("ssh-keygen")
    if tool is None:
        raise SigningError("ssh-keygen을 찾을 수 없습니다(OpenSSH 8.2 이상 필요)")
    return tool


def _git_for_windows_keygen() -> str | None:
    """Git for Windows에 들어 있는 ssh-keygen. Windows에 기본으로 있는 것은 8KB를 넘는 내용의 서명을 확인할 때 끝나지 않는다."""
    git = shutil.which("git") if os.name == "nt" else None
    if git is None:
        return None
    found = [folder / "usr" / "bin" / "ssh-keygen.exe" for folder in Path(git).resolve().parents[1:3]]
    return next((str(path) for path in found if path.is_file()), None)


def _run(args: list[str], timeout: int, stdin: BinaryIO | int | None = None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run([_ssh_keygen(), *args], stdin=stdin, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as error:
        hint = ". Windows에 기본으로 있는 ssh-keygen은 8KB를 넘는 내용을 확인하지 못하므로 Git for Windows를 설치하십시오" if os.name == "nt" else ""
        raise SigningError(f"ssh-keygen이 {timeout}초 안에 끝나지 않았습니다{hint}") from error


def signature_path(path: Path) -> Path:
    return path.with_name(path.name + ".sig")


def sign_file(path: Path, key: Path, namespace: str = NAMESPACE) -> Path:
    if not key.is_file():
        raise SigningError(f"서명 키가 없습니다: {key}")
    sig = signature_path(path)
    sig.unlink(missing_ok=True)
    done = _run(["-Y", "sign", "-f", str(key), "-n", namespace, str(path)], SIGN_TIMEOUT)
    if done.returncode != 0 or not sig.is_file():
        raise SigningError(f"서명하지 못했습니다: {done.stderr.strip()[:200]}")
    return sig


def sign_bytes(data: bytes, key: Path, namespace: str) -> str:
    """data에 대한 서명(ASCII armor 문자열)을 돌려준다."""
    with tempfile.TemporaryDirectory(prefix="iron-laws-sig-") as work:
        # Windows용 ssh-keygen은 표준 입력이 파이프이면 입력이 끝나도 멈춰 있으므로, 서명할 내용을 파일로 넘긴다
        message = Path(work) / "data"
        message.write_bytes(data)
        return sign_file(message, key, namespace).read_text(encoding="ascii", errors="replace")


def verify_bytes(data: bytes, signature: str, allowed_signers: Path, namespace: str) -> str:
    """서명이 허용 서명자 목록의 키로 data에 대해 만들어졌으면 서명자 이름을 돌려준다. 아니면 SigningError"""
    with tempfile.TemporaryDirectory(prefix="iron-laws-sig-") as work:
        sig = Path(work) / "data.sig"
        sig.write_text(signature, encoding="ascii")
        message = Path(work) / "data"
        message.write_bytes(data)
        found = _run(["-Y", "find-principals", "-s", str(sig), "-f", str(allowed_signers)], VERIFY_TIMEOUT, subprocess.DEVNULL)
        principals = [p for p in found.stdout.split() if p]
        if found.returncode != 0 or not principals:
            raise SigningError("허용 서명자 목록에 이 서명의 키가 없습니다")
        with message.open("rb") as content:
            checked = _run(["-Y", "verify", "-f", str(allowed_signers), "-I", principals[0], "-n", namespace, "-s", str(sig)], VERIFY_TIMEOUT, content)
    if checked.returncode != 0:
        raise SigningError("서명이 이 내용과 맞지 않습니다(서명 뒤 내용이 바뀌었거나 다른 이름공간의 서명)")
    return principals[0]


def verify_file(path: Path, allowed_signers: Path, namespace: str = NAMESPACE) -> str:
    """서명이 허용 서명자 목록의 키로 이 파일 내용에 대해 만들어졌으면 서명자 이름을 돌려준다. 아니면 SigningError"""
    sig = signature_path(path)
    if not sig.is_file():
        raise SigningError(f"서명 파일이 없습니다: {sig.name}")
    return verify_bytes(path.read_bytes(), sig.read_text(encoding="ascii", errors="replace"), allowed_signers, namespace)
