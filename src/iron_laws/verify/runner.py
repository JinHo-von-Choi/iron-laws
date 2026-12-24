"""
오철칙 격리 실행기: 비신뢰 코드(후보 patch가 적용된 저장소)의 시험을 자격증명 없는 일회용 환경에서만 실행한다
- 격리 환경(docker 또는 bubblewrap)을 얻지 못하면 시험을 실행하지 않고 '검증 불가'로 남긴다. 호스트 실행으로 자동 대체하지 않는다.
- 네트워크는 끊고, host home·SSH agent·cloud 자격증명·Docker socket은 마운트하지 않으며, 비특권 사용자·읽기 전용 루트를 쓴다.
- 신뢰된 명령 목록(argv)만 실행한다. 임의 shell 문자열은 실행하지 않는다.
- 프로세스·CPU·메모리·시간·출력량을 제한하고, 상한에 닿으면 실패가 아니라 '미확인'(limit_reached)으로 기록한다.
- 컨테이너 격리만으로 완전한 격리를 보증하지 않는다. 고위험 비신뢰 코드에는 microVM 같은 추가 경계를 검토해야 한다.
작성자: 최진호
작성일: 2026-10-04
"""

import re
import shutil
import subprocess
import threading
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from iron_laws.core.redaction import limit, redact_text

DEFAULT_ALLOWED_COMMANDS = [["python", "-m", "pytest"], ["python", "-m", "unittest"], ["pytest"]]
SHELL_NAMES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"})
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
EXCERPT_CHARS = 2000
# 상한 때문에 메모리나 프로세스를 받지 못했을 때 실행 환경이 내는 오류
ALLOCATION_FAILURE_RE = re.compile(r"^(?:E\s+)?MemoryError\b|^BlockingIOError: \[Errno 11\]|Cannot allocate memory|std::bad_alloc|java\.lang\.OutOfMemoryError|JavaScript heap out of memory", re.MULTILINE)
CLEANUP_TIMEOUT_S = 10.0


@dataclass
class RunLimits:
    cpus: float = 2.0
    memory_mib: int = 2048
    timeout_s: int = 180
    output_bytes: int = 1_048_576
    attempts: int = 2
    pids: int = 256
    tmpfs_mib: int = 256


@dataclass
class RunResult:
    status: str  # passed / failed / timeout / output_limit / resource_limit / isolation_unavailable / infrastructure_error / not_allowed
    exit_code: int | None = None
    duration_s: float = 0.0
    limit_reached: bool = False
    backend: str = ""
    image: str = ""
    image_id: str = ""
    command: list[str] = field(default_factory=list)
    attempts: int = 0
    excerpt: str = ""
    counts: dict[str, int] = field(default_factory=dict)  # 출력에서 읽은 시험 건수. 비신뢰 출력이므로 판정이 아니라 참고(0건 시험·skip 증가 탐지)에만 쓴다
    notes: list[str] = field(default_factory=list)


@dataclass
class CleanupResult:
    complete: bool = True
    notes: list[str] = field(default_factory=list)


def validate_command(argv: list[str], allowed: list[list[str]]) -> str | None:
    """실행해도 되는 명령인지 확인한다. 문제가 있으면 사유를 돌려준다."""
    if not argv:
        return "명령이 비어 있다"
    if any(("\0" in a or "\n" in a) for a in argv):
        return "명령 인자에 NUL이나 줄바꿈이 있다"
    if Path(argv[0]).name.lower() in SHELL_NAMES:
        return "shell을 직접 실행하는 명령은 허용하지 않는다"
    for entry in allowed:
        if argv[: len(entry)] == entry:  # iron-laws: ignore[IL-307] None은 허용 목록에 있다는 뜻이고 거절은 사유 문자열로 돌려준다
            return None
    return f"신뢰된 명령 목록에 없는 명령이다: {' '.join(argv[:3])}"


def parse_test_counts(output: str) -> dict[str, int]:
    """pytest·unittest 요약 줄에서 건수를 읽는다. 시험이 출력한 문자열이므로 판정 근거가 아니다."""
    counts: dict[str, int] = {}
    tail = "\n".join(output.splitlines()[-40:])
    for key in ("passed", "failed", "skipped", "xfailed", "xpassed", "error", "errors", "deselected"):
        m = re.search(rf"(\d+) {key}\b", tail)
        if m:
            counts["error" if key == "errors" else key] = int(m.group(1))
    m = re.search(r"Ran (\d+) tests?", tail)
    if m:
        counts["ran"] = int(m.group(1))
    if re.search(r"no tests ran|collected 0 items", tail):
        counts["no_tests"] = 1
    return counts


def _excerpt(output: str) -> str:
    text = ANSI_RE.sub("", output)
    lines = text.splitlines()[-25:]
    return limit(redact_text("\n".join(lines)), EXCERPT_CHARS)


class Runner(ABC):
    name = "none"

    @abstractmethod
    def available(self) -> tuple[bool, str]: ...

    @abstractmethod
    def build_command(self, workdir: Path, argv: list[str], limits: RunLimits, container_name: str) -> list[str]: ...

    def image_info(self) -> tuple[str, str]:
        return "", ""

    def kill(self, container_name: str) -> CleanupResult:
        return CleanupResult()

    def run(self, workdir: Path, argv: list[str], limits: RunLimits, allowed: list[list[str]] | None = None) -> RunResult:
        result = RunResult(status="isolation_unavailable", backend=self.name, command=list(argv))
        problem = validate_command(argv, allowed if allowed is not None else DEFAULT_ALLOWED_COMMANDS)
        ok, reason = self.available()  # 이미지 ID는 가용성을 확인하는 과정에서 알게 된다. 그 뒤에 읽는다
        image, image_id = self.image_info()
        result.image, result.image_id = image, image_id
        if problem:
            result.status = "not_allowed"
            result.notes.append(problem)
            return result
        if not ok:
            result.notes.append(reason)  # 격리를 얻지 못하면 시험 실패가 아니라 검증 불가다. 호스트에서 대신 실행하지 않는다
            return result
        last: RunResult = result
        for attempt in range(1, max(1, limits.attempts) + 1):
            last = self._run_once(workdir, argv, limits, image, image_id)
            last.attempts = attempt
            if last.status not in ("infrastructure_error",):
                break  # 시험이 통과·실패·시간초과한 것은 재시도하지 않는다. 실행기 자체의 오류만 재시도한다
        return last

    def _run_once(self, workdir: Path, argv: list[str], limits: RunLimits, image: str, image_id: str) -> RunResult:
        name = f"iron-laws-{uuid.uuid4().hex[:12]}"
        command = self.build_command(workdir, argv, limits, name)
        result = RunResult(status="infrastructure_error", backend=self.name, image=image, image_id=image_id, command=list(argv))
        started = time.monotonic()
        buffer = bytearray()
        over = threading.Event()
        try:
            proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)  # noqa: S603
        except OSError as e:
            result.notes.append(f"실행기를 시작하지 못했다: {e}")
            return result

        def pump() -> None:
            """출력을 상한까지만 보관한다. 상한을 넘은 뒤에도 끝까지 읽어서 버린다. 읽지 않으면 컨테이너 쪽 출력이 막혀 `docker kill`도 멈춘다."""
            assert proc.stdout is not None
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    return
                room = limits.output_bytes - len(buffer)
                if room > 0:
                    buffer.extend(chunk[:room])
                if len(chunk) > room:
                    over.set()

        reader = threading.Thread(target=pump, daemon=True)
        reader.start()
        deadline = started + limits.timeout_s
        timed_out = False
        while True:
            try:
                proc.wait(timeout=0.01)
                break
            except subprocess.TimeoutExpired:  # iron-laws: ignore[IL-301] 짧게 기다린 뒤 시간 초과 여부를 바로 아래에서 다시 확인한다
                pass
            if over.is_set():
                break
            if time.monotonic() > deadline:
                timed_out = True
                break
        if timed_out or over.is_set():
            cleanup = self.kill(name)
            result.notes.extend(cleanup.notes)
            if not cleanup.complete:
                result.notes.append("컨테이너 중지·삭제를 확인하지 못했습니다")
            proc.kill()
        proc.wait()
        reader.join(timeout=5)
        result.duration_s = round(time.monotonic() - started, 2)
        output = bytes(buffer).decode("utf-8", errors="replace")
        result.excerpt = _excerpt(output)
        result.counts = parse_test_counts(output)
        result.exit_code = proc.returncode
        if timed_out:
            result.status, result.limit_reached = "timeout", True
            result.notes.append(f"시간 상한 {limits.timeout_s}초에 도달했다")
        elif over.is_set():
            result.status, result.limit_reached = "output_limit", True
            result.notes.append(f"출력 상한 {limits.output_bytes} bytes에 도달했다")
        elif proc.returncode in (137, -9):
            result.status, result.limit_reached = "resource_limit", True
            result.notes.append("강제 종료(SIGKILL)되었다. 메모리 상한 등 자원 상한에 도달했을 수 있어 시험 실패로 세지 않는다")
        elif self.hit_limit(proc.returncode, output):
            result.status, result.limit_reached = "resource_limit", True
            result.notes.append("메모리나 프로세스를 더 받지 못해 끝났다. 자원 상한에 도달했을 수 있어 시험 실패로 세지 않는다")
        elif proc.returncode == 0:
            result.status = "passed"
        elif proc.returncode in (125, 126, 127) or self.is_runner_error(proc.returncode, output):
            result.status = "infrastructure_error"
            result.notes.append("실행기 또는 명령 시작 오류로 시험이 실행되지 않았다")
        else:
            result.status = "failed"
        return result

    def is_runner_error(self, exit_code: int | None, output: str) -> bool:
        return False

    def hit_limit(self, exit_code: int | None, output: str) -> bool:
        """강제 종료 없이 자원 상한에 걸려 끝났는가"""
        return False


class DockerRunner(Runner):
    name = "docker"

    def __init__(self, image: str):
        self.image = image
        self._image_id = ""

    def available(self) -> tuple[bool, str]:
        if shutil.which("docker") is None:
            return False, "docker가 설치되어 있지 않다"
        try:
            info = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=20)  # noqa: S603, S607
        except (OSError, subprocess.SubprocessError) as e:
            return False, f"docker를 실행하지 못했다: {e}"
        if info.returncode != 0:
            return False, "docker 데몬에 연결하지 못했다"
        try:
            inspect = subprocess.run(  # noqa: S603
                ["docker", "image", "inspect", "--format", "{{.Id}}", self.image], capture_output=True, text=True, timeout=20  # noqa: S607
            )
        except (OSError, subprocess.SubprocessError) as e:
            return False, f"docker 이미지를 확인하지 못했다: {e}"
        if inspect.returncode != 0:
            return False, f"이미지 {self.image}가 로컬에 없다. 시험 중에는 네트워크를 쓰지 않으므로 준비 단계에서 미리 받아 두어야 한다"
        self._image_id = inspect.stdout.strip()
        return True, ""

    def image_info(self) -> tuple[str, str]:
        return self.image, self._image_id

    def kill(self, container_name: str) -> CleanupResult:
        """총 정리 시간 안에 중지·삭제를 시도하고 마지막 삭제의 확인 여부를 돌려준다."""
        result = CleanupResult(complete=False)
        deadline = time.monotonic() + CLEANUP_TIMEOUT_S
        for command in (["docker", "kill", container_name], ["docker", "rm", "-f", container_name]):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                result.notes.append("컨테이너 정리 시간 상한에 도달했습니다")
                break
            try:
                completed = subprocess.run(command, capture_output=True, timeout=remaining, check=False)  # noqa: S603
            except (OSError, subprocess.SubprocessError) as error:
                result.notes.append(limit(redact_text(f"컨테이너 {command[1]} 실패: {type(error).__name__}: {error}"), 200))
                continue
            stderr = completed.stderr.decode("utf-8", errors="replace") if isinstance(completed.stderr, bytes) else completed.stderr or ""
            absent = "no such container" in stderr.lower()
            if command[1] == "rm":
                result.complete = completed.returncode == 0 or absent
            if completed.returncode != 0 and not absent:
                result.notes.append(f"컨테이너 {command[1]} 종료코드 {completed.returncode}")
        return result

    def build_command(self, workdir: Path, argv: list[str], limits: RunLimits, container_name: str) -> list[str]:
        return [
            "docker", "run", "--rm", "--name", container_name,
            "--pull", "never",  # 시험 중 이미지를 내려받지 않는다
            "--network", "none",
            "--read-only", "--tmpfs", f"/tmp:rw,nosuid,size={limits.tmpfs_mib}m",
            "--cpus", str(limits.cpus), "--memory", f"{limits.memory_mib}m", "--memory-swap", f"{limits.memory_mib}m",
            "--pids-limit", str(limits.pids),
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "65534:65534",
            "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "PYTHONHASHSEED=0", "-e", "PYTHONUNBUFFERED=1",
            "-v", f"{workdir.resolve()}:/work:rw", "-w", "/work",
            self.image, *argv,
        ]  # 마운트는 작업영역 하나뿐이다. host home·SSH agent·cloud 자격증명·Docker socket은 없다


class BwrapRunner(Runner):
    name = "bwrap"

    def __init__(self) -> None:
        self._probe: tuple[bool, str] | None = None

    def _base(self, workdir: Path, limits: RunLimits) -> list[str]:
        return [
            "bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--proc", "/proc", "--dev", "/dev", "--size", str(limits.tmpfs_mib << 20), "--tmpfs", "/tmp",  # noqa: S108 - 격리 안의 tmpfs
            "--bind", str(workdir.resolve()), "/work", "--chdir", "/work",
            "--clearenv", "--setenv", "HOME", "/tmp", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "PYTHONDONTWRITEBYTECODE", "1",  # noqa: S108
            *self._limited(limits),
        ]

    @staticmethod
    def _limited(limits: RunLimits) -> list[str]:
        """격리 안에서 자원 상한을 걸고 명령을 시작한다. 메모리와 프로세서 시간은 프로세스마다, 프로세스 수는 격리 전체에 건다.
        메모리는 주소 공간(RLIMIT_AS)이 아니라 쓰기 가능한 데이터(RLIMIT_DATA)로 센다. JVM과 Node.js는 쓰지 않을 주소 공간을 크게 예약하기 때문이다."""
        seconds = max(1, int(limits.timeout_s * limits.cpus))
        return ["prlimit", f"--data={limits.memory_mib << 20}", f"--nproc={limits.pids}", f"--cpu={seconds}", "--core=0", "--"]

    def available(self) -> tuple[bool, str]:
        if self._probe is None:
            if shutil.which("bwrap") is None:
                self._probe = (False, "bubblewrap(bwrap)가 설치되어 있지 않다")
            else:
                import tempfile

                with tempfile.TemporaryDirectory() as tmp:
                    try:
                        # 상한을 건 채로 자식 프로세스까지 만들어 본다. 상한을 걸 수 없는 환경이면 쓰지 않는다
                        probe = subprocess.run([*self._base(Path(tmp), RunLimits()), "sh", "-c", "true & wait $!"], capture_output=True, text=True, timeout=20)  # noqa: S603
                        ok = probe.returncode == 0
                        self._probe = (ok, "" if ok else f"bubblewrap 격리를 만들지 못했다: {(probe.stderr or '').strip()[:120]}")
                    except (OSError, subprocess.SubprocessError) as e:
                        self._probe = (False, f"bubblewrap을 실행하지 못했다: {e}")
        return self._probe

    def build_command(self, workdir: Path, argv: list[str], limits: RunLimits, container_name: str) -> list[str]:
        return [*self._base(workdir, limits), *argv]

    def hit_limit(self, exit_code: int | None, output: str) -> bool:
        return exit_code not in (0, None) and ALLOCATION_FAILURE_RE.search(output) is not None


class NoRunner(Runner):
    name = "none"

    def __init__(self, reason: str = "격리 실행기를 쓰지 않도록 지정되었다") -> None:
        self.reason = reason

    def available(self) -> tuple[bool, str]:
        return False, self.reason

    def build_command(self, workdir: Path, argv: list[str], limits: RunLimits, container_name: str) -> list[str]:
        raise RuntimeError("NoRunner는 명령을 만들지 않는다")


def select_runner(preference: str, image: str) -> Runner:
    """auto는 docker, bubblewrap 순으로 격리를 얻을 수 있는 실행기를 고른다. 어느 것도 없으면 NoRunner(호스트 실행 없음)"""
    if preference == "none":
        return NoRunner()
    candidates: list[Runner] = []
    if preference in ("auto", "docker"):
        candidates.append(DockerRunner(image))
    if preference in ("auto", "bwrap"):
        candidates.append(BwrapRunner())
    reasons = []
    for runner in candidates:
        ok, reason = runner.available()
        if ok:
            return runner
        reasons.append(f"{runner.name}: {reason}")
    return NoRunner("격리 환경을 얻지 못했다 — " + "; ".join(reasons))
