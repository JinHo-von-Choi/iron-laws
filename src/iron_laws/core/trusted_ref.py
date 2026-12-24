"""
기준 ref의 정책으로 점검하기(--trusted-ref): 점검 대상 브랜치가 자기 정책을 느슨하게 바꿔 통과하지 못하게 한다

- 정책 입력(설정, 기준선, 승인 기록, 계약, 서명자 목록, .gitignore, 설정이 가리키는 사용자 명세·패키지 색인·지원 종료 자료)이
  저장소 안에 있으면 작업 폴더가 아니라 `git show <ref>:<경로>`로 읽은 내용을 쓴다. 작업 폴더의 정책은 적용하지 않고 기준 ref와 다른 점만 알린다.
- 억제 주석은 기준 ref의 파일에 있던 것(policy_diff.directive_key가 같은 것)만 적용한다.
- 기준 ref 뒤에 바뀐 원본 코드 파일이 기본 제외 경로(vendor, build 같은 이름)에 있으면 점검 공백으로 본다.
  기본 제외 경로는 경로 어디에 있든 맞으므로, 코드를 그런 폴더로 옮기기만 해도 점검에서 빠지기 때문이다.
작성자: 최진호
작성일: 2026-11-29
"""

import atexit
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from iron_laws.core.config import CONFIG_NAMES, ConfigError
from iron_laws.core.git_safe import run_git
from iron_laws.core.policy_diff import config_changes, directive_key
from iron_laws.core.suppress import parse_suppressions
from iron_laws.core.textlines import lf_bytes
from iron_laws.engine.source import SourceFile

SUPPRESS_MARKER = "iron-laws:"


@dataclass
class TrustedRef:
    ref: str
    top: Path
    scan_root: Path
    work: Path
    notes: list[str] = field(default_factory=list)
    directive_keys: set[tuple] = field(default_factory=set)
    explicit_excludes: set[str] = field(default_factory=set)
    gitignore_lines: list[str] = field(default_factory=list)
    changed: set[str] = field(default_factory=set)
    policy_originals: dict[str, str | None] = field(default_factory=dict)  # 기준 ref 사본으로 바꾸기 전 설정에 적힌 경로

    def _show(self, rel_to_top: str) -> bytes | None:
        done = run_git(["show", f"{self.ref}:{rel_to_top}"], self.top, timeout=60)
        return done.stdout if done.returncode == 0 else None

    def _repo_rel(self, path: Path) -> str | None:
        """적힌 경로가 저장소 안이면 저장소 최상위 기준 경로를, 밖이면 None을 돌려준다.
        저장소 안의 심볼릭 링크는 점검 대상 브랜치가 바꿀 수 있으므로 따라가지 않는다. 저장소에 들어가기 전까지의 경로만 실제 경로로 풀고,
        나머지는 적힌 대로 잇는다. 그래서 브랜치가 정책 파일을 저장소 밖을 가리키는 링크로 바꿔도 기준 ref의 내용을 읽는다."""
        parts = Path(os.path.abspath(path)).parts
        for i in range(1, len(parts) + 1):
            real = Path(*parts[:i]).resolve()
            if real.is_relative_to(self.top):
                return real.joinpath(*parts[i:]).relative_to(self.top).as_posix()
        return None

    def _worktree_bytes(self, rel: str) -> bytes | None:
        """작업 폴더의 파일 내용. 심볼릭 링크는 git이 저장하는 방식대로 링크 대상 경로를 내용으로 보고, 일반 파일이 아니면 None이다."""
        path = self.top / rel
        try:
            if path.is_symlink():
                return os.fsencode(os.readlink(path))
            return path.read_bytes() if path.is_file() else None
        except OSError:  # iron-laws: ignore[IL-301] 읽지 못한 작업 폴더 파일은 기준 ref와 비교할 내용이 없는 것으로 본다
            return None

    def policy_file(self, path: Path, label: str) -> Path | None:
        """정책 파일 경로를 기준 ref의 내용으로 바꾼다. 저장소 밖의 파일은 명령행이 정한 것이므로 그대로 쓴다.
        기준 ref에 없으면 None(적용하지 않음)이다."""
        rel = self._repo_rel(path)
        if rel is None:
            return path
        data = self._show(rel)
        current = self._worktree_bytes(rel)
        if data is None:
            if current is not None:
                self.notes.append(f"{label} {rel}이(가) 기준 ref에 없어 적용하지 않았습니다")
            return None
        if current is not None and lf_bytes(current) != lf_bytes(data):
            self.notes.append(f"{label} {rel}이(가) 기준 ref와 달라 기준 ref의 내용을 적용했습니다")
        target = self.work / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        return target

    def policy_dir(self, path: Path, label: str) -> Path | None:
        """정책 폴더(패키지 색인, 지원 종료 자료)를 기준 ref의 내용으로 바꾼다. 저장소 밖의 폴더는 그대로 쓴다.
        기준 ref에 없으면 None(적용하지 않음)이다."""
        rel = self._repo_rel(path)
        if rel is None:
            return path
        done = run_git(["ls-tree", "-r", "-z", "--name-only", self.ref, "--", rel], self.top, timeout=60)
        names = [n for n in done.stdout.decode("utf-8", errors="surrogateescape").split("\0") if n] if done.returncode == 0 else []
        folder = self.top / rel
        current = {rel} if folder.is_symlink() or folder.is_file() else set()
        if not current and folder.is_dir():
            for dirpath, dirs, files in os.walk(folder):
                linked = [d for d in dirs if (Path(dirpath) / d).is_symlink()]  # 링크한 폴더는 따라가지 않고 이름만 센다
                current.update((Path(dirpath) / f).relative_to(self.top).as_posix() for f in [*files, *linked])
        if not names:
            if current:
                self.notes.append(f"{label} {rel}이(가) 기준 ref에 없어 적용하지 않았습니다")
            return None
        differs = current != set(names)
        for name in names:
            data = self._show(name)
            if data is None:
                continue
            target = self.work / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            if not differs and ((seen := self._worktree_bytes(name)) is None or lf_bytes(seen) != lf_bytes(data)):
                differs = True
        if differs:
            self.notes.append(f"{label} {rel}이(가) 기준 ref와 달라 기준 ref의 내용을 적용했습니다")
        return self.work / rel

    def policy_paths(self, policies, root: Path) -> None:
        """설정이 가리키는 사용자 명세 파일과 패키지 색인·지원 종료 자료 폴더를 기준 ref의 사본으로 바꾼다.
        상대 경로는 읽는 쪽과 같은 기준으로 푼다. 지원 종료 자료는 점검 경로(root) 기준이고, 나머지는 실행 폴더 기준이다.
        기준 ref에 없으면 작업 폴더의 것을 쓰지 않고, 없는 경로를 지정했을 때와 같이 읽기 오류로 알리게 한다.
        바꾸기 전 경로는 policy_originals에 남긴다."""
        for name, label in (("custom_spec", "사용자 명세"), ("package_index", "패키지 색인"), ("eol_db", "지원 종료 자료")):
            value = getattr(policies, name)
            if not value or name in self.policy_originals:
                continue
            path = root / value if name == "eol_db" and not Path(value).is_absolute() else Path(value)
            chosen = self.policy_file(path, label) if name == "custom_spec" else self.policy_dir(path, label)
            if chosen is None:
                chosen = self.work / str(self._repo_rel(path))  # 만들지 않은 경로라 읽는 쪽이 오류로 알린다
            self.policy_originals[name] = value
            setattr(policies, name, str(chosen))

    def config_for_digest(self, config):
        """설정 지문용 사본. 기준 ref에서 꺼낸 임시 경로 대신 설정에 적힌 원래 경로를 넣어, 실행마다 설정 지문이 바뀌지 않게 한다."""
        if not self.policy_originals:
            return config
        view = config.model_copy(deep=True)
        for name, value in self.policy_originals.items():
            setattr(view.policies, name, value)
        return view

    def config_file(self, explicit: Path | None) -> Path:
        """기준 ref의 설정 파일. 기준 ref에 설정이 없으면 기본값 설정 파일을 만들어 작업 폴더의 설정을 읽지 않게 한다."""
        if explicit is not None:
            chosen = self.policy_file(explicit, "설정 파일")
            if chosen is not None:
                self._remember_excludes(chosen)
                return chosen
        for name in CONFIG_NAMES:
            worktree = self.scan_root / name
            rel = (self.scan_root / name).resolve().relative_to(self.top).as_posix() if self.scan_root.resolve().is_relative_to(self.top) else name
            data = self._show(rel)
            current = worktree.read_text(encoding="utf-8", errors="replace") if worktree.is_file() else None
            if data is None:
                if current is not None:
                    self.notes.append(f"설정 파일 {rel}이(가) 기준 ref에 없어 기본값으로 점검했습니다")
                continue
            text = data.decode("utf-8", errors="replace")
            if current is not None and current != text:
                looser, other = config_changes(text, current)
                for line in looser:
                    self.notes.append(f"적용하지 않은 설정 변경(점검을 느슨하게 함): {line}")
                for line in other:
                    self.notes.append(f"적용하지 않은 설정 변경: {line}")
            target = self.work / "config" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            self._remember_excludes(target)
            return target
        target = self.work / "config" / CONFIG_NAMES[0]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("{}\n", encoding="utf-8")
        return target

    def _remember_excludes(self, config_path: Path) -> None:
        try:
            data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):  # iron-laws: ignore[IL-301] 설정을 못 읽으면 설정 읽기 단계가 같은 오류를 설정 오류로 알린다
            return
        if isinstance(data, dict) and isinstance(data.get("excludes"), list):
            self.explicit_excludes = {str(x) for x in data["excludes"]}

    def _load_gitignore(self) -> None:
        rel = (self.scan_root / ".gitignore").resolve().relative_to(self.top).as_posix()
        data = self._show(rel)
        current = (self.scan_root / ".gitignore").read_bytes() if (self.scan_root / ".gitignore").is_file() else None
        if current is not None and lf_bytes(current) != lf_bytes(data or b""):
            self.notes.append(".gitignore가 기준 ref와 달라 기준 ref의 내용을 적용했습니다")
        self.gitignore_lines = data.decode("utf-8", errors="ignore").splitlines() if data else []

    def _load_directives(self) -> None:
        prefix = self.scan_root.resolve().relative_to(self.top).as_posix()
        spec = [] if prefix == "." else [prefix]
        done = run_git(["grep", "-l", "-z", "-F", "-I", SUPPRESS_MARKER, self.ref, "--", *spec], self.top, timeout=120)
        if done.returncode not in (0, 1):
            raise ConfigError(f"기준 ref의 억제 주석을 읽지 못했습니다: {done.stderr.decode('utf-8', errors='replace').strip()[:200]}")
        for entry in done.stdout.decode("utf-8", errors="surrogateescape").split("\0"):
            if not entry:
                continue
            rel_top = entry.split(":", 1)[1] if entry.startswith(f"{self.ref}:") else entry
            data = self._show(rel_top)
            if data is None:
                continue
            rel_scan = (self.top / rel_top).relative_to(self.scan_root.resolve()).as_posix()
            src = SourceFile(Path(rel_scan), data.decode("utf-8", errors="replace"))
            for d in parse_suppressions(src).directives:
                self.directive_keys.add(directive_key(rel_scan, d, src.lines))

    def directive_filter(self, path: str, directive, lines: list[str]) -> bool:
        return directive_key(path, directive, lines) in self.directive_keys


def prepare(scan_root: Path, ref: str, changed: set[str]) -> TrustedRef:
    """기준 ref를 확인하고 정책 비교에 쓸 자료를 모은다. ref가 없으면(얕은 clone 등) 설정 오류다."""
    if ref.startswith("-"):
        raise ConfigError(f"--trusted-ref 값이 옵션처럼 보입니다: {ref!r} (브랜치·커밋 이름을 지정하십시오)")
    folder = scan_root if scan_root.is_dir() else scan_root.parent
    try:
        top_done = run_git(["rev-parse", "--show-toplevel"], folder, text=True)
        verify = run_git(["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], folder, text=True)
    except (OSError, subprocess.SubprocessError) as e:
        raise ConfigError(f"git을 실행하지 못해 기준 ref를 읽지 못했습니다: {e}") from e
    if top_done.returncode != 0:
        raise ConfigError("--trusted-ref는 git 저장소 안에서만 쓸 수 있습니다")
    if verify.returncode != 0:
        raise ConfigError(f"기준 ref {ref!r}를 찾지 못했습니다. CI에서는 checkout의 fetch-depth를 0으로 두어 기준 브랜치를 받으십시오")
    work = Path(tempfile.mkdtemp(prefix="iron-laws-ref-"))
    atexit.register(shutil.rmtree, work, True)
    trusted = TrustedRef(ref=ref, top=Path(top_done.stdout.strip()).resolve(), scan_root=folder.resolve(), work=work, changed=set(changed))
    trusted._load_gitignore()
    trusted._load_directives()
    return trusted
