"""
실행 중에 드러나는 결함(AI 코드 보정)
- AI-130: 요청 본문·업로드·외부 응답·압축을 크기 상한 없이 메모리에 읽는다.
- AI-131: 비밀값을 외부 명령의 인자로 넘긴다. 같은 컴퓨터의 다른 사용자가 프로세스 목록에서 볼 수 있다.
- AI-132: 요청 값과 비교하는 키가 설정되지 않았을 때 빈 값끼리 같아져 인증이 통과된다.
행안부 항목이 아닌 자체 규칙이다. 상한이나 검사가 다른 곳에 있을 수 있어 모두 '확인 필요'로 알린다.
작성자: 최진호
작성일: 2026-12-24
"""

import re

from tree_sitter import Node

from iron_laws.core.config import IronLawsConfig
from iron_laws.core.models import Confidence, IronLaw, Severity, Violation
from iron_laws.engine.ast_tools import (
    STRING_TYPES,
    Call,
    enclosing_function,
    is_literal,
    iter_calls,
    string_value,
    walk,
)
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.project import ProjectContext
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint import Ctx, is_tainted
from iron_laws.rules.ai_code_common import AiRule
from iron_laws.rules.process_launch import definitions_at, launches
from iron_laws.rules.secrets_crypto import names_secret
from iron_laws.rules.sinks import looks_like_browser_script
from iron_laws.rules.url_shape import host_decided

RUNTIME_LANGS = frozenset({Lang.PYTHON, Lang.JAVA, Lang.GO, *JS_FAMILY})

# 함수 안에서 크기를 제한하거나 확인한다는 표시
SIZE_CHECK = re.compile(r"(?i)\bmax|_max|limit|content[-_]?length|file_?size|\.size\b|too_?large|\b413\b|MaxBytesReader|(?:length|size|total|received|\blen\([^)]*\))\s*>")
# 프로젝트 어디든 있으면 요청 본문 크기를 제한하는 설정
BODY_LIMIT_SETTING = re.compile(r"MAX_CONTENT_LENGTH|MaxBytesReader|MaxBytesHandler|\bBodyLimit\b|(?i:request_?size_?limit|limit_?upload_?size|content_?size_?limit|max_?(?:body|upload|request)_?(?:size|bytes))")

PY_DECOMPRESS = re.compile(r"^(?:gzip|zlib|bz2|lzma|brotli)\.decompress$")
JS_DECOMPRESS = re.compile(r"^(?:zlib\.)?(?:gunzip|inflate|inflateRaw|unzip|brotliDecompress)(?:Sync)?$")
RECEIVED_DATA = re.compile(r"\.content\b|\.read\(\s*\)|\.body\b|\burlopen\b|arrayBuffer\(|\.data\b")
JAVA_BODY = re.compile(r"\b\w*(?:[rR]equest|[rR]eq)\.get(?:InputStream|Reader)\(\)")
JAVA_READ_ALL = re.compile(r"(?:^|\.)readAllBytes$|(?:IOUtils\.(?:toByteArray|toString)|StreamUtils\.copyTo\w+|FileCopyUtils\.copyTo\w+|ByteStreams\.toByteArray|CharStreams\.toString)$")
JAVA_INFLATE = re.compile(r"\bnew\s+(?:GZIPInputStream|ZipInputStream|InflaterInputStream)\b")
GO_INFLATE = re.compile(r"\b(?:gzip|zlib|flate|bzip2)\.NewReader\(")
PY_REQUEST = re.compile(r"^(?:(?:requests|httpx)\.(?:get|post|put|request)|(?:urllib\.request\.)?urlopen)$")
JS_REQUEST = re.compile(r"^(?:fetch|axios(?:\.(?:get|post|request))?|got(?:\.\w+)?)$")
READS_WHOLE = r"\s*\)*\s*\.(?:(?:text|json|arrayBuffer|blob|buffer)\(\s*\)|data\b)"
CHOSEN_SERVER = "요청으로 받은 주소의 응답을 크기를 보지 않고 메모리에 읽습니다. 그 서버가 끝없이 긴 응답을 보낼 수 있습니다."
PROXY_NOTE = "앞단 서버나 설정에서 크기를 제한하는지 확인하십시오."


class UnboundedReadRule(AiRule):
    rule_id = "AI-130"
    name = "크기 상한 없이 본문·업로드·응답·압축을 메모리에 읽는 코드 탐지"
    iron_law = IronLaw.LAW_5
    severity = Severity.MEDIUM
    languages = RUNTIME_LANGS
    collects_facts = True
    plain = "받은 파일이나 요청 본문을 크기도 보지 않고 한 번에 메모리에 올리면, 큰 파일 몇 개나 풀면 수 GB가 되는 작은 압축 파일로 서버를 멈추게 할 수 있습니다."
    how_to_fix = (
        "읽을 최대 크기를 정하고, 넘으면 413으로 거절하세요. 정해진 크기만큼 나눠 읽으며 합계를 확인하고, 압축은 풀린 크기를 세면서 푸세요. "
        "예: await file.read(MAX + 1) / multer({ limits: { fileSize } }) / http.MaxBytesReader / zlib의 maxOutputLength"
    )

    def file_facts(self, src: SourceFile, config: IronLawsConfig) -> list[tuple[int, int, str, bool]]:
        """상한 없이 읽는 호출의 (줄, 열, 내용, 요청 본문인지)"""
        if src.root is None:
            return []
        find = self._python if src.lang is Lang.PYTHON else self._js if src.lang in JS_FAMILY else self._java if src.lang is Lang.JAVA else self._go if src.lang is Lang.GO else None
        if find is None:
            return []
        found = []
        for call in iter_calls(src):
            hit = find(src, call)
            if hit is None:
                continue
            scope = enclosing_function(call.node, src.lang)
            if SIZE_CHECK.search(src.code_of(self._outermost(src, scope) if scope is not None else call.node)):
                continue
            message, body = hit
            found.append((call.line, call.node.start_point[1] + 1, message, body))
        return found

    @staticmethod
    def _outermost(src: SourceFile, scope: Node) -> Node:
        """콜백을 감싼 가장 바깥 함수. 크기 검사가 바깥 함수에 있을 수 있다"""
        while (outer := enclosing_function(scope, src.lang)) is not None:
            scope = outer
        return scope

    def check_project(self, project: ProjectContext) -> list[Violation]:
        files = project.source_files()
        facts = [(src, fact) for src in files for fact in project.facts_of(self, src)]
        limited = {src.lang for src in files if any(owner.lang is src.lang for owner, _ in facts) and BODY_LIMIT_SETTING.search(src.code_text)}
        return [
            self.at_line(src, line, message, column=column, confidence=Confidence.REVIEW)
            for src, (line, column, message, body) in facts
            if not (body and src.lang in limited)
        ]

    @staticmethod
    def _function_text(src: SourceFile, node: Node) -> str:
        scope = enclosing_function(node, src.lang)
        return src.code_of(scope) if scope is not None else ""

    def _comes_from(self, src: SourceFile, node: Node, pattern: re.Pattern[str]) -> bool:
        """식이나 그 식의 변수에 들어간 값이 pattern과 맞는가"""
        return pattern.search(src.code_of(node)) is not None or any(pattern.search(src.code_of(d)) for n in walk(node) for d in definitions_at(src, n))

    @staticmethod
    def _chosen_server(src: SourceFile, call: Call) -> bool:
        """요청 값이 접속할 서버를 정하는가. 호스트가 고정된 주소면 응답은 정해진 서버에서 온다"""
        address = next((a for a in call.args if a.type not in ("keyword_argument", "object")), None)
        return address is not None and is_tainted(src, address, ctx=Ctx.URL) and not host_decided(src, address)

    def _reads_response(self, src: SourceFile, call: Call) -> bool:
        """이 호출이 돌려준 응답을 통째로 읽는가. 응답을 스트림으로 넘기면 메모리에 쌓이지 않는다"""
        node = call.node
        while node.parent is not None and node.parent.type in ("await_expression", "parenthesized_expression"):
            node = node.parent
        owner = node.parent
        target = owner.child_by_field_name("name") or owner.child_by_field_name("left") if owner is not None and owner.type in ("variable_declarator", "assignment_expression") else None
        if target is None:  # (await fetch(u)).text(), fetch(u).then(r => r.text())
            while node.parent is not None and node.parent.type in ("member_expression", "call_expression"):
                node = node.parent
            return re.search(READS_WHOLE, src.code_of(node)) is not None
        if target.type == "object_pattern":  # const { data } = await axios.get(u)
            return re.search(r"\bdata\b", src.code_of(target)) is not None
        return re.search(rf"\b{re.escape(src.text_of(target))}{READS_WHOLE}", self._function_text(src, call.node)) is not None

    def _python(self, src: SourceFile, call: Call) -> tuple[str, bool] | None:
        if PY_REQUEST.match(call.callee) and self._chosen_server(src, call):
            return None if re.search(r"\bstream\s*=\s*True", src.code_of(call.node)) else (CHOSEN_SERVER, False)
        if PY_DECOMPRESS.match(call.callee) and len(call.args) == 1 and not is_literal(call.args[0]):
            if is_tainted(src, call.args[0]) or self._comes_from(src, call.args[0], RECEIVED_DATA):
                return f"받은 압축 데이터를 {call.callee}로 한 번에 풉니다. 풀린 크기에 상한이 없습니다.", False
            return None
        function = call.node.child_by_field_name("function")
        receiver = function.child_by_field_name("object") if function is not None and function.type == "attribute" else None
        if receiver is None:
            return None
        method = call.callee.rsplit(".", 1)[-1]
        name = re.escape(src.text_of(receiver))
        text = self._function_text(src, call.node)
        if method == "read":
            opened = re.fullmatch(r"(\w+)\.open\(.*\)", src.text_of(receiver), re.DOTALL)
            archive = opened.group(1) if opened is not None and not call.args else name if len(call.args) == 1 else ""
            if archive and re.search(rf"\bZipFile\([^\n]*\)\s+as\s+{archive}\b|\b{archive}\s*=\s*(?:zipfile\.)?ZipFile\(", text):
                return "압축 안의 파일을 풀린 크기를 보지 않고 메모리에 읽습니다.", False
        if call.args:
            return None
        if method == "body" and re.search(rf"\b{name}\s*:\s*(?:\w+\.)*Request\b", text):
            return f"요청 본문을 한 번에 메모리에 읽습니다. {PROXY_NOTE}", True
        if method == "get_data" and src.text_of(receiver) == "request" and "flask" in src.code_text:
            return f"요청 본문을 한 번에 메모리에 읽습니다. {PROXY_NOTE}", True
        if method != "read":
            return None
        if self._uploaded(src, receiver, text) or self._comes_from(src, receiver, re.compile(r"\brequest\.(?:files|FILES)\b")):
            return f"업로드한 파일을 한 번에 메모리에 읽습니다. {PROXY_NOTE}", True
        return None

    @staticmethod
    def _uploaded(src: SourceFile, receiver: Node, text: str) -> bool:
        """매개변수 형식이 UploadFile인 이름이거나, UploadFile 목록을 도는 반복 변수인가"""
        if receiver.type != "identifier":
            return False
        name = re.escape(src.text_of(receiver))
        if re.search(rf"\b{name}\s*:\s*[^,=)]*\bUploadFile\b", text):
            return True
        looped = re.search(rf"\bfor\s+{name}\s+in\s+(\w+)", text)
        return looped is not None and re.search(rf"\b{looped.group(1)}\s*:\s*[^=)]*\bUploadFile\b", text) is not None

    def _js(self, src: SourceFile, call: Call) -> tuple[str, bool] | None:
        if call.callee == "multer":
            given = " ".join(src.code_of(d) for a in call.args for d in [a, *definitions_at(src, a)])
            parent = src.text_of(call.node.parent) if call.node.parent is not None else ""
            if re.search(r"\blimits\b|\.\.\.", given) or parent.endswith(".none"):
                return None
            return "multer에 limits가 없어 업로드 크기에 상한이 없습니다.", False
        if JS_DECOMPRESS.match(call.callee) and call.args and "zlib" in src.code_text and "maxOutputLength" not in src.code_of(call.node):
            if is_tainted(src, call.args[0]) or self._comes_from(src, call.args[0], RECEIVED_DATA):
                return f"받은 압축 데이터를 {call.callee}로 한 번에 풉니다. 풀린 크기에 상한이 없습니다.", False
            return None
        if JS_REQUEST.match(call.callee) and not looks_like_browser_script(src) and self._chosen_server(src, call):
            return (CHOSEN_SERVER, False) if self._reads_response(src, call) and "maxContentLength" not in src.code_of(call.node) else None
        owner, _, method = call.callee.rpartition(".")
        if owner not in ("req", "request"):
            return None
        if method in ("arrayBuffer", "blob", "formData") and not call.args:
            return f"요청 본문을 한 번에 메모리에 읽습니다. {PROXY_NOTE}", True
        if method == "on" and len(call.args) == 2 and string_value(src, call.args[0]) == "data" and re.search(r"\+=|\.push\(", src.code_of(call.args[1])) \
                and re.search(rf"\bcreateServer\b|\b{owner}\s*(?::[^,)]*)?,\s*res", src.code_text):
            return f"요청 본문 조각을 상한 없이 이어 붙입니다. {PROXY_NOTE}", True
        return None

    def _java(self, src: SourceFile, call: Call) -> tuple[str, bool] | None:
        if not JAVA_READ_ALL.search(call.callee):
            return None
        receiver = call.node.child_by_field_name("object")
        target = call.args[0] if call.args else receiver
        if target is None:
            return None
        if self._comes_from(src, target, JAVA_INFLATE):
            return "압축을 한 번에 메모리에 풉니다. 풀린 크기에 상한이 없습니다.", False
        if self._comes_from(src, target, JAVA_BODY):
            return f"요청 본문을 한 번에 메모리에 읽습니다. {PROXY_NOTE}", True
        return None

    def _go(self, src: SourceFile, call: Call) -> tuple[str, bool] | None:
        if call.callee not in ("io.ReadAll", "ioutil.ReadAll") or not call.args:
            return None
        text = src.text_of(call.args[0])
        if self._comes_from(src, call.args[0], GO_INFLATE):
            return "압축을 한 번에 메모리에 풉니다. 풀린 크기에 상한이 없습니다.", False
        owner = re.fullmatch(r"(\w+)\.Body", text)
        served = owner is not None and re.search(rf"\b{owner.group(1)}\s+\*http\.Request\b", self._function_text(src, call.node))
        if served or re.fullmatch(r"\w+\.Request(?:\(\))?\.Body", text):
            return f"요청 본문을 한 번에 메모리에 읽습니다. {PROXY_NOTE}", True
        return None


CALL_TYPES = frozenset({"call", "call_expression"})
MEMBER_TYPES = frozenset({"attribute", "member_expression", "selector_expression"})
SUBSCRIPT_TYPES = frozenset({"subscript", "subscript_expression", "index_expression"})
ENV_READ = re.compile(r"(?:\bgetenv|\benviron\.get|\bGetenv)\(\s*['\"](\w+)['\"]")
KEEPS_TEXT = re.compile(r"(?:^|\.)(?:str|String|toString|format|Sprintf|join|concat|strip|trim|decode|encode)$")
COMPOSED = frozenset({"list", "tuple", "array", "string", "template_string", "binary_operator", "binary_expression", "concatenated_string", "interpreted_string_literal"})
SHELL_COMMAND = re.compile(r"(?:^|[|&;(]\s*|\bsudo\s+)(curl|wget|http|https|mysql|mysqldump|mysqladmin|sshpass|redis-cli|mongosh|mongo|mongodump|ldapsearch|openssl|docker\s+login)\b(?P<rest>[^|;&]*)")
SHELL_VARIABLE = re.compile(r"\$\{?(\w+)")


class SecretInArgumentsRule(AiRule):
    rule_id = "AI-131"
    name = "비밀값을 외부 명령의 인자로 넘기는 코드 탐지"
    iron_law = IronLaw.LAW_1
    severity = Severity.LOW
    languages = frozenset({Lang.PYTHON, Lang.GO, *JS_FAMILY})
    plain = "명령의 인자는 실행되는 동안 프로세스 목록(ps)에 그대로 보입니다. 같은 컴퓨터를 쓰는 다른 사용자나 프로그램이 비밀번호와 토큰을 볼 수 있습니다."
    how_to_fix = "비밀값은 표준 입력이나 환경 변수, 권한을 600으로 둔 설정 파일로 넘기세요. 예: curl --config - / mysql --defaults-extra-file / docker login --password-stdin. HTTP 요청은 라이브러리로 직접 보내세요."

    def applies_to(self, src: SourceFile) -> bool:
        return src.kind == "shell" or super().applies_to(src)

    def check(self, src: SourceFile) -> list[Violation]:
        if src.kind == "shell":
            return self._shell(src)
        if src.root is None:
            return []
        found = []
        for launch in launches(src):
            names = sorted({name for node in launch.command for name in self._secrets(src, node)})
            if names:
                found.append(self.at_node(src, launch.call.node, f"비밀값({', '.join(names[:3])})을 외부 명령의 인자로 넘깁니다. 실행되는 동안 프로세스 목록에 보입니다.", confidence=Confidence.REVIEW))
        return found

    def _secrets(self, src: SourceFile, node: Node, depth: int = 0) -> set[str]:
        """명령 인자를 이루는 값 가운데 비밀을 담은 이름"""
        if node.type in CALL_TYPES:
            read = ENV_READ.search(src.text_of(node))
            if read is not None:
                return {read.group(1)} if self._is_secret(read.group(1)) else set()
            function = node.child_by_field_name("function")
            if function is None or not KEEPS_TEXT.search(src.text_of(function)):
                return set()
        if node.type in MEMBER_TYPES:
            name = src.text_of(node.named_children[-1]) if node.named_children else ""
            return {name} if self._is_secret(name) else set()
        if node.type in SUBSCRIPT_TYPES:
            key = next((c for c in reversed(node.named_children) if c.type in STRING_TYPES), None)
            name = string_value(src, key) if key is not None else ""
            return {name} if self._is_secret(name) else set()
        if node.type == "identifier":
            name = src.text_of(node)
            if self._is_secret(name):
                return {name}
            values = definitions_at(src, node) if depth < 2 else []
            return {found for value in values if value.type in COMPOSED for found in self._secrets(src, value, depth + 1)}
        children = node.named_children
        if node.type == "conditional_expression" and len(children) == 3:
            children = [children[0], children[2]]
        elif node.type == "ternary_expression":
            children = children[1:]
        return {found for child in children for found in self._secrets(src, child, depth)}

    @staticmethod
    def _is_secret(name: str) -> bool:
        return names_secret(name) and not re.search(r"(?i)tokens$|public", name)

    def _shell(self, src: SourceFile) -> list[Violation]:
        found = []
        joined, start = "", 0
        for number, line in enumerate(src.code_lines, start=1):
            start = start if joined else number
            joined += line.rstrip().removesuffix("\\") + " "
            if line.rstrip().endswith("\\"):
                continue
            for command in SHELL_COMMAND.finditer(joined.strip()):
                arguments = re.split(r"<<<|<\(", command.group("rest"))[0]
                names = sorted({name for name in SHELL_VARIABLE.findall(arguments) if self._is_secret(name)})
                if names:
                    found.append(self.at_line(src, start, f"비밀값({', '.join(names[:3])})을 {command.group(1)} 명령의 인자로 넘깁니다. 실행되는 동안 프로세스 목록에 보입니다.", confidence=Confidence.REVIEW))
                    break
            joined = ""
        return found


KEY_NAME = re.compile(r"(?i)(?:key|secret|token|password|passwd)$")
# 값이 없을 때 빈 문자열이 되는 설정: (이름, 빈 문자열) / 값이 없을 때 None·undefined가 되는 설정
EMPTY_DEFAULTS = (
    re.compile(r"(?m)\b(\w++)[ \t]*+(?::[ \t]*+[\w\[\]| ]++)?[ \t]*+[=:]\s*+(?:os\.getenv|os\.environ\.get)\(\s*['\"]\w+['\"]\s*,\s*['\"]{2}\s*\)"),
    re.compile(r"\b(\w+)\s*(?::\s*\w+)?\s*[=:]\s*process\.env(?:\.\w+|\[['\"]\w+['\"]\])\s*(?:\|\||\?\?)\s*(?:''|\"\"|``)"),
    re.compile(r"\b(\w+)\s*(?::=|=|:)\s*os\.Getenv\(\s*\"\w+\"\s*\)"),
    re.compile(r"@Value\(\s*\"\$\{[\w.\-]+:\}\"\s*\)\s*(?:private\s+|protected\s+|public\s+|final\s+)*String\s+(\w+)"),
)
# pydantic 설정: 기본값이 빈 문자열이거나, 기본값이 없어도 환경 변수를 비워 두면 빈 문자열이 되는 항목
SETTINGS_FIELD = re.compile(r"(?m)^[ \t]+(\w+)\s*:\s*(?:str|SecretStr)[ \t]*(?:$|=\s*(?:(?:Field\(\s*(?:default\s*=\s*)?|SecretStr\(\s*)?['\"]{2}|Field\(\s*(?:\.\.\.|\)|alias|env)))")
MISSING_DEFAULTS = (
    re.compile(r"(?m)^[ \t]*+(\w++)[ \t]*+(?::[ \t]*+[\w\[\]| ]++)?[ \t]*+=\s*+(?:os\.getenv|os\.environ\.get)\(\s*['\"]\w+['\"]\s*\)"),
    re.compile(r"\b(\w+)\s*(?::\s*[\w| ]+)?\s*[=:]\s*process\.env(?:\.\w+|\[['\"]\w+['\"]\])\s*(?=[;,}\n])"),
)
INLINE_EMPTY = re.compile(r"^(?:os\.getenv|os\.environ\.get)\(\s*['\"](\w+)['\"]\s*,\s*['\"]{2}\s*\)$|^\(?process\.env\.(\w+)\s*(?:\|\||\?\?)\s*(?:''|\"\")\)?$|^os\.Getenv\(\"(\w+)\"\)$")
INLINE_MISSING = re.compile(r"^(?:os\.getenv|os\.environ\.get)\(\s*['\"](\w+)['\"]\s*\)$|^process\.env\.(\w+)$")
# 헤더가 없을 때 None·undefined를 돌려주는 읽기. fetch API의 headers.get()은 null이라 undefined와 같지 않다
ABSENT_VALUE = re.compile(r"\.(?:headers|args|query_params|cookies|GET|META)\.get\(\s*['\"][\w\-]+['\"]\s*\)|\breq(?:uest)?\.(?:headers|query|cookies|body)(?:\.(?!get\b)\w+|\[['\"][\w\-]+['\"]\])|\breq\.(?:get|header)\(")
HEADER_READ = re.compile(r"\bheaders(?:\.get\(|\[)\s*b?['\"]")
CONSTANT_TIME = re.compile(r"(?:^|\.)(?:compare_digest|timingSafeEqual|ConstantTimeCompare|isEqual)$")
UNWRAPPED = re.compile(r"^(?:Buffer\.from|str|String|\[\]byte|bytes)\((.*?)(?:,\s*['\"][\w\-]+['\"])?\)$|^(.*)\.(?:encode|decode|getBytes|get_secret_value|strip|trim)\([^()]*\)$", re.DOTALL)
COMPARISONS = frozenset({"comparison_operator", "binary_expression"})


def _plain(text: str) -> str:
    """바이트 변환과 공백 제거를 벗긴 식"""
    text = text.strip()
    while (m := UNWRAPPED.match(text)) is not None:
        text = (m.group(1) or m.group(2) or "").strip()
    return text


def _checks_presence(code: str, name: str) -> bool:
    """코드가 이 값이 비어 있는지 확인하는가: `if not key`, `!key`, `key && ...`, `key == ""`, `len(key)`"""
    ref = rf"(?:[\w$]+\.)*{re.escape(name)}\b"
    return re.search(
        rf"\bnot\s+{ref}|!\s*{ref}(?!\s*[=(.\[])|\b(?:if|elif|and|or|assert)\s*\(?\s*{ref}\s*(?:\)|:|,|$|and\b|or\b|&&|\|\|)|{ref}\s*(?:&&|\?(?![?.]))"
        rf"|{ref}\s*(?:[!=]==?)\s*(?:\"\"|'')|{ref}\s+is\s+(?:not\s+)?None|\blen\(\s*{ref}|{ref}\s*(?:[!=]==?)\s*(?:null|undefined)|{ref}\??\.(?:isEmpty|isBlank|length)\b|hasText\(\s*{ref}",
        code, re.MULTILINE,
    ) is not None


class EmptyKeyComparisonRule(AiRule):
    rule_id = "AI-132"
    name = "키를 설정하지 않았을 때 통과되는 인증 비교 탐지"
    iron_law = IronLaw.LAW_1
    severity = Severity.HIGH
    languages = RUNTIME_LANGS
    collects_facts = True
    plain = "내부 키를 환경 변수로 설정하지 않은 서버에서는 키가 빈 값이 됩니다. 그 상태에서 요청 값과 그대로 비교하면, 헤더를 비워 보낸 요청도 '같다'고 판정되어 인증을 통과합니다."
    how_to_fix = "서버가 시작할 때 키가 비어 있으면 멈추게 하거나, 비교하기 전에 키가 비어 있으면 거절하세요. 예: if not INTERNAL_KEY or not hmac.compare_digest(given, INTERNAL_KEY): raise HTTPException(401)"

    def file_facts(self, src: SourceFile, config: IronLawsConfig) -> list[tuple[str, str, int, str]]:
        """(종류, 이름, 줄, 상태). 종류가 default면 상태는 값이 없을 때의 값(empty·missing), compare면 요청 쪽 값이 없을 때 될 수 있는 값이다"""
        if src.root is None or src.lang not in RUNTIME_LANGS:
            return []
        code = src.code_text
        facts: list[tuple[str, str, int, str]] = []
        patterns = [("empty", p) for p in EMPTY_DEFAULTS] + [("missing", p) for p in MISSING_DEFAULTS]
        if "BaseSettings" in code:
            patterns.append(("empty", SETTINGS_FIELD))
        for state, pattern in patterns:
            for m in pattern.finditer(code):
                name = m.group(1)
                if KEY_NAME.search(name) and not _checks_presence(code, name) and not self._validated(code, name):
                    facts.append(("default", name, code.count("\n", 0, m.start()) + 1, state))
        for node, left, right in self._comparisons(src):
            facts.extend(self._compare_fact(src, node, left, right) + self._compare_fact(src, node, right, left))
        return facts

    @staticmethod
    def _validated(code: str, name: str) -> bool:
        """설정 클래스가 이 항목의 길이나 내용을 검사하는가"""
        return re.search(rf"\b{name}\s*:[^\n]*\bmin_length\b|validator\([^)]*['\"]{name}['\"]", code) is not None

    @staticmethod
    def _comparisons(src: SourceFile) -> list[tuple[Node, Node, Node]]:
        pairs = []
        for node in src.nodes_of(*sorted(COMPARISONS)):
            operands = [c for c in node.named_children if "comment" not in c.type]
            operator = src.code_of(node)[operands[0].end_byte - node.start_byte : operands[-1].start_byte - node.start_byte].strip() if len(operands) == 2 else ""
            if operator in ("==", "!=", "===", "!=="):
                pairs.append((node, operands[0], operands[1]))
        for call in iter_calls(src):
            if CONSTANT_TIME.search(call.callee) and len(call.args) == 2:
                pairs.append((call.node, call.args[0], call.args[1]))
            elif src.lang is Lang.JAVA and call.callee.endswith(".equals") and len(call.args) == 1:
                receiver = call.node.child_by_field_name("object")
                if receiver is not None:
                    pairs.append((call.node, receiver, call.args[0]))
        return pairs

    def _compare_fact(self, src: SourceFile, node: Node, configured: Node, given: Node) -> list[tuple[str, str, int, str]]:
        key = _plain(src.code_of(configured))
        inline = INLINE_EMPTY.match(key) or INLINE_MISSING.match(key)
        name = next((g for g in inline.groups() if g), "") if inline else re.split(r"\.|->", key)[-1]
        if not re.fullmatch(r"\w+", name) or not KEY_NAME.search(name) or not self._from_request(src, given) or not inline and is_tainted(src, configured):
            return []
        scope = enclosing_function(node, src.lang) or src.root
        body = src.code_of(scope)
        given_text = _plain(src.code_of(given))
        given_name = re.split(r"\.", given_text)[-1]
        if _checks_presence(body, name) or re.fullmatch(r"\w+", given_name) and _checks_presence(body, given_name):
            return []
        values = [src.code_of(d) for d in definitions_at(src, given)] or [given_text]
        absent = "missing" if any(ABSENT_VALUE.search(v) for v in values) else "empty"
        line = src.line_of(node)
        if inline:
            state = "empty" if INLINE_EMPTY.match(key) else "missing"
            return [("inline", name, line, absent)] if state == "empty" or absent == "missing" else []
        return [("compare", name, line, absent)]

    @staticmethod
    def _from_request(src: SourceFile, given: Node) -> bool:
        """요청에서 온 값인가. ASGI·WSGI에서 직접 읽은 헤더도 포함한다"""
        return is_tainted(src, given) or any(HEADER_READ.search(src.code_of(node)) for part in walk(given) for node in [part, *definitions_at(src, part)])

    def check_project(self, project: ProjectContext) -> list[Violation]:
        files = project.source_files()
        defaults: dict[str, list[tuple[SourceFile, int, str]]] = {}
        for src in files:
            for kind, name, line, state in project.facts_of(self, src):
                if kind == "default":
                    defaults.setdefault(name, []).append((src, line, state))
        found = []
        for src in files:
            for kind, name, line, absent in project.facts_of(self, src):
                if kind == "default":
                    continue
                places = [p for p in defaults.get(name, []) if p[2] == "empty" or absent == "missing"]
                origin = next((p for p in places if p[0] is src), places[0] if len({p[0].path for p in places}) == 1 else None)
                if kind == "compare" and origin is None:
                    continue
                where = "" if origin is None or origin[0] is src else f"({origin[0].path.as_posix()}:{origin[1]}) "
                found.append(self.at_line(src, line, f"{name} {where}값을 설정하지 않거나 비워 두면 빈 값끼리 비교되어 인증이 통과됩니다. 비교하기 전에 키가 비어 있는지 확인하십시오.", confidence=Confidence.REVIEW))
        return found
