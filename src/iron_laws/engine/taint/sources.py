import re
from contextlib import contextmanager

from tree_sitter import Node

import iron_laws.engine.taint.sanitizers as sanitizers
from iron_laws.engine import xfile
from iron_laws.engine.ast_tools import (
    STRING_TYPES,
    calls_within,
    enclosing_function,
    has_interpolation,
    walk,
)
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint.framework_params import reads_view_kwargs
from iron_laws.engine.xfile_java import imports as java_imports
from iron_laws.engine.xfile_java import package_of, qualified_name_is_bound

WEB_SOURCE_RE = re.compile(
    r"""(?x)
    \brequest\.(args|form|values|json|data|files|cookies|headers|GET|POST|query_params|query_string|
                path_params|get_json|get_data|environ|META|FILES|body|query|params|url|path)\b
    | \b(?:request|req|\w+Request|\w+Req|p[A-Z]?[rR]eq\w*)\.(getParameter\w*|getHeader\w*|getQueryString|getCookies|getInputStream|getReader|getPart\w*|getPathInfo|getPathTranslated|getRequestURI|getRequestURL|getContentType|getRemoteHost)\b
    | \breq\.(query|body|params|cookies|headers|url|originalUrl|path|files|file|hostname)\b
    | \bctx\.(query|request|params|req)\b
    | \bcall\.(parameters|receiveParameters|receiveText|receive)\b | \bcall\.request\.(queryParameters|headers|cookies)\b
    | \bRequest\.(Query|Form|Headers|Cookies|Body|QueryString|Params|Path|Url|RawUrl|Files)\b
    | \bHttpContext\.Request\b
    | \$_(GET|POST|REQUEST|COOKIE|FILES|SERVER|ENV)\b
    | (?:\$(?:this->)?request|\brequest\(\))->(?:(?:input|get|post|query|all|only|except|cookie|header|route|json|string|str|file|validated|getContent)\s*\(
        | (?:query|request|cookies)->(?:get|all)\s*\()
    | \bRequest::(?:input|all)\s*\(
    | \br\.(FormValue|PostFormValue|URL\.Query|URL\.Path|Header\.Get|Body|Form|PostForm|MultipartForm)\b
    | \bc\.(Query|Param|PostForm|GetHeader|BindJSON|ShouldBind\w*|DefaultQuery|FormValue|Params)\b
    | \.getOriginalFilename\s*\( | \.FileName\b | \bheader\.Filename\b | \bfile\.filename\b | \bfile\.name\b | \boriginalname\b
    | \bwindow\.location\b | \blocation\.(search|hash|href)\b | \bdocument\.(cookie|URL|referrer)\b
    | \.searchParams\b | \bURLSearchParams\b | \bFromQuery\b | \bFromBody\b | \bFromRoute\b | \bFromForm\b
    | \bweb::(Query|Path|Json|Form)\b | \bquery_params\b | \bpath_params\b
    | \b\w*[eE]xchange\.(getRelativePath|getRequestPath|getRequestURI|getQueryString|getQueryParameters|getPathParameters|getRequestHeaders)\s*\(
    | \b\w*(?:[rR]equest|[cC]ontext|ctx|rc)\.(getPathParameter|getQueryParameter|normalisedPath|normalizedPath|pathParam|queryParam)\s*\(
    | \b\w*(?:[cC]ontext|ctx|rc)\.request\(\)\.(path|uri|getParam|params|absoluteURI)\s*\(
    """,
)


ARCHIVE_IMPORT_RE = re.compile(
    r"\bimport\s+(?:static\s+)?(?:java\.util\.(?:zip|jar)|org\.apache\.commons\.compress|net\.lingala\.zip4j|org\.codehaus\.plexus\.archiver"
    r"|org\.apache\.tools\.(?:zip|tar)|javax\.mail|jakarta\.mail|org\.rauschig|de\.schlichtherle)"
    r"|^[ \t]*(?:import\s+(?:zipfile|tarfile)\b|from\s+(?:zipfile|tarfile)\s+import)"
    r"|require\(\s*['\"](?:adm-zip|yauzl|unzipper|jszip|tar|tar-stream)['\"]\s*\)|from\s+['\"](?:adm-zip|yauzl|unzipper|jszip|tar|tar-stream)['\"]",
    re.MULTILINE,
)


ARCHIVE_SOURCE_RE = re.compile(
    r"""(?x)
    \.(getNextEntry|getNextJarEntry|getNextTarEntry|getNextZipEntry)\s*\(
    | \b(?:\w*(?:[eE]ntry|[eE]ntries|[hH]eader)|je|ze|te)\.(getName|getFileName)\s*\(
    | \.nextElement\s*\(
    | \b\w*[pP]art\w*\.getFileName\s*\(
    | \.(namelist|infolist|getmembers|getnames)\s*\(
    | \b(?:\w*[eE]ntry|member|zinfo|zip_info|info|tarinfo)\.(entryName|fileName|filename|name|path)\b
    """
)


CLI_SOURCE_RE = re.compile(
    r"""(?x)
    \b(input|raw_input)\s*\( | \bsys\.argv\b | \bprocess\.argv\b | \bos\.Args\b | \bargv\[ | \bstd::env::args\b
    | \bscanf\s*\( | \bgets\s*\( | \bfgets\s*\( | \bgetline\s*\( | \bcin\s*>>
    """,
)


SOURCE_RE = WEB_SOURCE_RE


ANNOTATED_PARAM_RE = re.compile(
    r"@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|QueryParam|PathParam|FormParam)"
    r"|\[(FromQuery|FromBody|FromRoute|FromForm|FromHeader)\b"
)


_STRING_FRAGMENT_TYPES = frozenset({"string_fragment", "string_content", "string_value", "escape_sequence", "string_literal_content"})


def _text_without_plain_strings(src: SourceFile, node: Node) -> str:
    """문자열 리터럴 안의 글자를 지운 식의 원문. 문자열 안에 적힌 `request.args` 같은 글자는 코드가 아니다.
    보간(`${...}`, `{...}`, f-string)이 있는 문자열은 고정 조각만 지우고 보간식은 코드로 남긴다."""
    base = node.start_byte
    buf = bytearray(src.data[base : node.end_byte])

    def blank(n: Node) -> None:
        for i in range(max(n.start_byte, base) - base, min(n.end_byte, node.end_byte) - base):
            buf[i] = 32

    for n in walk(node):
        if n.type not in STRING_TYPES:
            continue
        if not has_interpolation(n):
            blank(n)
            continue
        for child in n.children:
            if child.type in _STRING_FRAGMENT_TYPES:
                blank(child)
    return buf.decode("utf-8", errors="replace")


_EXTRA_SOURCE: re.Pattern[str] | None = None


_EXTRA_KIND = ""


@contextmanager
def extra_sources(pattern: re.Pattern[str], kind: str):
    """이 블록 안의 오염 판정에 pattern에 맞는 식을 외부 입력으로 더한다."""
    global _EXTRA_SOURCE, _EXTRA_KIND
    saved = (_EXTRA_SOURCE, _EXTRA_KIND)
    _EXTRA_SOURCE, _EXTRA_KIND = pattern, kind
    try:
        yield
    finally:
        _EXTRA_SOURCE, _EXTRA_KIND = saved


def archive_file(src: SourceFile) -> bool:
    """압축·메일 첨부 API를 가져온 파일인가(압축 항목 이름을 외부 입력으로 볼 파일)"""
    return src.memo("archive_imports", lambda: bool(ARCHIVE_IMPORT_RE.search(src.code_text)))


_HIT_CACHE_MAX = 50_000


_HIT_CACHE_MAX_TEXT = 200


_WEB_SOURCE_HITS: dict[str, bool] = {}


_ARCHIVE_SOURCE_HITS: dict[str, bool] = {}


_CLI_SOURCE_HITS: dict[str, bool] = {}


def _hit(cache: dict, key, text: str, pattern: re.Pattern[str]) -> bool:
    """정규식 검색 결과를 기억한다. 긴 문자열은 매번 다르므로 기억하지 않는다."""
    found = cache.get(key)
    if found is None:
        found = pattern.search(text) is not None
        if len(text) <= _HIT_CACHE_MAX_TEXT:
            if len(cache) >= _HIT_CACHE_MAX:
                cache.clear()
            cache[key] = found
    return found


def _source_in(text: str, cli: bool, lang: Lang | None = None, archive: bool = False) -> bool:
    if _hit(_WEB_SOURCE_HITS, text, text, WEB_SOURCE_RE):
        return True
    if archive and _hit(_ARCHIVE_SOURCE_HITS, text, text, ARCHIVE_SOURCE_RE):
        return True
    if cli and _hit(_CLI_SOURCE_HITS, text, text, CLI_SOURCE_RE):
        return True
    if _EXTRA_SOURCE is not None and _EXTRA_SOURCE.search(text):
        return True
    custom = sanitizers.CUSTOM_SOURCES.get(lang) if lang is not None else None
    if custom is not None and custom.search(text):
        return True
    return False


_CS_REQUEST_MEMBERS = r"(?:Params|QueryString|Form|Cookies|Headers|ServerVariables|RawUrl|Url|Files|InputStream)"


def _cs_request_source(src: SourceFile, at: Node | None) -> re.Pattern[str] | None:
    """C#: 형식이 HttpRequest인 매개변수·변수와 HttpContext.Current.Request의 입력 속성, 콘솔 입력.
    변수 이름이 아니라 선언한 형식으로 요청 객체를 정한다. 형식은 at을 감싼 함수 안에서 찾는다"""
    if src.lang is not Lang.CSHARP:
        return None
    scope = enclosing_function(at, src.lang) if at is not None else None

    def build() -> re.Pattern[str]:
        text = src.code_of(scope) if scope is not None else ""
        names = set(re.findall(r"\bHttpRequest(?:Base)?\s+([A-Za-z_]\w*)", text))
        names |= set(re.findall(r"(?<!\w)([A-Za-z_]\w*)\s*+=\s*+HttpContext\.Current\.Request\b", text))
        parts = [rf"\bHttpContext\.Current\.Request\.{_CS_REQUEST_MEMBERS}\b", r"\bConsole\.ReadLine\s*\("]
        if names:
            parts.append(rf"\b(?:{'|'.join(sorted(map(re.escape, names)))})\.{_CS_REQUEST_MEMBERS}\b")
        return re.compile("|".join(parts))

    return src.memo(f"cs_request_source:{scope.id if scope is not None else -1}", build)


_SERVLET_REQUEST_TYPES = frozenset({"javax.servlet.http.HttpServletRequest", "jakarta.servlet.http.HttpServletRequest"})
_SERVLET_WRAPPERS = frozenset(kind + "Wrapper" for kind in _SERVLET_REQUEST_TYPES)
_SERVLET_INPUT_METHODS = frozenset({
    "getParameter", "getParameterMap", "getParameterNames", "getParameterValues", "getHeader", "getHeaders",
    "getHeaderNames", "getIntHeader", "getDateHeader", "getQueryString", "getCookies", "getInputStream",
    "getReader", "getPart", "getParts", "getPathInfo", "getPathTranslated", "getRequestURI", "getRequestURL",
    "getContentType", "getRemoteHost",
})


def _java_servlet_type(src: SourceFile, kind: Node, expected: frozenset[str]) -> bool:
    declared = re.sub(r"\s+", "", src.code_of(kind))
    named, wildcard = java_imports(src)
    index = xfile.get_index()
    resolved = named.get(declared, declared)
    if resolved == declared and "." not in declared and wildcard and index is not None:
        package = package_of(src)
        sibling = f"{package}.{declared}" if package else declared
        if sibling in index.java_classes:
            return False
        known_servlet = {kind.rsplit(".", 1)[0] for kind in expected}
        candidates = set()
        for package in wildcard:
            candidate = f"{package}.{declared}"
            if candidate in expected or candidate in index.java_classes:
                candidates.add(candidate)
            elif package not in known_servlet and not package.startswith("java.") and not any(
                item.rpartition(".")[0] == package for item in index.java_classes
            ):
                return False
        if len(candidates) == 1:
            resolved = candidates.pop()
    return resolved in expected and not qualified_name_is_bound(index, src, kind, declared.split(".", 1)[0], type_only=True)


def _java_request_names(src: SourceFile, scope: Node) -> frozenset[str]:
    def parameter_names() -> frozenset[str]:
        parameters = scope.child_by_field_name("parameters")
        if parameters is None:
            return frozenset()
        names = set()
        for param in parameters.named_children:
            kind, name = param.child_by_field_name("type"), param.child_by_field_name("name")
            if param.type != "formal_parameter" or kind is None or name is None or param.child_by_field_name("dimensions") is not None:
                continue
            if _java_servlet_type(src, kind, _SERVLET_REQUEST_TYPES):
                names.add(src.text_of(name))
        return frozenset(names)

    return src.memo(f"java_request_names:{scope.id}", parameter_names)


def _java_request_origin(src: SourceFile, scope: Node, receiver: Node, method: str, parameters: frozenset[str], depth: int = 0, *, read: Node | None = None) -> bool:
    if depth > 8:
        return False
    receiver = _request_receiver(receiver)
    read = receiver if read is None else read
    key = f"java_request_origin:{scope.id}:{receiver.id}:{method}:{depth}:{read.id}"
    return src.memo(key, lambda: _java_request_origin_at(src, scope, receiver, method, parameters, depth, read))


def _request_receiver(node: Node) -> Node:
    while node.type in ("parenthesized_expression", "cast_expression"):
        if node.type == "cast_expression":
            inner = node.child_by_field_name("value")
        else:
            inner = next((child for child in node.named_children if "comment" not in child.type), None)
        if inner is None:
            break
        node = inner
    return node


def _in_java_node(parent: Node, child: Node) -> bool:
    return parent.start_byte <= child.start_byte < parent.end_byte


def _separate_java_branches(write: Node, read: Node, scope: Node) -> bool:
    current = write.parent
    while current is not None and current != scope:
        if current.type in ("if_statement", "ternary_expression"):
            first, second = current.child_by_field_name("consequence"), current.child_by_field_name("alternative")
            if first is not None and second is not None and (
                (_in_java_node(first, write) and _in_java_node(second, read))
                or (_in_java_node(second, write) and _in_java_node(first, read))
            ):
                return True
        current = current.parent
    return False


def _request_write_dominates(write: Node, read: Node, scope: Node) -> bool:
    from iron_laws.engine.taint.definitions import _unconditional

    block = write.parent
    while block is not None and block != scope:
        if block.type in ("block", "constructor_body") and _in_java_node(block, read):
            return _unconditional(write, block)
        block = block.parent
    return False


def _java_request_origin_at(src: SourceFile, scope: Node, receiver: Node, method: str, parameters: frozenset[str], depth: int, read: Node) -> bool:
    from iron_laws.engine.taint.constants import in_dead_branch
    from iron_laws.engine.taint.definitions import definitions

    if receiver.type == "object_creation_expression":
        wrapped = _wrapped_java_request(src, receiver, method)
        if wrapped is None:
            return False
        for call in reversed(calls_within(src, scope)):
            if call.node.start_byte < receiver.end_byte or call.node.end_byte > read.start_byte or len(call.args) != 1:
                continue
            label, owner = call.node.child_by_field_name("name"), call.node.child_by_field_name("object")
            if label is None or owner is None or src.text_of(label) != "setRequest" or enclosing_function(call.node, Lang.JAVA) != scope:
                continue
            if _separate_java_branches(call.node, read, scope) or in_dead_branch(src, call.node):
                continue
            if _request_wrapper_alias(src, scope, owner, receiver):
                if _java_request_origin(src, scope, call.args[0], method, parameters, depth + 1, read=read):
                    return True
                if _request_write_dominates(call.node, read, scope):
                    return False
        return _java_request_origin(src, scope, wrapped, method, parameters, depth + 1, read=read)
    if receiver.type != "identifier":
        return False
    name = src.text_of(receiver)
    values = (value for value in definitions(src, scope, name) if value.end_byte <= receiver.start_byte)
    for value in sorted(values, key=lambda item: item.start_byte, reverse=True):
        if enclosing_function(value, Lang.JAVA) != scope or _separate_java_branches(value, receiver, scope) or in_dead_branch(src, value):
            continue
        if _java_request_origin(src, scope, value, method, parameters, depth + 1, read=read):
            return True
        if _request_write_dominates(value, receiver, scope):
            return False
    return name in parameters


def _request_wrapper_alias(src: SourceFile, scope: Node, reference: Node, wrapper: Node, depth: int = 0) -> bool:
    from iron_laws.engine.taint.definitions import reaching_definitions

    node = _request_receiver(reference)
    if node == wrapper:
        return True
    if depth > 8 or node.type != "identifier":
        return False
    values = [value for value in reaching_definitions(src, scope, src.text_of(node), node.start_byte) if value.end_byte <= node.start_byte]
    return len(values) == 1 and _request_wrapper_alias(src, scope, values[0], wrapper, depth + 1)


def _wrapped_java_request(src: SourceFile, value: Node, method: str) -> Node | None:
    kind, args = value.child_by_field_name("type"), value.child_by_field_name("arguments")
    if kind is None or args is None:
        return None
    sources = [child for child in args.named_children if "comment" not in child.type]
    if len(sources) != 1 or not _java_servlet_type(src, kind, _SERVLET_WRAPPERS):
        return None
    body = next((child for child in value.named_children if child.type == "class_body"), None)
    if body is None:
        return sources[0]
    for member in body.named_children:
        if member.type in ("block", "field_declaration"):
            return None  # 인스턴스 초기화가 감싼 요청을 교체할 수 있다
        label = member.child_by_field_name("name")
        if member.type != "method_declaration" or label is None:
            continue
        declared = src.text_of(label)
        if declared in ("getRequest", "setRequest"):
            return None
        if declared != method:
            continue
        implementation = member.child_by_field_name("body")
        statements = [part for part in implementation.named_children if "comment" not in part.type] if implementation is not None else []
        if len(statements) != 1 or statements[0].type != "return_statement":
            return None
        returns = statements[0].named_children
        delegated = returns[0] if len(returns) == 1 and returns[0].type == "method_invocation" else None
        parent = delegated.child_by_field_name("object") if delegated is not None else None
        delegate_name = delegated.child_by_field_name("name") if delegated is not None else None
        if parent is None or parent.type != "super" or delegate_name is None or src.text_of(delegate_name) != method:
            return None
    return sources[0]


def _java_request_source(src: SourceFile, text: str, at: Node | None) -> bool:
    if src.lang is not Lang.JAVA or at is None or "get" not in text:
        return False
    scope = enclosing_function(at, Lang.JAVA)
    if scope is None:
        return False
    names = _java_request_names(src, scope)
    if not names:
        return False
    data = text.encode("utf-8")
    for call in calls_within(src, at):
        receiver = call.node.child_by_field_name("object")
        method = call.node.child_by_field_name("name")
        if receiver is None or method is None:
            continue
        label = src.text_of(method)
        if label in _SERVLET_INPUT_METHODS and enclosing_function(call.node, Lang.JAVA) == scope:
            # 앞에서 성격을 확인한 중첩 호출은 text에서 공백 처리돼 있을 수 있다.
            start, stop = method.start_byte - at.start_byte, method.end_byte - at.start_byte
            if data[start:stop] == src.data[method.start_byte:method.end_byte] and _java_request_origin(src, scope, receiver, label, names):
                return True
    return False


_ENV_VALUE = r"(?:process\.env|import\.meta\.env)\b[^;,)\n]*"
_ENV_VARIABLE_RE = re.compile(rf"\b(?:const|let|var)\s+(\w+)\s*=\s*{_ENV_VALUE}")
_URL_VARIABLE_RE = re.compile(r"\b(\w+)\s*=\s*new\s+URL\(\s*([^)\n]*)\)")


def _without_config_urls(src: SourceFile, text: str) -> str:
    """환경변수로 만든 URL의 쿼리(`new URL(process.env.DATABASE_URL).searchParams`)는 배포하는 사람이 정한 설정이므로 입력으로 보지 않는다"""

    def build() -> frozenset[str]:
        code = "\n".join(src.code_lines)
        env = set(_ENV_VARIABLE_RE.findall(code))
        origins: dict[str, list[bool]] = {}
        for name, value in _URL_VARIABLE_RE.findall(code):
            origins.setdefault(name, []).append(re.fullmatch(_ENV_VALUE, value.strip()) is not None or value.strip() in env)
        return frozenset(name for name, trusted in origins.items() if all(trusted))

    names = src.memo("config_urls", build)
    text = re.sub(rf"new\s+URL\(\s*{_ENV_VALUE}\)\.searchParams\b", "", text)
    return re.sub(rf"\b(?:{'|'.join(map(re.escape, sorted(names)))})\.searchParams\b", "", text) if names else text


_CS_UPLOAD_RE = re.compile(r"\bIFormFile|\bHttpPostedFile|\bIBrowserFile|\bMultipart|\bContentDisposition|\bRequest\.(?:Form|Files)\b|\[From(?:Body|Form|Query|Route)\b")


def file_source_in(src: SourceFile, text: str, cli: bool, at: Node | None = None) -> bool:
    """파일 정보와 요청 객체의 선언 형식으로 text에 입력 원천이 있는지 본다."""
    if src.lang in JS_FAMILY and ".searchParams" in text:
        text = _without_config_urls(src, text)
    if src.lang is Lang.CSHARP and ".FileName" in text and not _CS_UPLOAD_RE.search(src.text):
        text = text.replace(".FileName", "")  # 업로드를 받지 않는 파일의 FileName은 DB 행이나 설정의 이름이다
    if _source_in(text, cli, src.lang, archive_file(src)):
        return True
    if src.lang is Lang.JAVA:
        return _java_request_source(src, text, at)
    if src.lang is Lang.PYTHON:
        return at is not None and "self.kwargs" in text and reads_view_kwargs(src, text, at)
    pattern = _cs_request_source(src, at)
    return pattern is not None and pattern.search(text) is not None


def expr_has_source(src: SourceFile, node: Node, cli: bool = False) -> bool:
    text = src.text_of(node)
    if not file_source_in(src, text, cli, node):
        return False
    if src.root is None:
        return True
    # 원문에서 입력 원천처럼 보이는 글자가 보이면, 그것이 문자열 리터럴 안의 글자인지 코드인지 가려서 다시 본다
    return file_source_in(src, _text_without_plain_strings(src, node), cli, node)
