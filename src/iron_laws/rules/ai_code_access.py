"""ai_code access 규칙."""


import re

from tree_sitter import Node

from iron_laws.core.models import Confidence, IronLaw, RuleLayer, Severity, Violation
from iron_laws.engine.ast_tools import (
    bare_callee,
    enclosing_function,
    identifiers_in,
    is_literal,
    is_string_node,
    iter_calls,
    walk,
)
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.project import ProjectContext
from iron_laws.engine.routes import SENSITIVE_PATH
from iron_laws.engine.source import SourceFile
from iron_laws.engine.taint import is_tainted
from iron_laws.engine.text_match import Markers
from iron_laws.rules.ai_code_common import (
    AiRule,
)
from iron_laws.rules.base import BaseRule
from iron_laws.rules.sinks import CS, GO, JAVA, JS, PHP, PY, Sink
from iron_laws.standards import mois_ref


class ClientSideAuthRule(AiRule):
    rule_id = "AI-109"
    name = "브라우저 저장소 값으로 하는 인증·권한 판단 탐지"
    iron_law = IronLaw.LAW_5
    severity = Severity.MEDIUM
    plain = "관리자인지, 로그인했는지를 브라우저에 저장된 값(localStorage 등)으로만 판단하면, 사용자가 개발자 도구에서 값을 바꿔 관리자 화면에 들어갈 수 있습니다."
    how_to_fix = "화면 숨김은 편의일 뿐입니다. 권한 확인은 반드시 서버 API에서 세션/토큰으로 다시 검사하세요."
    pattern = re.compile(
        r"""(?:localStorage|sessionStorage|Cookies?)\.(?:getItem|get)\(\s*['"][^'"]*(?:admin|role|auth|logged|permission|isAdmin)[^'"]*['"]\s*\)\s*(?:===?|!==?|&&|\?|\|\|)|if\s*\(\s*(?:localStorage|sessionStorage)\.getItem\(\s*['"][^'"]*(?:admin|role|auth|logged|permission)""",
        re.IGNORECASE,
    )

    def check(self, src: SourceFile) -> list[Violation]:
        if src.lang not in JS_FAMILY:
            return []
        return [
            self.at_line(src, idx, "브라우저 저장소 값으로 권한/로그인 여부를 판단합니다. 서버에서 다시 검증해야 합니다.", confidence=Confidence.REVIEW)
            for idx, line in enumerate(src.code_lines, start=1)
            if self.pattern.search(line)
        ]


class LoggingSafetyRule(AiRule):
    version = 4
    rule_id = "AI-112"
    name = "민감정보 로깅 및 로그 주입 탐지"
    iron_law = IronLaw.LAW_3
    severity = Severity.HIGH
    plain = "비밀번호·토큰이 로그에 남으면 로그를 볼 수 있는 모든 사람(그리고 로그 수집 서비스)이 그 값을 보게 됩니다. 사용자 입력을 그대로 로그에 쓰면 줄바꿈으로 가짜 로그를 심을 수도 있습니다."
    how_to_fix = "비밀번호·토큰·카드번호는 로그에서 제외하거나 마스킹하세요. 사용자 입력은 repr()/JSON 인코딩으로 줄바꿈을 제거한 뒤 기록하세요."
    log_sinks = [
        Sink.of(PY, r"^(logger|logging|log|_logger|LOGGER|self\.logger|self\.log|current_app\.logger|app\.logger)\.(debug|info|warning|warn|error|exception|critical|fatal)$", None),
        Sink.of(PY, r"^print$", None),
        Sink.of(JS, r"^(console\.(log|info|debug|warn|error)|logger\.\w+|log\.\w+)$", None),
        Sink.of(JAVA, r"^(log|logger|LOG|LOGGER)\.(debug|info|warn|error|trace)$|^System\.out\.println$|^System\.out\.printf?$", None),
        Sink.of(CS, r"^(_?logger|Log)\.(Log\w*|Debug|Info|Warn|Error|Information|Warning)$|^Console\.Write(Line)?$", None),
        Sink.of(GO, r"^(log\.(Print\w*|Fatal\w*|Panic\w*)|slog\.\w+|logger\.\w+|fmt\.Print\w*)$", None),
        Sink.of(PHP, r"^(error_log|var_dump|print_r)$|\$logger->|->(info|error|warning|debug)$", None),
    ]
    sensitive = re.compile(r"(?i)^(pass(word|wd)?|pwd|secret|token|api_?key|apikey|authorization|credit_?card|card_?(no|number)|ssn|jumin|cvv|private_?key|access_?token|refresh_?token|client_?secret|passwd)$|password|passwd|secret|token|apikey|api_key")
    # 토큰의 개수나 비밀 파일의 위치처럼, 비밀 값 자체가 아닌 것의 이름
    not_value = re.compile(
        r"(?i)(?:count|counts|usage|total|limit|budget|length|len|size|remaining|used|cost|dir|directory|path|file|filename|name|type|id|ttl|expir\w*|expires_?(?:at|in)|tokenizer)$|"
        r"^(?:continuation|cancellation|page|next|truncated|masked|csrf)_?(?:token|secret)$|"
        r"(?:^|_)(?:total|max|min|num|n|input|output|prompt|completion|cached|reasoning|used|remaining|context)_?tokens?$"
    )
    whole_request = re.compile(r"\b(request\.(json|form|data|get_json\(\))|req\.(body|headers)|request\.(body|headers))\b")
    sanitized = re.compile(r"(?i)repr\(|%r|json\.dumps|escape|sanitize|replace\(|encode|strip\(|quote\(|JSON\.stringify|StringEscapeUtils|Encode")

    # 값 자체를 돌려주는 속성과 메서드. 이것이 아니면 `token.getUsername()`처럼 토큰의 다른 정보를 꺼내는 것이다
    value_access = re.compile(r"(?i)^(?:get)?(?:raw_?|plain_?|token_?)?(?:value|text|string|secret|password|token|key|bytes)$|^(?:to_?string|get|trim|strip|sub_?string|substr|slice|encode|decode|lower|upper|to\w*case|join|concat|format|replace\w*)$")

    # 비교 결과(참·거짓)나 가린 값만 돌려주는 호출. 넘긴 값은 기록에 그대로 남지 않는다
    not_logged = re.compile(r"(?i)(?:^|\.|->)(?:\w*equals?|matches|compare\w*|is_?valid\w*|is_?(?:null|empty|blank)\w*|verify\w*|contains|\w*mask\w*|redact\w*|obfuscat\w*|\w*hash)$")

    def _only_described(self, src: SourceFile, arg: Node) -> set[str]:
        """비밀 값을 담은 객체에서 다른 정보만 꺼내 쓰는 이름(`token.getSpec().getUsername()`의 token)"""
        described: set[str] = set()
        valued: set[str] = set()
        hidden = [c.node for c in iter_calls(src) if arg.start_byte <= c.node.start_byte and c.node.end_byte <= arg.end_byte and self.not_logged.search(c.callee)]
        for node in walk(arg):
            if node.type not in ("identifier", "variable_name") or (node.child_count and node.type == "identifier"):
                continue
            if any(c.start_byte <= node.start_byte and node.end_byte <= c.end_byte for c in hidden):
                described.add(src.text_of(node).lstrip("$"))
                continue
            name, last, current = src.text_of(node).lstrip("$"), "", node
            while (parent := current.parent) is not None and current.id != arg.id:
                if parent.child_by_field_name("object") == current or parent.child_by_field_name("expression") == current or parent.child_by_field_name("operand") == current:
                    member = next((n for f in ("property", "attribute", "name", "field") if (n := parent.child_by_field_name(f)) is not None), None)
                    last = src.text_of(member) if member is not None else last
                elif parent.type == "conditional_access_expression" and parent.child_by_field_name("condition") == current:  # C#의 a?.B
                    member = re.search(r"\w+", src.text_of(parent)[len(src.text_of(current)) :])
                    last = member.group(0) if member is not None else last
                elif parent.child_by_field_name("function") != current:
                    break
                current = parent
            plural = re.search(r"(?i)(?:secrets|credentials|passwords|keys)$", name) is not None  # secrets.stripe는 비밀 값이다
            (described if last and not plural and not self.value_access.match(last) and not self.sensitive.search(last) else valued).add(name)
        return described - valued

    def check(self, src: SourceFile) -> list[Violation]:
        found = []
        for call in iter_calls(src):
            if not any(src.lang in s.langs and s.callee.search(call.callee) for s in self.log_sinks):
                continue
            if call.callee == "print" and src.is_test:
                continue
            sensitive_hit = False
            for arg in call.args:
                if is_string_node(arg) and not any(n.type == "interpolation" for n in walk(arg)):
                    continue
                names = identifiers_in(src, arg) - self._only_described(src, arg)
                if any(self.sensitive.search(n) and not self.not_value.search(n) for n in names):
                    sensitive_hit = True
                    break
            if sensitive_hit:
                found.append(self.at_node(src, call.node, f"{call.callee}로 비밀번호·토큰 등 민감정보로 보이는 값을 기록합니다."))
                continue
            args_text = " ".join(src.text_of(a) for a in call.args)
            if self.whole_request.search(args_text):
                found.append(self.at_node(src, call.node, "요청 본문/헤더 전체를 로그에 기록합니다. 비밀번호·토큰이 포함될 수 있습니다.", severity=Severity.MEDIUM, confidence=Confidence.REVIEW))
                continue
            if call.callee in ("print", "console.log", "console.info", "console.debug"):
                continue
            if any(not is_literal(a) and is_tainted(src, a) for a in call.args) and not self.sanitized.search(args_text):
                found.append(self.at_node(src, call.node, "사용자 입력을 정제 없이 로그에 기록합니다 (줄바꿈 삽입으로 로그 위조 가능).", severity=Severity.LOW, confidence=Confidence.REVIEW))
        return found


class IdorRule(AiRule):
    version = 3
    rule_id = "AI-113"
    name = "객체 소유자 검증 없는 조회(IDOR/BOLA) 탐지"
    iron_law = IronLaw.LAW_5
    severity = Severity.MEDIUM
    gov_standard = mois_ref("2-2")
    layer = RuleLayer.STANDARD
    plain = "주소의 번호만 바꾸면 남의 주문·메시지·프로필이 보이는 취약점입니다. AI가 만든 CRUD API에서 가장 흔한 사고 원인입니다."
    how_to_fix = "ID로 조회할 때 반드시 '로그인한 사용자의 소유인지' 조건을 함께 거세요. 예: Order.objects.get(id=id, user=request.user) / findOne({_id: id, owner: req.user.id})"
    sinks = [
        Sink.of(PY, r"(\.objects\.get|get_object_or_404|\.query\.get|\.filter_by|session\.get|\.get_or_404)$", None),
        Sink.of(JS, r"(^|\.)(findById|findOne|findByPk|findUnique|findFirst|findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove|deleteOne|updateOne)$", None),
        Sink.of(JAVA, r"(^|\.)(findById|getById|getOne|deleteById|getReferenceById)$", None),
        Sink.of(CS, r"(^|\.)(FindAsync|Find|FirstOrDefaultAsync|SingleOrDefaultAsync|GetByIdAsync|FirstOrDefault)$", None),
    ]
    owner = re.compile(
        r"(?i)request\.user|current_user|\bowner|user_id|userId|req\.user|req\.auth|req\.session|session\[|getPrincipal|SecurityContext|Authentication|"
        r"User\.Identity|User\.FindFirst|ClaimTypes|HttpContext\.User|createdBy|created_by|\.user\b|ownerId|@AuthenticationPrincipal|g\.user|get_jwt_identity|where\s*:\s*\{[^}]*user|tenant|organization|org_id|\.is_staff|is_admin|isAdmin|hasRole|PreAuthorize|\[Authorize"
    )

    def check(self, src: SourceFile) -> list[Violation]:
        found = []
        for call in iter_calls(src):
            if not any(src.lang in s.langs and s.callee.search(call.callee) for s in self.sinks):
                continue
            tainted = any(not is_literal(a) and is_tainted(src, a) for a in call.args)
            if not tainted:
                continue
            fn = enclosing_function(call.node, src.lang)
            scope = src.text_of(fn) if fn is not None else src.text_of(call.node)
            if src.lang is Lang.JAVA or src.lang is Lang.CSHARP:
                cls = fn.parent if fn is not None else None
                while cls is not None and cls.type not in ("class_declaration",):
                    cls = cls.parent
                if cls is not None:
                    scope += " " + src.data[cls.start_byte : (cls.child_by_field_name("body") or cls).start_byte].decode("utf-8", "replace")
            if self.owner.search(scope):
                continue
            found.append(
                self.at_node(src, call.node, f"요청의 ID로 {call.callee} 조회를 하지만 소유자·권한 조건이 보이지 않습니다 (남의 데이터 조회 가능성).", confidence=Confidence.REVIEW)
            )
        return found


ROW_POLICY_MARKERS = Markers("supabase", "auth.uid()", ("policy", r"create\s+policy"), ("security", r"row\s+level\s+security"))


class DatabaseAccessPolicyRule(AiRule):
    rule_id = "AI-108"
    name = "Supabase·Firebase 접근 규칙 누락/개방 탐지"
    iron_law = IronLaw.LAW_1
    severity = Severity.HIGH
    plain = "Supabase·Firebase는 브라우저에서 DB를 직접 호출하는 구조라서 '접근 규칙(RLS/보안 규칙)'이 곧 보안의 전부입니다. 규칙이 없거나 모두 허용이면 누구나 전체 데이터를 읽고 지울 수 있습니다."
    how_to_fix = "모든 테이블에 `alter table ... enable row level security;`를 켜고 `auth.uid() = user_id` 같은 소유자 조건의 policy를 만드세요. Firebase는 `allow read, write: if request.auth != null && request.auth.uid == resource.data.uid` 형태로 제한하세요."
    open_rules = re.compile(r"allow\s++[\w\s,]+:\s*+if\s++true\b")
    timebomb = re.compile(r"request\.time\s*<\s*timestamp\.date\(")
    json_open = re.compile(r"""["']\.(read|write)["']\s*:\s*(true|["']true["'])""")
    open_policy = re.compile(r"(?is)create\s+policy\b[^;]*?\b(?:using|with\s+check)\s*\(\s*true\s*\)")
    anon_write = re.compile(r"(?is)create\s+policy\b[^;]*?\bfor\s+(all|insert|update|delete)\b[^;]*?\bto\s+(anon|public)\b[^;]*?\b(?:using|with\s+check)\s*\(\s*true\s*\)")

    def check(self, src: SourceFile) -> list[Violation]:
        found = []
        if src.kind == "rules":
            for idx, line in enumerate(src.code_lines, start=1):
                if self.open_rules.search(line):
                    found.append(self.at_line(src, idx, "누구나 읽고 쓸 수 있도록 규칙이 `if true`로 열려 있습니다.", severity=Severity.CRITICAL))
                elif self.timebomb.search(line):
                    found.append(self.at_line(src, idx, "기간 한정 전체 공개(테스트 모드) 규칙입니다. 기간이 지나기 전에 실제 규칙으로 교체하십시오.", severity=Severity.HIGH))
        elif src.kind == "json" and re.search(r"rules|database", src.path.name, re.IGNORECASE):
            for idx, line in enumerate(src.code_lines, start=1):
                if self.json_open.search(line):
                    found.append(self.at_line(src, idx, "Realtime Database 규칙이 읽기/쓰기를 누구에게나 허용합니다.", severity=Severity.CRITICAL))
        elif src.kind == "sql":
            text = src.code_text
            for m in self.anon_write.finditer(text):
                found.append(self.at_line(src, text.count("\n", 0, m.start()) + 1, "anon/public 역할에게 조건 없이 쓰기를 허용하는 policy입니다.", severity=Severity.CRITICAL))
            seen = {v.line_number for v in found}
            for m in self.open_policy.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                if line not in seen:
                    found.append(self.at_line(src, line, "using (true) 정책은 모든 행을 모두에게 공개합니다.", confidence=Confidence.REVIEW))
        return found

    def check_project(self, project: ProjectContext) -> list[Violation]:
        sql_files = project.by_kind("sql")
        if not sql_files:
            return []
        if not any(ROW_POLICY_MARKERS.in_code(f) for f in project.files if f.kind in ("sql", "code", "json", "toml", "env", "yaml")):
            return []
        enabled = {m.group(1).lower() for m in re.finditer(r"(?is)alter\s+table\s+(?:only\s+)?(?:public\.)?\"?(\w+)\"?\s+enable\s+row\s+level\s+security", "\n".join(f.code_text for f in sql_files))}
        found = []
        for src in sql_files:
            text = src.code_text
            for m in re.finditer(r"(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?(?P<schema>\"?\w+\"?\.)?\"?(?P<name>\w+)\"?", text):
                schema = (m.group("schema") or "public.").strip('".').lower()
                if schema not in ("public",):
                    continue
                name = m.group("name").lower()
                if name not in enabled:
                    found.append(self.at_line(src, text.count("\n", 0, m.start()) + 1, f"테이블 {name}에 Row Level Security가 켜져 있지 않습니다. 브라우저에서 누구나 접근할 수 있습니다.", confidence=Confidence.REVIEW))
        return found


# 아무것도 바꾸지 않는 호출: 기록 남기기, 응답 만들기, 요청 정보 읽기
NO_EFFECT_CALL = re.compile(
    r"^(?:(?:log|logger|LOG|LOGGER|console|System\.out|System\.err)\.\w+|(?:ResponseEntity|ok|noContent|accepted|status)(?:\.\w+)*|"
    r"(?:request|req|httpRequest|servletRequest)\.(?:getRequestURL|getRequestURI|getMethod|getHeader|getQueryString|getRemoteAddr))$"
)


def _no_effect(src: SourceFile, fn) -> bool:
    """핸들러가 기록과 응답만 하고 데이터를 바꾸지 않는가(받은 요청을 기록만 하는 수집 주소 등)"""
    if any(n.type in ("assignment", "assignment_expression", "update_expression") for n in walk(fn)):
        return False
    calls = [c for c in iter_calls(src) if fn.start_byte <= c.node.start_byte and c.node.end_byte <= fn.end_byte]
    return all(NO_EFFECT_CALL.match(bare_callee(c.callee)) for c in calls)


class UnauthenticatedEndpointRule(BaseRule):
    version = 3  # Next.js Server Actions도 엔드포인트로 판정하고, 기록과 응답만 하는 Java 핸들러는 메서드만으로 중요 기능으로 보지 않는다
    rule_id = "IL-525"
    name = "인증 확인이 보이지 않는 중요 기능 엔드포인트 탐지"
    iron_law = IronLaw.LAW_5
    severity = Severity.MEDIUM
    gov_standard = mois_ref("2-1")
    plain = "데이터를 바꾸거나 관리자·사용자 정보를 다루는 API에 '로그인 확인'이 없으면 로그인하지 않은 누구나 그 기능을 호출할 수 있습니다. AI는 화면 기능만 만들고 서버 쪽 인증을 빼먹는 경우가 많습니다."
    how_to_fix = "쓰기·관리·개인정보 API에는 인증 미들웨어/데코레이터를 붙이고, 서버에서 사용자와 권한을 확인하세요. 예: @login_required / app.post('/x', authenticate, handler) / @PreAuthorize / [Authorize]"
    languages = None

    def check(self, src: SourceFile) -> list[Violation]:
        return []

    def check_project(self, project: ProjectContext) -> list[Violation]:
        """라우트 접근통제 행렬(engine/routes.py)에서 중요 기능·관리 라우트의 인증 근거가 없거나(no) 정할 수 없는(unknown) 것을 알린다."""
        found = []
        by_path = {f.path.as_posix(): f for f in project.source_files()}
        for route in project.routes():
            if route.auth == "yes" or not (route.sensitive or route.kind == "admin"):
                continue
            src = by_path[route.file]
            if route.kind != "admin" and not SENSITIVE_PATH.search(route.path) and src.lang in (Lang.JAVA, Lang.KOTLIN) and _no_effect(src, route.node):
                continue  # 쓰기 메서드라서 중요 기능으로 잡혔지만 핸들러가 아무것도 바꾸지 않는다
            where = f"{route.method} {route.path} 라우트"
            if route.auth == "no":
                found.append(self.at_node(src, route.node, f"{where}에 인증·권한 확인이 보이지 않습니다({route.auth_reason}). 로그인하지 않은 사용자도 호출할 수 있는지 확인하십시오.", confidence=Confidence.REVIEW))
                if route.kind == "admin":
                    found[-1].tags = ["admin_route"]  # 단계 정책(launch)이 인증 없는 관리 라우트를 막는 표지
            else:
                found.append(self.at_node(src, route.node, f"{where}에 인증이 적용되는지 정할 수 없습니다({route.auth_reason}). 전역 설정이 이 경로를 보호하는지 확인하십시오.", severity=Severity.LOW, confidence=Confidence.REVIEW))
        return found


class CookieFlagsRule(AiRule):
    version = 2
    rule_id = "AI-115"
    name = "쿠키 보안 속성(Secure·HttpOnly) 누락 탐지"
    iron_law = IronLaw.LAW_1
    severity = Severity.MEDIUM
    plain = "Secure가 없으면 암호화되지 않은 연결로도 쿠키가 전송되고, HttpOnly가 없으면 스크립트(XSS)가 로그인 쿠키를 읽어 갈 수 있습니다."
    how_to_fix = "로그인·세션 쿠키에는 Secure, HttpOnly, SameSite=Lax(또는 Strict)를 항상 지정하세요. 예: set_cookie(name, value, secure=True, httponly=True, samesite='Lax') / res.cookie(name, value, {httpOnly: true, secure: true, sameSite: 'lax'})"
    session_name = re.compile(r"(?i)sess|token|auth|sid|jwt|login|remember|refresh")
    sinks = [
        Sink.of(PY, r"(^|\.)set_cookie$", None),
        Sink.of(JS, r"^(res|response|reply)\.cookie$", None),
        Sink.of(PHP, r"^(setcookie|setrawcookie)$", None),
        Sink.of(CS, r"Cookies\.Append$", None),
        Sink.of(GO, r"^http\.SetCookie$", None),
    ]

    def check(self, src: SourceFile) -> list[Violation]:
        found = []
        for call in iter_calls(src):
            if src.lang is Lang.JAVA:
                continue
            if not any(src.lang in sk.langs and sk.callee.search(call.callee) for sk in self.sinks):
                continue
            text = src.text_of(call.node)
            missing = self._missing(src, call, text)
            if not missing:
                continue
            important = bool(self.session_name.search(text))
            found.append(
                self.at_node(
                    src,
                    call.node,
                    f"쿠키 설정에 {', '.join(missing)}이(가) 보이지 않습니다.",
                    severity=Severity.MEDIUM if important else Severity.LOW,
                    confidence=Confidence.REVIEW,
                )
            )
        found.extend(self._java(src))
        found.extend(self._session_middleware(src))
        return found

    def _session_middleware(self, src: SourceFile) -> list[Violation]:
        if src.lang not in JS_FAMILY or not re.search(r"express-session|cookie-session", src.text):
            return []
        found = []
        for call in iter_calls(src):
            if call.callee not in ("session", "expressSession", "cookieSession") or not call.args:
                continue
            text = src.text_of(call.node)
            lowered = text.lower()
            secure = re.search(r"secure\s*:\s*true", lowered) is not None
            httponly = re.search(r"httponly\s*:\s*true", lowered) is not None
            if secure and httponly:
                continue
            missing = [n for n, ok in (("Secure", secure), ("HttpOnly", httponly)) if not ok]
            found.append(
                self.at_node(
                    src,
                    call.node,
                    f"세션 미들웨어 설정에 쿠키 {', '.join(missing)} 옵션이 명시되어 있지 않습니다 (secure 기본값은 꺼져 있습니다).",
                    confidence=Confidence.REVIEW,
                )
            )
        return found

    @staticmethod
    def _missing(src: SourceFile, call, text: str) -> list[str]:
        lowered = text.lower()
        secure = re.search(r"secure\s*[:=]\s*(true|1)|secure\s*=\s*true|'secure'\s*=>\s*true", lowered) is not None
        httponly = re.search(r"http_?only\s*[:=]\s*(true|1)|httponly\s*=\s*true|'httponly'\s*=>\s*true", lowered) is not None
        if src.lang is Lang.PHP and len(call.args) >= 7:
            secure = httponly = True  # 위치 인자로 지정된 경우는 값 확인 대신 지정 자체를 신뢰한다
        missing = []
        if not secure:
            missing.append("Secure")
        if not httponly:
            missing.append("HttpOnly")
        return missing

    def _java(self, src: SourceFile) -> list[Violation]:
        found = []
        if src.lang is not Lang.JAVA:
            return found
        for call in iter_calls(src):
            if call.callee != "newCookie":
                continue
            fn = enclosing_function(call.node, src.lang)
            scope = src.text_of(fn) if fn is not None else src.text
            missing = [n for n, pat in (("Secure", r"setSecure\(\s*true"), ("HttpOnly", r"setHttpOnly\(\s*true")) if not re.search(pat, scope)]
            if missing:
                found.append(
                    self.at_node(src, call.node, f"쿠키에 {', '.join(missing)} 설정이 보이지 않습니다.", confidence=Confidence.REVIEW)
                )
        return found


class AttackSurfaceDriftRule(AiRule):
    rule_id = "AI-127"
    name = "기준선에 없던 공개 라우트·관리 라우트 탐지"
    iron_law = IronLaw.LAW_5
    severity = Severity.MEDIUM
    plain = "쓰지 않는 구버전 주소나 관리 콘솔이 로그인 없이 열린 채 새로 생기면 공격 표면이 늘어납니다. 기준선과 비교하면 새로 열린 문을 바로 알 수 있습니다."
    how_to_fix = "새 공개 라우트가 꼭 필요한지 확인하고, 필요 없으면 지우거나 로그인 검사를 거치게 하세요. 관리 라우트는 인증과 접근 IP 제한 뒤에 두세요."

    def check_project(self, project: ProjectContext) -> list[Violation]:
        if project.baseline_routes is None:
            return []
        from iron_laws.core.baseline import normalize_route_path

        base = {(r.method, r.path): r for r in project.baseline_routes}
        patterns = [re.compile(p) for p in (project.config.baseline.route_name_patterns or [])]
        by_path = {f.path.as_posix(): f for f in project.source_files()}
        found = []
        for route in project.routes():
            src = by_path.get(route.file)
            if src is None or route.node is None:
                continue
            key = (route.method, normalize_route_path(route.path))
            where = f"{route.method} {route.path} 라우트"
            old = base.get(key)
            if old is not None:
                if old.auth == "yes" and route.auth == "no":
                    found.append(self.at_node(src, route.node, f"{where}는 기준선에서 인증 근거가 있었는데 지금은 없습니다({route.auth_reason}).", confidence=Confidence.REVIEW))
                continue
            if route.auth == "no":
                found.append(self.at_node(src, route.node, f"{where}가 기준선에 없던 공개 라우트입니다({route.auth_reason}).", confidence=Confidence.REVIEW))
            elif route.kind == "admin":
                found.append(self.at_node(src, route.node, f"{where}가 기준선에 없던 관리 라우트입니다. 접근 제한 뒤에 있는지 확인하십시오.", severity=Severity.LOW, confidence=Confidence.REVIEW))
            elif any(p.search(route.path) for p in patterns):
                found.append(self.at_node(src, route.node, f"{where}가 기준선에 없던 라우트이고 경로가 설정한 이름 패턴과 맞습니다.", severity=Severity.LOW, confidence=Confidence.REVIEW))
        return found
