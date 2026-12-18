"""
검토자가 자주 지적하는 인증·기록 항목: 로그인·인증번호 확인의 시도 제한(IL-532), 중요 기능·보안 실패 처리의 감사 기록(AI-128)
작성자: 최진호
작성일: 2026-11-23
"""

import re

from iron_laws.core.models import Confidence, IronLaw, Severity, Violation
from iron_laws.engine.ast_tools import bare_callee, iter_calls
from iron_laws.engine.languages import JS_FAMILY, Lang
from iron_laws.engine.project import ProjectContext
from iron_laws.engine.source import SourceFile
from iron_laws.engine.text_match import Markers
from iron_laws.rules.ai_code_common import AiRule
from iron_laws.rules.base import BaseRule
from iron_laws.rules.review_rules import _line_of
from iron_laws.standards import mois_ref

# 파일 전체 텍스트에 도는 패턴이다. 줄 머리 들여쓰기는 [ \t]로 받아 빈 줄이 이어진 파일에서 줄마다 뒤쪽 공백 전체를 다시 훑지 않게 하고,
# 수량자가 겹치지 않게(공백과 낱말이 번갈아 나오게) 써서 입력 길이에 비례하는 시간만 걸리게 한다
LOGIN_PATTERNS = [
    re.compile(r"(?m)^[ \t]*+(?:async[ \t]++)?def[ \t]++(login|signin|sign_in|authenticate_user|issue_token|create_token)\w*+[ \t]*+\("),
    re.compile(r"""\.post\(\s*['"][^'"]*(login|signin|sign-in|auth/token)[^'"]*['"]"""),
    re.compile(r"""@PostMapping\(\s*+(?:value\s*+=\s*+)?\{?\s*+["'][^"']*(login|signin|sign-in)[^"']*["']"""),
    re.compile(r"(?m)^[ \t]*+(?:public|private|protected)(?:[ \t]++[\w<>\[\],?]++)*?[ \t]++(login|signin|signIn)\w*+[ \t]*+\("),
    re.compile(r"""Route::post\(\s*['"][^'"]*login"""),
    re.compile(r"""(?:HandleFunc|POST|Post)\(\s*"[^"]*(login|signin)[^"]*\""""),
    re.compile(r"\[HttpPost[^\]]*\][^{;]*\b(Login|SignIn)\w*\s*\("),
    re.compile(r"""\$_(?:POST|GET|REQUEST)\[\s*['"](?:password|passwd|pass)['"]\s*\]"""),
]
LIMIT_MARKERS = Markers(
    ("rate", r"rate_?limit"), "throttl", "slowapi", "bucket4j", "resilience4j", "lockout", "islocked", "brute", "captcha",
    ("failed", r"failed_?(?:login_?)?(?:attempts?|count)"), ("fail", r"fail_?(?:cnt|count)\b"), ("fail", r"login_?fail"),
    ("attempt", r"login_?attempt"), ("attempt", r"max_?(?:login_?)?attempt"), ("attempt", r"attempts?_?count"), ("retry", r"retry_?count"),
    ("too", r"too ?many ?(?:requests|attempts)"), ("429", r"\b429\b"), ("account", r"account_?lock"),
)


# 프레임워크·라이브러리 수준의 요청 제한. 프로젝트에 있으면 라우트마다 따지지 않는다
FRAMEWORK_LIMITERS = Markers(
    ("slowapi", r"\bslowapi\b"), "flask_limiter", "flask-limiter", "express-rate-limit", "rate-limiter-flexible", ("bucket4j", r"\bbucket4j\b"),
    ("resilience4j", r"resilience4j[\w.-]*ratelimiter"), ("@ratelimiter", r"@ratelimiter\b"), ("ratelimiter.create", r"\bratelimiter\.create\b"),
    "addratelimiter", "useratelimiter", "django_ratelimit", "django-axes", ("axes", r"\baxes\b"), "express-brute", "@nestjs/throttler", "throttlermodule",
)
LOGIN_ROUTE_TOKENS = frozenset({"login", "signin"})
# 핸들러 이름에만 login이 있는 라우트가 자격 증명을 받는 근거: 비밀번호 입력, 인증 함수 호출
CREDENTIAL_EVIDENCE = re.compile(r"(?i)passw|passwd|\bpwd|\bpw\b|passcode|\bpin\b|credential|\bauthenticate\w*\s*\(|\.(?:login|signIn|sign_in)\s*\(")
CHECK_TOKENS = frozenset({"verify", "verification", "certify", "confirm", "check", "validate"})
FACTOR_TOKENS = frozenset({"otp", "totp", "sms", "code", "mfa", "2fa", "auth", "certification", "phone"})
ROUTE_LANGS = frozenset({Lang.PYTHON, Lang.JAVA, Lang.CSHARP, *JS_FAMILY})
# 요청에서 오지 않는 Spring 핸들러 매개변수: 로그인한 사용자·응답·화면 모델처럼 프레임워크가 넣어 주는 값
INJECTED_PARAM = re.compile(r"@(?:AuthenticationPrincipal|CurrentSecurityContext|Current\w*)\b")
FRAMEWORK_PARAM_TYPES = frozenset({"Principal", "Authentication", "HttpServletResponse", "HttpSession", "Model", "ModelMap", "ModelAndView", "BindingResult", "Errors", "Locale", "RedirectAttributes", "SessionStatus"})


def _takes_request_input(src: SourceFile, fn) -> bool:
    """Java·Kotlin 핸들러가 요청 값을 받는 매개변수를 하나라도 갖는가. 다른 언어는 알 수 없으므로 받는다고 본다"""
    params = fn.child_by_field_name("parameters") if src.lang in (Lang.JAVA, Lang.KOTLIN) else None
    if params is None:
        return True
    for param in params.named_children:
        text = src.text_of(param)
        type_node = param.child_by_field_name("type")
        type_name = src.text_of(type_node).rsplit(".", 1)[-1] if type_node is not None else ""
        if not INJECTED_PARAM.search(text) and type_name not in FRAMEWORK_PARAM_TYPES:
            return True
    return False


def _limited_route_kind(route) -> str | None:
    """시도 제한이 있어야 하는 라우트: 로그인 처리(login)와 인증번호 확인(code)"""
    from iron_laws.engine.routes import _tokens

    if route.method == "GET":
        return None
    words = set(_tokens(route.path)) | set(_tokens(route.handler))
    if words & LOGIN_ROUTE_TOKENS and not words & {"logout", "signout"}:
        return "login"
    if (words & CHECK_TOKENS and words & FACTOR_TOKENS) or words & {"otp", "totp", "mfa", "2fa"} and route.kind == "auth_flow":
        return "code"
    return None


def chain_text(src: SourceFile, node) -> str:
    """핸들러와, 핸들러가 부르는 프로젝트 함수(같은 파일·주입 필드 1단계)의 본문"""
    from iron_laws.engine.taint import resolve_any

    parts = [src.code_of(node)]
    for call in iter_calls(src):
        if not (node.start_byte <= call.node.start_byte and call.node.end_byte <= node.end_byte):
            continue
        for hsrc, fn in resolve_any(src, call.callee, len(call.args)):
            parts.append(hsrc.code_of(fn.node))
    return "\n".join(parts)


class LoginRateLimitRule(BaseRule):
    version = 3  # 요청 값을 받지 않거나, 이름에만 login이 있고 자격 증명을 다루지 않는 라우트는 판정하지 않는다
    rule_id = "IL-532"
    name = "로그인 시도 제한(무차별 대입 방어) 부재"
    iron_law = IronLaw.LAW_1
    severity = Severity.MEDIUM
    gov_standard = mois_ref("2-16")
    plain = "로그인이나 인증번호 확인의 시도 횟수를 제한하지 않으면 공격자가 비밀번호·인증번호를 자동으로 수만 번 대입해 계정을 뚫을 수 있습니다."
    how_to_fix = "계정과 IP를 함께 기준으로 실패 횟수를 세어 일정 횟수를 넘으면 잠시 잠그거나 지연시키고(429), 실패 이력을 로그로 남기세요. 계정 단위만 제한하면 남의 계정을 일부러 잠가 버리는 공격에 쓰이므로 IP 기준과 함께 쓰세요. 인증번호는 번호마다 오입력 횟수를 제한하고 넘으면 폐기하세요."

    def _guessable(self, src: SourceFile, route, chain: str) -> bool:
        """로그인 라우트가 대입해 볼 입력을 받는가. 요청 값을 받지 않는 핸들러, 이름에만 login이 있고 자격 증명을 다루지 않는 핸들러는 아니다"""
        from iron_laws.engine.routes import _tokens

        if not _takes_request_input(src, route.node):
            return False
        return bool(set(_tokens(route.path)) & LOGIN_ROUTE_TOKENS) or bool(CREDENTIAL_EVIDENCE.search(chain))

    def check_project(self, project: ProjectContext) -> list[Violation]:
        code_files = project.source_files(include_tests=True)
        if any(FRAMEWORK_LIMITERS.in_code(f) for f in code_files):
            return []
        found: list[Violation] = []
        by_path = {f.path.as_posix(): f for f in project.source_files()}
        for route in project.routes():
            kind = _limited_route_kind(route)
            src = by_path.get(route.file)
            if kind is None or src is None or route.node is None:
                continue
            chain = chain_text(src, route.node)
            if LIMIT_MARKERS.in_text(chain):
                continue
            if kind == "login" and not self._guessable(src, route, chain):
                continue
            what = "로그인 처리" if kind == "login" else "인증번호 확인"
            found.append(
                self.at_node(
                    src,
                    route.node,
                    f"{route.method} {route.path} {what} 라우트와 그 호출 사슬에 시도 횟수 제한·잠금·레이트 리밋이 보이지 않습니다.",
                    confidence=Confidence.REVIEW,
                )
            )
        # 라우트를 복원하지 못하는 언어(PHP·Go 등)는 프로젝트 전체의 제한 표지와 로그인 처리 코드로 판정한다
        if found or any(LIMIT_MARKERS.in_code(f) for f in code_files):
            return found
        for src in project.source_files():
            if src.lang in ROUTE_LANGS:
                continue
            code = src.code_text
            for pattern in LOGIN_PATTERNS:
                m = pattern.search(code)
                if m:
                    return [
                        self.at_line(
                            src,
                            _line_of(code, m.start()),
                            "로그인 처리 코드가 있으나 프로젝트 어디에서도 시도 횟수 제한·잠금·레이트 리밋이 보이지 않습니다.",
                            confidence=Confidence.REVIEW,
                        )
                    ]
        return found


# 감사 기록이 있어야 할 중요 기능: 비밀번호 변경·초기화, 계정 생성·잠금, 접속 IP 정책(두 낱말이 함께 있을 때), 정산·출금·이체·권한(한 낱말로)
CRITICAL_WORDS = (
    ({"password", "passwd", "pwd", "pw"}, {"change", "reset", "update", "modify", "init", "initialize"}),
    ({"user", "account", "member", "admin", "operator", "staff"}, {"create", "register", "regist", "add", "delete", "lock", "unlock", "join", "signup"}),
    ({"ip", "whitelist", "allowlist"}, {"policy", "allow", "access", "add", "delete", "update", "register", "regist"}),
)
CRITICAL_SINGLE = frozenset({"withdraw", "withdrawal", "payout", "transfer", "remit", "remittance", "settle", "settlement", "refund", "deposit", "bank", "role", "roles", "permission", "authority", "grant", "revoke", "privilege"})
AUDIT_MARKERS = re.compile(r"(?i)\baudit\w*\s*[.(]|\bsecurityEvent|\bsecurity_?log|securityLogger|getLogger\(\s*[\"']security")
SECURITY_HANDLERS = re.compile(r"\bimplements\s++[^{]*\b(AuthenticationFailureHandler|AccessDeniedHandler|AuthenticationEntryPoint)\b")


# 중요 기능의 대상(사용자·비밀번호 등)을 실제로 바꾸는 코드의 동작 낱말
CRITICAL_ACTIONS = frozenset({"save", "insert", "persist", "put", "set", "update", "send", "store", "write", "delete", "remove", "lock", "unlock", "create", "register", "add", "change", "reset", "modify"})
SQL_WRITE = re.compile(r"(?is)\b(?:insert\s+into|update|delete\s+from)\s+[`\"\[]?([\w.]+)")


def _does_critical_work(src: SourceFile, node, pairs) -> bool:
    """핸들러가 중요 기능의 대상에 그 일을 하는가: 대상 낱말과 동작 낱말이 함께 든 호출(userRepository.save, createPasswordReset), 대상 표에 쓰는 SQL"""
    from iron_laws.engine.routes import _tokens

    targets = set().union(*(a for a, _b in pairs))
    actions = CRITICAL_ACTIONS.union(*(b for _a, b in pairs))
    for call in iter_calls(src):
        if node.start_byte <= call.node.start_byte and call.node.end_byte <= node.end_byte:
            tokens = set(_tokens(bare_callee(call.callee)))
            if tokens & targets and tokens & actions:
                return True
    table_words = targets | {t + "s" for t in targets}
    return any(set(_tokens(m.group(1))) & table_words for m in SQL_WRITE.finditer(src.text_of(node)))


class AuditTrailRule(AiRule):
    version = 2  # 기능 묶음 경로 아래의 로그인 확인처럼 이름 조합만 맞는 라우트는 핸들러 이름이나 코드로 확인한다
    rule_id = "AI-128"
    name = "중요 기능·보안 실패 처리에 감사 기록 없음"
    iron_law = IronLaw.LAW_3
    severity = Severity.MEDIUM
    plain = "비밀번호 변경, 정산계좌 변경, 출금 신청, 권한 변경 같은 기능에 누가 언제 무엇을 했는지 남기지 않으면, 침해가 일어나도 알아차리지 못하고 사고 뒤에 경위를 밝힐 수 없습니다."
    how_to_fix = "중요 기능과 인증 실패·권한 거부 처리에서 사용자, 대상, 시각, 접속 IP, 결과를 감사 로그(또는 보안 이벤트)로 남기고, 실패가 반복되면 담당자에게 알림이 가게 하세요. 감사 기록 함수는 설정의 audit.markers, 보안 이벤트 타입은 audit.event_types에 적습니다."

    def _evidence(self, text: str) -> bool:
        config = self.config
        markers = [re.escape(m) for m in (config.audit.markers if config is not None else [])]
        if AUDIT_MARKERS.search(text) or (markers and re.search(r"\b(?:" + "|".join(markers) + r")\b", text)):
            return True
        types = [re.escape(e) for e in (config.audit.event_types if config is not None else [])]
        return bool(types) and bool(re.search(r"\bpublish\w*\(\s*(?:new\s+)?(?:" + "|".join(types) + r")\b", text))

    def _critical(self, route, src: SourceFile) -> bool:
        """중요 기능 라우트인가. 두 낱말 조합(비밀번호+변경 등)은 경로와 핸들러 이름이 함께 가리키거나, 코드가 그 일을 할 때만 인정한다.

        경로 앞부분이 기능 묶음 이름(/PasswordReset/…)이면 그 아래 로그인 확인 라우트도 조합이 맞으므로, 핸들러 이름이나 코드로 확인한다.
        """
        from iron_laws.engine.routes import _tokens

        extra = [re.compile(p) for p in (self.config.audit.critical_routes if self.config is not None else [])]
        if any(p.search(f"{route.path} {route.handler}") for p in extra):
            return True
        path_words, handler_words = set(_tokens(route.path)), set(_tokens(route.handler))
        words = path_words | handler_words
        if words & CRITICAL_SINGLE:
            return True
        pairs = [(a, b) for a, b in CRITICAL_WORDS if words & a and words & b]
        if not pairs:
            return False
        if not handler_words or any(path_words & (a | b) and handler_words & (a | b) for a, b in pairs):
            return True  # 이름 없는 핸들러(Express 콜백 등)는 경로로만 정한다
        return _does_critical_work(src, route.node, pairs)

    def check_project(self, project: ProjectContext) -> list[Violation]:
        found: list[Violation] = []
        by_path = {f.path.as_posix(): f for f in project.source_files()}
        for route in project.routes():
            src = by_path.get(route.file)
            if src is None or route.node is None or route.method == "GET" or not self._critical(route, src):
                continue
            if self._evidence(chain_text(src, route.node)):
                continue
            found.append(self.at_node(src, route.node, f"{route.method} {route.path} 라우트는 중요 기능인데 감사 기록(감사 로그·보안 이벤트)이 보이지 않습니다.", confidence=Confidence.REVIEW))
        for src in project.by_lang(Lang.JAVA, Lang.KOTLIN):
            if src.is_test:
                continue
            m = SECURITY_HANDLERS.search(src.code_text)
            if m is None or self._evidence(src.code_text):
                continue
            found.append(self.at_line(src, _line_of(src.code_text, m.start()), f"{m.group(1)} 구현에 감사 기록이 보이지 않습니다. 인증 실패·권한 거부를 보안 이벤트로 남기십시오.", confidence=Confidence.REVIEW))
        return found
