"""Module G - Website security scanner (authorised targets only).

Levels:
  passive    (default) GET the start URL + linked same-origin JS assets, one
             CORS probe header, TLS handshake metadata. No payloads.
  safe-probe GET a fixed list of well-known exposure paths (/.env, /.git/HEAD,
             source maps...). Read-only requests, still no attack payloads.
  active     NOT performed by Guardian. Requires explicit authorization and is
             delegated to OWASP ZAP (command printed, user runs it).

Enforced controls: host allowlist (policy + explicit --authorize), DNS pinned
to the resolved IP set, request budget, rate limit, runtime limit, response
size cap, redirects never followed off-scope, no cookies/credentials sent.
"""
from __future__ import annotations

import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from ..core import netguard
from ..core.context import Context

MODULE = "website"
EXPOSURE_PATHS = ["/.env", "/.env.local", "/.env.production", "/.git/HEAD", "/.git/config", "/.DS_Store", "/config.json",
                  "/db.sqlite", "/.vscode/settings.json", "/server-status", "/phpinfo.php", "/actuator/env", "/.well-known/security.txt"]

# Targeted safe-probe checks: a single GET per path, no payloads; a finding needs a content signature, not just HTTP 200
# (many SPAs answer every path with index.html). (path, rule_id, signature regex over bytes)
SQL_DUMP = rb"(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump|SQLite format 3)"
TARGETED_PROBES = [
    ("/backup.zip", "WEB-BACKUP-001", rb"^PK\x03\x04"), ("/backup.tar.gz", "WEB-BACKUP-001", rb"^\x1f\x8b"),
    ("/site.zip", "WEB-BACKUP-001", rb"^PK\x03\x04"), ("/backup.sql", "WEB-BACKUP-001", SQL_DUMP), ("/dump.sql", "WEB-BACKUP-001", SQL_DUMP),
    ("/database.sql", "WEB-BACKUP-001", SQL_DUMP), ("/db.sql", "WEB-BACKUP-001", SQL_DUMP), ("/.env.bak", "WEB-BACKUP-001", rb"(?m)^[A-Z_]{3,}=\S"),
    ("/.env.backup", "WEB-BACKUP-001", rb"(?m)^[A-Z_]{3,}=\S"),
    ("/adminer.php", "WEB-DBADMIN-001", rb"(?i)adminer"), ("/phpmyadmin/", "WEB-DBADMIN-001", rb"(?i)phpMyAdmin"),
    ("/pgadmin/", "WEB-DBADMIN-001", rb"(?i)pgAdmin"), ("/mongo-express/", "WEB-DBADMIN-001", rb"(?i)mongo[- ]express"),
    ("/docs", "WEB-APIDOCS-001", rb"(?i)swagger-ui|redoc|\"openapi\"\s*:"), ("/api/docs", "WEB-APIDOCS-001", rb"(?i)swagger-ui|redoc|\"openapi\"\s*:"),
    ("/swagger-ui.html", "WEB-APIDOCS-001", rb"(?i)swagger-ui"), ("/swagger-ui/", "WEB-APIDOCS-001", rb"(?i)swagger-ui"),
    ("/swagger.json", "WEB-APIDOCS-001", rb"\"(swagger|openapi)\"\s*:"), ("/openapi.json", "WEB-APIDOCS-001", rb"\"(swagger|openapi)\"\s*:"),
    ("/v3/api-docs", "WEB-APIDOCS-001", rb"\"(swagger|openapi)\"\s*:"), ("/redoc", "WEB-APIDOCS-001", rb"(?i)redoc"),
    ("/metrics", "WEB-DEBUG-003", rb"(?m)^# (HELP|TYPE) \w+"), ("/actuator/prometheus", "WEB-DEBUG-003", rb"(?m)^# (HELP|TYPE) \w+"),
    ("/debug/vars", "WEB-DEBUG-003", rb"\"memstats\""), ("/debug/pprof/", "WEB-DEBUG-003", rb"(?i)profiles available|goroutine"),
    ("/_profiler/", "WEB-DEBUG-003", rb"(?i)symfony profiler"), ("/telescope", "WEB-DEBUG-003", rb"(?i)laravel telescope|telescope"),
    ("/__debug__/", "WEB-DEBUG-003", rb"(?i)djdt|django debug toolbar"), ("/actuator/heapdump", "WEB-DEBUG-003", rb"^JAVA PROFILE"),
    ("/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D", "WEB-GQL-001", rb"\"__schema\"\s*:\s*\{\s*\"queryType\""),
    ("/api/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D", "WEB-GQL-001", rb"\"__schema\"\s*:\s*\{\s*\"queryType\""),
]
PROBE_INFO = {
    "WEB-BACKUP-001": ("Backup / database dump downloadable", "Critical", "CWE-530", "A02:2025",
                       "网站根目录里有备份压缩包、数据库导出或 .env 备份，任何人都能直接下载。",
                       "完整源码、数据库（含用户资料、密码哈希）和密钥被一次性拿走。",
                       "立即删除文件并在 Web 服务器上禁止该路径；备份放到不对外的存储；文件里出现过的密钥全部轮换，并评估是否需要通知用户。"),
    "WEB-DBADMIN-001": ("Database admin panel publicly reachable", "High", "CWE-306", "A02:2025",
                        "Adminer / phpMyAdmin / pgAdmin / mongo-express 等数据库管理界面可以从公网访问。",
                        "攻击者可以对登录框撞库或利用这类面板的已知漏洞，一旦进去就是整个数据库。",
                        "生产环境不要部署这些面板；确需使用时只监听 127.0.0.1，通过 SSH 隧道 / VPN / 零信任网关访问。"),
    "WEB-APIDOCS-001": ("API documentation publicly accessible", "Medium", "CWE-200", "A02:2025",
                        "Swagger / OpenAPI / ReDoc 文档在生产环境公开。",
                        "攻击者直接拿到全部接口、参数和内部接口清单（包括管理接口），找越权和注入点会容易很多。公开 API 有意公开文档则可以接受。",
                        "生产环境关闭文档路由，或放在登录 / 内网之后；公开 API 只公开面向外部的接口文档。"),
    "WEB-DEBUG-003": ("Debug / metrics / profiler endpoint exposed", "High", "CWE-215", "A02:2025",
                      "调试、性能剖析或监控指标端点（/metrics、pprof、Symfony Profiler、Telescope、heapdump 等）可以从公网访问。",
                      "会泄露内部路径、环境变量、请求记录甚至内存快照（heapdump 里常有密钥和会话），pprof 还能被用来拖慢服务。",
                      "生产关闭这些端点，或只在内网 / 独立端口上暴露并加认证。"),
    "WEB-GQL-001": ("GraphQL introspection enabled in production", "Medium", "CWE-200", "A02:2025",
                    "生产 GraphQL 接口允许自省查询，任何人都能导出完整 schema。",
                    "攻击者拿到所有类型、字段和 mutation（包括内部 / 管理用的），快速定位越权和敏感字段。",
                    "生产环境关闭 introspection（Apollo: introspection: false），并配合深度 / 复杂度限制。"),
}
EXPOSURE_SIGNS = {
    "/.env": re.compile(r"(?m)^[A-Z_]{3,}=\S"), "/.env.local": re.compile(r"(?m)^[A-Z_]{3,}=\S"),
    "/.env.production": re.compile(r"(?m)^[A-Z_]{3,}=\S"), "/.git/HEAD": re.compile(r"^ref: refs/"),
    "/.git/config": re.compile(r"\[core\]"), "/actuator/env": re.compile(r"propertySources"),
    "/phpinfo.php": re.compile(r"phpinfo\(\)|PHP Version"), "/server-status": re.compile(r"Apache Server Status"),
}


class ScopeViolation(Exception):
    pass


class _Assets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts: list[str] = []
        self.forms: list[dict] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        if tag == "form":
            self.forms.append(a)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


@dataclass
class Resp:
    url: str
    status: int
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]]
    body: bytes


class Client:
    def __init__(self, ctx: Context, scope_hosts: set[str]):
        w = ctx.policy["website"]
        self.ctx, self.hosts = ctx, {h.lower() for h in scope_hosts}
        self.max_req, self.rps, self.deadline = w["max_requests"], float(w["requests_per_second"]), time.time() + w["max_runtime_seconds"]
        self.max_bytes, self.ua = w["max_response_bytes"], w["user_agent"]
        self.count, self.last, self.exhausted = 0, 0.0, False
        self.opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                                                  urllib.request.ProxyHandler({}))

    def get(self, url: str, headers: dict[str, str] | None = None, method: str = "GET") -> Resp | None:
        u = urlparse(url)
        if (u.hostname or "").lower() not in self.hosts or u.scheme not in ("http", "https"):
            raise ScopeViolation(f"out-of-scope URL refused: {u.scheme}://{u.hostname}")
        if self.count >= self.max_req:
            if not self.exhausted:
                self.ctx.result.check("website-budget", MODULE, "failed", f"request budget {self.max_req} exhausted before all checks ran", required=True)
            self.exhausted = True
            return None
        if time.time() > self.deadline:
            if not self.exhausted:
                self.ctx.result.check("website-runtime", MODULE, "failed", "runtime limit reached before all checks ran", required=True)
            self.exhausted = True
            return None
        wait = (1.0 / self.rps) - (time.time() - self.last)
        if wait > 0:
            time.sleep(wait)
        self.last = time.time()
        self.count += 1
        req = urllib.request.Request(url, method=method, headers={"User-Agent": self.ua, **(headers or {})})
        try:
            r = self.opener.open(req, timeout=10)
        except urllib.error.HTTPError as e:
            r = e
        except (urllib.error.URLError, socket.timeout, ConnectionError, ssl.SSLError) as e:
            self.ctx.result.errors.append(f"request failed {u.path or '/'}: {type(e).__name__}: {str(e)[:120]}")
            return None
        body = r.read(self.max_bytes + 1)[: self.max_bytes] if method != "HEAD" else b""
        raw = list(r.headers.items()) if r.headers else []
        return Resp(url, r.status if hasattr(r, "status") else r.code, {k.lower(): v for k, v in raw}, raw, body)


def _f(ctx, rid, title, sev, status, url, ev, cause, impact, fix, cwe=None, owasp="A02:2025"):
    ctx.add(rule_id=rid, title=title, severity=sev, status=status, module=MODULE, file=url, evidence=ev, cause=cause,
            impact=impact, recommendation=fix, cwe=cwe, owasp=owasp, verify_hint="Re-run scan-website against the same URL.")


def authorize(ctx: Context, url: str, authorized: list[str]) -> set[str]:
    u = urlparse(url)
    host = (u.hostname or "").lower()
    if u.scheme not in ("http", "https") or not host:
        raise ScopeViolation("target must be an http(s) URL")
    allowed = {h.lower() for h in ctx.policy["website"]["authorized_targets"]} | {h.lower() for h in authorized}
    if host not in allowed:
        raise ScopeViolation(
            f"{host} is not an authorised target. Only scan sites you own or have written permission to test. "
            f"Add it with --authorize {host} (you confirm you are authorised) or in policy.website.authorized_targets.")
    try:
        ips = {ai[4][0] for ai in socket.getaddrinfo(host, u.port or (443 if u.scheme == "https" else 80))}
    except socket.gaierror as e:
        raise ScopeViolation(f"cannot resolve {host}: {e}")
    return {host} | ips


def check_headers(ctx: Context, r: Resp, is_https: bool) -> None:
    h, url = r.headers, r.url
    csp = h.get("content-security-policy", "")
    if not csp:
        _f(ctx, "WEB-CSP-001", "Content-Security-Policy missing", "Medium", "Confirmed", url, "no CSP header",
           "No CSP.", "XSS bugs are fully exploitable.", "Add a CSP (start with default-src 'self'; object-src 'none'; frame-ancestors 'none').", "CWE-693")
    else:
        if re.search(r"script-src[^;]*'unsafe-inline'", csp) and "nonce-" not in csp and "strict-dynamic" not in csp:
            _f(ctx, "WEB-CSP-002", "CSP allows 'unsafe-inline' scripts", "Low", "Confirmed", url, csp[:200], "Inline scripts allowed.",
               "CSP gives little XSS protection.", "Use nonces/hashes.", "CWE-693")
        if re.search(r"(script-src|default-src)[^;]*(\s\*(\s|;|$)|https:\s|http:\s)", csp):
            _f(ctx, "WEB-CSP-003", "CSP allows scripts from any host", "Low", "Confirmed", url, csp[:200], "Wildcard sources.",
               "Weak XSS protection.", "List specific origins.", "CWE-693")
    if is_https and "strict-transport-security" not in h:
        _f(ctx, "WEB-HSTS-001", "HSTS header missing", "Medium", "Confirmed", url, "no Strict-Transport-Security",
           "Browsers may connect over HTTP.", "SSL stripping on public Wi-Fi.", "Strict-Transport-Security: max-age=31536000; includeSubDomains", "CWE-319")
    if "x-content-type-options" not in h:
        _f(ctx, "WEB-HDR-001", "X-Content-Type-Options missing", "Low", "Confirmed", url, "no nosniff", "MIME sniffing allowed.",
           "Some XSS vectors.", "X-Content-Type-Options: nosniff", "CWE-693")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        _f(ctx, "WEB-HDR-002", "Clickjacking protection missing", "Low", "Confirmed", url, "no X-Frame-Options / frame-ancestors",
           "Page can be framed.", "Clickjacking.", "CSP frame-ancestors 'none' (or X-Frame-Options: DENY).", "CWE-1021")
    if "referrer-policy" not in h:
        _f(ctx, "WEB-HDR-003", "Referrer-Policy missing", "Informational", "Confirmed", url, "no Referrer-Policy", "Default referrer behaviour.",
           "URLs with tokens may leak to third parties.", "Referrer-Policy: strict-origin-when-cross-origin", "CWE-200")
    for k in ("server", "x-powered-by", "x-aspnet-version"):
        if k in h and re.search(r"\d", h[k]):
            _f(ctx, "WEB-INFO-001", f"Version disclosed in {k} header", "Low", "Confirmed", url, f"{k}: {h[k]}", "Software version exposed.",
               "Eases targeting of known CVEs.", "Remove version info.", "CWE-200")
    for name, val in r.raw_headers:
        if name.lower() != "set-cookie":
            continue
        cname = val.split("=", 1)[0]
        low = val.lower()
        sess = re.search(r"(?i)sess|token|auth|jwt|sid", cname)
        miss = [f for f, ok in (("Secure", "secure" in low or not is_https), ("HttpOnly", "httponly" in low), ("SameSite", "samesite" in low)) if not ok]
        if miss:
            _f(ctx, "WEB-COOKIE-001", f"Cookie '{cname}' missing {', '.join(miss)}", "Medium" if sess else "Low", "Confirmed", url,
               f"Set-Cookie: {cname}=…; flags missing {miss}", "Cookie flags not set.", "Session theft via XSS/network or CSRF.",
               "Set Secure; HttpOnly; SameSite=Lax (or Strict).", "CWE-614", "A07:2025")


DEBUG_SIGNS = re.compile(r"Werkzeug Debugger|__debugger__|<title>Django Debug|DEBUG = True|Traceback \(most recent call last\)|Whoops! There was an error"
                         r"|ReferenceError: .* at /|Using the URLconf defined in|You're seeing this error because you have <code>DEBUG = True|"
                         r"at Layer\.handle \[as handle_request\]|Illuminate\\|ignition-|Symfony\\Component\\ErrorHandler|ActionController::RoutingError")


def check_debug_page(ctx: Context, r: Resp) -> bool:
    if DEBUG_SIGNS.search(r.body.decode("utf-8", "replace")):
        _f(ctx, "WEB-DEBUG-001", "Debug page / stack trace exposed", "High", "Confirmed", r.url.split("/sg-probe-")[0] + "/", "debug signature in response",
           "Application runs in debug mode or prints tracebacks.", "Source/secret disclosure; Werkzeug debugger = remote code execution.",
           "Disable debug in production.", "CWE-489")
        return True
    return False


def check_body(ctx: Context, r: Resp) -> list[str]:
    text = r.body.decode("utf-8", "replace")
    url = r.url
    check_debug_page(ctx, r)
    if re.search(r"/_next/static/development/|webpack-hmr|__vite_ping|@vite/client", text):
        _f(ctx, "WEB-DEBUG-002", "Development server build served", "Medium", "Confirmed", url, "dev bundle markers", "Dev server exposed.",
           "Source maps, verbose errors, unoptimised code.", "Deploy a production build.", "CWE-489")
    from .secrets import scan_text
    scan_text(ctx, url, text, origin="http-response")
    p = _Assets()
    try:
        p.feed(text[:500_000])
    except Exception:  # noqa: BLE001 - malformed HTML is expected
        pass
    for form in p.forms:
        if (form.get("method") or "get").lower() == "post" and str(form.get("action") or "").startswith("http://"):
            _f(ctx, "WEB-FORM-001", "Form posts over plain HTTP", "High", "Confirmed", url, f"action={form.get('action')}",
               "Form data sent unencrypted.", "Credentials intercepted.", "Use https actions.", "CWE-319", "A04:2025")
    return p.scripts


def check_tls(ctx: Context, host: str, port: int) -> None:
    c = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=8) as s, c.wrap_socket(s, server_hostname=host) as ss:
            ver = ss.version()
            cert = ss.getpeercert()
            ctx.result.stats["tls"] = {"version": ver, "cipher": ss.cipher()[0] if ss.cipher() else None, "notAfter": cert.get("notAfter")}
            if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
                _f(ctx, "WEB-TLS-001", f"Legacy protocol negotiated ({ver})", "High", "Confirmed", host, ver, "Old TLS.", "Downgrade attacks.",
                   "Allow only TLS 1.2+.", "CWE-327", "A04:2025")
            exp = ssl.cert_time_to_seconds(cert["notAfter"]) if cert.get("notAfter") else None
            if exp and exp - time.time() < 14 * 86400:
                _f(ctx, "WEB-TLS-002", "Certificate expires within 14 days", "Medium", "Confirmed", host, cert["notAfter"], "Expiring cert.",
                   "Outage / users trained to click through warnings.", "Renew / automate renewal.", "CWE-298")
    except ssl.SSLCertVerificationError as e:
        _f(ctx, "WEB-TLS-003", "TLS certificate invalid", "High", "Confirmed", host, str(e)[:150], "Certificate fails verification.",
           "Users exposed to MITM; browsers show warnings.", "Install a valid certificate.", "CWE-295", "A04:2025")
    except (OSError, ssl.SSLError) as e:
        ctx.result.check("website-tls", MODULE, "failed", f"TLS handshake failed: {type(e).__name__}")
        return
    ctx.result.check("website-tls", MODULE, "completed", "TLS handshake inspected")


def run(ctx: Context, url: str, authorized: list[str], level: str = "passive", allow_http_redirect_check: bool = True) -> None:
    if level not in ("passive", "safe-probe", "active"):
        raise ValueError("level must be passive, safe-probe or active")
    if level == "active":
        from ..adapters import zap
        ctx.result.check("website-active", MODULE, "skipped",
                         "Guardian does not send attack payloads itself. After confirming written authorization and using a "
                         "staging environment with test data, run OWASP ZAP baseline: " + zap.baseline_command(url))
        level = "safe-probe"
    scope = authorize(ctx, url, authorized)
    netguard.allow_only(scope)
    try:
        client = Client(ctx, scope)
        u = urlparse(url)
        is_https = u.scheme == "https"
        r = client.get(url)
        if not r:
            ctx.result.check("website-fetch", MODULE, "failed", "start URL could not be fetched", required=True)
            return
        ctx.result.stats["website"] = {"status": r.status, "url": url}
        if r.status in (301, 302, 303, 307, 308):
            loc = r.headers.get("location", "")
            ctx.result.warnings.append(f"start URL redirects to {loc.split('?')[0][:120]} (not followed automatically)")
            nxt = urljoin(url, loc)
            if urlparse(nxt).hostname in scope:
                r = client.get(nxt) or r
                is_https = urlparse(nxt).scheme == "https"
        check_headers(ctx, r, is_https)
        scripts = check_body(ctx, r)
        # CORS probe: one request with a foreign Origin header (no credentials sent)
        cr = client.get(url, headers={"Origin": "https://sg-cors-probe.invalid"})
        if cr:
            acao = cr.headers.get("access-control-allow-origin", "")
            acac = cr.headers.get("access-control-allow-credentials", "").lower() == "true"
            if acao == "https://sg-cors-probe.invalid":
                _f(ctx, "WEB-CORS-001", "CORS reflects arbitrary Origin" + (" with credentials" if acac else ""), "High" if acac else "Medium",
                   "Confirmed", url, f"ACAO: {acao} ACAC: {acac}", "Server echoes any Origin.",
                   "Any website can read responses" + (" of logged-in users." if acac else "."), "Allowlist exact origins.", "CWE-942")
            elif acao == "*" and acac:
                _f(ctx, "WEB-CORS-002", "Wildcard CORS with credentials", "Medium", "Confirmed", url, "ACAO:* ACAC:true", "Invalid but risky config.",
                   "Misconfiguration indicator.", "Fix CORS policy.", "CWE-942")
        # HTTP -> HTTPS redirect check
        if is_https and allow_http_redirect_check:
            hr = client.get(url.replace("https://", "http://", 1), method="HEAD")
            if hr and hr.status == 200:
                _f(ctx, "WEB-HTTPS-001", "Site also served over plain HTTP without redirect", "Medium", "Confirmed", url.replace("https://", "http://", 1),
                   f"HTTP {hr.status}", "No HTTP->HTTPS redirect.", "Users may browse unencrypted.", "Redirect all HTTP to HTTPS (301).", "CWE-319", "A04:2025")
            if client.count < client.max_req:
                client.count += 1
                check_tls(ctx, u.hostname, u.port or 443)
        # same-origin JS assets: secrets and source maps
        for src in scripts[:15]:
            full = urljoin(url, src)
            if urlparse(full).hostname not in scope:
                continue
            jr = client.get(full)
            if not jr or jr.status != 200:
                continue
            body = jr.body.decode("utf-8", "replace")
            from .secrets import scan_text
            scan_text(ctx, "dist/" + (urlparse(full).path.lstrip("/") or "bundle.js"), body, origin="js-bundle")
            m = re.search(r"//# sourceMappingURL=(\S+)", body[-2000:])
            if m and not m.group(1).startswith("data:"):
                mr = client.get(urljoin(full, m.group(1)), method="HEAD")
                if mr and mr.status == 200:
                    _f(ctx, "WEB-SRCMAP-001", "JavaScript source map publicly accessible", "Medium", "Confirmed", urljoin(full, m.group(1)),
                       "HTTP 200", "Source maps shipped to production.", "Full original source (and comments/secrets) readable.",
                       "Disable productionBrowserSourceMaps / upload maps privately to your error tracker.", "CWE-540")
        if level == "safe-probe":
            base = f"{u.scheme}://{u.netloc}"
            probed = 0
            for p in EXPOSURE_PATHS:
                if client.exhausted:
                    break
                pr = client.get(base + p)
                if client.exhausted:
                    break
                probed += 1
                if not pr:
                    continue
                body = pr.body.decode("utf-8", "replace")
                sign = EXPOSURE_SIGNS.get(p)
                if pr.status == 200 and (sign.search(body) if sign else len(body) > 0 and "<html" not in body[:200].lower()):
                    sev = "Critical" if p.startswith(("/.env", "/.git", "/actuator")) else "Medium"
                    if p == "/.well-known/security.txt":
                        continue
                    _f(ctx, "WEB-EXPOSE-001", f"Sensitive path exposed: {p}", sev, "Confirmed" if sign else "Suspected", base + p,
                       f"HTTP 200, {len(pr.body)} bytes", "File served publicly.", "Secrets / source code disclosure.",
                       "Block the path at the web server and remove the file from the web root; rotate any exposed secrets.", "CWE-538")
            seen_rules: set[str] = set()
            for p, rid, sig in TARGETED_PROBES:
                if client.exhausted:
                    break
                pr = client.get(base + p)
                if client.exhausted:
                    break
                probed += 1
                if not pr or pr.status != 200 or rid in seen_rules or not re.search(sig, pr.body[:200_000]):
                    continue
                seen_rules.add(rid)
                title, sev, cwe, owasp, cause, impact, fix = PROBE_INFO[rid]
                ctx.add(rule_id=rid, title=f"{title}: {p.split('?')[0]}", severity=sev, status="Confirmed", module=MODULE, file=base + p.split("?")[0],
                        evidence=f"HTTP 200, {len(pr.body)} bytes, content signature matched", cause=cause, impact=impact, recommendation=fix,
                        verify_hint=f"修复后重新运行 scan-website --level safe-probe；GET {p.split('?')[0]} 应返回 404/403。", cwe=cwe, owasp=owasp, confidence="high")
            # one request to a random missing path: framework debug 404 pages (Django URLconf, Werkzeug, Laravel Ignition, Express stack)
            if not client.exhausted:
                nr = client.get(base + "/sg-probe-" + os.urandom(4).hex())
                if nr and not client.exhausted:
                    probed += 1
                    check_debug_page(ctx, nr)
            total = len(EXPOSURE_PATHS) + len(TARGETED_PROBES) + 1
            if probed == total:
                ctx.result.check("website-exposure-probe", MODULE, "completed", f"{probed} paths")
            else:
                ctx.result.check("website-exposure-probe", MODULE, "failed", f"only {probed}/{total} paths probed", required=True)
        else:
            ctx.result.check("website-exposure-probe", MODULE, "skipped", "use --level safe-probe to check /.env, /.git etc.")
        ctx.result.stats["website"]["requests"] = client.count
        ctx.result.check("website-passive", MODULE, "failed" if client.exhausted else "completed", f"{client.count} request(s)", required=True)
        ctx.result.check("website-authz-runtime", MODULE, "skipped",
                         "Authenticated/authorization testing (IDOR with two accounts, rate limits) requires test accounts and explicit authorization - Not Tested.")
    finally:
        netguard.reset()
