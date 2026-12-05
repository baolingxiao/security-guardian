"""Module C - Source code security (SAST).

Python: intra-procedural taint tracking over the AST (sources -> sinks),
which avoids pure keyword matching: a cursor.execute(f"...") is only reported
as SQL injection when the interpolated value is traced to request data or a
route parameter; otherwise it is downgraded to 'Needs Review'.

JS/TS: line heuristics (rules/js_rules.json) -- reported as 'Suspected'.
Optional engines: Semgrep/Opengrep, Bandit (adapters).
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from ..core.context import Context, apply_context_rules, apply_line_rules, load_context_rules, load_rules

MODULE = "source_code"
JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
MINIFIED = re.compile(r"\.min\.(js|css)$|(^|/)(dist|build|out|\.next|coverage|vendor)/")

ROUTE_DECOS = re.compile(r"(route|get|post|put|patch|delete|api_view|websocket)$")
SOURCE_ATTRS = {"args", "form", "values", "json", "data", "files", "cookies", "headers", "GET", "POST", "body",
                "query_params", "path_params", "COOKIES", "META"}
SQL_FUNCS = {"execute", "executemany", "executescript", "raw", "extra", "text", "mogrify", "query", "exec_driver_sql"}
SQL_WORD = re.compile(r"(?i)\b(select|insert|update|delete|where|from|order by)\b")


def _name(n: ast.AST) -> str:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        b = _name(n.value)
        return f"{b}.{n.attr}" if b else n.attr
    if isinstance(n, ast.Call):
        return _name(n.func)
    if isinstance(n, ast.Subscript):
        return _name(n.value)
    return ""


class FuncTaint(ast.NodeVisitor):
    """Tracks tainted local names inside one function."""

    def __init__(self, fn: ast.FunctionDef | ast.AsyncFunctionDef, is_route: bool):
        self.tainted: set[str] = set()
        self.built: dict[str, ast.AST] = {}  # name -> string-building expression assigned to it
        if is_route:
            for a in fn.args.args + fn.args.kwonlyargs:
                if a.arg not in ("self", "cls", "request", "db", "session", "current_user", "user"):
                    self.tainted.add(a.arg)

    def is_source(self, n: ast.AST) -> bool:
        s = _name(n)
        parts = s.split(".")
        if parts and parts[0] in ("request", "req", "self.request") or s.startswith("self.request"):
            if any(p in SOURCE_ATTRS for p in parts) or s.endswith(("get_json", "get_data")):
                return True
        if s in ("input", "sys.argv"):
            return True
        return False

    def tainted_expr(self, n: ast.AST | None) -> bool:
        if n is None:
            return False
        for sub in ast.walk(n):
            if isinstance(sub, ast.Name) and sub.id in self.tainted:
                return True
            if isinstance(sub, (ast.Attribute, ast.Call, ast.Subscript)) and self.is_source(sub):
                return True
        return False

    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_string_built(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.built[t.id] = node.value
        if self.tainted_expr(node.value):
            for t in node.targets:
                for sub in ast.walk(t):
                    if isinstance(sub, ast.Name):
                        self.tainted.add(sub.id)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None and self.tainted_expr(node.value) and isinstance(node.target, ast.Name):
            self.tainted.add(node.target.id)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if self.tainted_expr(node.value) and isinstance(node.target, ast.Name):
            self.tainted.add(node.target.id)


def _is_string_built(n: ast.AST) -> bool:
    return isinstance(n, ast.JoinedStr) or (isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Mod))) or (
        isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format")


def _string_text(n: ast.AST) -> str:
    parts = []
    for sub in ast.walk(n):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            parts.append(sub.value)
    return " ".join(parts)


def _kw(call: ast.Call, name: str):
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _const(n, val) -> bool:
    return isinstance(n, ast.Constant) and n.value == val


def scan_python(ctx: Context, rel: str, text: str) -> None:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        ctx.result.warnings.append(f"python parse failed: {rel}")
        return
    lines = text.splitlines()
    uses_jinja = bool(re.search(r"^\s*(from\s+jinja2|import\s+jinja2)", text, re.M))

    def ev(node) -> str:
        ln = getattr(node, "lineno", 0)
        return lines[ln - 1].strip() if 0 < ln <= len(lines) else ""

    def add(node, rid, title, sev, status, cwe, owasp, cause, impact, fix, verify="", conf="medium"):
        ctx.add(rule_id=rid, title=title, severity=sev, status=status, module=MODULE, file=rel,
                line=getattr(node, "lineno", None), evidence=ev(node), cwe=cwe, owasp=owasp, cause=cause, impact=impact,
                recommendation=fix, verify_hint=verify or "Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.",
                confidence=conf)

    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    analysed: set[int] = set()
    for fn in funcs:
        is_route = any(ROUTE_DECOS.search(_name(d.func if isinstance(d, ast.Call) else d) or "") for d in fn.decorator_list)
        ft = FuncTaint(fn, is_route)
        ft.jinja = uses_jinja
        # two passes for simple propagation through re-assignment
        for _ in range(2):
            for stmt in ast.walk(fn):
                if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                    ft.visit(stmt)
        for node in ast.walk(fn):
            if not isinstance(node, ast.Call) or id(node) in analysed:
                continue
            analysed.add(id(node))
            _check_call(node, ft, add, is_route, fn)
    # module-level calls / config
    module_ft = FuncTaint(ast.FunctionDef(name="_", args=ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[]), body=[], decorator_list=[]), False)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and id(node) not in analysed:
            _check_call(node, module_ft, add, False, None)
        if isinstance(node, ast.Assign):
            for t in node.targets:
                tn = _name(t)
                if tn == "DEBUG" and _const(node.value, True):
                    add(node, "CFG-DEBUG-001", "DEBUG = True", "Medium" if "settings" in rel else "Low", "Needs Review",
                        "CWE-489", "A02:2025", "Debug mode enabled in configuration.",
                        "Django/Flask debug pages leak source, settings and secrets in production.",
                        "Read DEBUG from the environment and default to False.")
                if tn == "ALLOWED_HOSTS" and isinstance(node.value, ast.List) and any(_const(e, "*") for e in node.value.elts):
                    add(node, "CFG-HOSTS-001", "ALLOWED_HOSTS = ['*']", "Low", "Needs Review", "CWE-20", "A02:2025",
                        "Any Host header is accepted.", "Host-header poisoning (password reset links).", "List real hostnames.")
                if tn in ("SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY") and _const(node.value, False):
                    add(node, "CFG-COOKIE-001", f"{tn} = False", "Medium", "Confirmed", "CWE-614", "A07:2025",
                        "Cookie security flag disabled.", "Session theft over HTTP / via XSS.", f"Set {tn} = True in production.")
                if tn == "CORS_ALLOW_ALL_ORIGINS" and _const(node.value, True):
                    add(node, "CFG-CORS-001", "CORS_ALLOW_ALL_ORIGINS = True", "Medium", "Needs Review", "CWE-942", "A02:2025",
                        "All origins allowed.", "Cross-origin data access if combined with credentials.", "Use CORS_ALLOWED_ORIGINS.")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                if _name(d) in ("csrf_exempt", "csrf.exempt"):
                    add(node, "CSRF-001", "View exempt from CSRF protection", "Medium", "Needs Review", "CWE-352", "A01:2025",
                        "@csrf_exempt removes CSRF checks.", "Attackers' sites can submit state-changing requests as the user.",
                        "Remove the exemption unless the endpoint uses token auth (not cookies) or verifies signatures (webhooks).")


def _check_call(node: ast.Call, ft: FuncTaint, add, is_route: bool, fn) -> None:
    name = _name(node.func)
    short = name.split(".")[-1]
    args = node.args
    first = args[0] if args else None
    # --- SQL (follow `q = f"..."; cursor.execute(q)` through the built-string map)
    sql_expr = ft.built.get(first.id) if isinstance(first, ast.Name) and first.id in ft.built else first
    if short in SQL_FUNCS and sql_expr is not None and _is_string_built(sql_expr) and SQL_WORD.search(_string_text(sql_expr) or "select"):
        first = sql_expr
        if ft.tainted_expr(first):
            add(node, "PY-SQLI-001", "SQL injection: request data interpolated into query", "Critical", "Suspected", "CWE-89", "A05:2025",
                "Query text is built with string formatting from request-controlled values (traced in this function).",
                "Attackers can read, modify or delete database data and bypass authentication.",
                "Use parameters: cursor.execute('... WHERE id = %s', (value,)) / ORM filters.",
                "Send `' OR '1'='1` in a test environment; results must not change.", conf="high")
        elif not all(isinstance(s, ast.Constant) for s in ast.walk(first) if isinstance(s, (ast.Name, ast.Constant))):
            add(node, "PY-SQLI-002", "SQL built with string formatting", "Medium", "Needs Review", "CWE-89", "A05:2025",
                "Query text is formatted at runtime; the source of the values was not traced to user input.",
                "SQL injection if any value is attacker-influenced.", "Use parameterised queries anyway.", conf="low")
    # --- command execution
    if name in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"):
        if ft.tainted_expr(first):
            add(node, "PY-CMDI-001", "OS command injection", "Critical", "Suspected", "CWE-78", "A05:2025",
                "Shell command contains request-controlled data.", "Remote code execution on the server.",
                "Use subprocess.run([...], shell=False) with validated arguments.", conf="high")
        else:
            add(node, "PY-CMD-002", f"{name} used", "Low", "Needs Review", "CWE-78", "A05:2025",
                "Invokes a shell.", "Injection if the string ever includes external input.", "Prefer subprocess with an argv list.", conf="low")
    if name.startswith("subprocess.") and short in ("run", "call", "check_call", "check_output", "Popen"):
        shell = _kw(node, "shell")
        if shell is not None and _const(shell, True):
            if ft.tainted_expr(first):
                add(node, "PY-CMDI-001", "OS command injection (shell=True)", "Critical", "Suspected", "CWE-78", "A05:2025",
                    "subprocess with shell=True receives request-controlled data.", "Remote code execution.",
                    "Use an argv list and shell=False.", conf="high")
            else:
                add(node, "PY-CMD-003", "subprocess with shell=True", "Medium", "Needs Review", "CWE-78", "A05:2025",
                    "Shell interpretation enabled.", "Injection risk if inputs change.", "Use shell=False.", conf="low")
    # --- code execution
    if name in ("eval", "exec") and first is not None and not isinstance(first, ast.Constant):
        sev, st = ("Critical", "Suspected") if ft.tainted_expr(first) else ("Low", "Needs Review")
        add(node, "PY-EVAL-001", f"{name}() on dynamic input", sev, st, "CWE-95", "A05:2025",
            "Executes Python code built at runtime.", "Remote code execution if attacker-influenced.", "Remove eval/exec; use ast.literal_eval or explicit parsing.")
    # --- deserialization
    if name in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "dill.loads", "jsonpickle.decode", "shelve.open"):
        sev = "Critical" if ft.tainted_expr(first) else "Medium"
        add(node, "PY-DESER-001", f"Unsafe deserialization ({name})", sev, "Suspected" if sev == "Critical" else "Needs Review",
            "CWE-502", "A08:2025", "Pickle-family formats execute code while loading.", "Remote code execution with untrusted data.",
            "Use JSON or a schema-validated format.")
    if name in ("yaml.load", "yaml.load_all") and not any(
            "Safe" in _name(k.value) or "BaseLoader" in _name(k.value) for k in node.keywords if k.arg == "Loader") and not (
            len(args) > 1 and "Safe" in _name(args[1])):
        add(node, "PY-DESER-002", "yaml.load without SafeLoader", "High", "Confirmed", "CWE-502", "A08:2025",
            "yaml.load with the default/full loader can construct arbitrary objects.", "Code execution from YAML input.",
            "Use yaml.safe_load().")
    # --- SSRF
    if (name.startswith(("requests.", "httpx.", "aiohttp.")) and short in ("get", "post", "put", "delete", "patch", "request", "head")) or short == "urlopen":
        url = first if short != "request" else (args[1] if len(args) > 1 else _kw(node, "url"))
        if ft.tainted_expr(url if url is not None else _kw(node, "url")):
            add(node, "PY-SSRF-001", "Server-side request forgery", "High", "Suspected", "CWE-918", "A01:2025",
                "Outbound request URL comes from the client.", "Access to internal services and cloud metadata credentials.",
                "Allowlist hosts; resolve DNS and reject private/link-local IPs; disable redirects.", conf="high")
        v = _kw(node, "verify")
        if v is not None and _const(v, False):
            add(node, "PY-TLS-001", "TLS verification disabled (verify=False)", "High", "Confirmed", "CWE-295", "A04:2025",
                "Certificates not validated.", "Man-in-the-middle.", "Remove verify=False.")
    # --- path traversal
    if short in ("open", "send_file", "send_from_directory", "FileResponse", "read_text", "read_bytes") and ft.tainted_expr(first if short != "send_from_directory" else (args[1] if len(args) > 1 else None)):
        if short != "send_from_directory":
            add(node, "PY-PATH-001", "Path traversal: file path from request", "High", "Suspected", "CWE-22", "A01:2025",
                "A filesystem path includes user input.", "Read/overwrite arbitrary files.",
                "Use werkzeug.utils.safe_join / resolve() and verify the result stays inside the base dir.", conf="high")
    # --- open redirect
    if short in ("redirect", "RedirectResponse", "HttpResponseRedirect") and ft.tainted_expr(first):
        add(node, "PY-REDIRECT-001", "Open redirect", "Medium", "Suspected", "CWE-601", "A01:2025",
            "Redirect target comes from the request.", "Phishing / OAuth token theft.", "Allow only relative paths or an allowlist (url_has_allowed_host_and_scheme).")
    # --- XSS / SSTI
    jinja_tpl = (short == "from_string" or name == "jinja2.Template" or (short == "Template" and getattr(ft, "jinja", False))) \
        and first is not None and ft.tainted_expr(first)
    if jinja_tpl or (short == "render_template_string" and first is not None and (ft.tainted_expr(first) or _is_string_built(first))):
        add(node, "PY-SSTI-001", "Server-side template injection", "Critical" if ft.tainted_expr(first) else "High", "Suspected",
            "CWE-1336", "A05:2025", "Template source contains user data.", "Code execution via Jinja2 expressions.",
            "Use render_template with a static template and pass data as variables.")
    if short in ("Markup", "mark_safe", "SafeString", "HTMLResponse") and ft.tainted_expr(first):
        add(node, "PY-XSS-001", "User data marked as safe HTML", "High", "Suspected", "CWE-79", "A05:2025",
            "Auto-escaping bypassed for request data.", "Cross-site scripting.", "Do not mark user data safe; escape or sanitize (bleach).")
    # --- file upload
    if short == "save" and isinstance(node.func, ast.Attribute) and "files" in _name(node.func.value):
        if not any("secure_filename" in _name(s) for s in ast.walk(node)):
            add(node, "PY-UPLOAD-001", "Upload saved without secure_filename / type checks", "High", "Suspected", "CWE-434", "A01:2025",
                "Client-supplied filename/content is written directly.", "Path traversal, webshell upload, stored XSS.",
                "secure_filename(), extension+MIME allowlist, random names, store outside web root, size limit.")
    # --- crypto
    if name in ("hashlib.md5", "hashlib.sha1") or (name == "hashlib.new" and first is not None and _const(first, "md5")):
        fname = fn.name if fn else ""
        if re.search(r"(?i)pass|pwd|token|sign", fname + " " + ast.dump(node)):
            add(node, "PY-CRYPTO-001", "Weak hash used for password/token", "High", "Suspected", "CWE-916", "A04:2025",
                "MD5/SHA1 are fast and broken.", "Password cracking / forgery.", "Use argon2/bcrypt (passlib) or hmac with sha256 for signatures.")
    if name.startswith("random.") and short in ("random", "randint", "choice", "choices", "randrange", "getrandbits"):
        ctxname = (fn.name if fn else "")
        if re.search(r"(?i)token|secret|password|otp|reset|nonce|key|code|session", ctxname):
            add(node, "PY-CRYPTO-002", "Non-cryptographic random for security value", "High", "Suspected", "CWE-338", "A04:2025",
                "random module is predictable.", "Guessable tokens / OTPs.", "Use the secrets module.")
    if short == "decode" and "jwt" in name.lower():
        opts = _kw(node, "options")
        verify = _kw(node, "verify")
        algs = _kw(node, "algorithms")
        bad = (verify is not None and _const(verify, False)) or (
            isinstance(opts, ast.Dict) and any(_const(k, "verify_signature") and _const(v, False) for k, v in zip(opts.keys, opts.values)))
        if bad:
            add(node, "AUTH-JWT-003", "JWT signature verification disabled", "Critical", "Confirmed", "CWE-347", "A07:2025",
                "jwt.decode is called with signature verification off.", "Anyone can forge tokens and impersonate users/admins.",
                "Verify signatures with a pinned algorithms=[...] list.")
        elif algs is None and verify is None:
            add(node, "AUTH-JWT-004", "jwt.decode without explicit algorithms", "Medium", "Needs Review", "CWE-347", "A07:2025",
                "Algorithm not pinned.", "Algorithm confusion attacks on older libraries.", "Pass algorithms=['HS256'] (or your algorithm).")
    if short == "run" and isinstance(node.func, ast.Attribute):
        d = _kw(node, "debug")
        if d is not None and _const(d, True):
            add(node, "CFG-DEBUG-002", "app.run(debug=True)", "High", "Confirmed", "CWE-489", "A02:2025",
                "The Werkzeug debugger allows arbitrary code execution from the browser.", "Remote code execution if reachable.",
                "Never enable debug outside local development; use an env flag.")
        h = _kw(node, "host")
        if h is not None and _const(h, "0.0.0.0") and d is not None and _const(d, True):
            add(node, "CFG-DEBUG-003", "Debug server exposed on all interfaces", "Critical", "Confirmed", "CWE-489", "A02:2025",
                "Debugger + 0.0.0.0.", "Anyone on the network can execute code.", "Bind 127.0.0.1 and disable debug.")
    if short == "CORS":
        o = _kw(node, "origins") or _kw(node, "resources")
        c = _kw(node, "supports_credentials")
        if c is not None and _const(c, True) and (o is None or (isinstance(o, ast.Constant) and o.value == "*")):
            add(node, "CFG-CORS-002", "CORS with credentials for all origins", "High", "Confirmed", "CWE-942", "A02:2025",
                "Credentials allowed with wildcard/reflected origins.", "Any site can read authenticated responses.", "Specify exact origins.")
    # --- error handling
    if short in ("jsonify", "JSONResponse", "HttpResponse", "Response") and any(
            _name(s) in ("traceback.format_exc", "str") and any(isinstance(x, ast.Name) and x.id in ("e", "err", "exc", "error") for x in ast.walk(s))
            for s in ast.walk(node) if isinstance(s, ast.Call)):
        add(node, "PY-ERR-001", "Exception details returned to client", "Medium", "Suspected", "CWE-209", "A10:2025",
            "Raw exception text sent in responses.", "Leaks internals (SQL, paths, keys).", "Log the exception; return a generic error id.")


def run(ctx: Context) -> None:
    js_rules = load_rules("js_rules.json")
    ctx_rules = load_context_rules(MODULE)
    counts = {"python": 0, "js": 0}
    for ev, text in ctx.files(exts=(".py",) + JS_EXT):
        if MINIFIED.search(ev.rel):
            continue
        if ev.rel.endswith(".py"):
            counts["python"] += 1
            scan_python(ctx, ev.rel, text)
        else:
            counts["js"] += 1
            apply_line_rules(ctx, js_rules, ev, text, MODULE, status="Suspected")
        apply_context_rules(ctx, ctx_rules, ev, text, MODULE)
    ctx.result.stats["source_files"] = counts
    ctx.result.check("source-code", MODULE, "completed", f"python={counts['python']} js/ts={counts['js']}", required=True)
    from ..adapters import bandit, semgrep
    if counts["python"]:
        bandit.maybe_run(ctx)
    semgrep.maybe_run(ctx, ctx.options.get("semgrep_config"))
