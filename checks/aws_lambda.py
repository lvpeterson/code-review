"""AWS Lambda (Python) handler checks -- LMB-xxx.

A Lambda handler's `event` is the attacker-controlled input (API Gateway
request, S3 object key, SQS message body...). This module:

  * finds handlers (`def x(event, context)`), reported as EntryPoints;
  * reports tainted data reaching command/code execution, deserialization,
    SQL, outbound HTTP (SSRF), filesystem paths and sts:AssumeRole (LMB-001..006,
    LMB-016) -- these come from the shared Python taint engine
    (checks/py/rules_taint.lambda_findings), which follows helpers in other
    modules and `self` attributes; a sink with a non-literal but *untainted*
    argument is still reported at lower severity with confidence REVIEW;
  * plus configuration-style checks that don't need taint (verify=False,
    logging the raw event, secrets in env vars, error details in responses,
    public S3 ACLs, static boto3 credentials).
"""
from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Optional

from checks import secrets
from core.fsutil import iter_files, read_text_safe
from core.models import EntryPoint, Finding
from core.rulescan import make_finding, rel, scan_text
from checks.py.lambda_flow import holds
from checks.py.lambda_util import (HTTP as _HTTP, SUBPROCESS as _SUBPROCESS, built_string as _built_string,  # noqa: F401
                                   dotted, first_arg as _first_arg, is_handler, is_lambda_source,
                                   is_literal as _is_literal, kw as _kw)

_SECRET_ENV = re.compile(r"(?i)password|passwd|secret|token|api_?key|private_?key|credential")
_CMD_FUNCS = {"os.system", "os.popen", "os.execl", "os.execlp", "os.execv", "os.execvp", "os.spawnl", "os.spawnlp",
              "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput"}
_DESER = {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "dill.loads", "jsonpickle.decode",
          "shelve.open", "yaml.unsafe_load", "yaml.full_load"}
_FILE_FUNCS = {"open", "os.remove", "os.unlink", "shutil.rmtree", "shutil.copy", "shutil.move", "os.rename",
               "pathlib.Path", "Path", "io.open", "codecs.open"}
# a logger by its name, also one held on an object (`self.logger`)
_LOG_FUNCS = re.compile(r"^(?:print|(?:\w+\.)*(?:logging|logger|log|LOGGER|LOG|_logger|_log)\."
                        r"(?:debug|info|warning|warn|error|exception|critical))$")
_NAMED_LOG = re.compile(r"^(?:print|(?:logging|logger|log|LOGGER|LOG|_logger)\.(?:debug|info|warning|warn|error|exception|critical))$")


def _logs_by_name(node: ast.AST, events: set) -> bool:
    """`node` writes a name of `events` as it stands: the name, its text (`str`, `repr`, `json.dumps`),
    in an f-string or beside an operator. The floor of a handler file (`_helper_findings`)."""
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Name):
            if n.id in events:
                return True
        elif isinstance(n, ast.Call) and dotted(n.func) in ("json.dumps", "str", "repr"):
            stack += n.args[:1]
        elif isinstance(n, ast.JoinedStr):
            stack += [v.value for v in n.values if isinstance(v, ast.FormattedValue)]
        elif isinstance(n, ast.BinOp):
            stack += [n.left, n.right]
    return False


class _Checker:
    def __init__(self, relative: str, tree: ast.Module, text: str):
        self.named: set = set()  # lines of the calls `_logs_by_name` answers for
        self.relative = relative
        self.tree = tree
        self.text = text
        self.findings: list[Finding] = []
        self._events: Optional[set] = None
        self.security_context = bool(re.search(r"(?i)token|secret|password|nonce|otp|api_?key|salt", text))

    def add(self, cid, sev, title, note, node, conf=None):
        self.findings.append(make_finding(cid, sev, title, note, self.relative, getattr(node, "lineno", 1), conf))

    def run(self) -> list[Finding]:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                self.call(node)
            elif isinstance(node, ast.Dict):
                self.dict_literal(node)
            elif isinstance(node, ast.ExceptHandler):
                self.except_handler(node)
        return self.findings

    def call(self, c: ast.Call) -> None:
        name = dotted(c.func)
        short = name.split(".")[-1]
        args = list(c.args) + [k.value for k in c.keywords]
        first = _first_arg(c)

        # outbound HTTP (SSRF itself comes from the taint engine)
        if _HTTP.match(name) or short == "urlopen":
            if name.startswith(("requests.", "httpx.", "session.")) or name in ("requests.request",):
                verify = _kw(c, "verify")
                if isinstance(verify, ast.Constant) and verify.value is False:
                    self.add("LMB-008", "medium", "TLS verification disabled (verify=False)",
                             "Any MITM can read and alter the request, including credentials.", c)
                if _kw(c, "timeout") is None and name.startswith("requests."):
                    self.add("LMB-009", "low", "HTTP request without a timeout",
                             "A hung upstream keeps the function running until the Lambda timeout "
                             "(cost / concurrency exhaustion). Pass timeout=.", c)
        elif name in ("open", "io.open", "codecs.open") and isinstance(first, ast.Constant) \
                and isinstance(first.value, str) and first.value.startswith("/tmp/") and len(c.args) > 1:
            self.add("LMB-017", "low", f"Fixed /tmp path: {first.value}",
                     "/tmp persists across warm invocations of the same execution environment -- data "
                     "from one request can leak into the next. Use tempfile and clean up.", c, "REVIEW")
        # logging the raw event
        if _LOG_FUNCS.match(name) or name == "print":
            if self._events is None:  # every handler's event parameter of this file
                self._events = {fn.args.args[0].arg for fn in ast.walk(self.tree) if is_handler(fn)}
            self.logged(c, self._events)
        # weak crypto / randomness
        if name in ("hashlib.md5", "hashlib.sha1", "md5", "sha1"):
            self.add("LMB-010", "low", f"Weak hash {name}()",
                     "Fine for checksums, not for anything security-related (signatures, tokens, "
                     "passwords).", c, "REVIEW")
        if name.startswith("random.") and short in ("random", "randint", "choice", "choices", "randrange", "getrandbits", "sample") \
                and self.security_context:
            self.add("LMB-010", "medium", f"Non-cryptographic {name}() in security-sensitive code",
                     "random is predictable. Use the secrets module for tokens/keys/nonces.", c, "REVIEW")
        # secrets via environment
        if name in ("os.environ.get", "os.getenv", "environ.get", "getenv"):
            if isinstance(first, ast.Constant) and isinstance(first.value, str) and _SECRET_ENV.search(first.value):
                self.add("LMB-011", "low", f"Secret read from environment variable {first.value}",
                         "Lambda environment variables are visible to anyone with "
                         "lambda:GetFunctionConfiguration and live in Terraform state. Fetch the secret "
                         "from Secrets Manager / SSM SecureString at runtime instead.", c, "REVIEW")
        # static credentials
        if short in ("client", "resource", "Session") and name.startswith(("boto3", "session", "Session")):
            if _is_literal(_kw(c, "aws_secret_access_key")) and _kw(c, "aws_secret_access_key") is not None:
                self.add("LMB-014", "high", "Static AWS credentials passed to boto3",
                         "Use the function's execution role -- boto3 picks it up automatically.", c)
        # public object ACLs
        acl = _kw(c, "ACL")
        if isinstance(acl, ast.Constant) and acl.value in ("public-read", "public-read-write", "authenticated-read"):
            self.add("LMB-013", "medium", f"S3 object written with ACL={acl.value}",
                     "Objects become readable by everyone. Serve through CloudFront/presigned URLs instead.", c)
        if short == "generate_presigned_url":
            exp = _kw(c, "ExpiresIn")
            if isinstance(exp, ast.Constant) and isinstance(exp.value, int) and exp.value > 86400:
                self.add("LMB-018", "low", f"Presigned URL valid for {exp.value // 3600}h",
                         "Long-lived presigned URLs are bearer tokens that can be shared/leaked. Keep them short.", c)

    def logged(self, c: ast.Call, events: set, packed: frozenset = frozenset(), conf: Optional[str] = None,
               lists: frozenset = frozenset()) -> None:
        """LMB-007 when the logging call `c` writes what a name of `events` holds (or `args[0]` of a
        `*args` name in `packed`; `lists` are names of the event's records). The flow of
        checks/py/lambda_helpers.py says what each name holds; here only for code it does not walk."""
        name = dotted(c.func)
        if not (_LOG_FUNCS.match(name) or name == "print"):
            return
        args = list(c.args) + [k.value for k in c.keywords]
        if conf is None and _NAMED_LOG.match(name) and any(_logs_by_name(a, events) for a in args):
            self.named.add(c.lineno)
        if any(holds(a, events, packed, lists) for a in args):
            self.add("LMB-007", "low" if conf else "medium", "Whole Lambda event written to logs",
                     "The raw event includes Authorization headers, cookies, tokens and request "
                     "bodies -- all of it lands in CloudWatch for anyone with logs:GetLogEvents. Log "
                     "selected, non-sensitive fields only.", c, conf)

    @staticmethod
    def _safe_loader(c: ast.Call) -> bool:
        loader = _kw(c, "Loader") or (c.args[1] if len(c.args) > 1 else None)
        return loader is not None and re.search(r"Safe|BaseLoader", dotted(loader) or "") is not None

    def dict_literal(self, d: ast.Dict) -> None:
        for k, v in zip(d.keys, d.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value.lower() == "access-control-allow-origin" \
                    and isinstance(v, ast.Constant) and v.value == "*":
                self.add("LMB-015", "low", "Response allows any origin (Access-Control-Allow-Origin: *)",
                         "Any website can read this API's responses from a victim's browser. Echo back only "
                         "allow-listed origins.", d)

    def except_handler(self, h: ast.ExceptHandler, conf: Optional[str] = None) -> None:
        for node in ast.walk(h):
            if isinstance(node, ast.Return):
                self.returned(node, {h.name}, True, conf)

    def returned(self, node: ast.Return, errors: set, trace: bool, conf: Optional[str] = None) -> None:
        """LMB-012 when `node` returns the text of an exception named in `errors`, or (`trace`: an
        exception is being handled) the traceback. Also applied to helper functions."""
        if node.value is None:
            return
        for sub in ast.walk(node.value):
            if isinstance(sub, ast.Call):
                n = dotted(sub.func)
                leaks = trace and n in ("traceback.format_exc", "traceback.format_exception") or (
                    n in ("str", "repr") and bool(sub.args) and isinstance(sub.args[0], ast.Name)
                    and sub.args[0].id in errors)
            else:
                leaks = (isinstance(sub, ast.FormattedValue) and isinstance(sub.value, ast.Name)
                         and sub.value.id in errors)
            if leaks:
                self.add("LMB-012", "low", "Exception details returned to the caller",
                         "Stack traces / exception messages reveal internals (paths, SQL, ARNs, library "
                         "versions). Log them, return a generic error and a request id.", node, conf)
                return


def scan_file(path: Path, root: Path, named: Optional[set] = None) -> tuple[list[Finding], list[EntryPoint]]:
    text = read_text_safe(path)
    relative = rel(path, root)
    findings = scan_text(text, secrets.secret_rules(), relative, "hash")
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return findings, []
    checker = _Checker(relative, tree, text)
    findings += checker.run()
    if named is not None:
        named.update((str(Path(relative)), line) for line in checker.named)
    entry_points = []
    for fn in ast.walk(tree):
        if is_handler(fn):
            entry_points.append(EntryPoint(
                kind="LambdaHandler",
                detail=_guess_trigger(fn),
                handler_name=f"{path.stem}.{fn.name}",
                file=relative,
                line=fn.lineno,
                source_start_line=fn.lineno,
                source_end_line=getattr(fn, "end_lineno", fn.lineno),
            ))
    return findings, entry_points


def _event_reads(fn: ast.AST) -> set:
    """String keys the handler reads from its event parameter: event['k'] and event.get('k')."""
    args = getattr(fn, "args", None)
    if args is None or not args.args:
        return set()
    ev = args.args[0].arg
    out: set = set()
    for n in ast.walk(fn):
        if (isinstance(n, ast.Subscript)
                and isinstance(n.value, ast.Name) and n.value.id == ev
                and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str)):
            out.add(n.slice.value)
        elif (isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute) and n.func.attr == "get"
                and isinstance(n.func.value, ast.Name) and n.func.value.id == ev
                and n.args
                and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str)):
            out.add(n.args[0].value)
    return out


def _guess_trigger(fn: ast.AST) -> str:
    keys = {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    if keys & {"httpMethod", "queryStringParameters", "pathParameters", "requestContext", "rawPath", "routeKey"}:
        return "API Gateway / function URL (HTTP)"
    if "s3" in keys and "Records" in keys:
        return "S3 event"
    if "Sns" in keys:
        return "SNS"
    if "Records" in keys and ("body" in keys or "receiptHandle" in keys):
        return "SQS"
    if "detail-type" in keys or "detail" in keys:
        return "EventBridge"
    if "Records" in keys and "dynamodb" in keys:
        return "DynamoDB stream"
    if _event_reads(fn) & {"headers", "body", "queryStringParameters", "pathParameters", "requestContext",
                           "httpMethod", "rawPath"}:  # the code reads HTTP-shaped event keys
        return "API Gateway / function URL (HTTP)"
    return ""


def _taint_findings(root: Path) -> list[Finding]:
    from checks.py.project import get_project
    from checks.py.rules_taint import lambda_findings
    found = lambda_findings(get_project(root))
    for f in found:
        f.file = str(Path(f.file))  # native separators, as `rel` produces
    return found


def _helper_findings(root: Path, found: list[Finding], named: set) -> list[Finding]:
    """LMB-007 and LMB-012 by the flow of the handler and of the functions it calls, wherever they
    are. On a line that flow walked, its LMB-007 verdict replaces the one read from the names of
    the handler file alone -- except that a line of `named`, which logs the event's own name, is
    never silent: where the flow reads it as clean it stays, as REVIEW."""
    from checks.py.lambda_helpers import helper_findings
    from checks.py.project import get_project
    flowed, walked = helper_findings(get_project(root), _Checker)
    walked = {(str(Path(file)), line) for file, line in walked}
    judged = {(str(Path(f.file)), f.line) for f in flowed if f.check_id == "LMB-007"}
    kept = []
    for f in found:
        at = (str(Path(f.file)), f.line)
        if f.check_id == "LMB-007" and at in walked:
            if at in judged or at not in named:
                continue
            f.severity, f.confidence = "low", "REVIEW"
        kept.append(f)
    found[:] = kept
    have = {(f.check_id, str(Path(f.file)), f.line) for f in found}
    out = []
    for f in flowed:
        f.file = str(Path(f.file))
        if (f.check_id, f.file, f.line) not in have:
            out.append(f)
    return out


def scan_project(root: Path) -> tuple[list[Finding], list[EntryPoint]]:
    findings: list[Finding] = []
    entry_points: list[EntryPoint] = []
    named: set = set()  # (file, line) of the calls that log the event's own name
    for path in iter_files(root, (".py",)):
        text = read_text_safe(path)
        if not is_lambda_source(text):
            continue
        f, e = scan_file(path, root, named)
        findings += f
        entry_points += e
    findings += _taint_findings(root)
    findings += _helper_findings(root, findings, named)
    _terraform_context(root, findings, entry_points)
    return findings, entry_points


def _terraform_context(root: Path, findings: list[Finding], entry_points: list[EntryPoint]) -> None:
    """When the same repo deploys the function with Terraform, tie each
    handler file to its aws_lambda_function: execution-role permissions
    (blast radius of any code finding) and public triggers (who can send
    `event`). Adds LMB-019 per handler and appends the context to every
    finding in that file."""
    try:
        from checks import tf_graph
        if not any(True for _ in tf_graph.iter_tf_files(root)):
            return
        proj = tf_graph.load(root)
    except Exception:
        return
    rroot = root.resolve()
    for lam in proj.lambdas:
        fn_addr = f"aws_lambda_function.{lam.block.labels[1]}"
        fn_where = f"{rel(lam.block.file.resolve(), rroot)}:{lam.block.line}"
        for code in lam.code_files:
            relative = rel(code, rroot)
            role_txt = lam.role.summary(rroot) if lam.role else "role not resolvable from Terraform"
            public = ("Reachable by: " + "; ".join(lam.public_via) + ". ") if lam.public_via else ""
            note = f" Deployed as {fn_addr} ({fn_where}); runs as {role_txt}. {public}".rstrip()
            in_file = [f for f in findings if f.file == relative]
            for f in in_file:
                f.description += note
            handler_fn = (lam.handler or "").rsplit(".", 1)[-1]
            ep = next((e for e in entry_points if e.file == relative and e.handler_name.endswith("." + handler_fn)), None)
            if ep is not None and lam.public_via:
                ep.detail = "; ".join(x for x in (ep.detail, f"public: {lam.public_via[0]}") if x)
            privileged = bool(lam.role and lam.role.privileged)
            serious = [f for f in in_file if f.severity in ("high", "critical")]
            sev = "high" if privileged and (serious or lam.public_via) else "medium" if privileged else "info"
            findings.append(make_finding(
                "LMB-019", sev,
                f"Handler '{lam.handler}' runs as {lam.role.address if lam.role else 'an unresolved role'}"
                + (" with admin-level / privilege-escalation permissions" if privileged else ""),
                "Every finding in this handler executes with the execution role's permissions. "
                + (f"{len(serious)} high-severity code finding(s) here combine with it. " if serious and privileged else "")
                + "Scope the role to the specific actions and resources the function uses." + note,
                relative, ep.line if ep else 1, None if privileged else "REVIEW"))
