"""Neutral helpers shared by the Lambda scanner (checks/aws_lambda.py), the project index
and the taint findings layer: handler detection and small call-shape predicates."""
from __future__ import annotations

import ast
import re
from typing import Optional

HANDLER_SIG = re.compile(r"(?m)^\s*(?:async\s+)?def\s+\w+\s*\(\s*(?:\w*event\w*)\s*(?::[^,]+)?,\s*(?:context|ctx|_context|lambda_context|_)\b")
SUBPROCESS = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call"}
HTTP = re.compile(r"^(?:requests|httpx|session|s|client|http)\.(?:get|post|put|patch|delete|head|request|options)$|"
                  r"^(?:urllib\.request\.)?urlopen$|^urllib3\.\w+\.request$|^(?:http\.client\.)?HTTPS?Connection$")


def dotted(node: ast.AST) -> str:
    parts: list = []  # a loop, not recursion: a chain can be hundreds of links long
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        else:
            break
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def is_handler(fn: ast.AST) -> bool:
    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    args = [a.arg for a in fn.args.args]
    if len(args) >= 2 and "event" in args[0].lower() and args[1].lower() in ("context", "ctx", "_context", "lambda_context", "_"):
        return True
    return fn.name in ("lambda_handler", "handler") and len(args) == 2


def is_lambda_source(text: str) -> bool:
    return bool(HANDLER_SIG.search(text))


def is_literal(node: Optional[ast.AST]) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(is_literal(e) for e in node.elts)
    return False


def kw(call: ast.Call, name: str) -> Optional[ast.AST]:
    return next((k.value for k in call.keywords if k.arg == name), None)


def first_arg(call: ast.Call, kwname: Optional[str] = None) -> Optional[ast.AST]:
    if call.args:
        return call.args[0]
    return kw(call, kwname) if kwname else None


def built_string(node: Optional[ast.AST]) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False
