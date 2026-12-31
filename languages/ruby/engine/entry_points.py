"""Non-HTTP entry points: jobs, rake tasks, ActionCable actions, mailboxes and GraphQL root types.

Listed for the reviewer, with no finding and no taint followed into them.
"""
from __future__ import annotations

from core.fsutil import walk
from core.models import EntryPoint
from languages.ruby.engine.deps import NOT_APP_DIRS, read_text
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.ir import Expr, Stmt

_SIDEKIQ = {"Sidekiq::Job", "Sidekiq::Worker"}
_JOB_BASES = {"ActiveJob::Base", "ApplicationJob"}
_CHANNEL_BASES = {"ActionCable::Channel::Base", "ApplicationCable::Channel"}
_MAILBOX_BASES = {"ActionMailbox::Base", "ApplicationMailbox"}
_ROOTS = {"query": "QueryMapping", "mutation": "MutationMapping", "subscription": "SubscriptionMapping"}


def find(project) -> list[EntryPoint]:
    out: list[EntryPoint] = []
    for name, info in sorted(project.classes.items()):
        if info.kind != "class":
            continue
        chain = set(project.ancestors(name))
        perform = info.methods.get("perform")
        if perform and chain & _SIDEKIQ:
            out.append(_method("SidekiqJob", "Sidekiq job", perform))
        elif perform and chain & _JOB_BASES:
            out.append(_method("ActiveJob", "background job", perform))
        elif (own := info.singleton_methods.get("perform")) and _has_queue(info):
            out.append(_method("ResqueJob", "Resque job", own))
        if chain & _CHANNEL_BASES and name != "ApplicationCable::Channel":
            out += [_method("CableAction", "WebSocket channel action", m) for m in info.methods.values()
                    if m.visibility == "public" and m.name not in ("unsubscribed", "initialize")]
        if chain & _MAILBOX_BASES and (process := info.methods.get("process")):
            out.append(_method("Mailbox", "inbound mail", process))
    out.sort(key=lambda e: (e.file, e.line))
    out += _graphql(project)
    out += _rake(project)
    return out


def _method(kind: str, detail: str, m) -> EntryPoint:
    return EntryPoint(kind, detail, f"{m.owner}.{m.name}", m.file, m.line, m.line, m.end_line)


def _has_queue(info) -> bool:
    """Resque finds the queue in `@queue` or `self.queue`."""
    if "queue" in info.singleton_methods:
        return True
    return any(s.kind == "assign" and s.target is not None and s.target.value == "@queue"
               for d in info.defs for s in d.body)


def _graphql(project) -> list[EntryPoint]:
    out: list[EntryPoint] = []
    for name, info in sorted(project.classes.items()):
        if "GraphQL::Schema" not in project.ancestors(name):
            continue
        for d in info.defs:
            for s in d.body:
                e = s.expr
                if e is None or e.kind != "call" or e.receiver is not None or e.name not in _ROOTS or len(e.args) != 1:
                    continue
                if e.args[0].kind != "const":
                    continue
                raw = str(e.args[0].value)
                root = project.resolve_const(raw, d.nesting + [d.name])
                out += _fields(project, root, _ROOTS[e.name]) if root else [
                    EntryPoint(_ROOTS[e.name], f"GraphQL {e.name} type not found", raw.lstrip(":"), d.file, e.line)]
    return out


def _fields(project, root: str, kind: str) -> list[EntryPoint]:
    out: list[EntryPoint] = []
    for d in project.classes[root].defs:
        for s in d.body:
            e = s.expr
            if (e is not None and e.kind == "call" and e.receiver is None and e.name == "field" and e.args
                    and e.args[0].kind in ("str", "sym")):
                out.append(EntryPoint(kind, "GraphQL field", f"{root}.{e.args[0].value}", d.file, e.line))
    if out:
        return out
    d = project.classes[root].defs[0]
    return [EntryPoint(kind, "GraphQL root type", root, d.file, d.line, d.line, d.end_line)]


def _rake(project) -> list[EntryPoint]:
    out: list[EntryPoint] = []
    files: list[str] = []
    for folder, dirs, names in walk(project.root):
        dirs[:] = sorted(d for d in dirs if d.lower() not in NOT_APP_DIRS)
        rel = str(folder)[len(str(project.root)):].strip("\\/").replace("\\", "/")
        files += [f"{rel}/{n}" if rel else n for n in names if n.endswith(".rake") or n == "Rakefile"]
    for rel in sorted(files):
        text = read_text(project.root, rel)
        if text is None:
            project.gap(rel, 1, "rake file could not be read: its tasks are not listed")
            continue
        ir = parse_source(text, rel)
        if ir.errors:
            project.gap(rel, ir.errors[0], "parse error: some rake tasks may not be listed")
        _tasks(ir.top, rel, "", out)
    return out


def _tasks(stmts: list[Stmt], rel: str, prefix: str, out: list[EntryPoint]) -> None:
    for s in stmts:
        if s.kind in ("if", "begin"):
            _tasks(s.then + s.orelse, rel, prefix, out)
            continue
        e = s.expr
        if s.kind != "expr" or e is None or e.kind != "call" or e.receiver is not None:
            continue
        if e.name == "namespace" and e.block is not None:
            label = str(e.args[0].value) if e.args and e.args[0].kind in ("str", "sym") else "?"
            _tasks(e.block.body, rel, f"{prefix}{label}:", out)
        elif e.name == "task" and (label := _task_name(e)):
            end = e.block.end_line if e.block is not None else e.line
            out.append(EntryPoint("RakeTask", "rake task", prefix + label, rel, e.line, e.line, end))


def _task_name(e: Expr) -> str | None:
    """`task :a`, `task :a, [:x] => :dep`, `task a: :dep`."""
    if e.args and e.args[0].kind in ("str", "sym"):
        return str(e.args[0].value)
    key = next(iter(e.kwargs), None)
    return key if key and not key.startswith("<") else None
