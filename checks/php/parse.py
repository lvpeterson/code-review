"""The PHP grammar, and the parts of a file that it could not read or reads differently from PHP.

Everything built on a tree trusts `Tree.unread`: reading too little is fine when it is marked, reading wrongly in
silence is not. Where the grammar errs, the smallest function around the error (or the top level) is unread. Where it
is known to misread without an error, a check of its own marks the place.
"""
from __future__ import annotations

import atexit
import ctypes
import os
import queue
import re
import subprocess
import sys
import threading
import time
from bisect import bisect_right
from ctypes import wintypes
from dataclasses import dataclass, field

import tree_sitter_php
from tree_sitter import Language, Node, Parser

from checks.php.rewrite import prepare as _rewrite

_LANGUAGE = Language(tree_sitter_php.language_php())    # the grammar for PHP mixed with HTML
# Some broken input takes the parser quadratic time, partly in stretches where it cannot be stopped from inside; and
# tree-sitter 0.26.0 crashes Python before 3.14 when it is asked to stop. So a process that can be killed tries first.
# The limits are processor time, so that a busy machine does not cut off a sound file.
PARSE_SECONDS = 5.0             # for a small file
LARGE_SECONDS = 8.0             # for a larger one, which is then parsed again here; 2 MB of sound PHP takes about 1
HARD_SECONDS = 45.0             # on the clock: the larger one, when the machine gives it no processor
_SMALL = 32 * 1024              # deeply nested broken strings overflow a normal stack in a larger file
_STACK = 64 * 1024 * 1024
_START_SECONDS = 15.0
_MEMORY = 1024 * 1024 * 1024    # of the process; 2 MB of sound PHP takes about a third of it
_STACK_LOCK = threading.Lock()  # the stack size for new threads is one setting for the whole process
_WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "parse_worker.py")
_TOO_LONG = "parsing took too long"
_NO_PROCESS = "the parser process did not start"
_FUNCTIONS = frozenset({"function_definition", "method_declaration", "anonymous_function", "property_hook"})
_CLASSES = frozenset({"class_declaration", "trait_declaration", "enum_declaration", "interface_declaration"})
_SPACE = b" \t\r\n"
_SCRIPT_PHP = re.compile(rb"<script\b[^<>]{0,500}?\blanguage\s*=\s*[\"']?php\b", re.I)
_HEREDOC_OPEN = re.compile(rb"<<<[ \t]*[\"']?([A-Za-z_\x80-\xff][\w\x80-\xff]*)")
_BARE_LINE = re.compile(rb"^([A-Za-z_\x80-\xff][\w\x80-\xff]*);?\r?$", re.M)    # an end marker before PHP 7.3


@dataclass(frozen=True)
class Span:
    start_line: int
    end_line: int
    why: str
    owner: str | None       # the function, or None for the top level


@dataclass
class Tree:
    root: Node
    text: bytes
    unread: list[Span] = field(default_factory=list)
    _bad: tuple = ((), ())      # byte ranges of unread functions, as (starts, ends)
    _good: tuple = ((), ())     # byte ranges of the other functions
    _top: bool = False          # the top level is unread
    _from: int | None = None    # nothing from this byte on can be trusted

    def is_unread(self, node: Node) -> bool:
        if self._from is not None and node.end_byte > self._from:
            return True
        return _inside(self._bad, node) or self._top and not _inside(self._good, node)


def node_text(tree: Tree, node: Node) -> str:
    return tree.text[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def walk(node: Node):
    """The node and everything below it, in source order, without recursion."""
    for child, _ in _preorder(node):
        yield child


def _preorder(node: Node):
    cursor, depth = node.walk(), 0
    while True:
        yield cursor.node, depth
        if cursor.goto_first_child():
            depth += 1
            continue
        while depth and not cursor.goto_next_sibling():
            cursor.goto_parent()
            depth -= 1
        if not depth:
            return


def _inside(ranges: tuple, node: Node) -> bool:
    starts, ends = ranges
    i = bisect_right(starts, node.start_byte) - 1
    return i >= 0 and node.end_byte <= ends[i]


def _outermost(ranges) -> tuple:
    starts, ends = [], []
    for start, end in sorted(ranges, key=lambda r: (r[0], -r[1])):
        if not ends or start >= ends[-1]:
            starts.append(start)
            ends.append(end)
    return starts, ends


def _cpu_seconds(pid: int) -> float | None:
    """The processor time a process has used, or None where that cannot be asked."""
    try:
        if os.name == "nt":
            kernel = ctypes.WinDLL("kernel32")
            kernel.OpenProcess.restype = wintypes.HANDLE
            kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = kernel.OpenProcess(0x1000, False, pid)     # to ask only
            if not handle:
                return None
            times = [wintypes.FILETIME() for _ in range(4)]     # start, exit, kernel, user
            asked = kernel.GetProcessTimes(handle, *(ctypes.byref(t) for t in times))
            kernel.CloseHandle(handle)
            return sum(t.dwHighDateTime << 32 | t.dwLowDateTime for t in times[2:]) / 1e7 if asked else None
        with open(f"/proc/{pid}/stat", "rb") as f:
            fields = f.read().rpartition(b")")[2].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None


def _memory(pid: int) -> int:
    """The memory a process holds, or 0 where that cannot be asked."""
    try:
        if os.name == "nt":
            kernel = ctypes.WinDLL("kernel32")
            kernel.OpenProcess.restype = wintypes.HANDLE
            kernel.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = kernel.OpenProcess(0x1000, False, pid)
            if not handle:
                return 0
            sizes = (ctypes.c_size_t * 9)()     # two DWORDs, then the peak, then what it holds now
            size = ctypes.sizeof(ctypes.c_size_t) * 8 + 8
            asked = kernel.K32GetProcessMemoryInfo(handle, sizes, size)
            kernel.CloseHandle(handle)
            return ctypes.c_size_t.from_buffer(sizes, 8 + ctypes.sizeof(ctypes.c_size_t)).value if asked else 0
        with open(f"/proc/{pid}/statm", "rb") as f:
            return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return 0


class _Trial:
    """The process of parse_worker.py, started for the first file and kept until it has to be killed."""

    def __init__(self):
        self.lock = threading.Lock()
        self.process = self.answers = self.owner = None
        self.pid = 0            # of the interpreter, which a launcher may have started
        self.refused = False    # it did not start: not tried again, or each file would wait for it

    def why_not(self, source: bytes, seconds: float) -> tuple[str | None, float]:
        """(None when the source parses within `seconds`, else why it is not to be parsed here; the time used)."""
        with self.lock:
            used = 0.0
            if self.refused:
                return _NO_PROCESS, used
            try:
                if self.process is None or self.owner != os.getpid() or self.process.poll() is not None:
                    self._start()
                before, started = _cpu_seconds(self.pid), time.monotonic()
                self.process.stdin.write(len(source).to_bytes(4, "little") + source)
                self.process.stdin.flush()
                while True:
                    try:
                        answer = self.answers.get(timeout=0.1)
                    except queue.Empty:
                        answer = None
                    clock = time.monotonic() - started
                    now = None if before is None else _cpu_seconds(self.pid)
                    # without processor times, twice the allowance on the clock
                    used = clock / 2 if now is None else now - before
                    if answer is not None:
                        break
                    if used >= seconds or clock >= HARD_SECONDS:
                        self.stop()
                        return _TOO_LONG, used
                    if _memory(self.pid) > _MEMORY:
                        self.stop()
                        return "parsing took too much memory", used
            except OSError:
                answer = b""
            except BaseException:       # an interrupted scan leaves no process behind
                self.stop()
                raise
            if answer != b".":
                self.stop()
                return _NO_PROCESS if self.refused else "the parser process failed", used
            return None, used

    def _start(self) -> None:
        self.stop()
        self.refused = True
        paths = [p for p in sys.path if os.path.isabs(p)]     # never the current folder, which may be the scanned one
        self.process = subprocess.Popen([sys.executable or "", "-I", _WORKER, str(HARD_SECONDS), *paths],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.owner = os.getpid()
        self.answers = queue.Queue()

        def listen(out, answers):
            while byte := out.read(1):
                answers.put(byte)
            answers.put(b"")

        threading.Thread(target=listen, args=(self.process.stdout, self.answers), daemon=True).start()
        try:        # its start is not counted against the file
            ready = self.answers.get(timeout=_START_SECONDS)
            while ready and len(ready) < 5:
                byte = self.answers.get(timeout=_START_SECONDS)
                if not byte:            # it has ended
                    break
                ready += byte
        except queue.Empty:
            ready = b""
        if len(ready) != 5 or ready[:1] != b"r":
            raise OSError("the parser process did not start")
        self.pid = int.from_bytes(ready[1:], "little")
        self.refused = False

    def stop(self) -> None:
        process, self.process = self.process, None
        if process is not None and self.owner == os.getpid():
            process.kill()
            process.wait()
            try:
                process.stdin.close()
            except OSError:
                pass


_TRIAL = _Trial()
atexit.register(_TRIAL.stop)


def _run(source: bytes):
    """The grammar's tree."""
    done: list = []

    def work():
        try:
            done.append(Parser(_LANGUAGE).parse(lambda at, point: source[at:at + 4096]))
        except BaseException as ex:     # handed to the caller's thread
            done.append(ex)

    if len(source) <= _SMALL:
        work()
    else:
        with _STACK_LOCK:
            before = threading.stack_size(_STACK)
            try:
                thread = threading.Thread(target=work)
                thread.start()
            finally:
                threading.stack_size(before)
        thread.join()
    if isinstance(done[0], BaseException):
        raise done[0]
    return done[0]


def _is_halt_call(root: Node, source: bytes, end: int) -> bool:
    """Whether the grammar, too, reads a call of __halt_compiler that ends the code at `end`."""
    at = source.lower().rfind(b"__halt_compiler", 0, end)
    name = root.descendant_for_byte_range(at, at + len("__halt_compiler"))
    return (name is not None and name.type == "name" and name.start_byte == at
            and name.parent is not None and name.parent.type == "function_call_expression")


class _Heredocs:
    """Whether a heredoc ends where the grammar says. It follows PHP 7.3: indented, or followed by any non-word."""

    def __init__(self, source: bytes, opened: set[int]):
        """`opened`: where the grammar read a `<<<`. One inside a comment or a string starts nothing."""
        self.source = source
        self.opens: dict[bytes, list[int]] = {}
        self.bare: dict[bytes, list[int]] = {}
        for m in _HEREDOC_OPEN.finditer(source):
            if m.start() in opened:
                self.opens.setdefault(m[1], []).append(m.start())
        for m in _BARE_LINE.finditer(source):
            self.bare.setdefault(m[1], []).append(m.start())

    def doubt(self, node: Node) -> str | None:
        start = next((c for c in node.children if c.type == "heredoc_start"), None)
        end = next((c for c in node.children if c.type == "heredoc_end"), None)
        if start is None or end is None:
            return None             # an error node says so
        source = self.source
        word = source[start.start_byte:start.end_byte].strip()
        line = source.rfind(b"\n", 0, end.start_byte) + 1
        body = source.find(b"\n", start.end_byte) + 1
        early = re.compile(rb"(?<![^\r\n])[ \t]*" + re.escape(word) + rb"(?![\w\x80-\xff])")
        if early.search(source, body, max(body, line - 1)):
            return "a heredoc may end before the line the grammar took"
        if line == end.start_byte and re.compile(rb";?\r?(?:\n|\Z)").match(source, end.end_byte):
            return None             # every PHP version ends it here
        later, opens = self.bare.get(word, []), self.opens.get(word, [])
        i, j = bisect_right(later, end.start_byte), bisect_right(opens, end.start_byte)
        if i < len(later) and (j == len(opens) or later[i] < opens[j]):
            return "a heredoc ends later for PHP older than 7.3"
        return None


def _comment_doubt(source: bytes, node: Node) -> str | None:
    text = source[node.start_byte:node.end_byte]
    if not text.startswith(b"/*") and b"?>" in text:
        return "'?>' inside a line comment leaves PHP, the grammar read on"
    return None


def _tag_doubt(source: bytes, node: Node) -> str | None:
    if source[node.start_byte:node.end_byte].lower() == b"<?php" and source[node.end_byte:node.end_byte + 1] not in (
            b"", b" ", b"\t", b"\r", b"\n"):
        return "'<?php' with no space after it is not an open tag"
    return None


def _html_doubt(source: bytes, node: Node) -> str | None:
    text = source[node.start_byte:node.end_byte]
    if b"<?" in text:
        return "an open tag was read as HTML"
    if _SCRIPT_PHP.search(text):
        return '<script language="php"> is PHP before PHP 7'
    return None


def _name(source: bytes, node: Node) -> str:
    name = node.child_by_field_name("name")
    return source[name.start_byte:name.end_byte].decode("utf-8", errors="replace") if name is not None else "{closure}"


def _takes_and_or(node: Node) -> bool:
    """Whether an 'and', 'or' or 'xor' was read as part of what print or yield takes."""
    for child in node.named_children:
        for part in child.named_children if child.type == "array_element_initializer" else (child,):
            operator = part.child_by_field_name("operator") if part.type == "binary_expression" else None
            if operator is not None and operator.type.lower() in ("and", "or", "xor"):
                return True
    return False


def _check(tree, source: bytes) -> Tree:
    """Mark what the grammar did not read, or reads differently from PHP."""
    opened: set[int] = set()            # where a `<<<` token is
    documents: list[tuple[Node, int]] = []      # heredocs and nowdocs, with their lines
    functions: list[tuple[int, int, int, int, str]] = []    # start, end, first line, last line, name
    bad: dict[int, str] = {}                                # index into functions -> why
    # What the current node is inside of, each as (depth, index into functions / class name / line).
    in_function: list[tuple[int, int]] = []
    in_class: list[tuple[int, str]] = []
    in_error: list[tuple[int, int]] = []
    top: str | None = None
    tail: tuple[int, int, str] | None = None                # byte, line, why
    covered = 0

    def mark(line: int, why: str) -> None:
        nonlocal top
        why = f"{why} (line {line})"
        if in_function:
            bad.setdefault(in_function[-1][1], why)
        else:
            top = top or why

    def cut(at: int, line: int, why: str) -> None:
        nonlocal tail
        if tail is None or at < tail[0]:
            tail = (at, line, f"{why} (line {line})")

    for node, depth in _preorder(tree.root_node):
        for stack in (in_function, in_class, in_error):
            while stack and stack[-1][0] >= depth:
                stack.pop()
        kind, line = node.type, node.start_point[0] + 1
        if kind in _CLASSES:
            in_class.append((depth, _name(source, node)))
        elif kind in _FUNCTIONS and node.is_named:
            name = _name(source, node)
            if kind == "method_declaration":
                name = f"{in_class[-1][1] if in_class else 'class'}::{name}"
            elif kind == "property_hook":
                name = "{hook}"
            functions.append((node.start_byte, node.end_byte, line, node.end_point[0] + 1, name))
            in_function.append((depth, len(functions) - 1))
            if in_error:        # swallowed by an error
                bad.setdefault(len(functions) - 1, f"syntax error (line {in_error[0][1]})")
        if kind == "ERROR" or node.is_missing:
            mark(line, "syntax error")
            in_error.append((depth, line))
        elif kind == "comment" and (why := _comment_doubt(source, node)):
            cut(node.start_byte, line, why)
        elif kind == "php_tag" and (why := _tag_doubt(source, node)):
            cut(node.start_byte, line, why)
        elif kind == "text" and (why := _html_doubt(source, node)):
            cut(node.start_byte, line, why)
        elif kind == "heredoc" or kind == "nowdoc":
            documents.append((node, line))
        elif kind == "<<<":
            opened.add(node.start_byte)
        elif kind in ("print_intrinsic", "yield_expression"):
            # PHP reads `print a and b` as `(print a) and b`, and the same for yield
            if _takes_and_or(node):
                word = "print" if kind == "print_intrinsic" else "yield"
                mark(line, f"'{word}' with 'and'/'or' is grouped differently by PHP")
        if not node.child_count:        # every byte that is not white space belongs to some leaf
            if node.start_byte > covered and source[covered:node.start_byte].strip(_SPACE):
                mark(line, "characters that the grammar skipped")
            covered = max(covered, node.end_byte)

    heredocs = _Heredocs(source, opened)
    for node, line in documents:
        if why := heredocs.doubt(node):
            cut(node.start_byte, line, why)

    if source[covered:].strip(_SPACE):
        mark(source.count(b"\n", 0, covered) + 1, "characters that the grammar skipped")
    if tree.root_node.has_error and top is None and not bad:
        top = "syntax error"

    last = max(1, source.count(b"\n") + (not source.endswith(b"\n")))
    spans = [Span(functions[i][2], functions[i][3], why, functions[i][4]) for i, why in bad.items()]
    if top is not None:
        spans.append(Span(1, last, top, None))
    if tail is not None:
        spans.append(Span(tail[1], last, tail[2], None))
    spans.sort(key=lambda s: (s.start_line, s.owner or ""))
    return Tree(tree.root_node, source, spans,
                _outermost((f[0], f[1]) for i, f in enumerate(functions) if i in bad),
                _outermost((f[0], f[1]) for i, f in enumerate(functions) if i not in bad),
                top is not None, tail and tail[0])


def _not_parsed(text: bytes, why: str) -> Tree:
    last = max(1, text.count(b"\n") + (not text.endswith(b"\n")))
    empty = Parser(_LANGUAGE).parse(b"").root_node
    return Tree(empty, text, [Span(1, last, why, None)], _top=True, _from=-1)


def parse(text: str) -> Tree:
    """The tree of a PHP file. `Tree.text` is what the node positions refer to; its lines are the file's."""
    original = text.removeprefix("\ufeff").encode("utf-8", errors="replace")
    whole, halt = _rewrite(original)     # what the grammar gets; never longer, and no line moves
    # One allowance for the file, also when it has to be parsed twice.
    left = LARGE_SECONDS if len(whole) > _SMALL else PARSE_SECONDS
    for end in (halt, None) if halt else (None,):
        source = whole[:end]
        why, used = _TRIAL.why_not(source, left)
        left -= used
        tree = None if why else _run(source)
        if tree is None:
            return _not_parsed(original, why)
        if end is None or _is_halt_call(tree.root_node, source, end):
            break               # otherwise the end was not where it seemed: parse the whole file
    result = _check(tree, source)
    result.text = original[:len(source)]
    return result
