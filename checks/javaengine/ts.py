"""tree-sitter-java loader. The grammar is imported lazily and cached."""
from __future__ import annotations

from typing import Any

_state: dict[str, Any] = {}


def _load() -> None:
    if "parser" in _state or "error" in _state:
        return
    try:
        import tree_sitter_java
        from tree_sitter import Language, Parser

        language = Language(tree_sitter_java.language())
        _state["parser"] = Parser(language)
    except Exception as exc:  # noqa: BLE001 -- any failure means "unavailable"
        _state["error"] = f"tree-sitter-java not installed: {type(exc).__name__} {exc}"


def _reset_for_tests() -> None:
    _state.clear()


def unavailable_reason() -> str | None:
    _load()
    return _state.get("error")


def parse(src: bytes):
    reason = unavailable_reason()
    if reason:
        raise RuntimeError(reason)
    return _state["parser"].parse(src)


def text(node, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")


def line(node) -> int:
    return node.start_point[0] + 1


def end_line(node) -> int:
    return node.end_point[0] + 1
