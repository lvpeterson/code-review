"""Intermediate representation for lowered Java sources.

A lambda expression (`{"k": "lambda", "body": ...}`) and its synthetic method (`lambda$...` in
`TypeDecl.methods`) share the same body dicts, so a walker visits one or the other, never both."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator


@dataclass
class Annotation:
    name: str
    args: dict[str, dict]
    line: int


@dataclass
class Param:
    name: str
    type: str
    annotations: list[Annotation]
    line: int
    varargs: bool = False


@dataclass
class Field:
    name: str
    type: str
    modifiers: set[str]
    annotations: list[Annotation]
    init: dict | None
    line: int
    partial: bool = False      # the declaration shares a line with a syntax error
    end_line: int = 0


@dataclass
class Method:
    name: str
    params: list[Param]
    return_type: str | None
    annotations: list[Annotation]
    modifiers: set[str]
    body: list[dict] | None
    line: int
    start_line: int
    end_line: int
    is_constructor: bool = False
    synthetic: str | None = None
    partial: bool = False
    default: dict | None = None    # annotation elements: the lowered default value
    type_vars: tuple[str, ...] = ()    # type variables visible inside, enclosing ones included


@dataclass
class TypeDecl:
    name: str
    kind: str
    package: str
    qualified: str
    annotations: list[Annotation]
    modifiers: set[str]
    extends: list[str]
    implements: list[str]
    fields: list[Field]
    methods: list[Method]
    inner: list["TypeDecl"]
    file: str
    line: int
    end_line: int
    outer: str | None = None
    record_components: list[Param] = field(default_factory=list)
    type_vars: tuple[str, ...] = ()    # type variables visible inside, enclosing ones included


@dataclass
class FileIR:
    path: str
    package: str
    imports: list[str]
    static_imports: list[str]
    types: list[TypeDecl]
    error_regions: list[tuple[int, int]]
    parsed: bool


def iter_types(f: FileIR) -> Iterator[TypeDecl]:
    """Yield every type in the file, outer before inner (pre-order)."""
    def walk(t: TypeDecl) -> Iterator[TypeDecl]:
        yield t
        for i in t.inner:
            yield from walk(i)
    for t in f.types:
        yield from walk(t)


def iter_methods(t: TypeDecl) -> Iterator[Method]:
    """Declared methods plus synthetic closures (both live in `methods`)."""
    yield from t.methods


def overlaps(regions: list[tuple[int, int]], start: int, end: int) -> bool:
    """True when [start, end] shares a line with any (start, end) region."""
    return any(rs <= end and start <= re_ for rs, re_ in regions)
