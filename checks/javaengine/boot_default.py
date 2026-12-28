"""When Spring Boot's default security applies.

Each question here accepts only a short list of plain forms; everything else is left
undecided, which the caller reports as `unknown`.
"""
from __future__ import annotations

import re
from bisect import bisect_left

_BUILD_OUTPUT = {"target", "build", "out", ".gradle", "bin"}
_TEST_PATH = re.compile(r"(?:^|/)src/(?:test|it|integrationTest)/|^tests?/")


def _module_files(model) -> dict[str, list[str]]:
    """Module dir -> its non-Java files outside test roots and build output."""
    out = model.cache.get("security_files")
    if out is None:
        out = model.cache["security_files"] = {}
        for rel in model.all_files:
            if rel.endswith(".java"):
                continue
            owner = model.module_of(rel).dir
            inner = rel[len(owner) + 1:] if owner else rel
            if "/" in inner and inner.split("/", 1)[0] in _BUILD_OUTPUT:
                continue
            if not _TEST_PATH.search(inner):
                out.setdefault(owner, []).append(rel)
    return out


def other_files(model, mod) -> list[str]:
    """The module's non-Java files, plus those in `resources` beside each source root."""
    ordered = model.cache.get("sorted_files")
    if ordered is None:
        ordered = model.cache["sorted_files"] = sorted(model.all_files)
    out = list(_module_files(model).get(mod.dir, []))
    seen = set(out)
    for root in mod.source_roots:
        beside = root.rpartition("/")[0]
        beside = f"{beside}/resources/" if beside else "resources/"
        for i in range(bisect_left(ordered, beside), len(ordered)):
            rel = ordered[i]
            if not rel.startswith(beside):
                break
            if rel not in seen:
                seen.add(rel)
                out.append(rel)
    return out
