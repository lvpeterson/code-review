"""Fake helper facts: list the functions a real helper would have loaded from the files under a root."""
import re
from pathlib import Path

_FUNC = re.compile(r"^func\s+(?:\((?:\w+\s+)?\*?(\w+)(?:\[[^\]]*\])?\)\s+)?(\w+)")


def functions_for(root, exclude=(), module="example.test/app") -> list[dict]:
    """One function entry per top-level ``func`` of every non-test .go file under root (not in ``exclude``)."""
    root = Path(root)
    out = []
    for p in sorted(root.rglob("*.go")):
        rel = p.relative_to(root).as_posix()
        if p.name.endswith("_test.go") or rel in exclude:
            continue
        lines = p.read_text(encoding="utf-8").split("\n")
        for i, text in enumerate(lines):
            m = _FUNC.match(text)
            if not m:
                continue
            end = i
            if not text.rstrip().endswith("}"):
                end = next((j for j in range(i + 1, len(lines)) if lines[j].startswith("}")), i)
            recv, name = m.groups()
            pkg = (rel.rpartition("/")[0] or ".")
            fid = f"{module}/{pkg}.{recv + '.' if recv else ''}{name}@{i + 1}"
            out.append({"id": fid, "name": name, "receiver": recv, "file": rel, "start_line": i + 1,
                        "end_line": end + 1, "body": ""})
    return out


def with_functions(doc: dict, root) -> dict:
    """The doc with the functions of the files under root, unless the test listed its own."""
    if not doc.get("functions"):
        doc["functions"] = functions_for(root)
    return doc
