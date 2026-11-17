"""JS/TS project model: packages, workspaces, tsconfig files and the source file set.

Model building only; helper/IR wiring happens elsewhere (`ir`, `degraded` and
`cache` are filled in by the engine entry point).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from core.fsutil import _SKIP_DIRS
from checks.jsengine.ir import FileIR

SOURCE_EXTS = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx")
EXCLUDED_DIRS = {
    "node_modules", "dist", "build", "out", ".next", ".nuxt", ".svelte-kit",
    ".output", ".turbo", ".vercel", "coverage", "bower_components", ".git",
} | set(_SKIP_DIRS)

R_DIR = "generated or third-party dir"
R_MIN = "minified or bundled"
R_BIG = "too large"
MAX_BYTES = 1_000_000
MIN_LINES = 50
LONG_LINE = 10_000
_DEP_KEYS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
_SRC_INDEX = ("src/index.ts", "src/index.tsx", "src/index.js", "src/index.mjs",
              "index.ts", "index.js")


@dataclass
class Package:
    dir: Path
    rel: str
    name: str | None
    manifest: dict
    deps: set[str]
    workspace: bool


@dataclass
class ProjectModel:
    root: Path
    packages: list[Package] = field(default_factory=list)
    tsconfigs: list[Path] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    excluded: dict[str, int] = field(default_factory=dict)
    workspace_entries: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    ir: dict[str, FileIR] = field(default_factory=dict)
    degraded: str | None = None
    cache: dict = field(default_factory=dict)


def _strip_jsonc(text: str) -> str:
    """Remove comments and trailing commas, leaving string contents intact."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            while i < n and text[i] not in "\r\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def read_jsonc(path: Path, notes: list[str] | None = None, rel: str | None = None) -> dict:
    """Read JSON with comments/trailing commas/BOM. `{}` on failure, with a note if
    `notes` is a list."""
    try:
        data = json.loads(_strip_jsonc(_decode(path.read_bytes())))
        if isinstance(data, dict):
            return data
        raise ValueError("top-level value is not an object")
    except (OSError, ValueError) as e:
        if notes is not None:
            notes.append(f"{rel or path.name}: invalid JSON ({e}); ignored")
        return {}


def _is_source(name: str) -> bool:
    return name.endswith(SOURCE_EXTS) and not name.endswith(".d.ts")


def _count_sources(path: Path) -> int:
    n = 0
    for _, _, names in os.walk(path):
        n += sum(1 for f in names if _is_source(f))
    return n


def _exclusion_reason(path: Path) -> str | None:
    if path.name.endswith((".min.js", ".bundle.js")):
        return R_MIN
    try:
        if path.stat().st_size > MAX_BYTES:
            return R_BIG
        text = _decode(path.read_bytes())
    except OSError:
        return None
    lines = text.splitlines()
    if len(lines) < MIN_LINES and any(len(ln) > LONG_LINE for ln in lines):
        return R_MIN
    return None


def _walk(root: Path, model: ProjectModel) -> tuple[list[Path], list[Path]]:
    """Return (source files, manifest/tsconfig files) outside excluded dirs."""
    sources: list[Path] = []
    configs: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        keep = []
        for d in sorted(dirnames):
            if d in EXCLUDED_DIRS:
                n = _count_sources(Path(dirpath) / d)
                if n:
                    model.excluded[R_DIR] = model.excluded.get(R_DIR, 0) + n
            else:
                keep.append(d)
        dirnames[:] = keep
        for f in sorted(filenames):
            p = Path(dirpath) / f
            if _is_source(f):
                reason = _exclusion_reason(p)
                if reason:
                    model.excluded[reason] = model.excluded.get(reason, 0) + 1
                else:
                    sources.append(p)
            elif f in ("package.json", "jsconfig.json") or (
                    f.startswith("tsconfig") and f.endswith(".json")):
                configs.append(p)
    return sources, configs


def _rel(root: Path, p: Path) -> str:
    try:
        r = p.relative_to(root).as_posix()
    except ValueError:
        r = p.as_posix()
    return "" if r == "." else r


def _yaml_packages(path: Path) -> list[str]:
    out: list[str] = []
    in_block = False
    try:
        lines = _decode(path.read_bytes()).splitlines()
    except OSError:
        return out
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if re.match(r"^packages\s*:", line):
            in_block = True
            continue
        if in_block:
            m = re.match(r"^\s*-\s*(['\"]?)(.+?)\1\s*(#.*)?$", line)
            if m:
                out.append(m.group(2))
            elif not line[0].isspace():
                in_block = False
    return out


def _workspace_globs(root: Path, manifest: dict, notes: list[str]) -> list[str]:
    globs: list[str] = []
    ws = manifest.get("workspaces")
    if isinstance(ws, dict):
        ws = ws.get("packages")
    if isinstance(ws, list):
        globs += [g for g in ws if isinstance(g, str)]
    pnpm = root / "pnpm-workspace.yaml"
    if pnpm.is_file():
        globs += _yaml_packages(pnpm)
    lerna = root / "lerna.json"
    if lerna.is_file():
        pk = read_jsonc(lerna, notes, "lerna.json").get("packages")
        if isinstance(pk, list):
            globs += [g for g in pk if isinstance(g, str)]
    return globs


def _expand(root: Path, globs: list[str]) -> set[Path]:
    include: set[Path] = set()
    exclude: set[Path] = set()
    for g in globs:
        neg = g.startswith("!")
        pat = g[1:] if neg else g
        pat = pat.strip()
        if pat.startswith("./"):
            pat = pat[2:]
        pat = pat.rstrip("/")
        if not pat:
            continue
        hits = {p.resolve() for p in root.glob(pat) if p.is_dir()}
        (exclude if neg else include).update(hits)
    return include - exclude


def _first_str(v) -> str | None:
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        for k in ("import", "require", "default"):
            r = _first_str(v.get(k))
            if r:
                return r
    return None


def _resolve_entry(pdir: Path, candidate: str) -> Path | None:
    cand = candidate[2:] if candidate.startswith("./") else candidate
    if cand.endswith(".d.ts"):
        cand = cand[:-5] + ".ts"
    parts = Path(cand).parts
    if len(parts) > 1 and parts[0] == "dist":
        stem = Path(*parts[1:]).with_suffix("").as_posix()
        for ext in (".ts", ".tsx", ".js", ".mjs"):
            alt = pdir / "src" / (stem + ext)
            if alt.is_file():
                return alt
    full = pdir / cand
    return full if full.is_file() else None


def _entry_for(pkg: Package) -> Path | None:
    m = pkg.manifest
    exports = m.get("exports")
    cands: list[str] = []
    if isinstance(exports, (str, dict)):
        dot = exports["."] if isinstance(exports, dict) and "." in exports else exports
        e = _first_str(dot)
        if e:
            cands.append(e)
    for key in ("module", "main", "types"):
        if isinstance(m.get(key), str):
            cands.append(m[key])
    for c in cands:
        r = _resolve_entry(pkg.dir, c)
        if r:
            return r
    for c in _SRC_INDEX:
        if (pkg.dir / c).is_file():
            return pkg.dir / c
    return None


def discover(root: Path) -> ProjectModel:
    root = Path(root)
    model = ProjectModel(root=root)
    sources, configs = _walk(root, model)

    manifests = [p for p in configs if p.name == "package.json"]
    model.tsconfigs = [p for p in configs if p.name != "package.json"]

    parsed: dict[Path, dict] = {}
    for p in manifests:
        parsed[p.parent] = read_jsonc(p, model.notes, _rel(root, p))

    ws_dirs: set[Path] = set()
    globs = _workspace_globs(root, parsed.get(root, {}), model.notes)
    if globs:
        ws_dirs = _expand(root, globs)

    resolved_root = root.resolve()
    for pdir, manifest in sorted(parsed.items(), key=lambda kv: _rel(root, kv[0])):
        name = manifest.get("name")
        deps: set[str] = set()
        for k in _DEP_KEYS:
            if isinstance(manifest.get(k), dict):
                deps |= set(manifest[k])
        rp = pdir.resolve()
        model.packages.append(Package(
            dir=pdir, rel=_rel(root, pdir),
            name=name if isinstance(name, str) else None,
            manifest=manifest, deps=deps,
            workspace=rp in ws_dirs and rp != resolved_root,
        ))

    for pkg in model.packages:
        if pkg.workspace and pkg.name:
            entry = _entry_for(pkg)
            if entry:
                model.workspace_entries[pkg.name] = _rel(root, entry)

    model.files = sorted(_rel(root, p) for p in sources)
    for reason in (R_DIR, R_MIN, R_BIG):
        n = model.excluded.get(reason, 0)
        if n:
            model.notes.append(f"excluded {n} JS/TS files ({reason})")
    return model


def package_of(model: ProjectModel, rel: str) -> Package | None:
    best: Package | None = None
    for pkg in model.packages:
        prefix = pkg.rel
        if prefix == "" or rel == prefix or rel.startswith(prefix + "/"):
            if best is None or len(pkg.rel) > len(best.rel):
                best = pkg
    return best
