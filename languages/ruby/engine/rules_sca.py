"""Supply chain rules for Ruby: RB-SCA-001..005.

Text only: the Gemfile(s), lockfile(s) and `.ruby-version` of the application, against a bundled and dated table
(`data/rb_advisories.json`) that is never updated at scan time. RB-SCA-001 and 002 are certain only for a version the
lockfile (or an exact pin) states; a requirement, a development-only gem or an unread Gemfile makes them REVIEW.
Every run says in a note how far known vulnerabilities were looked for.
"""
from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from core.models import Finding
from languages.ruby.engine import deps
from languages.ruby.engine import gem_versions as gv
from languages.ruby.engine.findings import rb_finding

TABLE_PATH = Path(__file__).parent / "data" / "rb_advisories.json"
REVIEW = "REVIEW"
_DEV_GROUPS = {"development", "test"}
_RAILS_PARTS = ("actionpack", "actionview", "activerecord", "activestorage", "activesupport")
_RANK = {"low": 0, "medium": 1, "high": 2}
_GIT_HOSTS = {"github": "https://github.com/", "gist": "https://gist.github.com/", "bitbucket": "https://bitbucket.org/"}


def load_table(path: Path | None = None) -> tuple[dict | None, list[str]]:
    """The bundled table, or None with the reason it cannot be used."""
    try:
        data = json.loads(Path(path or TABLE_PATH).read_text(encoding="utf-8"))
        date.fromisoformat(data["as_of"])
        for kind in ("rails", "ruby"):
            for series, end in data["eol"][kind]["series"]:
                date.fromisoformat(end)
                if gv.parse(series) is None:
                    raise ValueError(series)
        for row in data["advisories"]:
            if not all(row[k] for k in ("id", "gem", "severity", "url", "summary", "patched")) or any(
                    gv.interval(r.split(",")) is None for r in row["patched"] + row["unaffected"]):
                raise ValueError(row["id"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as ex:
        return None, [f"Ruby advisory table could not be read ({type(ex).__name__}); no gem or version was checked "
                      "for RB-SCA-001 or RB-SCA-002"]
    return data, []


def affected(row: dict, version: str) -> bool:
    parsed = gv.parse(version)
    return parsed is not None and not any(gv.satisfies(parsed, r) for r in row["patched"] + row["unaffected"])


def _all_affected(row: dict, requirements: list[str]) -> bool:
    """Every version the requirement allows is affected (False when that cannot be told, or nothing is allowed)."""
    allowed = gv.interval(requirements)
    if not requirements or allowed is None or gv.is_empty(allowed):
        return False
    return not any(gv.overlaps(allowed, gv.interval(r.split(","))) for r in row["patched"] + row["unaffected"])


def _redact(url: str) -> str:
    return re.sub(r"(?<=://)[^/@\s]+@", "***@", url)


def _plaintext(url: str | None) -> bool:
    return bool(url) and url.lower().startswith(("http://", "git://"))


def check(project, table: dict | None, today: date) -> tuple[list[Finding], list[str]]:
    """(findings, notes). Without a table only the source, pinning and lockfile rules run."""
    findings: list[Finding] = []
    notes: list[str] = []
    checked, unchecked = False, []
    apps = deps.applications(project.root)
    for app in apps:
        one = _App(project, app, table, today, findings, notes)
        one.run()
        if one.lock is not None and one.lock.specs:
            checked = True
        elif one.lock is not None:
            unchecked.append(f"`{app.lockfile}` lists no gem version")
        else:
            unchecked.append(f"`{app.lockfile}` could not be read" if app.lockfile else
                             f"there is no lockfile next to `{app.gemfile}`, so the installed versions are not known")
    return findings, _coverage(table, checked, unchecked, bool(apps)) + notes


def _coverage(table: dict | None, checked: bool, unchecked: list[str], any_app: bool) -> list[str]:
    """How far known vulnerabilities were looked for. It speaks for the built-in rules only: `--sca` reports its own
    state in its own result."""
    def not_checked(reason: str) -> str:
        return (f"Ruby dependencies: known vulnerabilities were not checked by the built-in rules: {reason}. "
                "Use --sca for a full check; its own result says whether it ran.")
    if table is None:
        return [not_checked("the advisory list could not be read")]
    if not table["advisories"]:
        return [not_checked("the built-in advisory list is empty")]
    if not any_app:
        return [not_checked("no Gemfile or lockfile was found")]
    out = []
    if checked:
        out.append("Ruby dependencies: known vulnerabilities were checked against a short built-in list of "
                   f"{len(table['advisories'])} advisories, last checked {table['as_of']}; not a full check, use --sca.")
    if unchecked:
        more = f" (and {len(unchecked) - 5} more)" if len(unchecked) > 5 else ""
        out.append(not_checked("; ".join(unchecked[:5]) + more + ". Only a Gemfile requirement that allows no fixed "
                               "version of a listed gem is reported there"))
    return out


class _App:
    def __init__(self, project, app: deps.App, table: dict | None, today: date, findings: list, notes: list):
        self.project, self.app, self.table, self.today = project, app, table, today
        self.findings, self.notes = findings, notes
        self.gemfile = deps.read_gemfile(project, app.gemfile) if app.gemfile else None
        self.lock = deps.read_lock(project.root, app.lockfile) if app.lockfile else None
        if app.lockfile and (self.lock is None or not (self.lock.specs or self.lock.dependencies or self.lock.remotes)):
            project.gap(app.lockfile, 1, "lockfile could not be read: no locked version was checked")
            self.lock = None
        if self.lock is not None and self.lock.conflict:
            project.gap(app.lockfile, self.lock.conflict, "lockfile has an unresolved merge conflict: both sides were read")
        self.gems = self.gemfile.gems if self.gemfile else []
        self.unread = bool(self.gemfile and self.gemfile.unread)
        self.prod, self.dev = self._reachable()
        self.dot_ruby = (deps.read_text(project.root, self._at(".ruby-version")) or "").strip()

    def _at(self, name: str) -> str:
        return f"{self.app.folder}/{name}" if self.app.folder else name

    def _add(self, rule: str, severity: str, title: str, text: str, file: str, line: int, reasons=()) -> None:
        if self.lock is not None and self.lock.conflict and file == self.lock.rel:
            reasons = [*reasons, "the lockfile has an unresolved merge conflict"]
        if reasons:
            text += " REVIEW: " + "; ".join(dict.fromkeys(reasons)) + "."
        self.findings.append(rb_finding(rule, severity, title, text, file, line,
                                        confidence=REVIEW if reasons else None))

    def run(self) -> None:
        if self.table is not None:
            self.advisories()
            self.end_of_life()
        self.sources()
        self.pinning()
        self.lockfile_state()

    # -- which gems ship -----------------------------------------------------------------------------------------------
    def _closure(self, roots: set[str]) -> set[str]:
        seen: set[str] = set()
        stack = list(roots)
        while stack:
            name = stack.pop()
            if name not in seen:
                seen.add(name)
                for spec in (self.lock.specs.get(name, []) if self.lock else []):
                    stack += spec.deps
        return seen

    def _reachable(self) -> tuple[set[str], set[str]]:
        """Gems reached from a production root, and from a development/test-only root."""
        dev_only = {g.name for g in self.gems if g.groups and g.groups <= _DEV_GROUPS}
        dev_only -= {g.name for g in self.gems if not (g.groups and g.groups <= _DEV_GROUPS)}
        listed = {g.name for g in self.gems} | set(self.lock.dependencies if self.lock else ())
        return self._closure(listed - dev_only), self._closure(dev_only)

    def _group_doubt(self, name: str) -> list[str]:
        if name in self.prod:
            return []
        if name in self.dev:
            return ["the gem is only used by the development or test groups"]
        if self.unread:
            return ["part of the Gemfile could not be read, so the group of the gem is not known"]
        return []

    # -- SCA-001 -------------------------------------------------------------------------------------------------------
    def advisories(self) -> None:
        if self.lock is not None:
            for name, specs in sorted(self.lock.specs.items()):
                self._locked(name, specs)
        else:
            for gem in self.gems:
                self._required(gem)

    def _locked(self, name: str, specs: list[deps.Spec]) -> None:
        rows = [r for r in self.table["advisories"] if r["gem"] == name]
        if not rows:
            return
        if any(gv.parse(s.version) is None for s in specs):
            self.notes.append(f"Ruby dependencies: known vulnerabilities were not checked for `{name}`: its version in "
                              f"{self.lock.rel} could not be read.")
        hits: list[tuple[dict, list[str], deps.Spec]] = []
        for row in rows:
            for spec in specs:
                if not affected(row, spec.version) or (row.get("platform") and row["platform"] not in spec.platform):
                    continue
                reasons = self._row_doubt(row)
                if reasons is not None:
                    hits.append((row, reasons, spec))
                    break
        if not hits:
            return
        spec = hits[0][2]
        doubts = self._group_doubt(name)
        direct = [g for g in self.gems if g.name == name]
        if spec.section != "GEM":
            doubts.append("the gem comes from git or a local path, so its code may differ from the released version")
        if any(g.reqs and not g.conditional and gv.parse(spec.version) is not None
               and not all(gv.satisfies(gv.parse(spec.version), r) for r in g.reqs) for g in direct):
            doubts.append("the lockfile version does not satisfy the Gemfile requirement, so another version may be "
                          "installed")
        if all(reasons for _row, reasons, _spec in hits):
            doubts += [r for _row, reasons, _spec in hits for r in reasons]
        self._report(f"gem {name} {spec.version}", [(row, reasons) for row, reasons, _spec in hits],
                     f"Locked version {spec.version} of `{name}` is in an affected range.",
                     self.lock.rel, spec.line, doubts)

    def _row_doubt(self, row: dict) -> list[str] | None:
        """Why this advisory needs a human for this project; None when it cannot apply."""
        reasons = [row["review"]] if row.get("review") else []
        if below := row.get("ruby_below"):
            stated = self._ruby_statements()
            if not stated:
                reasons.append(f"it applies only to Ruby before {below}, and the Ruby version is not known")
            elif all(gv.cmp(v, gv.parse(below)) >= 0 for v, *_ in stated):
                return None
            elif any(gv.cmp(v, gv.parse(below)) >= 0 for v, *_ in stated):
                reasons.append(f"it applies only to Ruby before {below}, and the project states more than one version")
        have = set(self.lock.specs if self.lock else ()) | {g.name for g in self.gems}
        if row.get("mitigated_by") in have:
            reasons.append(f"`{row['mitigated_by']}` is present, which is the advisory's mitigation")
        if row.get("needs_gem") and row["needs_gem"] not in have and "rails" not in have:
            reasons.append("the advisory describes a Rails application, and Rails was not found")
        return reasons

    def _report(self, what: str, hits: list, lead: str, file: str, line: int, doubts: list[str]) -> None:
        hits = sorted(hits, key=lambda h: bool(h[1]))     # the ones without a condition first
        parts = [f"{row['id']}: {row['summary']}" + (f" ({'; '.join(why)})" if why else "")
                 + f" -- {row['url']}; fixed in {' or '.join(row['patched'])}." for row, why in hits]
        severity = max((row["severity"] for row, why in hits if not why or doubts), key=_RANK.get, default="medium")
        self._add("RB-SCA-001", severity, f"Vulnerable {what}: {', '.join(row['id'] for row, _ in hits)}",
                  f"{lead} {' '.join(parts)} The bundled list is short (last checked {self.table['as_of']}); run --sca "
                  "for full matching.", file, line, doubts)

    def _required(self, gem: deps.Gem) -> None:
        """No lockfile: only a requirement that allows no fixed version is reported."""
        if not gem.reqs or gem.git or gem.path:
            return
        names = _RAILS_PARTS if gem.name == "rails" else (gem.name,)
        hits = []
        for row in self.table["advisories"]:
            if row["gem"] in names and not row.get("platform") and _all_affected(row, gem.reqs):
                reasons = self._row_doubt(row)
                if reasons is not None:
                    hits.append((row, reasons))
        if not hits:
            return
        doubts = ["there is no lockfile, so the installed version is not known"]
        if gem.groups and gem.groups <= _DEV_GROUPS:
            doubts.append("the gem is only used by the development or test groups")
        self._report(f"requirement for {', '.join(sorted({row['gem'] for row, _ in hits}))}", hits,
                     f"Every version that `{gem.name}` {', '.join(gem.reqs)} allows is in an affected range.",
                     gem.file, gem.line, doubts)

    # -- SCA-002 -------------------------------------------------------------------------------------------------------
    def _ruby_statements(self) -> list[tuple[gv.Version, str, int, str]]:
        """Every place that states one exact MRI version: (version, file, line, where)."""
        gemfile, lock = self.gemfile, self.lock
        if ((gemfile and gemfile.ruby_engine not in (None, "ruby")) or (lock and lock.ruby_engine)
                or (self.dot_ruby and not re.match(r"(?:ruby-)?\d", self.dot_ruby))):
            return []
        out = []
        if lock and lock.ruby and (v := gv.parse(lock.ruby[0])):
            out.append((v, lock.rel, lock.ruby[1], "RUBY VERSION in the lockfile"))
        if gemfile and gemfile.ruby and len(gemfile.ruby) == 1:
            if m := re.fullmatch(r"\s*=?\s*(\d+\.\d+(?:\.\d+)?)", gemfile.ruby[0]):
                out.append((gv.parse(m.group(1)), gemfile.rel, gemfile.ruby_line, "the `ruby` line of the Gemfile"))
        if m := re.match(r"(?:ruby-)?(\d+\.\d+(?:\.\d+)?)", self.dot_ruby):
            out.append((gv.parse(m.group(1)), self._at(".ruby-version"), 1, ".ruby-version"))
        return out

    def _ended(self, kind: str, version: gv.Version) -> tuple[str, str] | None:
        """(series, end date) when the series of `version` is past its published end."""
        rows = self.table["eol"][kind]["series"]
        release = (version[0] + (0, 0))[:2]
        for series, end in rows:
            have = (gv.parse(series)[0] + (0, 0))[:2]
            # a release older than the oldest row ended no later than that row
            if release == have or (series == rows[0][0] and release < have):
                if date.fromisoformat(end) < self.today:
                    return (series if release == have else f"pre-{series}"), end
                return None
        return None

    def _requirement_ended(self, kind: str, requirements: list[str]) -> tuple[str, str] | None:
        """(series, end date) when every version the requirement allows is in an ended series."""
        allowed = gv.interval(requirements)
        if not requirements or allowed is None or gv.is_empty(allowed) or allowed[2] is None:
            return None
        rows = self.table["eol"][kind]["series"]
        live = [s for s, end in rows if date.fromisoformat(end) >= self.today]
        if live:
            first_live = gv.parse(live[0])
        else:
            last = (gv.parse(rows[-1][0])[0] + (0, 0))[:2]
            first_live = ((last[0], last[1] + 1), ())
        if gv.overlaps(allowed, (first_live, True, None, True)):
            return None
        below = [(s, end) for s, end in rows if gv.cmp(gv.parse(s), allowed[2]) < (1 if allowed[3] else 0)]
        return below[-1] if below else (f"pre-{rows[0][0]}", rows[0][1])

    def _eol(self, kind: str, what: str, end: tuple[str, str], file: str, line: int, lead: str, reasons) -> None:
        when = "no later than" if end[0].startswith("pre-") else "on"
        self._add("RB-SCA-002", "medium", f"End-of-life {what}",
                  f"{lead} The {kind.title()} {end[0]} series reached its published end of life {when} {end[1]} "
                  f"({self.table['eol'][kind]['source']}), so it gets no more security fixes.", file, line, reasons)

    def end_of_life(self) -> None:
        self._eol_rails()
        stated = self._ruby_statements()
        ended = [(s, self._ended("ruby", s[0])) for s in stated]
        hit = next(((s, e) for s, e in ended if e), None)
        if hit:
            (version, file, line, where), end = hit
            reasons = [] if all(e for _s, e in ended) else ["the project states a supported Ruby version elsewhere"]
            number = ".".join(map(str, version[0]))
            self._eol("ruby", f"Ruby {number}", end, file, line, f"Ruby {number} is stated by {where}.", reasons)
        elif not stated and self.gemfile and self.gemfile.ruby and self.gemfile.ruby_engine in (None, "ruby"):
            if end := self._requirement_ended("ruby", self.gemfile.ruby):
                self._eol("ruby", "Ruby requirement", end, self.gemfile.rel, self.gemfile.ruby_line,
                          f"Every Ruby version that {', '.join(self.gemfile.ruby)} allows has ended.",
                          ["the version is known only from a requirement"])

    def _eol_rails(self) -> None:
        if self.lock is not None:
            for name in ("rails", "railties"):
                for spec in self.lock.specs.get(name, [])[:1]:
                    version = gv.parse(spec.version)
                    if version and (end := self._ended("rails", version)):
                        reasons = self._group_doubt(name)
                        if spec.section != "GEM":
                            reasons.append("Rails comes from git or a local path, which may carry its own fixes")
                        self._eol("rails", f"Rails {spec.version}", end, self.lock.rel, spec.line,
                                  f"The lockfile has `{name}` {spec.version}.", reasons)
                    return
        for gem in self.gems:
            if gem.name == "rails" and gem.reqs and not gem.git and not gem.path:
                if end := self._requirement_ended("rails", gem.reqs):
                    self._eol("rails", "Rails requirement", end, gem.file, gem.line,
                              f"Every Rails version that {', '.join(gem.reqs)} allows has ended.",
                              ["the version is known only from a requirement"])
                return

    # -- SCA-003 / 005 -------------------------------------------------------------------------------------------------
    def sources(self) -> None:
        seen: set[str] = set()

        def plain(url: str | None, what: str, file: str, line: int, reasons: list[str]) -> None:
            if not _plaintext(url) or url.rstrip("/") in seen:
                return
            seen.add(url.rstrip("/"))
            shown = _redact(url)
            self._add("RB-SCA-003", "medium", f"Gems fetched without TLS: {shown}",
                      f"{what} `{shown}` is not encrypted or authenticated, so anyone on the network path can replace "
                      "the code that is installed. Use https:// or ssh.", file, line, reasons)

        if self.gemfile:
            for s in self.gemfile.sources:
                plain(s.url, "Gem source", s.file, s.line,
                      ["the source is only used under a condition"] if s.conditional else [])
            for g in self.gems:
                reasons = self._group_doubt(g.name) + (["the gem is only used under a condition"] if g.conditional else [])
                plain(g.git, "Git remote", g.file, g.line, reasons)
                plain(g.source, "Gem source", g.file, g.line, reasons)
        if self.lock:
            for r in self.lock.remotes:
                if r.kind in ("GEM", "GIT"):
                    plain(r.url, "Lockfile remote", self.lock.rel, r.line, [])
        if self.gemfile:
            self._two_sources()

    def _two_sources(self) -> None:
        top: dict[str, deps.Source] = {}
        sure: dict[str, deps.Source] = {}
        for s in self.gemfile.sources:
            if not s.block:
                top.setdefault(s.url.rstrip("/"), s)
                if not s.conditional:
                    sure.setdefault(s.url.rstrip("/"), s)
        if len(top) < 2:
            return
        picked = list((sure if len(sure) > 1 else top).values())
        self._add("RB-SCA-005", "medium", "More than one global gem source",
                  f"The Gemfile has {len(picked)} global `source` lines "
                  f"({', '.join(_redact(s.url) for s in picked)}). Bundler may take a gem from any of them, so a public "
                  "gem of the same name can replace a private one (dependency confusion). Keep one global source and "
                  "put the others in `source ... do` blocks.", picked[1].file, picked[1].line,
                  [] if len(sure) > 1 else ["the sources are under conditions that may exclude each other"])

    def pinning(self) -> None:
        pinned = {name for r in (self.lock.remotes if self.lock else []) if r.kind == "GIT" and r.revision
                  for name in r.names}
        for g in self.gems:
            if g.git and not g.ref and g.name not in pinned:
                kind, _, rest = g.git.partition(":")
                where = _GIT_HOSTS[kind] + rest if kind in _GIT_HOSTS else g.git
                self._add("RB-SCA-003", "low", f"Git gem {g.name} is not pinned",
                          f"`{g.name}` is taken from git ({_redact(where)}) without `ref:` or `tag:`, and no lockfile "
                          "records the revision, so each install may get different code.", g.file, g.line,
                          ["whether others can change the branch is not known"])

    # -- SCA-004 -------------------------------------------------------------------------------------------------------
    def lockfile_state(self) -> None:
        if self.gemfile is None or self.gemfile.gemspec or self.app.library:
            return
        if self.lock is None:
            if not self.app.lockfile:
                self._add("RB-SCA-004", "medium", "Application without a Gemfile.lock",
                          f"`{self.gemfile.rel}` has no lockfile next to it, so the versions that get installed are not "
                          "fixed and cannot be checked.", self.gemfile.rel, 1,
                          ["the lockfile may be left out of the files that were scanned"])
            return
        have = set(self.lock.dependencies) | set(self.lock.specs)
        missing = [g for g in self.gems if not g.conditional and g.name not in have]
        if missing:
            names = ", ".join(f"`{g.name}`" for g in missing[:10])
            self._add("RB-SCA-004", "low", "Lockfile is out of step with the Gemfile",
                      f"{names}{' and more' if len(missing) > 10 else ''}: named in the Gemfile but not in "
                      f"{self.lock.rel}.", missing[0].file, missing[0].line,
                      ["the lockfile may belong to another Gemfile or be older than it"])
