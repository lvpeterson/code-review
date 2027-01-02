"""Generates a single self-contained HTML report.

Each route renders as a collapsible card; expanding it shows the full
handler source (file, line numbers, and a jump-to-IDE link) plus whatever
baseline findings were raised against it. No external assets/CDNs -- this
needs to open straight from disk, including on an air-gapped machine.
"""
from __future__ import annotations

import contextvars
import functools
import hashlib
import html
import itertools
import json
import re
from datetime import datetime
from pathlib import Path

from pygments import highlight as pygments_highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name, get_lexer_for_filename
from pygments.util import ClassNotFound

from core.models import EntryPoint, Finding, Route, ScanResult
from core.allowlist import MISSING_AUTH_IDS
from core.owasp_isr import ISR_TITLES, isr_code
from core.owasp_web import TITLES as OWASP_TITLES
from core.paths import extract_path_param_names
from core.sarif_report import build_sarif
from core.secret_masking import Masker
from core.snippet_secrets import has_credentials, setup_py_hidden
from core.unknown_auth import count_text, from_tests, route_text, summary_lines

_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
_SEVERITY_LABEL = {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
_ROUTE_SORT_RANK = {**_SEVERITY_RANK, "clean": 4}  # "clean" only applies to routes, never to a Finding
_METHOD_ORDER = {"GET": 0, "POST": 1, "PUT": 2, "PATCH": 3, "DELETE": 4, "OPTIONS": 5, "HEAD": 6}

# night-owl's own background (#011627) already sits in the same navy family
# as this report's palette, so its token colors blend in once we force the
# background transparent below and let our own --surface show through.
_PYGMENTS_STYLE = "night-owl"
# SQL (Oracle PL/SQL and T-SQL alike) uses the "sql" lexer. Pygments' "tsql" lexer would need the
# scan's framework passed to every snippet renderer (the lexer is chosen from the language and the
# file name only) and would have to override the lexer that a .sql file name already gives, so
# the T-SQL snippets keep "sql".
_LEXER_NAME_BY_LANGUAGE = {"python": "python", "java": "java", "javascript": "javascript", "sql": "sql"}


def _get_lexer(language: str, filename: str):
    try:
        lexer = get_lexer_for_filename(filename, stripnl=False)
        # SQL delivered as .txt maps to Pygments' plain-text lexer -- prefer
        # the scan's own language when there is one.
        if lexer.name != "Text only" or language not in _LEXER_NAME_BY_LANGUAGE:
            return lexer
    except ClassNotFound:
        pass
    name = _LEXER_NAME_BY_LANGUAGE.get(language)
    if name:
        try:
            return get_lexer_by_name(name, stripnl=False)
        except ClassNotFound:
            pass
    return get_lexer_by_name("text", stripnl=False)


_MASKER: contextvars.ContextVar = contextvars.ContextVar("masker", default=None)   # of the report being rendered


def _masker() -> Masker:
    return _MASKER.get() or Masker()


def _esc(value: object, words=()) -> str:
    """Text for the page, with its secrets hidden."""
    return html.escape(_masker().text(str(value), words), quote=True)


def _esc_name(value: object) -> str:
    """A file name, or a link to a file: shown as it is."""
    return html.escape(str(value), quote=True)


def _shown_lines(target_path: Path, file_rel: str, numbered: list) -> list:
    """Numbered lines of a file, with their secrets hidden before they are highlighted."""
    path = target_path / file_rel
    masked = _masker().lines(path, file_rel, _file_lines(path), numbered[0][0], numbered[-1][0])
    return [(n, text) for (n, _), text in zip(numbered, masked)]


def _worst_severity(findings: list[Finding]) -> str:
    if not findings:
        return "clean"
    return min(findings, key=lambda f: _SEVERITY_RANK.get(f.severity, 9)).severity


def _is_auth_finding(finding: Finding) -> bool:
    # DNL-AUTHZ-* (.NET) and JS-AUTHZ-* (JS/TS) are the engine equivalents of AUTH-*.
    return finding.check_id.startswith(("AUTH-", "DNL-AUTHZ-", "JS-AUTHZ-"))


def _non_auth_findings_for_route(route: Route, findings: list[Finding]) -> list[Finding]:
    """Findings tied to `route`, excluding the AUTH-* family -- those live
    exclusively in the Authentication tab now (see `_render_auth_tab`), so
    a route card's border color/sort rank/tag list should reflect only its
    input/validation findings, matching what's actually visible on it.
    """
    return [f for f in findings if f.route is route and not _is_auth_finding(f)]


def _vscode_uri(target_path: Path, file_rel: str, line: int) -> str:
    full = (target_path / file_rel).resolve()
    return f"vscode://file/{str(full).replace(chr(92), '/')}:{line}"


@functools.lru_cache(maxsize=8)
def _file_lines(full_path: Path) -> list[str]:
    """Split once per file per report -- a large file (e.g. an 80MB SQL dump
    delivered as .txt) can carry hundreds of findings, and re-reading it for
    each snippet dominated render time. Cleared at the start of render_html
    so a long-lived process never serves a stale copy. OSError propagates
    (and isn't cached)."""
    return full_path.read_text(encoding="utf-8", errors="ignore").split("\n")


def _read_lines(target_path: Path, file_rel: str, start: int, end: int) -> tuple[list[tuple[int, str]], str | None]:
    try:
        lines = _file_lines(target_path / file_rel)
    except OSError as exc:
        return [], f"couldn't read {file_rel}: {exc}"

    start = max(1, start)
    end = min(len(lines), end)
    if start > end:
        return [], "line range out of bounds"
    return [(n, lines[n - 1]) for n in range(start, end + 1)], None


def _highlight_params(highlighted_html: str, param_names: list[str]) -> str:
    """Mark every occurrence of a route's path-parameter names in already
    syntax-highlighted Pygments output -- pure visual aid pointing at where
    user-controlled input enters the handler, not a claim about what
    happens to it afterward (no dataflow/sink tracing here).

    Works by matching Pygments' own per-identifier <span> tags exactly --
    every name reference (python "n", java "n", javascript "nx", ...) is
    already wrapped in its own complete <span class="...">exact_text</span>,
    so anchoring on that (rather than a raw substring search over the HTML)
    guarantees this only ever marks whole-identifier matches. It naturally
    can't match text inside a string or comment token, since those spans
    contain the surrounding quote characters/comment marker too and so
    never have content exactly equal to a bare parameter name.
    """
    names = {n for n in param_names if n}
    if not names:
        return highlighted_html

    pattern = re.compile(
        r'<span class="([^"]*)">(' + "|".join(re.escape(n) for n in names) + r")</span>"
    )
    return pattern.sub(
        r'<span class="\1 param-highlight" title="path parameter -- user-controlled input">\2</span>',
        highlighted_html,
    )


def _render_code_block(target_path: Path, route: Route, language: str) -> str:
    source_file = route.source_file or route.file
    start = route.source_start_line
    end = route.source_end_line
    unresolved = start is None or end is None

    if unresolved:
        # Couldn't resolve the handler's full body -- fall back to just the
        # registration line so there's still something to look at.
        start = end = route.line

    numbered_lines, error = _read_lines(target_path, source_file, start, end)
    ide_link = _vscode_uri(target_path, source_file, route.line)

    header = f"""
    <div class="code-header">
      <span class="code-path">{_esc_name(source_file)}:{route.line}</span>
      <a class="ide-link" href="{_esc_name(ide_link)}">open in editor &rarr;</a>
    </div>"""

    if error:
        return header + f'<p class="code-error">{_esc_name(error)}</p>'
    note = '<p class="code-note">handler body not automatically resolved -- showing the registration line only.</p>' if unresolved else ""

    code_text = "\n".join(text for _, text in _shown_lines(target_path, source_file, numbered_lines))
    hl_lines = [route.line - start + 1] if start <= route.line <= end else []
    formatter = HtmlFormatter(
        style=_PYGMENTS_STYLE,
        linenos="inline",
        linenostart=start,
        hl_lines=hl_lines,
    )
    highlighted = pygments_highlight(code_text, _get_lexer(language, source_file), formatter)
    # Union the URL-side placeholder names with each param's actual code
    # identifier -- they diverge whenever an explicit binding is used
    # (Spring: `@PathVariable("order-id") Long orderId`), and only the code
    # identifier ever appears as a bare token in the handler body; the
    # URL-side name shows up only inside an annotation's string literal.
    highlight_names = list(dict.fromkeys(extract_path_param_names(route.path) + route.path_variable_binding_names))
    highlighted = _highlight_params(highlighted, highlight_names)

    return header + note + f'<div class="code-block">{highlighted}</div>'


def _render_entry_point_code_block(target_path: Path, entry_point: EntryPoint, language: str) -> str:
    """Same shape as `_render_code_block`, minus the path-param highlighting
    -- an entry point has no URL/path params to underline.
    """
    source_file = entry_point.file
    start = entry_point.source_start_line
    end = entry_point.source_end_line
    unresolved = start is None or end is None

    if unresolved:
        start = end = entry_point.line

    numbered_lines, error = _read_lines(target_path, source_file, start, end)
    ide_link = _vscode_uri(target_path, source_file, entry_point.line)

    header = f"""
    <div class="code-header">
      <span class="code-path">{_esc_name(source_file)}:{entry_point.line}</span>
      <a class="ide-link" href="{_esc_name(ide_link)}">open in editor &rarr;</a>
    </div>"""

    if error:
        return header + f'<p class="code-error">{_esc_name(error)}</p>'
    note = '<p class="code-note">handler body not automatically resolved -- showing the registration line only.</p>' if unresolved else ""

    code_text = "\n".join(text for _, text in _shown_lines(target_path, source_file, numbered_lines))
    hl_lines = [entry_point.line - start + 1] if start <= entry_point.line <= end else []
    formatter = HtmlFormatter(
        style=_PYGMENTS_STYLE,
        linenos="inline",
        linenostart=start,
        hl_lines=hl_lines,
    )
    highlighted = pygments_highlight(code_text, _get_lexer(language, source_file), formatter)

    return header + note + f'<div class="code-block">{highlighted}</div>'


def _render_finding(finding: Finding) -> str:
    words = _masker().words(finding.file, finding.line)
    return f"""
    <div class="finding sev-{_esc(finding.severity)}">
      <span class="finding-tag">{_esc(finding.check_id)}</span>
      <span class="finding-sev">{_esc(_SEVERITY_LABEL.get(finding.severity, finding.severity))}</span>
      <p class="finding-title">{_esc(finding.title, words)}</p>
      <p class="finding-desc">{_esc(finding.description, words)}</p>
    </div>"""


def _render_input_note(route: Route) -> str:
    """"user input: orderId (path) · region (query)" -- an always-present,
    quick-glance callout of every attacker-controlled value flowing into the
    handler, regardless of whether it looks like an object id (IDOR-001 only
    fires for id-like names) or is otherwise interesting. The code view
    already visually underlines path params on expand (see
    `_highlight_params`), but that requires opening the card and hovering;
    this puts the same fact in plain text at the top of the route body.
    Framework-agnostic: `route.path` template params and
    `route.extra_param_names` are populated by every analyzer, not just
    Spring's.
    """
    path_params = extract_path_param_names(route.path)
    if not path_params and not route.extra_param_names:
        return ""

    # `class_validated` is only ever set (to True/False, never left None) by
    # the Spring analyzer, so its presence is a cheap "this route came from
    # Spring" signal -- letting us label @RequestParam vs @RequestBody
    # precisely there while other frameworks fall back to the honest,
    # unresolved "query/body" label.
    is_spring_route = route.class_validated is not None

    parts = [f"{_esc(name)} (path)" for name in path_params]
    for name in route.extra_param_names:
        if name in route.request_body_validations:
            label = "body"
        elif is_spring_route:
            label = "query"
        else:
            label = "query/body"
        parts.append(f"{_esc(name)} ({label})")

    return f'<p class="input-note">user input: {" &middot; ".join(parts)}</p>'


def _render_validation_note(route: Route) -> str:
    """"validation: @Validated (class-wide) · orderId: @Positive · dto (body): @Valid"
    -- a quick-glance line, parallel to `_render_input_note`, so a reviewer
    can see every half of Bean Validation coverage at once: is the class wired up to
    enforce @PathVariable/@RequestParam constraints, does each such param
    actually carry one, and does each @RequestBody param carry the @Valid
    that's needed to cascade into its own field constraints. Only rendered
    when the analyzer populated `param_validations`/`request_body_validations`
    (currently just Spring); silently omitted for every other framework.

    The class-wide @Validated label is shown whenever this is a Spring route
    at all (`class_validated is not None`), even on a route with only a
    @RequestBody param and no @PathVariable/@RequestParam -- otherwise a
    body-only route with no @Valid shows just "dto (body): NOT @Valid" with
    no visible connection to the class annotation sitting right above it in
    the code, which reads as a false positive to anyone who (reasonably)
    assumes class-level @Validated covers @RequestBody too. It doesn't --
    the two are unrelated mechanisms -- so showing both side by side here
    makes that explicit instead of leaving it to the finding text alone.
    """
    if not route.param_validations and not route.request_body_validations:
        return ""

    parts: list[str] = []
    gap = False

    if route.class_validated is not None:
        class_label = "@Validated (class-wide)" if route.class_validated else "NOT @Validated"
        parts.append(class_label)

    if route.param_validations:
        gap = gap or (any(anns for anns in route.param_validations.values()) and not route.class_validated)
        parts += [
            f"{_esc(name)}{' (body)' if name in route.request_body_validations else ''}: "
            f"{' '.join('@' + _esc(a) for a in anns) if anns else 'no constraint'}"
            for name, anns in sorted(route.param_validations.items())
        ]

    if route.request_body_validations:
        gap = gap or any(not has_valid for has_valid in route.request_body_validations.values())
        parts += [
            f"{_esc(name)} (body): {'@Valid' if has_valid else 'NOT @Valid'}"
            for name, has_valid in sorted(route.request_body_validations.items())
        ]

    if not parts:
        return ""

    css_class = "validation-note validation-warn" if gap else "validation-note"
    return f'<p class="{css_class}">validation: {" &middot; ".join(parts)}</p>'


def _route_search_blob(route: Route) -> str:
    # masked before it is lowered; the file name stays as it is, so it can be searched for
    masker = _masker()
    parts = [masker.text(route.path), masker.text(route.handler_name), route.file, " ".join(route.methods)]
    return _esc_name(" ".join(parts).lower())


_TEST_BADGE = '<span class="badge" title="Only test code makes this route">from test code</span>'


def _render_route(route: Route, findings: list[Finding], target_path: Path, language: str, route_id: str) -> str:
    route_findings = _non_auth_findings_for_route(route, findings)
    worst = _worst_severity(route_findings)

    method_badges = "".join(f'<span class="method m-{_esc(m.lower())}">{_esc(m)}</span>' for m in route.methods)
    methods_attr = " ".join(m.lower() for m in route.methods)
    test_attr = ' data-test="1"' if from_tests(route) else ""
    finding_tags = (_TEST_BADGE if test_attr else "") + "".join(
        f'<span class="tag sev-{_esc(f.severity)}">{_esc(f.check_id)}</span>' for f in route_findings
    )
    input_html = _render_input_note(route)
    validation_html = _render_validation_note(route)

    findings_html = "".join(_render_finding(f) for f in route_findings) or '<p class="no-findings">No baseline findings on this route.</p>'
    code_html = _render_code_block(target_path, route, language)

    return f"""
      <details class="route-card sev-{worst}" data-severity="{worst}" data-methods="{_esc(methods_attr)}" data-file="{_esc_name(route.file)}"{test_attr} data-search="{_route_search_blob(route)}">
        <summary>
          <input type="checkbox" class="review-toggle" data-item-id="{_esc(route_id)}" title="Mark reviewed" aria-label="Mark this route reviewed">
          <span class="methods">{method_badges}</span>
          <span class="path">{_esc(route.path)}</span>
          <span class="handler">{_esc(route.handler_name)}</span>
          <span class="tags">{finding_tags}</span>
        </summary>
        <div class="route-body">
          {input_html}
          {validation_html}
          <div class="findings">{findings_html}</div>
          {code_html}
        </div>
      </details>"""


def _render_group(result: ScanResult, target_path: Path, route_ids: itertools.count) -> str:
    # Worst-first by default -- the JS "Sort by" control lets the reader
    # reorder interactively, but the first thing anyone sees on open should
    # already be what needs attention most. AUTH-* findings are excluded
    # (see _non_auth_findings_for_route) since they no longer render on the
    # card at all -- sorting by a severity the reader can't see on this tab
    # would be confusing.
    sorted_routes = sorted(
        result.routes,
        key=lambda r: (from_tests(r), _ROUTE_SORT_RANK.get(
            _worst_severity(_non_auth_findings_for_route(r, result.findings)), 9
        )),
    )
    routes_html = "".join(
        _render_route(r, result.findings, target_path, result.language, f"route-{next(route_ids)}")
        for r in sorted_routes
    )
    notes_html = "".join(f'<p class="group-note">{_esc(n)}</p>' for n in result.notes)

    version_html = ""
    if result.framework_version:
        vfile, vline, vdescription = result.framework_version_source
        ide_link = _vscode_uri(target_path, vfile, vline)
        version_finding = next(
            (f for f in result.findings if f.check_id in ("CONFIG-003", "JAVA-SCA-002") and f.file.replace("\\", "/") == vfile.replace("\\", "/") and f.line == vline),
            None,
        )
        sev = version_finding.severity if version_finding else "info"
        version_html = (
            f'<a class="version-badge sev-{_esc(sev)}" href="{_esc_name(ide_link)}" '
            f'title="{_esc(vdescription)} ({_esc_name(vfile)}:{vline})">'
            f'{_esc(result.framework_version_label)} {_esc(result.framework_version)}</a>'
        )

    gaps_html = ""
    if result.analysis_gaps:
        items = "".join(
            f"<li>{_esc_name(gfile)}:{gline} -- {_esc(greason)}</li>" for gfile, gline, greason in result.analysis_gaps
        )
        gaps_html = (
            f'<details class="analysis-gaps"><summary>Analysis gaps ({len(result.analysis_gaps)})</summary>'
            f"<ul>{items}</ul></details>"
        )

    return f"""
    <section class="group" data-lang="{_esc(result.language)}">
      <h2 class="group-title">{_esc(result.language)} / {_esc(result.framework)}
        {version_html}
        <span class="count">{len(result.routes)} route{"s" if len(result.routes) != 1 else ""}{count_text(result.routes)}</span>
      </h2>
      {notes_html}
      {gaps_html}
      {routes_html or '<p class="no-findings">No routes extracted.</p>'}
    </section>"""


_SNIPPET_CONTEXT_LINES = 2
_CREDENTIAL_LINE = "# (line not shown: it holds a URL with credentials or a query string)"
_PYTHON_SUFFIXES = (".py", ".pyw", ".pyi")


@functools.lru_cache(maxsize=8)
def _hidden_lines(full_path: Path) -> frozenset | None:
    """The lines of a setup.py that are not quoted, or None for all of them. Cleared with ``_file_lines``."""
    got = setup_py_hidden("\n".join(_file_lines(full_path)))
    return None if got is None else frozenset(got)


def _without_secrets(target_path: Path, file_rel: str, numbered: list) -> list:
    """The snippet's lines, with those of a Python file that may hold a secret in a URL replaced."""
    name = file_rel.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not name.endswith(_PYTHON_SUFFIXES):
        return numbered
    if name == "setup.py":
        hidden = _hidden_lines(target_path / file_rel)
        return [(n, _CREDENTIAL_LINE if hidden is None or n in hidden else text) for n, text in numbered]
    return [(n, _CREDENTIAL_LINE if has_credentials(text) else text) for n, text in numbered]


# Every id of the Ruby `config` result. None of them gets a snippet: file and line are enough.
_RB_CONFIG_IDS = ("RB-AUTH-001", "RB-CFG-001", "RB-CFG-002", "RB-CFG-003", "RB-CFG-004", "RB-CFG-005", "RB-CRY-004",
                  "RB-DESER-001", "RB-LOG-001", "RB-LOG-005", "RB-SEC-001", "RB-SESS-001", "RB-XSS-004")
# Code rules whose own line can hold a key, a password or a token.
_RB_SECRET_LINE_IDS = ("RB-AUTH-002", "RB-AUTH-004", "RB-CRY-001", "RB-CRY-002")


def _render_finding_snippet(finding: Finding, target_path: Path, language: str) -> str:
    """A few lines either side of a project-wide finding's own line, with
    that line highlighted -- these have no route card to show the handler
    body in, so without this the only way to see the flagged code at all
    is the open-in-editor link. Silently omitted if the file can't be read
    (the file:line link above it still works).

    Python dependency and end-of-life findings get no snippet. In a setup.py the lines that
    may hold part of a secret URL are replaced, and in other Python files those with a URL
    that has credentials: package index and repository URLs can carry them. A .env file gets no
    snippet either: the lines beside the flagged one are secrets as well."""
    if Path(finding.file.replace("\\", "/")).name.startswith(".env"):
        return ""
    if finding.check_id in ("JAVA-SEC-001", "JAVA-CRY-003", "JAVA-CRY-004"):
        return ""     # the lines hold the secret that the finding only shows masked
    if finding.check_id.startswith("PY-SCA-") or (finding.check_id == "CONFIG-003" and language == "python"):
        return ""
    if finding.check_id in _RB_CONFIG_IDS + _RB_SECRET_LINE_IDS:
        return ""                       # settings files hold secrets
    start = finding.line - _SNIPPET_CONTEXT_LINES
    numbered_lines, error = _read_lines(target_path, finding.file, start, finding.line + _SNIPPET_CONTEXT_LINES)
    if error or not numbered_lines:
        return ""
    first = numbered_lines[0][0]
    # which lines are replaced is told from the file as it is; the others are shown masked
    kept = _without_secrets(target_path, finding.file, numbered_lines)
    masked = _shown_lines(target_path, finding.file, numbered_lines)
    numbered_lines = [shown if text == raw else (n, text)
                      for (n, raw), (_, text), shown in zip(numbered_lines, kept, masked)]
    code_text = "\n".join(text for _, text in numbered_lines)
    formatter = HtmlFormatter(
        style=_PYGMENTS_STYLE,
        linenos="inline",
        linenostart=first,
        hl_lines=[finding.line - first + 1],
    )
    highlighted = pygments_highlight(code_text, _get_lexer(language, finding.file), formatter)
    return f'<div class="code-block finding-snippet">{highlighted}</div>'


_OWASP_KEYS = ("2025", "2021", "api2023")


def _owasp_keys(finding: Finding) -> str:
    """Space-separated filter keys, e.g. "2025:A01 2021:A01 api2023:API5"."""
    return " ".join(f"{k}:{finding.owasp[k].split(':', 1)[0]}" for k in _OWASP_KEYS if k in finding.owasp)


def _render_standalone_finding(finding: Finding, target_path: Path, item_id: str, language: str = "") -> str:
    """A project-wide finding (route=None) -- these have nowhere to attach
    in the route-card view, so unlike `_render_finding` this includes its
    own file:line + "open in editor" link, plus a reviewed-toggle: these
    are exactly the checks most likely to need a human's "confirmed a
    false positive" pass (presence-only sink checks especially), and
    there can be many of them, so tracking progress the same way route
    cards already do matters here too.
    """
    ide_link = _vscode_uri(target_path, finding.file, finding.line)
    words = _masker().words(finding.file, finding.line)
    review_badge = (
        '<span class="finding-confidence" title="The check itself can\'t decide this one -- needs manual verification">review</span>'
        if finding.confidence == "REVIEW" else ""
    )
    isr = isr_code(finding.category)
    isr_badge = (
        f'<span class="finding-isr" title="OWASP Top 10 Infrastructure Security Risks: {_esc(finding.category)}">{_esc(isr)}</span>'
        if isr else ""
    )
    owasp_badges = "".join(
        f'<span class="finding-owasp" title="{_esc(label)}">{_esc(label.split(" ", 1)[0])}</span>'
        for label in (finding.owasp.get(k) for k in _OWASP_KEYS) if label
    )
    return f"""
    <div class="finding sev-{_esc(finding.severity)}" data-isr="{_esc(isr or '')}" data-owasp="{_esc(_owasp_keys(finding))}">
      <div class="finding-head">
        <input type="checkbox" class="review-toggle" data-item-id="{_esc(item_id)}" title="Mark reviewed" aria-label="Mark this finding reviewed">
        <span class="finding-tag">{_esc(finding.check_id)}</span>
        <span class="finding-sev">{_esc(_SEVERITY_LABEL.get(finding.severity, finding.severity))}</span>
        {isr_badge}
        {owasp_badges}
        {review_badge}
        <a class="ide-link finding-loc" href="{_esc_name(ide_link)}">{_esc_name(finding.file)}:{finding.line} &rarr;</a>
      </div>
      <p class="finding-title">{_esc(finding.title, words)}</p>
      <p class="finding-desc">{_esc(finding.description, words)}</p>
      {_render_finding_snippet(finding, target_path, language)}
    </div>"""


# Findings that can drive a per-route Authentication row: the missing-auth ids
# plus the Ruby engine's "could not be determined" finding.
_AUTH_ROW_IDS = MISSING_AUTH_IDS | {"RB-AUTHN-001", "RB-AUTHN-002"}


def _render_auth_route_row(route: Route, auth_finding: Finding | None, target_path: Path,
                           language: str = "") -> str:
    ide_link = _vscode_uri(target_path, route.file, route.line)
    methods_badges = "".join(f'<span class="method m-{_esc(m.lower())}">{_esc(m)}</span>' for m in route.methods)

    meta = route.meta or {}
    if meta.get("methods_unknown"):
        methods_badges += '<span class="badge" title="Allowed methods could not be resolved">methods unknown</span>'
    if meta.get("path_unknown"):
        methods_badges += ('<span class="badge" title="A wrapper builds the address: the prefix could not be read">'
                           'address may lack a prefix</span>')
    if from_tests(route):
        methods_badges += _TEST_BADGE
    if meta.get("unreached"):
        methods_badges += '<span class="badge" title="No include() chain from the root URLconf reaches this route">not reached from ROOT_URLCONF</span>'
    auth_state = meta.get("auth_state")
    auth_meta = route.meta.get("auth") if isinstance(route.meta, dict) else None
    # A language that also fills `auth_state` (Java) keeps the row below, which shows its reason.
    state = auth_meta.get("state") if isinstance(auth_meta, dict) and not auth_state else None
    # A finding of another language (.NET) names the action: its title says more than the general text.
    own_title = auth_finding.title if auth_finding is not None and not auth_finding.check_id.startswith("RB-") else ""
    if state == "unknown":
        # Never render an unresolved verdict as covered.
        status_sev = auth_finding.severity if auth_finding is not None else "medium"
        status_text = own_title or "unknown (REVIEW)"
        if auth_meta.get("why_unknown"):
            status_text += " -- " + route_text(auth_meta["why_unknown"])
    elif state == "unprotected":
        status_sev = auth_finding.severity if auth_finding is not None else "medium"
        status_text = own_title or "no authentication"
    elif state == "anonymous":
        status_sev = "info"
        status_text = "explicitly public"
    elif auth_state == "protected":
        status_sev = "clean"
        status_text = str(meta.get("auth_source") or "protected")
    elif auth_state == "unknown":
        status_sev = auth_finding.severity if auth_finding is not None else "low"
        unresolved = meta.get("auth_unresolved") or ""
        if isinstance(unresolved, (list, tuple, set)):
            unresolved = ", ".join(sorted(str(u) for u in unresolved))
        status_text = f"unresolved: {unresolved} (REVIEW)"
    elif auth_state:
        # Any other resolved state is never clean (only "protected" is).
        if route.explicit_access == "PermitAll":
            status_sev = "info"
            status_text = "explicitly public (@PermitAll)"
        elif auth_finding is not None:
            status_sev = auth_finding.severity
            status_text = auth_finding.title
        else:
            status_sev = "low"
            # a public page of plain PHP is normal: it is listed, and gets a finding only when it changes data,
            # loads a record the client names or has another finding
            status_text = ("unprotected (public page, listed without a login finding)" if language == "php"
                           else "unprotected (no finding linked -- allowlisted?)")
    elif route.auth_decorators:
        status_sev = "clean"
        status_text = ", ".join(f"@{d}" for d in route.auth_decorators)
    elif route.explicit_access == "PermitAll":
        status_sev = "info"
        status_text = "explicitly public (@PermitAll)"
    elif route.explicit_access == "DenyAll":
        status_sev = "info"
        status_text = "explicitly denied (@DenyAll)"
    elif auth_finding is not None:
        status_sev = auth_finding.severity
        status_text = auth_finding.title
    else:
        status_sev = "clean"
        status_text = "covered"

    words = _masker().words(auth_finding.file, auth_finding.line) if auth_finding is not None else ()
    return f"""
      <tr class="auth-row sev-{_esc(status_sev)}" data-severity="{_esc(status_sev)}" data-search="{_route_search_blob(route)}">
        <td>{methods_badges}</td>
        <td class="path">{_esc(route.path)}</td>
        <td class="handler">{_esc(route.handler_name)}</td>
        <td class="auth-status sev-{_esc(status_sev)}">{_esc(status_text, words)}</td>
        <td><a class="ide-link" href="{_esc_name(ide_link)}">{_esc_name(route.file)}:{route.line} &rarr;</a></td>
      </tr>"""


def _render_auth_tab(results: list[ScanResult], target_path: Path, item_ids: itertools.count) -> str:
    """The Authentication tab: every AUTH-* finding gathered in one place,
    split into project-wide config findings (AUTH-002/003/004/005 -- no
    single route to attach to) and a per-route table (AUTH-001, plus routes
    with no finding at all because they're already covered by a
    recognized annotation). Kept deliberately separate from the Routes tab
    so severity/sort there reflects only input/validation coverage, not a
    mix of two different concerns.
    """
    all_findings = [f for r in results for f in r.findings]
    project_findings = sorted(
        (f for f in all_findings if _is_auth_finding(f) and f.route is None),
        key=lambda f: _SEVERITY_RANK.get(f.severity, 9),
    )
    project_html = "".join(
        _render_standalone_finding(f, target_path, f"finding-{next(item_ids)}") for f in project_findings
    )

    global_auth_html = ""
    for result in results:
        if not result.global_auth_source:
            continue
        gfile, gline, gdescription = result.global_auth_source
        ide_link = _vscode_uri(target_path, gfile, gline)
        global_auth_html += f"""
      <p class="group-note global-auth-note">
        Global auth mechanism detected: <a class="ide-link" href="{_esc_name(ide_link)}">{_esc_name(gfile)}:{gline}</a>
        &mdash; {_esc(gdescription)}.
      </p>"""

    rows_html = ""
    total_routes = 0
    listed = [(result, route) for result in results for route in result.routes]
    for result, route in sorted(listed, key=lambda x: from_tests(x[1])):
        total_routes += 1
        auth_finding = next(
            (f for f in result.findings if f.check_id in _AUTH_ROW_IDS and f.route is route), None
        )
        rows_html += _render_auth_route_row(route, auth_finding, target_path, result.language)

    unknown_html = ""
    for result in results:
        lines = summary_lines(result.routes)
        if lines:
            items = "".join(f"<li>{_esc(line.strip())}</li>" for line in lines[1:])
            unknown_html += f'<div class="group-note unknown-auth">{_esc(lines[0])}<ul>{items}</ul></div>'

    table_html = f"""
    <table class="auth-table">
      <thead>
        <tr><th>Method</th><th>Path</th><th>Handler</th><th>Status</th><th>Location</th></tr>
      </thead>
      <tbody>
        {rows_html or '<tr><td colspan="5" class="no-findings">No routes extracted.</td></tr>'}
      </tbody>
    </table>"""

    return f"""
    <section class="auth-section">
      <h2 class="section-title">Project-wide<span class="count">{len(project_findings)} finding{"s" if len(project_findings) != 1 else ""}</span><span class="section-reviewed">0 / {len(project_findings)} reviewed</span></h2>
      {global_auth_html}
      {project_html or '<p class="no-findings">No project-wide authentication findings.</p>'}
    </section>
    <section class="auth-section">
      <h2 class="section-title">Per-route coverage<span class="count">{total_routes} route{"s" if total_routes != 1 else ""}</span></h2>
      {unknown_html}
      {table_html}
    </section>"""


def _render_findings_tab(results: list[ScanResult], target_path: Path, item_ids: itertools.count) -> str:
    """Every other project-wide finding (route=None, not AUTH-*) gathered
    in one place -- dangerous-sink checks (SQLI/CMD/PATH/SSRF/DESER), AOP
    proxy-bypass, and general config findings (debug mode, CORS) all live
    here, since none of them attach to a single route the way IDOR/VALID
    findings do, and none of them are specifically about authentication
    the way the Auth tab's own project-wide section is.
    """
    # (finding, language) pairs so each snippet gets its own language's lexer
    # fallback -- .pkb/.pks have no Pygments filename mapping of their own.
    # Infrastructure/crypto results have their own tab.
    pairs = sorted(
        ((f, r.language) for r in results if not _is_infra_result(r)
         for f in r.findings if f.route is None and not _is_auth_finding(f)),
        key=lambda pair: _SEVERITY_RANK.get(pair[0].severity, 9),
    )
    findings = [f for f, _ in pairs]
    findings_html = "".join(
        _render_standalone_finding(f, target_path, f"finding-{next(item_ids)}", language) for f, language in pairs
    )

    return f"""
    <section class="auth-section">
      <h2 class="section-title">Findings<span class="count">{len(findings)} finding{"s" if len(findings) != 1 else ""}</span><span class="section-reviewed">0 / {len(findings)} reviewed</span></h2>
      {findings_html or '<p class="no-findings">No project-wide findings outside routes/authentication.</p>'}
    </section>"""


_INFRA_LANGUAGES = ("infra", "crypto")

# Click (or Enter on) a coverage-table row to show only that ISR's findings
# in the Infrastructure tab; click it again to clear. Scoped to the tab.
_ISR_FILTER_JS = """
<script>
(function () {
  const panel = document.getElementById('tab-panel-infra');
  if (!panel) return;
  let active = null;
  function apply() {
    panel.querySelectorAll('.isr-row').forEach(r => r.classList.toggle('isr-active', r.dataset.isr === active));
    panel.querySelectorAll('.infra-section .finding').forEach(f => {
      f.classList.toggle('isr-hidden', active !== null && f.dataset.isr !== active);
    });
  }
  panel.querySelectorAll('.isr-row').forEach(row => {
    const toggle = () => { active = active === row.dataset.isr ? null : row.dataset.isr; apply(); };
    row.addEventListener('click', toggle);
    row.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
  });
})();
</script>"""
_INFRA_SECTION_TITLES = {
    ("infra", "terraform"): "Terraform",
    ("infra", "gitlab_ci"): "GitLab CI/CD",
    ("infra", "iam_policy"): "IAM / resource policy documents (JSON)",
    ("infra", "shell"): "Shell scripts",
    ("infra", "repo_files"): "Sensitive files in the tree",
    ("infra", "dependencies"): "Vulnerable dependencies (osv-scanner)",
    ("crypto", "java"): "Cryptography: Java / Bouncy Castle FIPS",
    ("crypto", "php"): "Cryptography: PHP",
}


def _is_infra_result(result: ScanResult) -> bool:
    return result.language in _INFRA_LANGUAGES


def _render_isr_coverage(results: list[ScanResult]) -> str:
    """OWASP Top 10 Infrastructure Security Risks coverage table. Counts every
    categorised finding in the scan (Lambda findings included, even though
    they render in the Findings/Entry Points tabs). A category with zero
    findings is either clean or something these heuristics can't see --
    the row says so instead of implying a pass."""
    categorised = [f for r in results for f in r.findings if f.category]
    rows = ""
    for code, title in ISR_TITLES.items():
        hits = [f for f in categorised if isr_code(f.category) == code]
        counts = {sev: sum(1 for f in hits if f.severity == sev) for sev in _SEVERITY_RANK}
        cells = "".join(
            f'<td class="isr-count sev-{sev}">{counts[sev] or ""}</td>' for sev in _SEVERITY_RANK
        )
        status = (f'<td class="isr-total">{len(hits)}</td>' if hits
                  else '<td class="isr-total isr-none" title="No automated hits -- review this area manually">manual</td>')
        rows += (f'<tr class="isr-row{" isr-empty" if not hits else ""}" data-isr="{code}" tabindex="0">'
                 f'<td class="isr-code">{code}</td><td>{_esc(title)}</td>{cells}{status}</tr>')
    return f"""
    <section class="auth-section isr-coverage">
      <h2 class="section-title">OWASP Top 10 Infrastructure Security Risks (2024)<span class="count">click a row to filter</span></h2>
      <table class="auth-table isr-table">
        <thead><tr><th>ID</th><th>Risk</th><th>High</th><th>Med</th><th>Low</th><th>Info</th><th>Total</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
      <p class="group-note">"manual" = no automated hits. That is not a pass: ISR02/ISR04/ISR10 in particular are
      mostly about process and runtime state (monitoring coverage, joiner/leaver handling, asset inventory)
      that a source scan can only partially see.</p>
    </section>"""


def _render_infra_tab(results: list[ScanResult], target_path: Path, item_ids: itertools.count) -> str:
    """Infrastructure-as-code + crypto findings, one section per artifact
    type (Terraform, GitLab CI, policies, shell, committed files, Java/PHP
    crypto), headed by the OWASP ISR coverage table."""
    sections = ""
    for result in results:
        if not _is_infra_result(result):
            continue
        findings = sorted(result.findings, key=lambda f: (_SEVERITY_RANK.get(f.severity, 9), f.file, f.line))
        body = "".join(
            _render_standalone_finding(f, target_path, f"finding-{next(item_ids)}", result.language) for f in findings
        )
        title = _INFRA_SECTION_TITLES.get((result.language, result.framework), f"{result.language} / {result.framework}")
        notes = "".join(f'<p class="group-note">{_esc(n)}</p>' for n in result.notes)
        sections += f"""
    <section class="auth-section infra-section">
      <h2 class="section-title">{_esc(title)}<span class="count">{len(findings)} finding{"s" if len(findings) != 1 else ""}</span><span class="section-reviewed">0 / {len(findings)} reviewed</span></h2>
      {notes}
      {body or '<p class="no-findings">No findings.</p>'}
    </section>"""
    if not sections:
        sections = '<p class="no-findings">No infrastructure-as-code or crypto artifacts detected in target.</p>'
    return _render_isr_coverage(results) + sections + _ISR_FILTER_JS


# Same click/Enter row-filter pattern as _ISR_FILTER_JS, scoped to the OWASP
# panel. Rows and findings both carry keys like "2025:A01".
_OWASP_FILTER_JS = """
<script>
(function () {
  const panel = document.getElementById('tab-panel-owasp');
  if (!panel) return;
  let active = null;
  function apply() {
    panel.querySelectorAll('.owasp-row').forEach(r => r.classList.toggle('owasp-active', r.dataset.owasp === active));
    panel.querySelectorAll('.owasp-section .finding').forEach(f => {
      const keys = (f.dataset.owasp || '').split(' ');
      f.classList.toggle('owasp-hidden', active !== null && !keys.includes(active));
    });
  }
  panel.querySelectorAll('.owasp-row').forEach(row => {
    const toggle = () => { active = active === row.dataset.owasp ? null : row.dataset.owasp; apply(); };
    row.addEventListener('click', toggle);
    row.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
  });
})();
</script>"""

_OWASP_GROUP_TITLES = {"2025": "OWASP Top 10 2025", "2021": "OWASP Top 10 2021", "api2023": "OWASP API Security Top 10 2023"}


def _render_owasp_coverage(findings: list[Finding]) -> str:
    """Coverage tables for Web 2025, Web 2021 and API 2023: every category
    listed, with severity counts; zero-hit rows say "manual" (not a pass),
    mirroring _render_isr_coverage."""
    out = ""
    for key in _OWASP_KEYS:
        rows = ""
        for code, title in OWASP_TITLES[key].items():
            hits = [f for f in findings if f"{key}:{code}" in _owasp_keys(f).split(" ")]
            counts = {sev: sum(1 for f in hits if f.severity == sev) for sev in _SEVERITY_RANK}
            cells = "".join(f'<td class="isr-count sev-{sev}">{counts[sev] or ""}</td>' for sev in _SEVERITY_RANK)
            status = (f'<td class="isr-total">{len(hits)}</td>' if hits
                      else '<td class="isr-total isr-none" title="No automated hits -- review this area manually">manual</td>')
            rows += (f'<tr class="owasp-row{" isr-empty" if not hits else ""}" data-owasp="{key}:{code}" tabindex="0">'
                     f'<td class="isr-code">{code}</td><td>{_esc(title)}</td>{cells}{status}</tr>')
        out += f"""
    <section class="auth-section owasp-coverage">
      <h2 class="section-title">{_OWASP_GROUP_TITLES[key]}<span class="count">click a row to filter</span></h2>
      <table class="auth-table isr-table">
        <thead><tr><th>ID</th><th>Category</th><th>High</th><th>Med</th><th>Low</th><th>Info</th><th>Total</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </section>"""
    return out


def _render_owasp_tab(results: list[ScanResult], target_path: Path, item_ids: itertools.count) -> str:
    """Every finding with OWASP tags (any language), preceded by the
    three coverage tables."""
    pairs = sorted(
        ((f, r.language) for r in results for f in r.findings if f.owasp),
        key=lambda p: (_SEVERITY_RANK.get(p[0].severity, 9), p[0].file, p[0].line),
    )
    body = "".join(_render_standalone_finding(f, target_path, f"finding-{next(item_ids)}", lang) for f, lang in pairs)
    return f"""{_render_owasp_coverage([f for f, _ in pairs])}
    <section class="auth-section owasp-section">
      <h2 class="section-title">OWASP-tagged findings<span class="count">{len(pairs)} finding{"s" if len(pairs) != 1 else ""}</span><span class="section-reviewed">0 / {len(pairs)} reviewed</span></h2>
      {body or '<p class="no-findings">No OWASP-tagged findings.</p>'}
    </section>{_OWASP_FILTER_JS}"""


_ENTRY_POINT_LABELS = {
    "Scheduled": "SCHEDULED",
    "KafkaListener": "KAFKA",
    "RabbitListener": "RABBIT",
    "JmsListener": "JMS",
    "EventListener": "EVENT",
    "MessageMapping": "WEBSOCKET",
    "QueryMapping": "GRAPHQL",
    "MutationMapping": "GRAPHQL",
    "SubscriptionMapping": "GRAPHQL",
    "SchemaMapping": "GRAPHQL",
    "ServiceActivator": "INTEGRATION",
    "InboundChannelAdapter": "INTEGRATION",
    "ReadOperation": "ACTUATOR",
    "WriteOperation": "ACTUATOR",
    "DeleteOperation": "ACTUATOR",
    "ActiveJob": "JOB",
    "SidekiqJob": "JOB",
    "ResqueJob": "JOB",
    "RakeTask": "RAKE",
    "CableAction": "WEBSOCKET",
    "Mailbox": "MAIL",
}
_ENTRY_POINT_TRIGGER_DESCRIPTIONS = {
    "Scheduled": "Spring's task scheduler on a timer, not an HTTP client",
    "KafkaListener": "a Kafka message arriving on this topic",
    "RabbitListener": "a RabbitMQ message arriving on this queue",
    "JmsListener": "a JMS message arriving on this destination",
    "EventListener": "an internal application event -- not external input directly, but check what publishes it",
    "MessageMapping": "a WebSocket/STOMP message from a connected client",
    "QueryMapping": "a GraphQL query naming this field",
    "MutationMapping": "a GraphQL mutation naming this field",
    "SubscriptionMapping": "a GraphQL subscription naming this field",
    "SchemaMapping": "a GraphQL query/mutation resolving this type's field",
    "ServiceActivator": "a message arriving on this Spring Integration channel",
    "InboundChannelAdapter": "Spring Integration polling/pushing a message onto this channel",
    "ReadOperation": "a request to this custom Actuator endpoint",
    "WriteOperation": "a request to this custom Actuator endpoint",
    "DeleteOperation": "a request to this custom Actuator endpoint",
    "ActiveJob": "a queued job -- check who chooses its arguments",
    "SidekiqJob": "a Sidekiq job -- check who chooses its arguments",
    "ResqueJob": "a Resque job -- check who chooses its arguments",
    "RakeTask": "an operator or scheduler running rake, not an HTTP client",
    "CableAction": "a WebSocket message from a connected client",
    "Mailbox": "an inbound e-mail, sent by anyone who knows the address",
}


def _findings_within_entry_point(entry_point: EntryPoint, findings: list[Finding]) -> list[Finding]:
    """Project-wide findings (CMD-001/PATH-001/SSRF-001/SQLI-001/etc, all
    route=None) whose file:line falls inside this entry point's own method
    body -- the one level of correlation this tool actually does between
    "here's a dangerous sink" and "here's a place a route trace can't
    reach." Doesn't follow a call one level further into a helper method;
    that's real call-graph tracing, out of scope here same as everywhere
    else in this tool.
    """
    if entry_point.source_start_line is None or entry_point.source_end_line is None:
        return []
    return [
        f for f in findings
        if f.route is None
        and f.file == entry_point.file
        and entry_point.source_start_line <= f.line <= entry_point.source_end_line
    ]


def _render_entry_point(
    entry_point: EntryPoint, findings: list[Finding], target_path: Path, language: str, item_id: str
) -> str:
    contained = _findings_within_entry_point(entry_point, findings)
    worst = _worst_severity(contained)
    kind_label = _ENTRY_POINT_LABELS.get(entry_point.kind, entry_point.kind.upper())
    trigger = _ENTRY_POINT_TRIGGER_DESCRIPTIONS.get(entry_point.kind, "something other than an HTTP request")

    finding_tags = "".join(
        f'<span class="tag sev-{_esc(f.severity)}">{_esc(f.check_id)}</span>' for f in contained
    )
    findings_html = (
        "".join(_render_finding(f) for f in contained)
        or '<p class="no-findings">No dangerous-sink finding directly inside this method (a sink reached through a helper method it calls wouldn\'t show up here -- see the note below).</p>'
    )
    code_html = _render_entry_point_code_block(target_path, entry_point, language)
    masked = _masker().text(f"{entry_point.kind} {entry_point.detail} {entry_point.handler_name}")
    search_blob = _esc_name(f"{masked} {entry_point.file}".lower())

    return f"""
      <details class="entry-point-card sev-{worst}" data-severity="{worst}" data-search="{search_blob}">
        <summary>
          <input type="checkbox" class="review-toggle" data-item-id="{_esc(item_id)}" title="Mark reviewed" aria-label="Mark this entry point reviewed">
          <span class="method m-entrypoint">{_esc(kind_label)}</span>
          <span class="path">{_esc(entry_point.detail) or _esc(entry_point.handler_name)}</span>
          <span class="handler">{_esc(entry_point.handler_name)}</span>
          <span class="tags">{finding_tags}</span>
        </summary>
        <div class="route-body">
          <p class="input-note">not reachable from any route trace -- triggered by {_esc(trigger)}</p>
          <div class="findings">{findings_html}</div>
          {code_html}
        </div>
      </details>"""


def _render_entry_points_tab(results: list[ScanResult], target_path: Path, item_ids: itertools.count) -> str:
    """The Entry Points tab: every non-route way external data can get into
    the application (@Scheduled/@KafkaListener/@RabbitListener/@JmsListener/
    @EventListener/@MessageMapping methods), each correlated with any
    dangerous-sink finding that falls directly inside its own body. Exists
    specifically because "I traced every route" is a claim about routes,
    not about these -- kept as its own tab, right after Routes, so it reads
    as the other half of "everything with an entry point to trace," not
    just another flavor of project-wide finding.
    """
    all_entry_points = [(r.language, ep) for r in results for ep in r.entry_points]
    all_findings = [f for r in results for f in r.findings]

    sorted_entry_points = sorted(
        all_entry_points,
        key=lambda pair: _ROUTE_SORT_RANK.get(_worst_severity(_findings_within_entry_point(pair[1], all_findings)), 9),
    )
    cards_html = "".join(
        _render_entry_point(ep, all_findings, target_path, language, f"entrypoint-{next(item_ids)}")
        for language, ep in sorted_entry_points
    )

    return f"""
    <section class="auth-section">
      <h2 class="section-title">Entry points<span class="count">{len(all_entry_points)} found</span><span class="section-reviewed">0 / {len(all_entry_points)} reviewed</span></h2>
      <p class="group-note">Scheduled jobs, message-queue listeners, event listeners, and WebSocket handlers -- none of these have an HTTP route, so a route-by-route trace can't reach them. Each is correlated below with any dangerous-sink finding that falls directly inside its own method body.</p>
      {cards_html or '<p class="no-findings">No non-route entry points found.</p>'}
    </section>"""


def _learn_secrets(masker: Masker, results: list[ScanResult], target_path: Path) -> None:
    """Makes every secret of the report known before any of it is rendered, so that the order does not matter."""
    def lines_of(file_rel: str):
        try:
            return target_path / file_rel, _file_lines(target_path / file_rel)
        except OSError:
            return None, None

    for result in results:                   # what the report names as a route stays readable elsewhere
        for item in [*result.routes, *result.entry_points]:
            names = [getattr(item, "path", ""), item.handler_name, *getattr(item, "methods", ())]
            masker.public.update(str(name).lower() for name in names if name)
    for result in results:
        for finding in result.findings:
            path, lines = lines_of(finding.file)
            if lines is None:
                continue
            masker.learn_statement(path, finding, lines)
            masker.learn(path, finding.file, lines, finding.line - _SNIPPET_CONTEXT_LINES,
                         finding.line + _SNIPPET_CONTEXT_LINES)
        for item in [*result.routes, *result.entry_points]:
            file_rel = getattr(item, "source_file", None) or item.file
            path, lines = lines_of(file_rel)
            if lines is None:
                continue
            start, end = item.source_start_line, item.source_end_line
            if start is None or end is None:
                start = end = item.line
            masker.learn(path, file_rel, lines, start, end)
    masker.resolve()


def _masked_sarif(sarif: dict, masker: Masker) -> dict:
    """The SARIF dict of the download button with every text masked, as a copy. Ids, links and file names stay."""
    by_rule: dict = {}                       # a rule's text is that of one of its results
    for run in sarif["runs"]:
        for result in run["results"]:
            by_rule.setdefault(result["ruleId"], set()).update(_words_at(result, masker))
    return _masked(sarif, masker, by_rule)


def _words_at(result: dict, masker: Masker) -> set:
    place = result["locations"][0]["physicalLocation"]
    uri, line = place["artifactLocation"]["uri"], place["region"]["startLine"]
    return set(masker.words(uri, line) or masker.words(uri.replace("/", "\\"), line))


def _masked(value, masker: Masker, by_rule: dict, words=()):
    if isinstance(value, str):
        return masker.text(value, words)
    if isinstance(value, list):
        return [_masked(item, masker, by_rule, words) for item in value]
    if not isinstance(value, dict):
        return value
    if "locations" in value:
        words = _words_at(value, masker)
    elif "shortDescription" in value:
        words = by_rule.get(value["id"], ())
    return {key: item if key in ("uri", "ruleId", "$schema", "file") else _masked(item, masker, by_rule, words)
            for key, item in value.items()}


def render_html(results: list[ScanResult], target_path: Path) -> str:
    _file_lines.cache_clear()
    _hidden_lines.cache_clear()
    masker = Masker()
    token = _MASKER.set(masker)
    try:
        _learn_secrets(masker, results, target_path)
        return _render_page(results, target_path)
    finally:
        _MASKER.reset(token)
        _file_lines.cache_clear()


def _render_page(results: list[ScanResult], target_path: Path) -> str:
    all_findings = [f for r in results for f in r.findings]
    all_routes = [rt for r in results for rt in r.routes]
    # Scoped to findings that actually attach to a route card -- the
    # sidebar's severity filter/stat block belongs to the Routes tab, which
    # no longer shows AUTH-* at all, and route=None findings (dangerous
    # sinks, config checks) don't render as a tag on any card either, so
    # counting them here would make the sidebar disagree with what's
    # actually visible on the cards.
    routes_tab_findings = [f for f in all_findings if f.route is not None and not _is_auth_finding(f)]
    severity_counts = {sev: sum(1 for f in routes_tab_findings if f.severity == sev) for sev in _SEVERITY_RANK}
    auth_findings = [f for f in all_findings if _is_auth_finding(f)]
    auth_attention_count = sum(1 for f in auth_findings if f.severity in ("high", "medium"))
    general_findings = [f for r in results if not _is_infra_result(r)
                        for f in r.findings if f.route is None and not _is_auth_finding(f)]
    general_attention_count = sum(1 for f in general_findings if f.severity in ("high", "medium"))
    infra_findings = [f for r in results if _is_infra_result(r) for f in r.findings]
    infra_attention_count = sum(1 for f in infra_findings if f.severity in ("high", "medium"))
    app_results = [r for r in results if not _is_infra_result(r)]
    all_entry_points = [ep for r in results for ep in r.entry_points]
    entry_point_attention_count = sum(
        1 for ep in all_entry_points
        if any(f.severity in ("high", "medium") for f in _findings_within_entry_point(ep, all_findings))
    )
    languages = sorted({r.language for r in app_results})
    methods_present = sorted(
        {m for r in all_routes for m in r.methods},
        key=lambda m: (_METHOD_ORDER.get(m, 99), m),
    )

    lang_filters = "".join(
        f'<label><input type="checkbox" class="f-lang" value="{_esc(lang)}" checked> {_esc(lang)}</label>'
        for lang in languages
    )
    sev_filters = "".join(
        f'<label><input type="checkbox" class="f-sev" value="{sev}" checked> {label} '
        f'<span class="sidebar-count">{severity_counts[sev]}</span></label>'
        for sev, label in _SEVERITY_LABEL.items()
    )
    method_filters = "".join(
        f'<label><input type="checkbox" class="f-method" value="{m.lower()}" checked> {_esc(m)}</label>'
        for m in methods_present
    )

    route_ids = itertools.count(1)
    groups_html = "".join(_render_group(r, target_path, route_ids) for r in app_results) or (
        '<p class="no-findings">No application framework detected -- see the Infrastructure tab.</p>' if results
        else '<p class="no-findings">No supported language/framework detected in target.</p>')
    item_ids = itertools.count(1)
    entry_points_tab_html = _render_entry_points_tab(results, target_path, item_ids)
    auth_tab_html = _render_auth_tab(results, target_path, item_ids)
    findings_tab_html = _render_findings_tab(results, target_path, item_ids)
    infra_tab_html = _render_infra_tab(results, target_path, item_ids)
    owasp_tab_html = _render_owasp_tab(results, target_path, item_ids)
    owasp_findings = [f for f in all_findings if f.owasp]
    owasp_attention_count = sum(1 for f in owasp_findings if f.severity in ("high", "medium"))
    degraded_reasons = list(dict.fromkeys(r.degraded for r in results if r.degraded))
    # Inline-styled (no CSS class rule) so the stylesheet never mentions the banner.
    degraded_banner = (
        '<div class="degraded-banner" role="alert" style="background:#b3261e;color:#fff;padding:10px 16px;'
        'font-weight:600;">Degraded scan: ' + _esc("; ".join(degraded_reasons)) + "</div>"
        if degraded_reasons else ""
    )

    gap_total = sum(len(r.analysis_gaps) for r in results)
    gaps_banner = (
        '<div class="gaps-banner" role="status" style="background:#8a5a00;color:#fff;padding:10px 16px;'
        f'font-weight:600;">Analysis gaps: {gap_total} place{"s" if gap_total != 1 else ""} could not be '
        "evaluated -- affected verdicts are unknown, not safe</div>"
        if gap_total else ""
    )

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M")
    # Namespaces this report's "reviewed" checklist in localStorage so two
    # different reports opened in the same browser (file:// pages can share
    # one storage bucket) don't clobber each other's progress. Stable across
    # re-runs against the same target, so re-scanning doesn't wipe progress.
    report_id = hashlib.sha256(str(target_path.resolve()).encode("utf-8")).hexdigest()[:12]
    # Embedded so "Download SARIF" works standalone from the already-open
    # report with no server/re-run needed -- "</script" is escaped since a
    # finding's own text (a route path, a query snippet) could otherwise
    # prematurely close this script tag.
    # route_none_only + exclude_auth: matches exactly the Findings tab's
    # own contents. Route-tied findings already have a richer native UI
    # (route cards) and AUTH-* project-wide findings already have their own
    # reviewed checkboxes in the Auth tab -- neither belongs in this export.
    sarif_json = json.dumps(
        _masked_sarif(build_sarif(results, route_none_only=True, exclude_auth=True), _masker())
    ).replace("</script", "<\\/script")

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Appsec review -- {_esc_name(target_path.name)}</title>
<style>
{HtmlFormatter(style=_PYGMENTS_STYLE).get_style_defs(".highlight")}
{_CSS}
</style>
</head>
<body>
{degraded_banner}
{gaps_banner}
<div class="page">
  <header class="topbar">
    <div class="brand">
      <span class="brand-mark">&sect;</span>
      <div>
        <h1>Appsec Review</h1>
        <p class="meta">{_esc_name(target_path.name)} &middot; generated {generated_at} &middot; {len(all_routes)} route{"s" if len(all_routes) != 1 else ""}{count_text(all_routes)}</p>
      </div>
    </div>
    <div class="topbar-actions">
      <input id="search" type="search" placeholder="filter by path, handler, file&hellip;" autocomplete="off">
      <select id="sort-select" title="Sort routes within each section">
        <option value="severity">Sort: severity</option>
        <option value="path">Sort: path</option>
        <option value="method">Sort: method</option>
        <option value="file">Sort: file</option>
      </select>
      <button id="expand-all" type="button">Expand all</button>
      <button id="collapse-all" type="button">Collapse all</button>
      <label class="hide-reviewed-toggle"><input type="checkbox" id="hide-reviewed"> Hide reviewed</label>
      <button id="reset-reviewed" type="button">Reset reviewed</button>
      <button id="download-sarif" type="button" title="Download the Findings and Infrastructure tab items as SARIF (route-tied findings already have a fuller view on their route card, and Authentication tab items already have their own reviewed checkboxes) -- open in VS Code's SARIF Viewer extension, or upload to GitHub Code Scanning, to triage them one by one">Download SARIF</button>
    </div>
  </header>

  <nav class="tabs">
    <button class="tab-button active" id="tab-btn-routes" data-tab="routes" type="button">
      Routes <span class="tab-count">{len(all_routes)}</span>
    </button>
    <button class="tab-button" id="tab-btn-entrypoints" data-tab="entrypoints" type="button" title="{entry_point_attention_count} needing attention (high/medium) of {len(all_entry_points)} entry point{"s" if len(all_entry_points) != 1 else ""}">
      Entry Points <span class="tab-count{" tab-count-warn" if entry_point_attention_count else ""}">{entry_point_attention_count}</span>
    </button>
    <button class="tab-button" id="tab-btn-auth" data-tab="auth" type="button" title="{auth_attention_count} needing attention (high/medium) of {len(auth_findings)} total auth finding{"s" if len(auth_findings) != 1 else ""}">
      Authentication <span class="tab-count{" tab-count-warn" if auth_attention_count else ""}">{auth_attention_count}</span>
    </button>
    <button class="tab-button" id="tab-btn-findings" data-tab="findings" type="button" title="{general_attention_count} needing attention (high/medium) of {len(general_findings)} total finding{"s" if len(general_findings) != 1 else ""}">
      Findings <span class="tab-count{" tab-count-warn" if general_attention_count else ""}">{general_attention_count}</span>
    </button>
    <button class="tab-button" id="tab-btn-infra" data-tab="infra" type="button" title="{infra_attention_count} needing attention (high/medium) of {len(infra_findings)} infrastructure/crypto finding{"s" if len(infra_findings) != 1 else ""}">
      Infrastructure <span class="tab-count{" tab-count-warn" if infra_attention_count else ""}">{infra_attention_count}</span>
    </button>
    <button class="tab-button" id="tab-btn-owasp" data-tab="owasp" type="button" title="{owasp_attention_count} needing attention (high/medium) of {len(owasp_findings)} OWASP-tagged finding{"s" if len(owasp_findings) != 1 else ""}">
      OWASP <span class="tab-count{" tab-count-warn" if owasp_attention_count else ""}">{owasp_attention_count}</span>
    </button>
  </nav>

  <div class="tab-panel" id="tab-panel-routes" data-tab="routes">
    <div class="layout">
      <aside class="sidebar">
        <div class="stat-block">
          <div class="stat"><span class="stat-value">{len(all_routes)}</span><span class="stat-label">routes</span></div>
          <div class="stat sev-high"><span class="stat-value">{severity_counts["high"]}</span><span class="stat-label">high</span></div>
          <div class="stat sev-medium"><span class="stat-value">{severity_counts["medium"]}</span><span class="stat-label">medium</span></div>
          <div class="stat sev-low"><span class="stat-value">{severity_counts["low"]}</span><span class="stat-label">low</span></div>
          <div class="stat stat-reviewed"><span class="stat-value" id="reviewed-stat">0 / {len(all_routes)}</span><span class="stat-label">reviewed</span></div>
        </div>

        <div class="filter-group">
          <h2>Severity</h2>
          {sev_filters}
          <label><input type="checkbox" class="f-sev" value="clean" checked> No findings</label>
        </div>

        <div class="filter-group">
          <h2>Method</h2>
          {method_filters}
        </div>

        <div class="filter-group">
          <h2>Language</h2>
          {lang_filters}
        </div>
      </aside>

      <main class="content">
        {groups_html}
      </main>
    </div>
  </div>

  <div class="tab-panel" id="tab-panel-entrypoints" data-tab="entrypoints" hidden>
    <main class="content auth-content">
      {entry_points_tab_html}
    </main>
  </div>

  <div class="tab-panel" id="tab-panel-auth" data-tab="auth" hidden>
    <main class="content auth-content">
      {auth_tab_html}
    </main>
  </div>

  <div class="tab-panel" id="tab-panel-findings" data-tab="findings" hidden>
    <main class="content auth-content">
      {findings_tab_html}
    </main>
  </div>

  <div class="tab-panel" id="tab-panel-infra" data-tab="infra" hidden>
    <main class="content auth-content">
      {infra_tab_html}
    </main>
  </div>

  <div class="tab-panel" id="tab-panel-owasp" data-tab="owasp" hidden>
    <main class="content auth-content">
      {owasp_tab_html}
    </main>
  </div>
</div>

<script>
const REPORT_ID = "{report_id}";
const SARIF_DATA = {sarif_json};
{_JS}
</script>
</body>
</html>"""


_CSS = """
:root {
  --bg: #10141c;
  --surface: #171d29;
  --surface-raised: #1e2534;
  --border: #2a3244;
  --text: #e6e9f0;
  --text-muted: #8890a3;
  --accent: #5ec8d8;
  --sev-high: #ef5b5b;
  --sev-medium: #f2a94e;
  --sev-low: #7fb3e8;
  --sev-info: #7c8397;
  --sev-clean: #4fb477;
  --mono: ui-monospace, "Cascadia Code", "JetBrains Mono", Consolas, "Courier New", monospace;
  --sans: ui-sans-serif, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}

* { box-sizing: border-box; }

body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  font-size: 14px;
  line-height: 1.5;
}

.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  padding: 18px 28px;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
  flex-wrap: wrap;
}

.brand { display: flex; align-items: center; gap: 14px; }
.brand-mark {
  font-family: var(--mono);
  font-size: 22px;
  color: var(--accent);
  border: 1px solid var(--border);
  width: 38px; height: 38px;
  display: flex; align-items: center; justify-content: center;
  border-radius: 4px;
}
.brand h1 { font-size: 16px; margin: 0; letter-spacing: 0.02em; }
.brand .meta { margin: 2px 0 0; color: var(--text-muted); font-size: 12.5px; font-family: var(--mono); }

.topbar-actions { display: flex; gap: 10px; align-items: center; }
#search {
  background: var(--bg);
  border: 1px solid var(--border);
  color: var(--text);
  padding: 8px 12px;
  border-radius: 4px;
  font-family: var(--mono);
  font-size: 12.5px;
  width: 260px;
}
#search:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }

#sort-select {
  background: var(--bg);
  border: 1px solid var(--border);
  color: var(--text);
  padding: 8px 10px;
  border-radius: 4px;
  font-family: var(--mono);
  font-size: 12.5px;
}
#sort-select:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }

button {
  background: var(--surface-raised);
  border: 1px solid var(--border);
  color: var(--text);
  padding: 8px 12px;
  border-radius: 4px;
  font-family: var(--sans);
  font-size: 12.5px;
  cursor: pointer;
}
button:hover { border-color: var(--accent); }
button:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }

.hide-reviewed-toggle {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  color: var(--text-muted);
  cursor: pointer;
  user-select: none;
}
.hide-reviewed-toggle input { accent-color: var(--accent); cursor: pointer; }

.tabs {
  display: flex;
  gap: 4px;
  padding: 12px 28px 0;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
}
.tab-button {
  background: transparent;
  border: 1px solid transparent;
  border-bottom: none;
  color: var(--text-muted);
  padding: 10px 16px;
  border-radius: 4px 4px 0 0;
  font-family: var(--sans);
  font-size: 13px;
  cursor: pointer;
}
.tab-button:hover { color: var(--text); }
.tab-button.active {
  color: var(--text);
  background: var(--bg);
  border-color: var(--border);
}
.tab-count {
  display: inline-block;
  margin-left: 6px;
  padding: 1px 7px;
  border-radius: 10px;
  background: var(--surface-raised);
  color: var(--text-muted);
  font-family: var(--mono);
  font-size: 11px;
}
.tab-count-warn { background: var(--sev-high); color: var(--bg); }
.tab-panel[hidden] { display: none; }

.layout { display: flex; align-items: flex-start; }

.sidebar {
  width: 220px;
  flex-shrink: 0;
  padding: 24px 20px;
  position: sticky;
  top: 0;
  border-right: 1px solid var(--border);
  min-height: calc(100vh - 75px);
}

.stat-block { display: flex; flex-direction: column; gap: 4px; margin-bottom: 24px; }
.stat { display: flex; justify-content: space-between; align-items: baseline; padding: 4px 0; }
.stat-value { font-family: var(--mono); font-size: 18px; font-weight: 600; }
.stat-label { color: var(--text-muted); font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.06em; }
.stat.sev-high .stat-value { color: var(--sev-high); }
.stat.sev-medium .stat-value { color: var(--sev-medium); }
.stat.sev-low .stat-value { color: var(--sev-low); }
.stat-reviewed { border-top: 1px solid var(--border); margin-top: 4px; padding-top: 8px; }
.stat-reviewed .stat-value { color: var(--sev-clean); }

.filter-group { margin-bottom: 22px; }
.filter-group h2 {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--text-muted);
  margin: 0 0 8px;
}
.filter-group label {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  padding: 4px 0;
  cursor: pointer;
  font-family: var(--mono);
}
.sidebar-count { margin-left: auto; color: var(--text-muted); }

.content { flex: 1; padding: 24px 28px 64px; min-width: 0; }

.group { margin-bottom: 30px; }
.group-title {
  font-family: var(--mono);
  font-size: 13px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  border-bottom: 1px solid var(--border);
  padding-bottom: 8px;
  margin: 0 0 14px;
  display: flex;
  align-items: baseline;
  gap: 10px;
}
.group-title .count { color: var(--text); font-size: 12px; text-transform: none; letter-spacing: 0; }
.version-badge {
  font-family: var(--mono);
  font-size: 11px;
  text-transform: none;
  letter-spacing: 0;
  padding: 2px 8px;
  border-radius: 3px;
  border: 1px solid var(--border);
  color: var(--sev-info);
  text-decoration: none;
}
.version-badge:hover { text-decoration: underline; }
.version-badge.sev-high { color: var(--sev-high); border-color: var(--sev-high); }
.version-badge.sev-medium { color: var(--sev-medium); border-color: var(--sev-medium); }
.version-badge.sev-low { color: var(--sev-low); border-color: var(--sev-low); }
.group-note { color: var(--text-muted); font-size: 12.5px; font-style: italic; margin: 0 0 10px; }
.global-auth-note {
  font-style: normal;
  color: var(--text);
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 3px solid var(--accent);
  border-radius: 4px;
  padding: 10px 14px;
  margin: 0 0 14px;
}
.global-auth-note .ide-link { font-family: var(--mono); }

.route-card, .entry-point-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 3px solid var(--sev-clean);
  border-radius: 4px;
  margin-bottom: 8px;
  overflow: hidden;
}
.route-card.sev-high, .entry-point-card.sev-high { border-left-color: var(--sev-high); }
.route-card.sev-medium, .entry-point-card.sev-medium { border-left-color: var(--sev-medium); }
.route-card.sev-low, .entry-point-card.sev-low { border-left-color: var(--sev-low); }
.route-card.sev-info, .entry-point-card.sev-info { border-left-color: var(--sev-info); }

.route-card.reviewed, .entry-point-card.reviewed { opacity: 0.45; }
.route-card.reviewed:hover, .entry-point-card.reviewed:hover { opacity: 0.8; }
.route-card.reviewed .path, .route-card.reviewed .handler,
.entry-point-card.reviewed .path, .entry-point-card.reviewed .handler { text-decoration: line-through; }

.route-card summary, .entry-point-card summary {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 11px 16px;
  cursor: pointer;
  list-style: none;
  font-family: var(--mono);
  font-size: 12.5px;
}
.route-card summary::-webkit-details-marker, .entry-point-card summary::-webkit-details-marker { display: none; }
.route-card summary:hover, .entry-point-card summary:hover { background: var(--surface-raised); }
.route-card summary:focus-visible, .entry-point-card summary:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }

.method.m-entrypoint { color: var(--accent); border-color: var(--accent); }

.review-toggle {
  width: 15px;
  height: 15px;
  flex-shrink: 0;
  accent-color: var(--sev-clean);
  cursor: pointer;
}

.methods { display: flex; gap: 4px; flex-shrink: 0; }
.method {
  border: 1px solid var(--border);
  padding: 1px 6px;
  border-radius: 3px;
  font-size: 10.5px;
  color: var(--text-muted);
}
.method.m-get { color: var(--sev-low); border-color: var(--sev-low); }
.method.m-post { color: var(--sev-clean); border-color: var(--sev-clean); }
.method.m-put, .method.m-patch { color: var(--sev-medium); border-color: var(--sev-medium); }
.method.m-delete { color: var(--sev-high); border-color: var(--sev-high); }

.path { color: var(--accent); flex-shrink: 0; }
.handler { color: var(--text-muted); flex-shrink: 0; }
.handler::before { content: "\\2192"; margin-right: 6px; }

.tags { display: flex; gap: 4px; flex-shrink: 0; margin-left: auto; }
.tag {
  font-size: 10px;
  padding: 1px 6px;
  border-radius: 3px;
  border: 1px solid var(--border);
}
.tag.sev-high { color: var(--sev-high); border-color: var(--sev-high); }
.tag.sev-medium { color: var(--sev-medium); border-color: var(--sev-medium); }
.tag.sev-low { color: var(--sev-low); border-color: var(--sev-low); }
.tag.sev-info { color: var(--sev-info); border-color: var(--sev-info); }

.route-body {
  border-top: 1px solid var(--border);
  padding: 16px;
  background: var(--bg);
}

.input-note { font-family: var(--mono); font-size: 12px; color: var(--sev-medium); margin: 0 0 4px; }
.validation-note { font-family: var(--mono); font-size: 12px; color: var(--text-muted); margin: 0 0 12px; }
.validation-note.validation-warn { color: var(--sev-medium); }
.findings { display: flex; flex-direction: column; gap: 8px; margin-bottom: 14px; }
.finding {
  border: 1px solid var(--border);
  border-left: 3px solid var(--sev-info);
  border-radius: 3px;
  padding: 8px 12px;
  background: var(--surface);
}
.finding.sev-high { border-left-color: var(--sev-high); }
.finding.sev-medium { border-left-color: var(--sev-medium); }
.finding.sev-low { border-left-color: var(--sev-low); }
.finding-tag { font-family: var(--mono); font-size: 11px; color: var(--text-muted); }
.finding-sev { font-family: var(--mono); font-size: 11px; margin-left: 8px; text-transform: uppercase; letter-spacing: 0.04em; }
.finding-title { margin: 6px 0 2px; font-weight: 600; font-size: 13px; }
.finding-confidence {
  font-family: var(--mono); font-size: 10px; text-transform: uppercase; letter-spacing: 0.04em;
  color: var(--text-muted); border: 1px solid var(--border); border-radius: 3px; padding: 0 5px;
}
.badge {
  font-family: var(--mono); font-size: 10px; letter-spacing: 0.04em; margin-left: 4px;
  color: var(--text-muted); border: 1px solid var(--border); border-radius: 3px; padding: 0 5px;
}
.finding-snippet { margin-top: 8px; }
.finding-isr {
  font-family: var(--mono); font-size: 10px; letter-spacing: 0.04em;
  color: var(--accent); border: 1px solid var(--accent); border-radius: 3px; padding: 0 5px;
}
.finding-owasp {
  font-family: var(--mono); font-size: 10px; letter-spacing: 0.04em;
  color: var(--sev-medium); border: 1px solid var(--sev-medium); border-radius: 3px; padding: 0 5px;
}
.owasp-row { cursor: pointer; }
.owasp-row:hover td, .owasp-row:focus-visible td { background: rgba(94, 200, 216, 0.08); }
.owasp-row:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
.owasp-row.owasp-active td { background: rgba(94, 200, 216, 0.16); }
.owasp-row.isr-empty td { color: var(--text-muted); }
.finding.owasp-hidden { display: none; }
.isr-table td, .isr-table th { text-align: left; }
.isr-row { cursor: pointer; }
.isr-row:hover td, .isr-row:focus-visible td { background: rgba(94, 200, 216, 0.08); }
.isr-row:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
.isr-row.isr-active td { background: rgba(94, 200, 216, 0.16); }
.isr-row.isr-empty td { color: var(--text-muted); }
.isr-code { font-weight: 600; white-space: nowrap; }
.isr-count { text-align: center !important; width: 52px; }
.isr-count.sev-high { color: var(--sev-high); }
.isr-count.sev-medium { color: var(--sev-medium); }
.isr-count.sev-low { color: var(--sev-low); }
.isr-total { font-weight: 600; width: 64px; }
.isr-none { font-weight: 400; font-style: italic; }
.finding.isr-hidden { display: none; }
.finding.reviewed .finding-snippet { display: none; }
.finding-desc { margin: 0; color: var(--text-muted); font-size: 12.5px; }
.no-findings { color: var(--text-muted); font-size: 12.5px; font-style: italic; margin: 0; }

.auth-content { max-width: 1100px; }
.auth-section { margin-bottom: 32px; }
.section-title {
  font-family: var(--mono);
  font-size: 13px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  border-bottom: 1px solid var(--border);
  padding-bottom: 8px;
  margin: 0 0 14px;
  display: flex;
  align-items: baseline;
  gap: 10px;
}
.section-title .count { color: var(--text); font-size: 12px; text-transform: none; letter-spacing: 0; }
.section-title .section-reviewed { margin-left: auto; color: var(--sev-clean); font-size: 12px; text-transform: none; letter-spacing: 0; }
.auth-section .finding { margin-bottom: 8px; }
.finding.reviewed { opacity: 0.45; }
.finding.reviewed:hover { opacity: 0.8; }
.finding.reviewed .finding-title { text-decoration: line-through; }
.finding-head { display: flex; align-items: center; gap: 8px; }
.finding-head .review-toggle { flex-shrink: 0; accent-color: var(--sev-clean); cursor: pointer; }
.finding-loc { margin-left: auto; font-family: var(--mono); font-size: 11px; }

.auth-table { width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 12.5px; }
.auth-table th {
  text-align: left;
  color: var(--text-muted);
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
}
.auth-table td { padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
.auth-row:hover { background: var(--surface); }
.auth-row .path { color: var(--accent); }
.auth-row .handler { color: var(--text-muted); }
.auth-status { border-left: 3px solid var(--sev-clean); padding-left: 8px; }
.auth-status.sev-high { border-left-color: var(--sev-high); color: var(--sev-high); }
.auth-status.sev-medium { border-left-color: var(--sev-medium); color: var(--sev-medium); }
.auth-status.sev-low { border-left-color: var(--sev-low); color: var(--sev-low); }
.auth-status.sev-info { border-left-color: var(--sev-info); color: var(--sev-info); }
.auth-status.sev-clean { color: var(--sev-clean); }

.code-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  font-family: var(--mono);
  font-size: 12px;
  color: var(--text-muted);
  margin-bottom: 8px;
}
.code-path { color: var(--text); }
.ide-link { color: var(--accent); text-decoration: none; }
.ide-link:hover { text-decoration: underline; }
.code-note, .code-error {
  font-size: 12px;
  color: var(--sev-medium);
  font-style: italic;
  margin: 0 0 8px;
}
.code-error { color: var(--sev-high); }

.code-block {
  border: 1px solid var(--border);
  border-radius: 4px;
  overflow: hidden;
}
.code-block .highlight {
  background: var(--surface) !important;
  margin: 0;
  overflow-x: auto;
}
.code-block .highlight pre {
  margin: 0;
  padding: 10px 0;
  font-family: var(--mono);
  font-size: 12.5px;
  line-height: 1.45;
}
.code-block .linenos {
  padding: 0 14px 0 16px;
  color: var(--text-muted) !important;
  user-select: none;
}
.code-block .hll {
  display: block;
  background: rgba(94, 200, 216, 0.12);
}
.param-highlight {
  background: rgba(242, 169, 78, 0.16);
  border-bottom: 1px dotted var(--sev-medium);
  border-radius: 2px;
  cursor: help;
}

@media (max-width: 860px) {
  .layout { flex-direction: column; }
  .sidebar { width: 100%; position: static; border-right: none; border-bottom: 1px solid var(--border); }
  .route-card summary, .entry-point-card summary { flex-wrap: wrap; }
}

@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; }
}
"""

_JS = """
// --- Tabs ---
const tabButtons = document.querySelectorAll('.tab-button');
const tabPanels = document.querySelectorAll('.tab-panel');
tabButtons.forEach(btn => {
  btn.addEventListener('click', () => {
    tabButtons.forEach(b => b.classList.toggle('active', b === btn));
    tabPanels.forEach(panel => { panel.hidden = panel.dataset.tab !== btn.dataset.tab; });
  });
});

document.getElementById('expand-all').addEventListener('click', () => {
  document.querySelectorAll('details.route-card').forEach(d => d.open = true);
});
document.getElementById('collapse-all').addEventListener('click', () => {
  document.querySelectorAll('details.route-card').forEach(d => d.open = false);
});

const search = document.getElementById('search');
const sevBoxes = document.querySelectorAll('.f-sev');
const langBoxes = document.querySelectorAll('.f-lang');
const methodBoxes = document.querySelectorAll('.f-method');
const hideReviewed = document.getElementById('hide-reviewed');

function applyFilters() {
  const q = search.value.trim().toLowerCase();
  const activeSev = new Set([...sevBoxes].filter(b => b.checked).map(b => b.value));
  const activeLang = new Set([...langBoxes].filter(b => b.checked).map(b => b.value));
  const activeMethod = new Set([...methodBoxes].filter(b => b.checked).map(b => b.value));
  const hideDone = hideReviewed.checked;

  document.querySelectorAll('section.group').forEach(section => {
    let anyVisible = false;
    const langOk = activeLang.has(section.dataset.lang);
    section.querySelectorAll('details.route-card').forEach(card => {
      const textOk = !q || card.dataset.search.includes(q);
      const sevOk = activeSev.has(card.dataset.severity);
      const methods = card.dataset.methods ? card.dataset.methods.split(' ') : [];
      const methodOk = methods.length === 0 || methods.some(m => activeMethod.has(m));
      const reviewedOk = !hideDone || !card.classList.contains('reviewed');
      const visible = langOk && textOk && sevOk && methodOk && reviewedOk;
      card.style.display = visible ? '' : 'none';
      if (visible) anyVisible = true;
    });
    section.style.display = anyVisible ? '' : 'none';
  });
}

search.addEventListener('input', applyFilters);
sevBoxes.forEach(b => b.addEventListener('change', applyFilters));
langBoxes.forEach(b => b.addEventListener('change', applyFilters));
methodBoxes.forEach(b => b.addEventListener('change', applyFilters));
hideReviewed.addEventListener('change', applyFilters);

// --- Sort ---
const SORT_SEVERITY_RANK = { high: 0, medium: 1, low: 2, info: 3, clean: 4 };
const sortSelect = document.getElementById('sort-select');

function sortValue(card, key) {
  if (key === 'severity') return SORT_SEVERITY_RANK[card.dataset.severity] ?? 9;
  if (key === 'path') return card.querySelector('.path').textContent.trim().toLowerCase();
  if (key === 'method') return (card.dataset.methods || '').split(' ')[0] || '';
  if (key === 'file') return (card.dataset.file || '').toLowerCase();
  return 0;
}

function applySort() {
  const key = sortSelect.value;
  document.querySelectorAll('section.group').forEach(section => {
    const cards = [...section.querySelectorAll('details.route-card')];
    cards.sort((a, b) => {
      const ta = a.dataset.test || "", tb = b.dataset.test || "";
      if (ta !== tb) return ta < tb ? -1 : 1;
      const va = sortValue(a, key), vb = sortValue(b, key);
      if (va < vb) return -1;
      if (va > vb) return 1;
      return 0;
    });
    cards.forEach(c => section.appendChild(c));
  });
}

sortSelect.addEventListener('change', applySort);

// --- Reviewed checklist (persisted per-report in localStorage) ---
const STORAGE_KEY = 'appsec-review:' + REPORT_ID + ':reviewed';

function loadReviewed() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return new Set(raw ? JSON.parse(raw) : []);
  } catch (e) {
    return new Set();
  }
}

function saveReviewed() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify([...reviewed]));
  } catch (e) {
    // storage unavailable (private browsing, restrictive file:// policy,
    // storage full, ...) -- reviewed state just won't persist on reload.
  }
}

let reviewed = loadReviewed();
// One shared pool covers both route cards and standalone project-wide
// findings -- item ids are prefixed distinctly ("route-N" vs "finding-N")
// so they never collide even if the numbers coincide.
const reviewToggles = document.querySelectorAll('.review-toggle');

function updateReviewedStat() {
  const stat = document.getElementById('reviewed-stat');
  if (stat) {
    const routeToggles = document.querySelectorAll('.route-card .review-toggle');
    const routeReviewed = [...routeToggles].filter(cb => cb.checked).length;
    stat.textContent = routeReviewed + ' / ' + routeToggles.length;
  }
  // Each standalone-finding section (Auth tab's Project-wide, the whole
  // Findings tab, the Entry Points tab) gets its own "X / Y reviewed"
  // count, scoped to just the toggles inside that section -- a route's own
  // reviewed state doesn't belong in any of these counts.
  document.querySelectorAll('.auth-section').forEach(section => {
    const span = section.querySelector('.section-reviewed');
    if (!span) return;
    const toggles = section.querySelectorAll('.finding .review-toggle, .entry-point-card .review-toggle');
    if (toggles.length === 0) return;
    const done = [...toggles].filter(cb => cb.checked).length;
    span.textContent = done + ' / ' + toggles.length + ' reviewed';
  });
}

function applyReviewedState() {
  reviewToggles.forEach(cb => {
    const isReviewed = reviewed.has(cb.dataset.itemId);
    cb.checked = isReviewed;
    const container = cb.closest('.route-card, .entry-point-card, .finding');
    if (container) container.classList.toggle('reviewed', isReviewed);
  });
  updateReviewedStat();
}

reviewToggles.forEach(cb => {
  cb.addEventListener('click', (e) => {
    // Without this, clicking a route card's checkbox also toggles its
    // parent <details> open/closed, since the click bubbles up through
    // <summary>. Harmless no-op for a finding's checkbox (not inside a
    // <summary>), so applied unconditionally.
    e.stopPropagation();
    const id = cb.dataset.itemId;
    if (cb.checked) reviewed.add(id); else reviewed.delete(id);
    const container = cb.closest('.route-card, .entry-point-card, .finding');
    if (container) container.classList.toggle('reviewed', cb.checked);
    saveReviewed();
    updateReviewedStat();
    if (hideReviewed.checked) applyFilters();
  });
});

document.getElementById('reset-reviewed').addEventListener('click', () => {
  reviewed.clear();
  saveReviewed();
  applyReviewedState();
  if (hideReviewed.checked) applyFilters();
});

// The SARIF file is named after this report: `X - Code Review.html` -> `X - Code Review.sarif`
// (follows a renamed report too); a page with no file name falls back to appsec-review.sarif.
function sarifFileName() {
  let base = '';
  try { base = decodeURIComponent(window.location.pathname.split('/').pop() || ''); } catch (e) { base = ''; }
  base = base.replace(/[.]html?$/i, '');
  return (base || 'appsec-review') + '.sarif';
}

document.getElementById('download-sarif').addEventListener('click', async () => {
  const text = JSON.stringify(SARIF_DATA, null, 2);
  const fileName = sarifFileName();

  // showSaveFilePicker gives a real native "choose folder + filename"
  // dialog -- Chrome/Edge only as of writing, not Firefox/Safari, which
  // fall through to the classic <a download> below (goes straight to the
  // browser's configured downloads folder, no picker).
  if (window.showSaveFilePicker) {
    try {
      const handle = await window.showSaveFilePicker({
        suggestedName: fileName,
        types: [{ description: 'SARIF file', accept: { 'application/json': ['.sarif'] } }],
      });
      const writable = await handle.createWritable();
      await writable.write(text);
      await writable.close();
      return;
    } catch (e) {
      if (e.name === 'AbortError') return; // user cancelled the picker
      // any other failure (e.g. a policy blocking the API) -- fall through
    }
  }

  const blob = new Blob([text], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
});

applyReviewedState();
"""


def write_html(results: list[ScanResult], target_path: Path, out_path: Path) -> None:
    out_path.write_text(render_html(results, target_path), encoding="utf-8")
