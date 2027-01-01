"""What the value engine found, as findings and notes: SQLI-001, CMD-001, PHP-INJ-001 and PHP-INJ-002 here, the
other uses by the rules of `rules_uses`."""
from __future__ import annotations

import re

from checks.php import files, outbound, rules_uses, rules_xss, tables
from checks.php.flow import CANDIDATES, Hit, Use
from checks.php.order import bundled, guessed, ordered
from checks.php.project import Project
from checks.php.sinks import unchosen_reply
from checks.php.summaries import Engine, at, depth_limit
from checks.php.values import TAINTED, const_text, is_built, judge
from core.models import Finding

SCAN_STEPS = 12_000_000     # nodes walked in a whole project, about six minutes: the same on every computer
LIBRARY_STEPS = 3_500_000   # nodes walked in all when no more functions of a bundled library are begun
SCAN_SECONDS = 1_200.0      # only a safety stop: what the clock ends differs between runs
_PLACES = 20
_PICKED = {"proxy": "the proxy that the request is sent through",    # what a hit on an address may be, too
           "target": "the machine that the server connects to for another name, like a proxy"}
_PLACE = re.compile(r"\(([^()]*) line (\d+)\)")

_RULES = {
    Use.SQL: ("SQLI-001", "SQL injection", "part of the SQL text"),
    Use.COMMAND: ("CMD-001", "Command injection", "part of the command"),
    Use.CODE: ("PHP-INJ-001", "Code injection", "what is run as code"),
    Use.INCLUDE: ("PHP-INJ-002", "File inclusion", "the file that is read and run"),
}


def level(hit: Hit) -> str | None:
    """"certain", "review", "counted" (only in a note), "grouped" (one finding for a file) or None."""
    found = _level(hit)
    return "review" if found == "certain" and rules_uses.unchosen_only(hit) else found


def _level(hit: Hit) -> str | None:
    if hit.use in tables.XSS_USES:
        return rules_xss.level(hit)
    if hit.use in rules_uses.RULES:
        return rules_uses.level(hit)
    bad = judge(hit.value, hit.use)
    if not bad:
        return None
    certain = any(leaf.state == TAINTED and not soft for leaf, soft in bad)
    soft = any(leaf.state == TAINTED and soft for leaf, soft in bad)
    built = is_built(hit.value)
    if hit.kind == "callback":
        return "certain" if certain else "review" if soft else None
    if hit.kind == "callback-input":     # what runs is not known, and it is given client input
        return "certain" if certain else "review"
    if hit.kind == "assert":
        return "certain" if certain else "review" if soft or built else None
    if hit.kind == "unknown-class":
        looks = bool(tables.SQL_TEXT.search(const_text(hit.value)))
        if certain:
            return "certain" if looks or tables.SQL_NAMES.search(hit.receiver) else "review"
        return "review" if soft or looks else "counted"
    if certain:
        return "certain"
    lost = any("lost" in leaf.marks for leaf, _ in bad)
    if hit.use is not Use.SQL or soft or built or lost:
        return "review"
    return "counted"


def _order(source: str) -> tuple:
    """Where a source stands, for a choice that does not depend on the order the files were read in."""
    found = _PLACE.search(source)
    return (found[1], int(found[2]), source) if found else ("", 0, source)


def _sources(hit: Hit, rel: str) -> list[str]:
    """The request values that certainly reach the call, each with its file; `rel` is that of the walked function."""
    found = [leaf.source for leaf, soft in judge(hit.value, hit.use) if leaf.state == TAINTED and not soft]
    found = [s for s in found if not unchosen_reply(s)] or found    # what makes it certain, where something does
    return [at(source or "the request", rel) for source in found]


def _reads(sources: list) -> list:
    """One source for each read of the request, however many ways it came."""
    out: dict = {}
    for source in sources:
        found = _PLACE.search(source)
        out.setdefault(source[:found.end()] if found else source, source)
    return list(out.values())


def _near(source: str, hit: Hit) -> str:
    """Without the file when that is the one of the call and nothing was passed on the way."""
    plain = not hit.chain and ", " not in source
    return source.replace(f"({hit.func.file} line ", "(line ") if plain else source


def _comma(source: str) -> str:
    """Closes what a source says about itself."""
    return "," if ", " in source else ""


def _by_extension(hit: Hit) -> bool:
    """A guessed extension, and no request value that certainly reaches the call."""
    bad = judge(hit.value, hit.use)
    return rules_uses.guessed(hit, bad) and not any(leaf.state == TAINTED and not soft for leaf, soft in bad)


def _rule(hit: Hit) -> rules_uses.Rule:
    """The rule of a hit; a reply of an outbound call that reaches any use has a rule of its own."""
    rule = rules_uses.RULES.get(hit.use)
    if hit.use is Use.PATH_WRITE and _by_extension(hit):
        rule = rules_uses.RULES[Use.UPLOAD]
    if hit.use in tables.XSS_USES:
        rule = rules_xss.rule_of(hit)
    elif rule is None:
        check_id, title, phrase = _RULES[hit.use]
        rule = rules_uses.Rule(check_id, title, phrase, "high")
    if hit.use is Use.URL and hit.kind in _PICKED:
        rule = rule._replace(phrase=_PICKED[hit.kind])
    if rules_uses.reply_only(hit):
        return rules_uses.CONSUME._replace(phrase=rule.phrase)
    return rule


def _text(hit: Hit, found: str, rel: str, sources: list) -> str:
    phrase = _rule(hit).phrase
    origin_of = "Data from" if rules_uses.reply_only(hit) else "Request data from"
    bad = judge(hit.value, hit.use)
    where = f"{hit.call} (line {hit.node.start_point[0] + 1})"
    if hit.chain:
        where = f"{hit.call} ({hit.func.file} line {hit.node.start_point[0] + 1})"
    way = f", passed to {' and then '.join(hit.chain)}," if hit.chain else ""
    if found != "certain" and _by_extension(hit):
        return (f"{where} stores a file{way} under a name with an extension that is guessed from the content of the "
                "upload. It can be php, so the server may run the file. Check the extension against a fixed list.")
    if found == "certain":
        others = len(_reads(sources)) - 1
        more = f" (and {others} other source{'' if others == 1 else 's'})" if others else ""
        source = _near(sources[0], hit)
        return f"{origin_of} {source}{more}{way or _comma(source)} reaches {where} as {phrase}."
    if rules_uses.unchosen_only(hit):
        labels = [leaf.source or "" for leaf, soft in bad if leaf.state == TAINTED and not soft]
        stored = next((x for x in labels if x.startswith(tables.STORED_REPLY)), None)
        source = _near(sources[0] if stored is None else at(stored, rel), hit)
        check = ("Check who chooses that server's address, whether its certificate is checked, and what it may answer "
                 "with." if stored is None else
                 "The app stores all or part of that server's address; check who can save it, whether the server's "
                 "certificate is checked, and what it may answer with.")
        return f"{origin_of} {source}{way or _comma(source)} reaches {where} as {phrase}. {check}"
    tainted, soft = next(((leaf, soft) for leaf, soft in bad if leaf.state == TAINTED), (None, False))
    if tainted is not None:
        source = _near(at(tainted.source or "the request", rel), hit)
        reaches = f"{origin_of} {source}{way or _comma(source)} reaches {where} as {phrase}"
        if soft or tainted.marks & {"base", "num"}:
            return f"{reaches} after a check, change or call that may not be enough. Check it by hand."
        return f"{reaches}. Whether that can be abused here is not certain. Check it by hand."
    params = sorted({p for leaf, _ in bad for p in leaf.params})
    origin = f" (parameter ${params[0]})" if params else ""
    return f"A value that could not be followed{origin}{way} reaches {where} as {phrase}. Check where it comes from."


def _finding(records: list, found: str) -> Finding:
    """One finding for a dangerous call, from all the ways a value was seen to reach it."""
    sources = sorted({s for hit, rel in records for s in _sources(hit, rel)}, key=_order)
    places = sorted({rel for hit, rel in records if rel != hit.func.file})
    if found == "certain":
        records = [(h, rel) for h, rel in records if sources[0] in _sources(h, rel)]
    hit, rel = min(records, key=lambda r: (len(r[0].chain), r[0].chain, r[1], r[0].func.file))
    rule = _rule(hit)
    certain = found == "certain"
    text = _text(hit, found, rel, sources)
    if not all(re.search(rf"(?<![\w./-]){re.escape(place)}(?![\w/-])", text) for place in places):
        # which of two functions with one name is called is not known below "certain"
        text += f" {'Reached' if certain else 'May be reached'} from: {_listed(places)}."
    return Finding(check_id=rule.check_id, severity=rules_uses.severity_of(rule, hit, certain), title=rule.title,
                   description=text, file=hit.func.file, line=hit.node.start_point[0] + 1,
                   confidence=None if certain else "REVIEW")


def _listed(places: list) -> str:
    more = f", and {len(places) - _PLACES} more" if len(places) > _PLACES else ""
    return ", ".join(places[:_PLACES]) + more


def _place(text: str) -> tuple:
    rel, _, line = text.rpartition(":")
    return rel, int(line)


def scan(project: Project) -> tuple[list[Finding], list[str]]:
    """(findings, notes)."""
    project.bundled = bundled(project)
    engine = Engine(project, depth_limit(), project.clock(SCAN_SECONDS), SCAN_STEPS, LIBRARY_STEPS)
    results, left = engine.run()
    short = {*left, *(func.file for func, found in results.items() if found.short)}
    project.short = [rel for rel in ordered(project, project.bundled) if rel in short - project.bundled]
    sinks: dict = {}            # one dangerous call -> {level: [(hit, file of the function that was walked)]}
    phar = files.php_below_8(project.found)     # PHP 8 unpacks no archive for a phar:// path
    for func, found in results.items():
        for hit in found.hits:
            how = level(hit) if phar or hit.use is not Use.PHAR else None
            if how:
                sink = (hit.func.file, hit.node.start_byte, hit.node.end_byte, hit.use,
                        hit.kind if hit.use is Use.URL else "")
                sinks.setdefault(sink, {}).setdefault(how, []).append((hit, func.file))
    findings, counted, others, unfollowed = [], [], [], {}
    for sink in sorted(sinks, key=lambda s: (s[0], s[1], s[2], s[3].name, s[4])):
        ways = sinks[sink]
        how = next(h for h in ("certain", "review", "grouped", "counted") if h in ways)
        hit = ways[how][0][0]
        if how == "grouped":
            unfollowed.setdefault((sink[0], rules_xss.rule_of(hit).check_id), []).append(hit)
        elif how != "counted":
            findings.append(_finding(ways[how], how))
        elif sink[3] is Use.SQL:
            counted.append(f"{sink[0]}:{hit.node.start_point[0] + 1}")
        elif sink[3] is not Use.PHAR or not any(s[:3] == sink[:3] and s[3] is not Use.PHAR for s in sinks):
            others.append(f"{sink[0]}:{hit.node.start_point[0] + 1} ({rules_uses.RULES[sink[3]].check_id})")
    findings = _once(findings) + rules_xss.grouped(unfollowed) + outbound.findings(project)
    notes = []
    unread = [f"{rel}:{span.start_line} ({span.why})" for rel, span in project.unread]
    if unread:
        notes.append(f"PHP code that was not read, so that nothing in it was followed ({len(unread)}): "
                     f"{_listed(unread)}.")
    cut = sorted(engine.unfinished, key=_place)
    if cut:
        notes.append(f"Functions that were not followed to the end, their budget was spent ({len(cut)}): "
                     f"{_listed(cut)}.")
    if left:
        libraries = [rel for rel in left if rel in project.bundled]
        where = (f", of which {len(libraries)} in folders that look like bundled libraries, tests or examples; the "
                 "app's own pages, with what they call there, came first") if libraries else ""
        notes.append(f"Files whose values were not all followed, the limit for the scan was reached ({len(left)}{where}): "
                     f"{_listed(left)}.")
        doubt = guessed(libraries)
        if doubt:
            notes[-1] += (f" {len(doubt)} of them may be the app's own code, as only a licence, a composer.json or the "
                          f"name of a folder says otherwise: {_listed(doubt)}.")
    if engine.places:
        places = sorted(engine.places, key=_place)
        notes.append(f"Calls are followed {engine.depth} deep, not back into functions that call each other, and into "
                     f"at most {CANDIDATES} functions where one of several may run. "
                     f"Calls that were not followed to the end ({len(places)}): {_listed(places)}.")
    if counted:
        word = "SQL query gets its whole text" if len(counted) == 1 else "SQL queries get their whole text"
        notes.append(f"{len(counted)} {word} from somewhere that was not followed, and got no finding: "
                     f"{_listed(counted)}.")
    others = list(dict.fromkeys(others))
    if others:
        word = "other dangerous call gets" if len(others) == 1 else "other dangerous calls get"
        notes.append(f"{len(others)} {word} a value from somewhere that was not followed, or from a database record or "
                     "date(), and got no finding: "
                     f"{_listed(others)}.")
    return findings, notes


def _once(findings: list) -> list:
    """One finding of a rule for a line where two uses of it meet (`copy($a, $b)`); the four first rules keep all."""
    own = {rule[0] for rule in _RULES.values()}
    best: dict = {}
    out = []
    for f in findings:
        if f.check_id in own:
            out.append(f)
            continue
        key = (f.check_id, f.file, f.line)
        if key not in best:
            best[key] = len(out)
            out.append(f)
        elif out[best[key]].confidence == "REVIEW" and f.confidence is None:
            out[best[key]] = f
    return out
