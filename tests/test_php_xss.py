"""Output in plain PHP and HTML: the place a value is printed in, and PHP-XSS-001 and PHP-XSS-002."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from checks.php import html_place, project as php, rules_taint, rules_uses
from checks.php.html_place import Place
from core.owasp_web import owasp_for

GET, POST, SERVER = "$_" + "GET", "$_" + "POST", "$_" + "SERVER"
X = f"{GET}['x']"
RAW, ESC = "PHP-XSS-001", "PHP-XSS-002"

PLACES = [
    ("", Place.TEXT), ("<p>", Place.TEXT), ("<p>a</p> b ", Place.TEXT), ("a < b ", Place.TEXT),
    ("<!DOCTYPE html>", Place.TEXT), ('<?xml version="1.0"?><a>', Place.TEXT), ('<a href="x">', Place.TEXT),
    ('<a title="', Place.ATTR_QUOTED), ("<a title='", Place.ATTR_SINGLE), ("<a title=", Place.ATTR_UNQUOTED),
    ("<a title=x", Place.ATTR_UNQUOTED), ("<a ", Place.ATTR_UNQUOTED), ("<a", Place.ATTR_UNQUOTED),
    ("<", Place.ATTR_UNQUOTED), ("</", Place.ATTR_UNQUOTED), ('<a title="x" ', Place.ATTR_UNQUOTED),
    ('<input value="', Place.ATTR_QUOTED), ('<div class="a ', Place.ATTR_QUOTED), ('<img alt="', Place.ATTR_QUOTED),
    ('<p id="', Place.ATTR_QUOTED), ('<input name="', Place.ATTR_QUOTED), ('<input placeholder="', Place.ATTR_QUOTED),
    ('<optgroup label="', Place.ATTR_QUOTED), ('<div aria-label="', Place.ATTR_QUOTED),
    ('<meta name="description" content="', Place.ATTR_QUOTED),
    ('<meta http-equiv="refresh" content="', Place.ATTR_URL), ('<a href="', Place.ATTR_URL),
    ('<img src="', Place.ATTR_URL), ('<form action="', Place.ATTR_URL), ('<button formaction="', Place.ATTR_URL),
    ('<object data="', Place.ATTR_URL), ('<video poster="', Place.ATTR_URL), ('<use xlink:href="', Place.ATTR_URL),
    ('<img srcset="', Place.ATTR_URL), ("<a href='", Place.ATTR_URL), ('<a href="page.php?id=', Place.ATTR_URL),
    ('<A HREF="', Place.ATTR_URL), ('<a\nhref\n=\n"', Place.ATTR_URL), ("<a href=", Place.ATTR_UNQUOTED),
    ('<a data-id="', Place.ATTR_OTHER), ('<div x-data="', Place.ATTR_OTHER), ('<div :class="', Place.ATTR_OTHER),
    ('<div @click="', Place.ATTR_OTHER), ('<div v-if="', Place.ATTR_OTHER), ('<div onclick="', Place.ATTR_OTHER),
    ('<div style="', Place.ATTR_OTHER), ('<iframe srcdoc="', Place.ATTR_OTHER), ('<td width="', Place.ATTR_OTHER),
    ('<a title="a > b" ', Place.ATTR_UNQUOTED), ('<a title="a > b">', Place.TEXT), ('<a title="<script>">', Place.TEXT),
    ("<a title='>' href=\"", Place.ATTR_URL), ('<br/>', Place.TEXT), ('<input disabled value="', Place.ATTR_QUOTED),
    ("<script>", Place.SCRIPT), ("<SCRIPT>var a = ", Place.SCRIPT), ('<script type="text/javascript">', Place.SCRIPT),
    ("<script>var a = '</p>", Place.SCRIPT), ('<script type="text/x-handlebars-template"><div title="', Place.SCRIPT),
    ('<script type="application/ld+json">{"a": ', Place.SCRIPT), ("<script></script>", Place.TEXT),
    ("<script>a()</SCRIPT >", Place.TEXT), ('<script src="', Place.ATTR_URL), ("<scripts>", Place.TEXT),
    ("<style>a { color: ", Place.STYLE), ("<style></style>", Place.TEXT), ("<!-- ", Place.COMMENT),
    ("<!-- <script> ", Place.COMMENT), ("<!-- a -->", Place.TEXT), ('<!-- <a href="', Place.COMMENT),
    ("<!-- a --!><script>", Place.SCRIPT), ("<!---><script>", Place.SCRIPT), ("<!-- a --! <script>", Place.COMMENT),
    ("<!---->", Place.TEXT), ("<textarea>", Place.TEXT), ('<textarea><a href="', Place.TEXT),
    ("<textarea></textarea><a href=\"", Place.ATTR_URL), ("<title><!-- ", Place.TEXT), ("<title></title>", Place.TEXT),
    ('<textarea name="', Place.ATTR_QUOTED), ("<script><!-- ", Place.SCRIPT),
]


@pytest.mark.parametrize("html, place", PLACES, ids=[repr(h) for h, _ in PLACES])
def test_place(html, place):
    assert html_place.place(html) is place


@pytest.mark.parametrize("html", [h for h, _ in PLACES if h], ids=repr)
def test_place_does_not_depend_on_where_the_text_is_split(html):
    whole = html_place.feed(html_place.START, html)
    for at in range(len(html) + 1):
        parts = html_place.feed(html_place.feed(html_place.START, html[:at]), html[at:])
        assert html_place.place_of(parts) is html_place.place_of(whole), at


def test_place_is_linear():
    for text in ("<div class=\"a\">b</div>\n" * 90_000, "<" * 2_000_000, "<a " + "b " * 1_000_000,
                 "<script>" + "'/*" * 500_000, "<!--" + "-" * 2_000_000, "<a href=\"" + "x" * 2_000_000):
        start = time.monotonic()
        html_place.place(text)
        assert time.monotonic() - start < 3, text[:20]
    state, start = html_place.START, time.monotonic()
    for _ in range(100_000):
        state = html_place.feed(state, "a")
        state = html_place.feed(state, "<b")
    assert time.monotonic() - start < 3


# ---------------------------------------------------------------- the rules


def scan(tmp_path, code, composer="^8.2", raw=False, others=None):
    (tmp_path / "a.php").write_text(code if raw else "<?php\n" + code, encoding="utf-8", newline="\n")
    for name, text in (others or {}).items():
        (tmp_path / name).write_text(text, encoding="utf-8", newline="\n")
    if composer is not None:
        (tmp_path / "composer.json").write_text(json.dumps({"require": {"php": composer}}), encoding="utf-8")
    project = php.build(Path(tmp_path))
    followed, notes = rules_taint.scan(project)
    return followed + rules_uses.scan(project), notes


def xss(tmp_path, code, **kwargs):
    """{(rule, confidence)} of the XSS findings of one page."""
    return {(f.check_id, f.confidence) for f in scan(tmp_path, code, **kwargs)[0] if f.check_id.startswith("PHP-XSS")}


CERTAIN_RAW, CERTAIN_ESC = {(RAW, None)}, {(ESC, None)}
REVIEW_RAW, REVIEW_ESC = {(RAW, "REVIEW")}, {(ESC, "REVIEW")}
QUIET = set()
H = f"htmlspecialchars({X})"
HQ = f"htmlspecialchars({X}, ENT_QUOTES)"

# name: (page, what is found). A page starts in HTML.
PAGES = {
    # sinks
    "echo": (f"<?php echo {X};", CERTAIN_RAW),
    "echo two": (f"<?php echo 'a', {X};", CERTAIN_RAW),
    "echo three, the middle": (f"<?php echo '<p>', {X}, '</p>';", CERTAIN_RAW),
    "echo three, the first": (f"<?php echo {X}, 'a', 'b';", CERTAIN_RAW),
    "echo five, the fourth": (f"<?php echo 'a', 'b', 'c', {X}, 'd';", CERTAIN_RAW),
    "echo three, a link": (f"<?php echo '<a href=\"', {X}, '\">x</a>';", CERTAIN_RAW),
    "echo three, escaped": (f"<?php echo '<p>', {H}, '</p>';", QUIET),
    "echo three, a number": (f"<?php echo '<b>', (int) {X}, '</b>';", QUIET),
    "echo five, escaped after a link": (f"<?php echo '<a href=\"/\">', {H}, '</a>', {H}, '.';", QUIET),
    "short echo": (f"<p><?= {X} ?></p>", CERTAIN_RAW),
    "short echo upper": (f"<p><?=\n  {X}\n?></p>", CERTAIN_RAW),
    "print": (f"<?php print {X};", CERTAIN_RAW),
    "printf": (f"<?php printf('<p>%s</p>', {X});", CERTAIN_RAW),
    "vprintf": (f"<?php vprintf('<p>%s</p>', [{X}]);", CERTAIN_RAW),
    "printf number": (f"<?php printf('<p>%d</p>', {X});", QUIET),
    "exit": (f"<?php exit('<p>' . {X});", CERTAIN_RAW),
    "die": (f"<?php die({X});", CERTAIN_RAW),
    "or die": (f"<?php f() or die('no ' . {X});", CERTAIN_RAW),
    "exit constant": ("<?php exit('no');", QUIET),
    "exit number": (f"<?php exit((int) {X});", QUIET),
    "response": (f"<?php return response('<p>' . {X});", CERTAIN_RAW),
    "new response": (f"<?php return new Response({X});", CERTAIN_RAW),
    "html string": (f"<?php return new HtmlString({X});", CERTAIN_RAW),
    "response escaped": (f"<?php return response('<p>' . {H});", QUIET),
    "response json": (f"<?php return new Response({X}, 200, ['Content-Type' => 'application/json']);", QUIET),
    "response chain": (f"<?php return response({X})->header('Content-Type', 'text/plain');", QUIET),
    "response of the project": (f"<?php class Response {{}} new Response({X});", QUIET),
    "request": ("<?php echo $request->input('a');", CERTAIN_RAW),
    "not a sink": (f"<?php $a = {X}; strlen($a); return $a;", QUIET),
    # safe forms and places
    "text escaped": (f"<p><?= {H} ?></p>", QUIET),
    "text entities": (f"<p><?= htmlentities({X}) ?></p>", QUIET),
    "text e": (f"<p><?= e({X}) ?></p>", QUIET),
    "text number": (f"<p><?= (int) {X} ?></p>", QUIET),
    "text intval": (f"<script>var a = <?= intval({X}) ?>;</script><a href=<?= intval({X}) ?>>", QUIET),
    "number format": (f"<p><?= number_format({X}, 2) ?> <?= count({X}) ?></p>", QUIET),
    "largest of numbers": (f"<?php $p = max(1, (int) {X}); ?><p><?= $p ?> <?= $p + 1 ?> <?= min($p, 3) ?></p>", QUIET),
    "generated": ("<p><?= bin2hex(random_bytes(8)) ?> <?= md5('a') ?> <?= time() ?> <?= date('Y') ?></p>", QUIET),
    "constant": ("<?php $a = 'b'; ?><p><?= $a ?> <?= PHP_EOL ?> <?= __DIR__ ?></p>", QUIET),
    "setting": ("<p><?= getenv('NAME') ?> <?= config('app.name') ?></p>", QUIET),
    "ternary of constants": (f"<option <?= {X} === 'a' ? 'selected' : '' ?>>", QUIET),
    "lookup": (f"<?php $m = ['a' => 'A']; ?><p><?= $m[{X}] ?? '' ?></p>", QUIET),
    "nl2br": (f"<p><?= nl2br({H}) ?></p>", QUIET),
    "nl2br raw": (f"<p><?= nl2br({X}) ?></p>", CERTAIN_RAW),
    "trim of escaped": (f"<p><?= substr(trim({H}), 0, 5) ?></p>", QUIET),
    "unescaped again": (f"<p><?= htmlspecialchars_decode({H}) ?></p>", CERTAIN_RAW),
    "implode escaped": (f"<p><?= implode(', ', array_map('htmlspecialchars', {GET}['l'])) ?></p>", QUIET),
    "noquotes": (f"<p><?= htmlspecialchars({X}, ENT_NOQUOTES) ?></p>", REVIEW_ESC),
    "addslashes": (f"<p><?= addslashes({X}) ?></p>", CERTAIN_RAW),
    "sql escape": (f"<p><?= mysqli_real_escape_string($db, {X}) ?></p>", CERTAIN_RAW),
    "strip tags": (f"<p><?= strip_tags({X}) ?></p>", REVIEW_RAW),
    "strip tags allowed": (f"<p><?= strip_tags({X}, '<a>') ?></p>", CERTAIN_RAW),
    "strip tags attribute": (f'<p title="<?= strip_tags({X}) ?>">', REVIEW_RAW),
    "preg filter": (f"<p><?= preg_replace('/\\W/', '', {X}) ?></p>", REVIEW_RAW),
    "sanitize filter": (f"<p><?= filter_var({X}, FILTER_SANITIZE_SPECIAL_CHARS) ?></p>", REVIEW_RAW),
    "checked": (f"<?php $a = {X}; if (!preg_match('/^\\w+$/', $a)) {{ exit; }} ?><p><?= $a ?></p>", REVIEW_RAW),
    "allow list": (f"<?php $a = {X}; if (!in_array($a, ['a', 'b'], true)) {{ exit; }} ?><p><?= $a ?></p>", QUIET),
    "urlencode in text": (f"<p><?= urlencode({X}) ?></p>", REVIEW_ESC),
    "attribute": (f'<input value="<?= {H} ?>" title="<?= {H} ?>">', QUIET),
    "attribute raw": (f'<input value="<?= {X} ?>">', CERTAIN_RAW),
    "single quoted, quotes": (f"<input value='<?= {HQ} ?>'>", QUIET),
    "single quoted, 8.1": (f"<input value='<?= {H} ?>'>", QUIET),
    "single quoted, e": (f"<input value='<?= e({X}) ?>'>", QUIET),
    "single quoted, compat": (f"<input value='<?= htmlspecialchars({X}, ENT_COMPAT) ?>'>", CERTAIN_ESC),
    "single quoted, flags": (f"<?php $f = flags(); ?><input value='<?= htmlspecialchars({X}, $f) ?>'>", REVIEW_ESC),
    "unquoted": (f"<input value=<?= {HQ} ?>>", CERTAIN_ESC),
    "unquoted raw": (f"<input value=<?= {X} ?>>", CERTAIN_RAW),
    "attribute position": (f"<div <?= {H} ?>>", CERTAIN_ESC),
    "tag name": (f"<<?= {H} ?>>", CERTAIN_ESC),
    "tag name after": (f"<div<?= {H} ?>>", CERTAIN_ESC),
    "meta refresh": (f'<meta http-equiv="refresh" content="<?= {H} ?>">', CERTAIN_ESC),
    "meta content": (f'<meta property="og:title" content="<?= {H} ?>">', QUIET),
    "data attribute": (f'<div data-a="<?= {H} ?>">', REVIEW_ESC),
    "data attribute raw": (f'<div data-a="<?= {X} ?>">', CERTAIN_RAW),
    "alpine": (f'<div x-data="<?= {HQ} ?>">', REVIEW_ESC),
    "bound": (f'<div :title="<?= {HQ} ?>">', REVIEW_ESC),
    "other attribute": (f'<td width="<?= {H} ?>">', REVIEW_ESC),
    "event": (f'<a onclick="go(\'<?= {HQ} ?>\')">', CERTAIN_ESC),
    "event number": (f'<a onclick="go(<?= (int) {X} ?>)">', QUIET),
    "event json": (f'<a onclick="go(<?= htmlspecialchars(json_encode({X}), ENT_QUOTES) ?>)">', REVIEW_ESC),
    "event json raw": (f'<a onclick="go(<?= json_encode({X}) ?>)">', CERTAIN_RAW),
    "style attribute": (f'<p style="color: <?= {H} ?>">', CERTAIN_ESC),
    "style block": (f"<style>a {{ color: <?= {H} ?>; }}</style>", CERTAIN_ESC),
    "srcdoc": (f'<iframe srcdoc="<?= {H} ?>"></iframe>', CERTAIN_ESC),
    "comment": (f"<!-- <?= {H} ?> -->", QUIET),
    "comment raw": (f"<!-- <?= {X} ?> -->", CERTAIN_RAW),
    "textarea": (f"<textarea><?= {H} ?></textarea>", QUIET),
    "textarea raw": (f"<textarea><?= {POST}['t'] ?></textarea>", CERTAIN_RAW),
    "title": (f"<title><?= {H} ?></title>", QUIET),
    # URL attributes
    "url start": (f'<a href="<?= {H} ?>">', CERTAIN_ESC),
    "url start raw": (f'<a href="<?= {X} ?>">', CERTAIN_RAW),
    "url start number": (f'<a href="<?= (int) {X} ?>">', QUIET),
    "url path": (f'<a href="view.php?id=<?= {H} ?>">', QUIET),
    "url query only": (f'<a href="?page=<?= urlencode({X}) ?>">', QUIET),
    "url rooted": (f'<a href="/u/<?= rawurlencode({X}) ?>">', QUIET),
    "url host": (f'<a href="https://example.com/?q=<?= urlencode({X}) ?>">', QUIET),
    "url no host": (f'<a href="https://<?= {H} ?>">', REVIEW_ESC),
    "url mailto": (f'<a href="mailto:<?= {H} ?>">', QUIET),
    "url fragment": (f'<a href="#<?= {H} ?>">', QUIET),
    "url javascript": (f'<a href="javascript:go(\'<?= {HQ} ?>\')">', CERTAIN_ESC),
    "url half a scheme": (f'<a href="java<?= {H} ?>">', CERTAIN_ESC),
    "url base constant": (f'<a href="<?= BASE_URL ?>/v?id=<?= {H} ?>">', REVIEW_RAW),
    "url base setting": (f"<a href=\"<?= config('url') ?>/v?id=<?= {H} ?>\">", QUIET),
    "url base alone": (f"<a href=\"<?= config('url') ?><?= {H} ?>\">", REVIEW_ESC),
    "url raw after path": (f'<a href="view.php?id=<?= {X} ?>">', CERTAIN_RAW),
    "url urlencode start": (f'<a href="<?= urlencode({X}) ?>">', REVIEW_ESC),
    "url single quoted": (f"<a href='v.php?id=<?= {H} ?>'>", QUIET),
    "url built then escaped": (f"<?php $u = 'v.php?id=' . {X}; ?><a href=\"<?= {'htmlspecialchars($u)'} ?>\">", QUIET),
    "url built in string": (f'<?php $i = {X}; $u = "/v/$i"; ?><a href="<?= e($u) ?>">', QUIET),
    "url built raw": (f"<?php $u = 'v.php?id=' . {X}; ?><a href=\"<?= $u ?>\">", CERTAIN_RAW),
    "url echoed tag": (f"<?php echo '<a href=\"' . {H} . '\">x</a>';", CERTAIN_ESC),
    "url interpolated": (f'<?php $a = {H}; echo "<a href=\'$a\'>";', CERTAIN_ESC),
    "url printf": (f"<?php printf('<a href=\"%s\">', {H});", CERTAIN_ESC),
    "url heredoc": (f'<?php $a = {H}; echo <<<E\n<a href="{{$a}}">\nE;\n', CERTAIN_ESC),
    "form self": (f"<form action=\"<?= htmlspecialchars({SERVER}['PHP_SELF']) ?>\">", QUIET),
    "form self raw": (f"<form action=\"<?= {SERVER}['PHP_SELF'] ?>\">", CERTAIN_RAW),
    "request uri": (f"<a href=\"<?= htmlspecialchars({SERVER}['REQUEST_URI']) ?>\">", QUIET),
    "referer": (f"<a href=\"<?= htmlspecialchars({SERVER}['HTTP_REFERER']) ?>\">", CERTAIN_ESC),
    "query builder": (f"<a href=\"?<?= http_build_query({GET}) ?>\">", QUIET),
    "url built on a base": (f"<a href=\"<?= e($base . '/v?q=' . {X}) ?>\">", QUIET),
    "url built on the script": (f"<a href=\"<?= e({SERVER}['SCRIPT_NAME'] . '?' . {SERVER}['QUERY_STRING']) ?>\">",
                                QUIET),
    "block with html first": (f"<?php if ($a): f(); ?><p><?php elseif ($b): ?><a title=\"<?= {H} ?>\"><?php g(); ?>b"
                              f"<?php else: ?><script><?php h(); endif; ?>", QUIET),
    "else if": (f"<?php if ($a) {{ ?><p><?php }} else if ($b) {{ ?><script><?php }} ?><?= {H} ?>", REVIEW_ESC),
    "do while": (f"<?php do {{ ?><a href=\"<?= {H} ?>\">x</a><?php }} while (f()); ?>", CERTAIN_ESC),
    "header then output twice": (f"<?php echo '<p>'; header('Content-Type: text/html'); echo {X};", CERTAIN_RAW),
    "helper url and value": (f"<a href=\"<?php echo base_url(); ?><?= {H} ?>\">", REVIEW_RAW | REVIEW_ESC),
    "call that prints the url": (f"<a href=\"<?php the_base(); ?><?= {H} ?>\">", REVIEW_ESC),
    "url helper": ("<a href=\"<?= url('/a') ?>\">", QUIET),
    # scripts
    "script escaped": (f"<script>var a = <?= {H} ?>;</script>", CERTAIN_ESC),
    "script raw": (f"<script>var a = <?= {X} ?>;</script>", CERTAIN_RAW),
    "script string": (f"<script>var a = '<?= {HQ} ?>';</script>", REVIEW_ESC),
    "script string double": (f'<script>var a = "<?= {H} ?>";</script>', REVIEW_ESC),
    "script string compat": (f"<script>var a = '<?= htmlspecialchars({X}, ENT_COMPAT) ?>';</script>", CERTAIN_ESC),
    "script template": (f"<script>var a = `<?= {HQ} ?>`;</script>", CERTAIN_ESC),
    "script string raw": (f"<script>var a = '<?= addslashes({X}) ?>';</script>", CERTAIN_RAW),
    "json": (f"<script>var a = <?= json_encode({X}) ?>;</script>", QUIET),
    "json tag": (f"<script>var a = <?= json_encode({X}, JSON_HEX_TAG) ?>;</script>", QUIET),
    "json hex": (f"<script>var a = <?= json_encode({X}, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) "
                 "?>;</script>", QUIET),
    "json slashes": (f"<script>var a = <?= json_encode({X}, JSON_UNESCAPED_SLASHES) ?>;</script>", CERTAIN_ESC),
    "json slashes tag": (f"<script>var a = <?= json_encode({X}, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG) ?>;</script>",
                         QUIET),
    "json flags": (f"<?php $f = flags(); ?><script>var a = <?= json_encode({X}, $f) ?>;</script>", REVIEW_ESC),
    "json in string": (f"<script>var a = '<?= json_encode({X}) ?>';</script>", CERTAIN_ESC),
    "json in double": (f'<script>var a = "<?= json_encode({X}) ?>";</script>', CERTAIN_ESC),
    "json after string": (f"<script>var b = 'x\\'y', c = \"'\", a = <?= json_encode({X}) ?>;</script>", QUIET),
    "json after comment": (f"<script>// don't\n/* it's */ var r = /'/g; a = <?= json_encode({X}) ?>;</script>", QUIET),
    "json ld": (f'<script type="application/ld+json">{{"a": <?= json_encode({X}) ?>}}</script>', QUIET),
    "json ld escaped": (f'<script type="application/ld+json">{{"a": "<?= {H} ?>"}}</script>', REVIEW_ESC),
    "template script": (f'<script type="text/template"><p><?= {H} ?></p></script>', REVIEW_ESC),
    "template script raw": (f'<script type="text/template"><p><?= {X} ?></p></script>', CERTAIN_RAW),
    "json in text": (f"<p><?= json_encode({X}) ?></p>", CERTAIN_RAW),
    "json tag in text": (f"<p><?= json_encode({X}, JSON_HEX_TAG) ?></p>", REVIEW_RAW),
    "json in attribute": (f'<p title="<?= json_encode({X}) ?>">', CERTAIN_RAW),
    "json in data": (f"<p data-a='<?= json_encode({X}) ?>'>", CERTAIN_RAW),
    "json apos in data": (f"<p data-a='<?= json_encode({X}, JSON_HEX_APOS | JSON_HEX_TAG) ?>'>", REVIEW_RAW),
    "after script": (f"<script>a()</script><p><?= {H} ?></p>", QUIET),
    # control flow
    "both branches open the same": (f'<?php if ($a): ?><a title="<?php else: ?><b alt="<?php endif; ?><?= {H} ?>">',
                                    QUIET),
    "branches differ": (f"<?php if ($a): ?><script><?php else: ?><p><?php endif; ?><?= {H} ?>", REVIEW_ESC),
    "branches differ, braces": (f"<?php if ($a) {{ ?><a href=\"<?php }} else {{ ?><a title=\"<?php }} ?><?= {H} ?>\">",
                                REVIEW_ESC),
    "branches differ, raw": (f"<?php if ($a): ?><script><?php endif; ?><?= {X} ?>", CERTAIN_RAW),
    "branches differ, echo": (f"<?php if ($a) echo '<a href=\"'; else echo '<a title=\"'; echo {H};", REVIEW_ESC),
    "branch in tag": (f'<a <?php if ($a): ?>class="on"<?php endif; ?> title="<?= {H} ?>">', QUIET),
    "branch word in tag": (f'<input <?php if ($a) echo "checked"; ?> value="<?= {H} ?>">', QUIET),
    "branch in tag, then url": (f'<a <?php if ($a): ?>class="on" <?php endif; ?>href="<?= {H} ?>">', CERTAIN_ESC),
    "elseif": (f"<?php if ($a): ?><p>a</p><?php elseif ($b): ?><script><?php else: ?><p><?php endif; ?><?= {H} ?>",
               REVIEW_ESC),
    "branch exits": (f"<?php if ($a): ?><script><?php exit; endif; ?><p><?= {H} ?></p>", QUIET),
    "script in branch": (f"<?php if ($a): ?><script>var a = <?= {H} ?>;</script><?php endif; ?>", CERTAIN_ESC),
    "loop": (f"<ul><?php foreach ($r as $v): ?><li title=\"<?= {H} ?>\"><?= {H} ?></li><?php endforeach; ?></ul>",
             QUIET),
    "loop of options": (f"<select><?php for ($i = 0; $i < 3; $i++) {{ ?><option value=\"<?= $i ?>\" <?php if ($i) "
                        f"echo 'selected'; ?>><?= {H} ?></option><?php }} ?></select>", QUIET),
    "loop in script": (f"<script><?php while ($a): ?>f(<?= json_encode({X}) ?>);<?php endwhile; ?></script>", QUIET),
    "after loop in script": (f"<script><?php foreach ($r as $v): ?>x();<?php endforeach; ?>var a = <?= {H} ?>;",
                             CERTAIN_ESC),
    "switch": (f"<?php switch ($a): ?><?php case 1: ?><script><?php break; case 2: ?><p><?php break; endswitch; ?>"
               f"<?= {H} ?>", REVIEW_ESC),
    "try": (f"<?php try {{ ?><p><?php }} catch (Exception $e) {{ ?><p><?php }} ?><?= {H} ?></p>", QUIET),
    "across blocks": (f'<a href="<?php echo \'v.php\'; ?>?id=<?= {H} ?>">', QUIET),
    "split over echoes": (f"<?php echo '<a '; echo 'href=\"'; echo {H};", CERTAIN_ESC),
    # content types and the command line
    "json response": (f"<?php header('Content-Type: application/json'); echo json_encode({X});", QUIET),
    "plain response": (f"<?php header('content-type:text/plain; charset=utf-8'); echo {X};", QUIET),
    "csv response": (f"<?php header('Content-Type: text/csv'); echo {X};", QUIET),
    "image response": (f"<?php header('Content-Type: image/png'); echo {X};", QUIET),
    "pdf response": (f"<?php header(\"Content-Type: application/pdf\"); echo {X};", QUIET),
    "svg response": (f"<?php header('Content-Type: image/svg+xml'); echo {X};", CERTAIN_RAW),
    "xml response": (f"<?php header('Content-Type: text/xml'); echo {X};", CERTAIN_RAW),
    "html response": (f"<?php header('Content-Type: text/html'); echo {X};", CERTAIN_RAW),
    "variable type": (f"<?php header('Content-Type: ' . $t); echo {X};", CERTAIN_RAW),
    "type after output": (f"<?php echo {X}; header('Content-Type: text/plain');", CERTAIN_RAW),
    "type on one path": (f"<?php if ($a) {{ header('Content-Type: text/plain'); }} echo {X};", CERTAIN_RAW),
    "type on both": (f"<?php if ($a) {{ header('Content-Type: text/plain'); }} else {{ header('Content-Type: "
                     f"text/csv'); }} echo {X};", QUIET),
    "type on the other path": (f"<?php if ($a) {{ header('Content-Type: application/json'); echo {X}; exit; }} "
                               f"echo '<p>';", QUIET),
    "type, then html": (f"<?php if ($a) {{ header('Content-Type: application/json'); echo '1'; exit; }} echo {X};",
                        CERTAIN_RAW),
    "no header json": (f"<?php echo json_encode(['a' => {X}]);", CERTAIN_RAW),
    "shebang": (f"#!/usr/bin/env php\n<?php echo {X};", QUIET),
    "cli only": (f"<?php if (PHP_SAPI !== 'cli') {{ exit; }} echo {X};", QUIET),
    "cli only, name": (f"<?php if ('cli' != php_sapi_name()) die(); echo {X};", QUIET),
    "cli branch": (f"<?php if (php_sapi_name() === 'cli') {{ echo {X}; }}", QUIET),
    "web branch": (f"<?php if (PHP_SAPI === 'cli') {{ exit; }} echo {X};", CERTAIN_RAW),
    "cli does not leave": (f"<?php if (PHP_SAPI !== 'cli') {{ f(); }} echo {X};", CERTAIN_RAW),
    # buffers and text built first
    "buffer unused": (f"<?php ob_start(); echo {X}; $a = ob_get_clean(); mail('a@example.com', 's', $a);", QUIET),
    "buffer printed": (f"<?php ob_start(); echo {X}; $a = ob_get_clean(); echo $a;", CERTAIN_RAW),
    "buffer escaped": (f"<?php ob_start(); ?><p><?= {H} ?></p><?php $a = ob_get_clean(); echo $a;", QUIET),
    "buffer in script": (f"<?php ob_start(); echo {H}; $a = ob_get_clean(); ?><script>var a = <?= $a ?>;</script>",
                         CERTAIN_ESC),
    "buffer keeps its place": (f"<?php ob_start(); ?><a href=\"<?= {H} ?>\"><?php $a = ob_get_clean(); echo $a;",
                               CERTAIN_ESC),
    "buffer html is not output": (f"<?php ob_start(); ?><script><?php $a = ob_get_clean(); ?><p><?= {H} ?></p>", QUIET),
    "buffer contents": (f"<?php ob_start(); echo {X}; $a = ob_get_contents(); ob_end_clean(); echo $a;", CERTAIN_RAW),
    "buffer flushed": (f"<?php ob_start(); echo {X}; ob_end_flush();", CERTAIN_RAW),
    "buffer never ended": (f"<?php ob_start('ob_gzhandler'); ?><a href=\"<?= {H} ?>\">", CERTAIN_ESC),
    "buffer with a loop": (f"<?php ob_start(); foreach ($r as $v) {{ ?><p><?= {X} ?></p><?php }} $a = "
                           "ob_get_clean(); echo $a;", CERTAIN_RAW),
    "buffer with branches": (f"<?php ob_start(); if ($a) {{ echo {X}; }} else {{ echo 'b'; }} $b = ob_get_clean(); "
                             "echo $b;", CERTAIN_RAW),
    "sprintf later": (f"<?php $a = sprintf('<a href=\"%s\">', {H}); echo $a;", CERTAIN_ESC),
    "sprintf unused": (f"<?php $a = sprintf('<p>%s', {X});", QUIET),
    "appended": (f"<?php $h = '<ul>'; $h .= '<li>' . {X}; echo $h . '</ul>';", CERTAIN_RAW),
    "appended escaped": (f"<?php $h = '<ul>'; foreach ($r as $v) {{ $h .= '<li>' . e($v); }} echo $h;", QUIET),
    # functions and files
    "function prints": (f"<?php function show($a) {{ echo '<p>' . $a; }} show({X});", CERTAIN_RAW),
    "function escapes": (f"<?php function h($a) {{ return htmlspecialchars($a, ENT_QUOTES, 'UTF-8'); }} ?>"
                         f"<p title='<?= h({X}) ?>'><?= h({X}) ?></p>", QUIET),
    "function escapes, place": (f"<?php function h($a) {{ return htmlspecialchars($a); }} ?><a href=\"<?= h({X}) ?>\">",
                                CERTAIN_ESC),
    "function prints a link": (f"<?php function link_to($a) {{ echo '<a href=\"' . e($a) . '\">'; }} link_to({X});",
                               CERTAIN_ESC),
    "function in a json page": (f"<?php function out($a) {{ echo $a; }} header('Content-Type: application/json'); "
                                f"out({X});", REVIEW_RAW),
    "function sets the type": (f"<?php function json() {{ header('Content-Type: application/json'); }} json(); "
                               f"echo {X};", QUIET),
    "function called with a constant": ("<?php function show($a) { echo $a; } show('a');", REVIEW_RAW),
    "function returns": (f"<?php function get() {{ return {X}; }} echo get();", CERTAIN_RAW),
    "method": (f"<?php class V {{ function show($a) {{ echo $a; }} }} $v = new V; $v->show({X});", CERTAIN_RAW),
    "unresolved helper": (f"<?php echo purify({X});", CERTAIN_RAW),
}


@pytest.mark.parametrize("name", PAGES)
def test_pages(tmp_path, name):
    code, expected = PAGES[name]
    assert xss(tmp_path, code, raw=True) == expected


@pytest.mark.parametrize("composer, expected", [
    ("^8.2", QUIET), (">=8.1", QUIET), ("~8.1.0", QUIET), ("8.3.*", QUIET), ("^8.1 || ^8.2", QUIET),
    ("^8.0", CERTAIN_ESC), (">=7.4", CERTAIN_ESC), ("^7.4 || ^8.2", CERTAIN_ESC), (None, REVIEW_ESC),
])
def test_single_quotes_by_the_php_version(tmp_path, composer, expected):
    assert xss(tmp_path, f"<a title='<?= htmlspecialchars({X}) ?>'>", composer=composer, raw=True) == expected


def test_included_file_sets_the_type_and_shares_values(tmp_path):
    others = {"head.php": "<?php header('Content-Type: application/json');\n"}
    assert xss(tmp_path, f"require 'head.php'; echo {X};", others=others) == QUIET


def test_included_template_prints(tmp_path):
    others = {"view.php": "<h1><?= $title ?></h1>\n"}
    found = scan(tmp_path, f"$title = {GET}['t']; include 'view.php';", others=others)[0]
    assert [(f.check_id, f.confidence, f.file, f.line) for f in found if f.check_id == RAW] == [
        (RAW, None, "view.php", 1)]


def test_unknown_values_are_one_finding_for_a_file(tmp_path):
    rows = "".join(f"<td><?= $row['f{i}'] ?></td>\n" for i in range(40))
    found = [f for f in scan(tmp_path, f"<?php $row = load(); ?>\n{rows}<?= e($row['g']) ?>", raw=True)[0]
             if f.check_id.startswith("PHP-XSS")]
    assert [(f.check_id, f.confidence, f.line, f.severity) for f in found] == [(RAW, "REVIEW", 2, "low")]
    assert "lines 2, 3, 4" in found[0].description and "20 more" in found[0].description


def test_unknown_escaped_values_where_that_is_not_enough(tmp_path):
    code = ('<a href="<?= e($a) ?>">\n<p title="<?= e($a) ?>"><?= e($a) ?></p>\n'
            '<script>var b = <?= e($a) ?>;</script>\n<a href="/v?i=<?= e($a) ?>">')
    found = [f for f in scan(tmp_path, code, raw=True)[0] if f.check_id.startswith("PHP-XSS")]
    assert [(f.check_id, f.confidence, f.line) for f in found] == [(ESC, "REVIEW", 1)]
    assert "lines 1, 3" in found[0].description


def test_a_certain_finding_stays_beside_the_group(tmp_path):
    found = [f for f in scan(tmp_path, f"<?= $a ?><?= {X} ?>", raw=True)[0] if f.check_id == RAW]
    assert sorted(f.confidence or "" for f in found) == ["", "REVIEW"]


def test_finding_text_and_severity(tmp_path):
    found = scan(tmp_path, f"<p><?= {X} ?></p>\n<a href=\"<?= e({X}) ?>\">", raw=True)[0]
    raw, escaped = sorted((f for f in found if f.check_id.startswith("PHP-XSS")), key=lambda f: f.line)
    assert (raw.check_id, raw.severity, raw.line) == (RAW, "high", 1) and "$_" + "GET" in raw.description
    assert (escaped.check_id, escaped.severity, escaped.line) == (ESC, "medium", 2)
    assert "start of a URL" in escaped.description


def test_reply_of_an_outbound_call(tmp_path):
    found = scan(tmp_path, "echo file_get_contents('https://api.example.com/x');")[0]
    assert [f.check_id for f in found] == ["PHP-CONSUME-001"]


def test_unread_code_gets_a_line_pattern(tmp_path):
    found = scan(tmp_path, f"function f( {{\n echo {X};\n", composer=None)[0]
    assert (RAW, "REVIEW", 3) in [(f.check_id, f.confidence, f.line) for f in found]


def test_rows():
    for rule in (RAW, ESC):
        row = owasp_for(rule)
        assert "A05" in str(row) and "A03" in str(row) and "API" not in str(row)


def test_large_pages(tmp_path):
    (tmp_path / "big.php").write_text("<p class=\"a\">b</p>\n" * 100_000 + f"<?= {X} ?>", encoding="utf-8")
    (tmp_path / "many.php").write_text(f"<?php $a = {X}; ?>\n" + "<td title=\"<?= e($a) ?>\"><?= $a ?></td>\n" * 2_500,
                                       encoding="utf-8")
    start = time.monotonic()
    project = php.build(Path(tmp_path))
    found, notes = rules_taint.scan(project)
    assert time.monotonic() - start < 40
    assert len([f for f in found if f.file == "many.php"]) == 2_500
    assert [f.line for f in found if f.file == "big.php"] == [100_001]
    assert not any("budget" in n for n in notes)


# ---------------------------------------------------------------- after the first review

# A body between HTML, in the form that ends with `endfor` and its likes.
_BODY = "?><tr><?php $x=1; ?>{}</tr><?php "
_FORMS = {
    "for": ("for($i=0;$i<2;$i++):", "endfor;"),
    "while": ("while($a):", "endwhile;"),
    "foreach": ("foreach($a as $b):", "endforeach;"),
    "if": ("if($a):", "endif;"),
    "elseif": ("if($a): elseif($b):", "else: endif;"),
    "else": ("if($a): else:", "endif;"),
    "switch": ("switch($a): case 1:", "break; endswitch;"),
    "declare": ("declare(ticks=1):", "enddeclare;"),
}
_INSIDE = {
    "href": (f'<a href="<?= {H} ?>">x</a>', CERTAIN_ESC),
    "script": (f"<script>var a='<?= {H} ?>';</script>", REVIEW_ESC),
    "style": (f'<i style="<?= {H} ?>">x</i>', CERTAIN_ESC),
    "onclick": (f"<i onclick=\"f('<?= {H} ?>')\">x</i>", CERTAIN_ESC),
    "query": (f'<a href="?q=<?= urlencode({X}) ?>">x</a>', QUIET),
    "text": (f"<td><?= {H} ?></td>", QUIET),
}


@pytest.mark.parametrize("inside", _INSIDE)
@pytest.mark.parametrize("form", _FORMS)
def test_order_of_html_in_the_colon_forms(tmp_path, form, inside):
    (start, end), (html, expected) = _FORMS[form], _INSIDE[inside]
    assert xss(tmp_path, f"<?php {start} {_BODY.format(html)}{end} ?>", raw=True) == expected


S, I = f"{POST}['q']", f"(int){POST}['id']"
J = "header('Content-Type: text/plain')"
AFTER_REVIEW = {
    # a buffer that is still open at the end, or sent on the way, is printed
    "ob contents only": (f"ob_start(); echo {X}; $c = ob_get_contents(); file_put_contents('c.html', $c);",
                         CERTAIN_RAW),
    "ob flush": (f"ob_start(); echo {X}; ob_flush(); $x = ob_get_clean();", CERTAIN_RAW),
    "ob closed on one way": (f"ob_start(); echo {X}; if($e){{ $j = ob_get_clean(); }}", CERTAIN_RAW),
    "ob one of two closed": (f"ob_start(); echo {X}; ob_start(); echo 'y'; $a = ob_get_clean();", CERTAIN_RAW),
    "ob inner read and escaped": (f"ob_start(); ob_start(); echo {X}; $a = ob_get_clean(); echo htmlspecialchars($a);",
                                  QUIET),
    "ob open at exit": (f"ob_start(); echo {X}; if(!$ok) exit; $h = ob_get_clean();", CERTAIN_RAW),
    "ob open at die": (f"ob_start(); echo {X}; $db or die(); $h = ob_get_clean(); echo htmlspecialchars($h);",
                       CERTAIN_RAW),
    "ob open at return": (f"function f($d) {{ ob_start(); echo {X}; if ($d) return; $h = ob_get_clean(); }}",
                          CERTAIN_RAW),
    "ob discarded": (f"ob_start(); echo {X}; ob_end_clean(); echo 'done';", QUIET),
    "ob read and discarded": (f"ob_start(); echo {X}; $c = ob_get_contents(); ob_end_clean(); f($c);", QUIET),
    "ob emptied": (f"ob_start(); echo {X}; ob_clean(); echo 'x'; $c = ob_get_clean(); echo $c;", QUIET),
    "ob all discarded": (f"ob_start(); echo {X}; while (ob_get_level()) ob_end_clean(); echo 'ok';", QUIET),
    "ob closed on both ways": (f"ob_start(); echo {X}; if($e){{ $j = ob_get_clean(); }} else {{ ob_end_clean(); }}",
                               QUIET),
    "ob escaped": (f"ob_start(); echo {X}; $h = ob_get_clean(); echo htmlspecialchars($h);", QUIET),
    # json_encode of constants, numbers and text that is escaped already
    "json numbers": (f"echo json_encode(['success'=>true,'id'=>{I}]);", QUIET),
    "json number variable": (f"$r = ['ok'=>false]; $r['id'] = {I}; echo json_encode($r);", QUIET),
    "json escaped": (f"echo json_encode(['q'=>htmlspecialchars({X})]);", QUIET),
    "json escaped in attribute": (f"?><div title=\"<?= json_encode(['q'=>{H}]) ?>\">", {(ESC, "REVIEW")}),
    "json escaped again": (f"?><div title=\"<?= htmlspecialchars(json_encode(['q'=>{X}])) ?>\">", QUIET),
    "json raw beside a number": (f"echo json_encode(['id'=>{I}, 'q'=>{X}]);", CERTAIN_RAW),
    "json raw key": (f"echo json_encode([{X}=>1]);", CERTAIN_RAW),
    "json raw added": (f"$r = ['id'=>{I}]; $r['q'] = {X}; echo json_encode($r);", CERTAIN_RAW),
    # a header that is sent only on some ways silences nothing
    "header and": (f"isset($a) && {J}; echo {X};", CERTAIN_RAW),
    "header or": (f"isset($a) or {J}; echo {X};", CERTAIN_RAW),
    "header ||": (f"$a || {J}; echo {X};", CERTAIN_RAW),
    "header word and": (f"$a and {J}; echo {X};", CERTAIN_RAW),
    "header ??": (f"$a ?? {J}; echo {X};", CERTAIN_RAW),
    "header ternary": (f"$a ? {J} : null; echo {X};", CERTAIN_RAW),
    "header short ternary": (f"$a ?: {J}; echo {X};", CERTAIN_RAW),
    "header match": (f"match($a) {{ 1 => {J}, default => 0 }}; echo {X};", CERTAIN_RAW),
    "header always": (f"{J}; $a && f(); echo {X};", QUIET),
    "header on both arms": (f"$a ? {J} : header('Content-Type: application/json'); echo {X};", QUIET),
    "header on the left": (f"{J} or f(); echo {X};", QUIET),
    "header then other": (f"{J}; $a && header('X-A: 1'); echo {X};", QUIET),
    # writing to php://output is printing
    "fwrite": (f"$o = fopen('php://output', 'w'); fwrite($o, {X});", CERTAIN_RAW),
    "fputs passed on": (f"function w($h, $t) {{ fputs($h, $t); }} w(fopen('php://output', 'wb'), {X});", CERTAIN_RAW),
    "file_put_contents output": (f"file_put_contents('php://output', {X});", CERTAIN_RAW),
    "fwrite escaped": (f"$o = fopen('php://output', 'w'); fwrite($o, htmlspecialchars({X}));", QUIET),
    "fwrite to a file": (f"$o = fopen('a.log', 'a'); fwrite($o, {X}); file_put_contents('b.log', {X});", QUIET),
    "fwrite csv": (f"header('Content-Type: text/csv'); $o = fopen('php://output', 'w'); fwrite($o, {X});", QUIET),
    # flags of json_encode that are numbers or not known
    "json flags 64": (f"?><script>var a = <?= json_encode({X}, 64) ?>;</script>", CERTAIN_ESC),
    "json flags number": (f"?><script>var a = <?= json_encode({X}, 15) ?>;</script>", QUIET),
    "json flags constant": (f"?><script>var a = <?= json_encode({X}, F) ?>;</script>", REVIEW_ESC),
    "json flags variable": (f"?><script>var a = <?= json_encode({X}, $f) ?>;</script>", REVIEW_ESC),
    "json flags in a choice": (f"?><script>var a = <?= json_encode({X}, $f ? JSON_HEX_TAG : 64) ?>;</script>",
                               REVIEW_ESC),
    "json flags known": (f"?><script>var a = <?= json_encode({X}, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR) ?>;</script>",
                         QUIET),
    # print_r, var_dump and var_export print
    "print_r": (f"print_r({POST});", CERTAIN_RAW),
    "var_dump": (f"var_dump(1, {X});", CERTAIN_RAW),
    "var_export": (f"var_export({X});", CERTAIN_RAW),
    "var_export returned": (f"?><p><?= var_export({X}, true) ?></p>", CERTAIN_RAW),
    "print_r to a log": (f"error_log(print_r({POST}, true));", QUIET),
    "print_r escaped": (f"?><pre><?= htmlspecialchars(print_r({POST}, true)) ?></pre>", QUIET),
    "print_r of escaped": (f"print_r(htmlspecialchars({X}));", QUIET),
    "print_r of numbers": (f"var_dump({I}); print_r([{I}]);", QUIET),
    "print_r plain text type": (f"{J}; print_r({POST});", QUIET),
}


@pytest.mark.parametrize("name", AFTER_REVIEW)
def test_after_review(tmp_path, name):
    code, expected = AFTER_REVIEW[name]
    assert xss(tmp_path, code + "\n") == expected
