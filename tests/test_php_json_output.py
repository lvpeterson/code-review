"""JSON that is printed: what its content type and its source say about cross-site scripting."""
import pytest

from tests.test_php_sample_causes import levels

GET = "$_" + "GET"
POST = "$_" + "POST"
SERVER = "$_" + "SERVER"
JSON = "header('Content-Type: application/json');\n"
ECHO = f"echo json_encode(['id' => {GET}['id']]);\n"
INPUT = "$d = json_decode(file_get_contents('php://input'), true);\n"
RULES = ("PHP-XSS-001", "PHP-XSS-002", "PHP-CONSUME-001")

TYPES = {
    "a type": (JSON + ECHO, ""),
    "on both ways": (f"if ($a) {{\n{JSON}}} else {{\n{JSON}}}\n" + ECHO, ""),
    "no type": (ECHO, "C"),
    "on one way": (f"if ($a) {{\n{JSON}}}\n" + ECHO, "C"),
    "too late": (ECHO + JSON, "C"),
    "replaced": (JSON + "header('Content-Type: text/html');\n" + ECHO, "C"),
    "replaced on one way": (JSON + "if ($a) {\nheader('Content-Type: text/html');\n}\n" + ECHO, "C"),
    "taken back": (JSON + "header_remove();\n" + ECHO, "C"),
    "taken back by name": (JSON + "header_remove('content-type');\n" + ECHO, "C"),
    "another one taken back": (JSON + "header_remove('X-Powered-By');\n" + ECHO, ""),
    "perhaps replaced": (JSON + "header($h);\n" + ECHO, "R"),
    "perhaps replaced in a loop": (JSON + "foreach ($hs as $n => $v) {\nheader(\"$n: $v\");\n}\n" + ECHO, "R"),
    "perhaps taken back": (JSON + "header_remove($h);\n" + ECHO, "R"),
    "perhaps replaced, then sure": (JSON + "header($h);\n" + JSON + ECHO, ""),
    "a status": (JSON + f"header({SERVER}['SERVER_PROTOCOL'] . ' 404 Not Found');\n" + ECHO, ""),
    "another header": (JSON + "header('X-Id: ' . $h);\n" + ECHO, ""),
    "a header that is not known, in a function": ("function h($h) {\nheader($h);\n}\nh($x);\n" + ECHO, "C"),
    "taken back in a function": ("function h() {\nheader_remove();\n}\n" + JSON + "h();\n" + ECHO, "C"),
    "perhaps replaced in a function": ("function h($h) {\nheader($h);\n}\n" + JSON + "h($x);\n" + ECHO, "R"),
}


@pytest.mark.parametrize("code, level", TYPES.values(), ids=TYPES)
def test_only_a_type_that_is_surely_sent_makes_json_harmless(tmp_path, code, level):
    assert levels(tmp_path, code, *RULES) == level


SOURCES = {
    # a link or a plain form of another site cannot send these
    "the body": (INPUT + "echo json_encode(['id' => $d['id']]);\n", "R"),
    "the body, exit": (INPUT + "die(json_encode(['id' => $d['id']]));\n", "R"),
    "a header": (f"echo json_encode(['id' => {SERVER}['HTTP_USER_AGENT']]);\n", "R"),
    "a reply": ("$r = curl_exec($c);\necho json_encode(['id' => $r]);\n", "R"),
    # these it can
    "a form field": (f"echo json_encode(['id' => {POST}['id']]);\n", "C"),
    "the body beside an address": (INPUT + f"echo json_encode(['id' => $d['id'], 'x' => {GET}['x']]);\n", "C"),
    "the body beside an address, a list": (f"echo json_encode([file_get_contents('php://input'), [{GET}['x']]]);\n", "C"),
    "the body, then an address": (INPUT + f"$r = ['id' => $d['id']];\n$r['x'] = {GET}['x'];\necho json_encode($r);\n", "C"),
    "the body or an address": (INPUT + f"$x = $d['id'] ?? {GET}['id'];\necho json_encode(['id' => trim($x)]);\n", "C"),
    # the merge is in a function, which does not know what it is given
    "through a function": (f"function r($i, $m) {{\nreturn ['id' => $i, 'm' => $m];\n}}\n"
                           f"echo json_encode(r({SERVER}['HTTP_X_ID'], {GET}['m']));\n", "C"),
    "read in a function": (f"function r($b) {{\nreturn ['e' => $b, 'q' => {GET}['q']];\n}}\n"
                           "echo json_encode(r(file_get_contents('php://input')));\n", "C"),
    "joined in a function": (f"function r($a, $b) {{\nreturn $a . $b;\n}}\n"
                             f"echo json_encode(r({SERVER}['HTTP_X_ID'], {GET}['m']));\n", "C"),
    "formatted in a function": (f"function r($a, $b) {{\nreturn sprintf('%s %s', $a, $b);\n}}\n"
                                f"echo json_encode(r({SERVER}['HTTP_X_ID'], {GET}['m']));\n", "C"),
    "written in a function": (f"function r($d, $v) {{\n$d['q'] = $v;\nreturn $d;\n}}\n"
                              f"echo json_encode(r({SERVER}['HTTP_X_ID'], {GET}['m']));\n", "C"),
    "merged in a function": (f"function r($a, $b) {{\nreturn array_merge([$a], [$b]);\n}}\n"
                             f"echo json_encode(r({SERVER}['HTTP_X_ID'], {GET}['m']));\n", "C"),
    "in a static method, two deep": (f"class A {{ static function r($a, $b) {{ return trim(self::s($a, $b)); }}\n"
                                     f"static function s($a, $b) {{ return implode(',', [$a, $b]); }} }}\n"
                                     f"echo json_encode(A::r({SERVER}['HTTP_X_ID'], {GET}['m']));\n", "C"),
    "one source through a function": (f"function r($i) {{\nreturn ['id' => trim($i)];\n}}\n"
                                      f"echo json_encode(r({SERVER}['HTTP_X_ID']));\n", "R"),
    "a referrer": (f"echo json_encode(['id' => {SERVER}['HTTP_REFERER']]);\n", "C"),
    # no JSON, or JSON in a page
    "the body, as it is": (INPUT + "echo $d['id'];\n", "C"),
    "a reply, as it is": (f"$c = curl_init({GET}['u']);\n$r = curl_exec($c);\necho $r;\n", "C"),
    "in an element": (INPUT + "echo '<p>' . json_encode($d) . '</p>';\n", "C"),
    "after an element": (INPUT + "?><h1>a</h1><?php\necho json_encode($d);\n", "C"),
    "after a printed element": (INPUT + "echo '<h1>a</h1>';\necho json_encode($d);\n", "C"),
    "in an attribute": (INPUT + "echo '<a t=\"' . json_encode($d) . '\">';\n", "C"),
}


@pytest.mark.parametrize("code, level", SOURCES.values(), ids=SOURCES)
def test_json_without_a_type_is_certain_only_when_another_site_can_send_the_value(tmp_path, code, level):
    assert levels(tmp_path, code, *RULES) == level
