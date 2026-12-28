"""LMB-007 and LMB-012 in the handler function itself, judged by the flow the helpers use: the
same lines get the same verdict in both places."""
from __future__ import annotations

import pytest

import pytaint

H = "def lambda_handler(event, context):\n"
IMPORTS = ("import copy\nimport json\nimport logging\nimport traceback\n"
           "logger = logging.getLogger()\n_logger = logger\n")


def verdict(tmp_path, files, cid):
    got = {bool(f.confidence) for f in pytaint.run(tmp_path, files, "lambda") if f.check_id == cid}
    return "sure" if False in got else "review" if got else "clean"


def body(text):
    return "".join("    " + line + "\n" for line in text.split("\n"))


def handled(lines):
    return {"app.py": IMPORTS + H + body(lines)}


def helped(lines):
    return {"app.py": "from u import a\n" + H + "    return a(event)\n",
            "u.py": IMPORTS + "def a(event):\n" + body(lines)}


def both(tmp_path, lines, cid):
    return verdict(tmp_path / "h", handled(lines), cid), verdict(tmp_path / "u", helped(lines), cid)


def tried(do, then):
    return "try:\n    work(event)\nexcept Exception as e:\n" + body(do).rstrip("\n") + ("\n" + then if then else "")


# -- part 1: error text kept, then returned ---------------------------------------------------

LEAKS = {
    "kept": tried("msg = str(e)\nreturn {'statusCode': 500, 'body': msg}", ""),
    "traceback kept": tried("tb = traceback.format_exc()\nreturn {'statusCode': 500, 'body': tb}", ""),
    "dict kept": tried("out = {'m': str(e)}\nreturn {'statusCode': 500, 'body': json.dumps(out)}", ""),
    "item of the reply": "response = {'statusCode': 200}\n" + tried(
        "response['statusCode'] = 500\nresponse['body'] = str(e)", "return response"),
    "attribute": "self_ = Holder()\n" + tried("self_.error = repr(e)\nreturn {'body': self_.error}", ""),
    "several names": tried("a = str(e)\nb = 'failed: ' + a\nc = {'error': b}\nreturn {'body': json.dumps(c)}", ""),
    "returned after the try": "message = 'ok'\n" + tried("message = str(e)", "return {'body': message}"),
    "percent": tried("return {'body': 'bad: %s' % e}", ""),
    "format": tried("return {'body': 'bad: {}'.format(e)}", ""),
    "args": tried("msg = e.args[0]\nreturn {'body': msg}", ""),
    "exception under a second name": "error = None\n" + tried("error = e", "return {'body': str(error)}"),
    "collected": "errors = []\n" + tried("errors.append(str(e))", "return {'body': json.dumps(errors)}"),
    "updated": "out = {}\n" + tried("out.update({'error': str(e)})", "return out"),
    "added to": "msg = 'failed '\n" + tried("msg += str(e)\nreturn {'body': msg}", ""),
    "handed to a builder": tried("msg = str(e)\nreturn reply(500, msg)", ""),
    "one branch": tried("msg = 'no'\nif DEBUG:\n    msg = str(e)\nreturn {'body': msg}", ""),
}

QUIET = {
    "logged only": tried("msg = str(e)\nlogger.error(msg)\nreturn {'statusCode': 500, 'body': 'error'}", ""),
    "dropped": tried("msg = str(e)\nreturn {'statusCode': 500}", ""),
    "replaced": tried("msg = str(e)\nlogger.error(msg)\nmsg = 'Internal error'\nreturn {'body': msg}", ""),
    "item replaced": "response = {}\n" + tried(
        "response['body'] = str(e)\nlogger.error(response)\nresponse['body'] = 'error'\nreturn response", ""),
    "another key": tried("out = {'count': 0, 'error': str(e)}\nlogger.error(out)\nreturn {'n': out['count']}", ""),
    "type name": tried("kind = type(e).__name__\nreturn {'body': kind}", ""),
    "generic with exception log": tried(
        "logger.exception('failed')\nreturn {'statusCode': 500, 'body': json.dumps({'message': 'error'})}", ""),
    "sent elsewhere": tried("sns.publish(Message=str(e))\nreturn {'statusCode': 500}", ""),
    "masked": tried("msg = redact(str(e))\nreturn {'body': msg}", ""),
}


@pytest.mark.parametrize("name", LEAKS)
def test_kept_error_text_is_reported(tmp_path, name):
    assert both(tmp_path, LEAKS[name], "LMB-012") == ("sure", "sure")


@pytest.mark.parametrize("name", QUIET)
def test_error_text_that_stays_inside(tmp_path, name):
    assert both(tmp_path, QUIET[name], "LMB-012") == ("clean", "clean")


def test_reply_built_by_an_unread_call_is_review(tmp_path):
    lines = tried("out = build(str(e))\nreturn out", "")
    assert both(tmp_path, lines, "LMB-012") == ("review", "review")


# -- part 2: the event logged as something else -----------------------------------------------

LOGGED = {
    "nested": "logger.info({'event': event})",
    "nested in a list": "print([event])",
    "second name": "e = event\nprint(e)",
    "dict copy": "print(dict(event))",
    "deep copy": "data = copy.deepcopy(event)\nprint(data)",
    "copy method": "data = event.copy()\nlogger.info(data)",
    "spread": "print({**event})",
    "copy under the same name": "event = dict(event)\nprint(event)",
    "copy with a harmless key popped": "data = dict(event)\ndata.pop('source', None)\nprint(data)",
    "format": "print('e {}'.format(event))",
    "dumped spread": "fields = dict(event)\nlogger.info(json.dumps({'kind': 'x', **fields}))",
    "star args": "args = (event,)\n_logger.info('e %s', *args)",
    "logger on an object": "s = Service()\ns.logger.info(event)",
    "headers": "print(event['headers'])",
    "headers by get": "headers = event.get('headers') or {}\nlogger.info(headers)",
    "each record": "for r in event['Records']:\n    print(r)",
    "records by a name": "records = event.get('Records', [])\nfor i, r in enumerate(records):\n    print(r)",
    "first record": "record = event['Records'][0]\nprint(record)",
    "record body": "for r in event['Records']:\n    message = json.loads(r['body'])\n    print(message)",
    "loop takes the name": "for event in event['Records']:\n    print(event)",
    "parsed body": "print(json.loads(event['body']))",
    "parsed body kept": "payload = json.loads(event.get('body') or '{}')\nlogger.info(f'got {payload}')",
    "unfiltered comprehension": "print({k: v for k, v in event.items() if v})",
}

NOT_LOGGED = {
    "method": "print(event['httpMethod'])",
    "request id": "logger.info(event['requestContext']['requestId'])",
    "count": "print(len(event['Records']))",
    "record id": "for r in event['Records']:\n    print(r['eventName'], r['s3']['object']['key'])",
    "keys": "for k in event:\n    print(k)",
    "one header": "print(event.get('headers', {}).get('user-agent'))",
    "copy and pop": "data = dict(event)\ndata.pop('headers', None)\ndata.pop('body', None)\nprint(data)",
    "copy popped by a list": "data = dict(event)\nfor k in ('headers', 'body'):\n    data.pop(k, None)\nprint(data)",
    "copy overwritten": "data = {**event, 'headers': None}\nprint(data)",
    "copy masked key": "data = copy.deepcopy(event)\ndata['headers'] = '***'\nlogger.info(data)",
    "filtered": "print({k: v for k, v in event.items() if k != 'headers'})",
    "masked": "payload = redact(event)\nprint(payload)",
    "body password popped": "data = json.loads(event['body'])\ndata.pop('password', None)\nprint(data)",
    "result of the work": "result = process(event)\nlogger.info(result)",
    "one field kept": "order = json.loads(event['body'])['id']\nprint(order)",
    "response of a call": "resp = table.put_item(Item={'raw': event})\nprint(resp)",
}


@pytest.mark.parametrize("name", LOGGED)
def test_event_logged_as_something_else(tmp_path, name):
    assert both(tmp_path, LOGGED[name], "LMB-007") == ("sure", "sure")


@pytest.mark.parametrize("name", NOT_LOGGED)
def test_what_is_not_the_event(tmp_path, name):
    assert both(tmp_path, NOT_LOGGED[name], "LMB-007") == ("clean", "clean")


@pytest.mark.parametrize("lines", ["event.pop('headers', None)\nprint(event)",
                                   "event = prepare(event)\nprint(event)"])
def test_unproven_clearing_is_review(tmp_path, lines):
    assert both(tmp_path, lines, "LMB-007") == ("review", "review")


def test_logger_held_by_the_class_of_a_handler_file(tmp_path):
    files = {"app.py": "import logging\n\n\nclass Service:\n    def __init__(self):\n"
                       "        self.logger = logging.getLogger()\n\n    def run(self, data):\n"
                       "        self.logger.info(data)\n\n\n" + H + "    Service().run(event)\n"}
    assert verdict(tmp_path, files, "LMB-007") == "sure"


@pytest.mark.parametrize("call,expected", [("show(event['Records'])", "sure"), ("show(dict(event))", "clean")])
def test_records_and_copies_handed_on(tmp_path, call, expected):
    lines = ("def show(x):\n    x.pop('headers', None)\n    print(x)\n" if "dict" in call else
             "def show(x):\n    for r in x:\n        print(r)\n")
    files = {"app.py": "from u import show\n" + H + f"    {call}\n", "u.py": lines}
    assert verdict(tmp_path, files, "LMB-007") == expected


# -- the floor of a handler file: a line that logs the event's own name is never silent there -----

# lines, the helper's answer
FLOOR = {
    "masked": ("event = redact(event)\nprint(event)", "clean"),
    "filtered": ("event = {k: v for k, v in event.items() if k != 'headers'}\nprint(event)", "clean"),
    "headers overwritten": ("event = {**event, 'headers': None}\nlogger.info(json.dumps(event))", "clean"),
    "nothing to do with it": ("event = 'x'\nprint(f'{event}')", "clean"),
}


@pytest.mark.parametrize("name", FLOOR)
def test_event_name_stays_review_in_a_handler_file(tmp_path, name):
    lines, helper = FLOOR[name]
    assert both(tmp_path, lines, "LMB-007") == ("review", helper)


@pytest.mark.parametrize("lines", ["event = redact(event)\nlogger.info({'event': event})",
                                   "event = redact(event)\nprint(dict(event))"])
def test_the_floor_adds_nothing_to_it(tmp_path, lines):
    assert both(tmp_path, lines, "LMB-007") == ("clean", "clean")


@pytest.mark.parametrize("lines", ["for event in items():\n    print(event)",
                                   "with tracer(event) as event:\n    print(event)",
                                   "event = event['detail']\nprint(event)"])
def test_name_taken_by_something_else_is_review(tmp_path, lines):
    assert verdict(tmp_path, handled(lines), "LMB-007") == "review"


def test_uncalled_function_of_a_handler_file(tmp_path):
    lines = "return 1\n\n\ndef main():\n    event = load_sample()\n    print(event)"
    assert verdict(tmp_path, handled(lines), "LMB-007") == "review"


@pytest.mark.parametrize("lines", ["messages = []\nmessages.append(event)\nprint(messages)",
                                   "print(str(event)[:100])",
                                   "logger.info(json.dumps(event)[:1000])"])
def test_contained_or_sliced_event(tmp_path, lines):
    assert both(tmp_path, lines, "LMB-007") == ("sure", "sure")


# keys followed one by one are capped per name, so a long function stays quick; past the cap the
# object as a whole may hold the text
@pytest.mark.parametrize("keys,want", [(50, "sure"), (3000, "review")])
def test_very_many_keys_of_one_name(tmp_path, keys, want):
    writes = "".join(f"out['k{i}'] = 'x'\n" for i in range(keys))
    lines = "out = {}\n" + writes + tried("out['error'] = str(e)", "return out")
    assert verdict(tmp_path, handled(lines), "LMB-012") == want


# a name that held the event and is rebound to parsed JSON is not proven to be a copy of its own
@pytest.mark.parametrize("lines", ["data = json.loads(data)\ndata.pop('password', None)\nprint(data)",
                                   "data = json.loads(json.dumps(data))\ndata['headers'] = None\nprint(data)"])
def test_parameter_rebound_to_parsed_json_then_stripped_is_review(tmp_path, lines):
    fn = "def a(data):\n" + body(lines)
    beside = {"app.py": IMPORTS + fn + "\n" + H + "    a(event)\n"}
    helper = {"app.py": "from u import a\n" + H + "    a(event)\n", "u.py": IMPORTS + fn}
    assert verdict(tmp_path / "h", beside, "LMB-007") == "review"
    assert verdict(tmp_path / "u", helper, "LMB-007") == "review"


# -- certain while one path reaches the log with the event untouched ----------------------------

ONE_PATH = {
    "mask in one branch": "if PROD:\n    event = mask(event)\nprint(event)",
    "mask or the event": "event = mask(event) if PROD else event\nprint(event)",
    "after a failed redact": "try:\n    event = redact(event)\nexcept Exception:\n    logger.error('failed %s', event)",
    "try that may not run": "try:\n    event = mask(event)\nexcept ValueError:\n    pass\nprint(event)",
    "under suppress": "with contextlib.suppress(Exception):\n    event = mask(event)\nprint(event)",
    "in a finally": "try:\n    event = mask(event)\nfinally:\n    print(event)",
    "loop that may not run": "for x in items:\n    event = mask(event)\nprint(event)",
}

ONE_PATH_NOT = {
    "masked before a finally": "try:\n    data = mask(event)\n    event = data\nfinally:\n    close()\nprint(data)",
    "masked, then a finally": "data = event\ntry:\n    data = mask(data)\nfinally:\n    close()\nprint(data)",
    "every case masks": "data = event\nmatch mode:\n    case 'a':\n        data = mask(data)\n    case _:\n"
                        "        data = None\nprint(data)",
    "stripped where the key is": "data = dict(event)\nif 'headers' in data:\n    data.pop('headers')\nprint(data)",
    "overwritten where the key is": "data = dict(event)\nif data.get('headers'):\n    data['headers'] = '***'\nprint(data)",
    "masked where there is one": "data = event\nif data:\n    data = mask(data)\nprint(data)",
    "popped over an unknown list, a copy": "data = dict(event)\nfor k in SECRET:\n    data.pop(k, None)\nprint(data)",
    "set over an unknown list, a copy": "data = dict(event)\nfor k in SECRET:\n    data[k] = '***'\nprint(data)",
    "walked and popped, a copy": "data = dict(event)\nfor k in list(data):\n    if k in SECRET:\n        data.pop(k)\nprint(data)",
}

EVERY_PATH = {
    "both branches strip": "if PROD:\n    event = mask(event)\nelse:\n    event.pop('headers')\nprint(event)",
    "headers popped, body stays": "event.pop('headers', None)\nprint(event)",
    "masked or itself": "event = mask(event) or event\nprint(event)",
    "literal loop in place": "for k in ('headers',):\n    event.pop(k, None)\nprint(event)",
    "one secret out of a copy": "data = dict(event)\ndata.pop('password', None)\nprint(data)",
    "one secret set in a copy": "data = copy.deepcopy(event)\ndata['token'] = '***'\nprint(data)",
    "secrets over a literal list": "data = dict(event)\nfor k in {'password', 'token'}:\n    data.pop(k, None)\nprint(data)",
}


ONE_PATH["values rewritten over the keys"] = "data = dict(event)\nfor k in data:\n    data[k] = str(data[k])\nprint(data)"


# which keys go is not known: the answer the line had before, in each place
@pytest.mark.parametrize("lines", ["for k in SECRET:\n    event.pop(k, None)\nprint(event)",
                                   "for k in SECRET:\n    event[k] = '***'\nprint(event)"])
def test_fields_taken_from_the_event_over_an_unknown_list(tmp_path, lines):
    assert both(tmp_path, lines, "LMB-007") == ("sure", "review")


@pytest.mark.parametrize("name", ONE_PATH)
def test_one_untouched_path_is_certain(tmp_path, name):
    assert both(tmp_path, ONE_PATH[name], "LMB-007") == ("sure", "sure")


@pytest.mark.parametrize("name", ONE_PATH_NOT)
def test_no_untouched_path(tmp_path, name):
    assert both(tmp_path, ONE_PATH_NOT[name], "LMB-007") == ("clean", "clean")


@pytest.mark.parametrize("name", EVERY_PATH)
def test_stripped_on_every_path_is_review(tmp_path, name):
    assert both(tmp_path, EVERY_PATH[name], "LMB-007") == ("review", "review")


@pytest.mark.parametrize("lines", ["for k in ('headers', 'password'):\n    data.pop(k, None)",
                                   "data.pop('password', None)\ndata.pop('headers', None)",
                                   "data.pop('headers', None)\ndata.pop('password', None)"])
def test_headers_out_of_a_copy_clears_it(tmp_path, lines):
    assert both(tmp_path, f"data = dict(event)\n{lines}\nprint(data)", "LMB-007") == ("clean", "clean")


@pytest.mark.parametrize("arg,want", [("event", "review"), ("json.loads(event['body'])", "clean")])
def test_one_secret_out_of_a_parameter(tmp_path, arg, want):
    files = {"app.py": "import json\nfrom u import a\n" + H + f"    a({arg})\n",
             "u.py": "def a(data):\n    data = dict(data)\n    data.pop('password', None)\n    print(data)\n"}
    assert verdict(tmp_path, files, "LMB-007") == want


# -- a container holds what is stored in it, by any write ---------------------------------------

STORED = {
    "key": "log = {'level': 'INFO'}\nlog['event'] = event\nprint(json.dumps(log))",
    "key, headers": "log = {'level': 'INFO'}\nlog['headers'] = event['headers']\nprint(log)",
    "key, parsed body": "log = {'level': 'INFO'}\nlog['body'] = json.loads(event['body'])\nprint(log)",
    "update by keyword": "log = {'level': 'INFO'}\nlog.update(event=event)\nprint(log)",
    "update by a dict": "log = {'level': 'INFO'}\nlog.update({'event': event})\nprint(log)",
    "update on dict()": "log = dict(level='INFO')\nlog.update(event)\nprint(log)",
    "append": "lines = ['got']\nlines.append(json.dumps(event))\nprint('\\n'.join(lines))",
    "setdefault": "log = {'a': 1}\nlog.setdefault('event', event)\nprint(log)",
    "merged in": "log = {'a': 1}\nlog |= {'event': event}\nprint(log)",
    "stays after a pop": "log = {'a': 1}\nlog['e'] = event\nlog.pop('a')\nprint(log)",
}

NOT_STORED = {
    "bound anew": "log = {'a': 1}\nlog['e'] = event\nlog = {'a': 2}\nprint(log)",
    "a field stored": "log = {'a': 1}\nlog['id'] = event['requestContext']['requestId']\nprint(log)",
    "another key read": "log = {'level': 'INFO'}\nlog['event'] = event\nprint(log['level'])",
    "a count": "lines = ['got']\nlines.append(event)\nprint(len(lines))",
}


@pytest.mark.parametrize("name", STORED)
def test_event_stored_in_a_container(tmp_path, name):
    assert both(tmp_path, STORED[name], "LMB-007") == ("sure", "sure")


@pytest.mark.parametrize("name", NOT_STORED)
def test_container_without_the_event(tmp_path, name):
    assert both(tmp_path, NOT_STORED[name], "LMB-007") == ("clean", "clean")


# -- text collected beside other fields: sent only if its field, or the record, reaches the reply --

def collected(start, keep, then):
    return (f"{start}\nfor r in event['Records']:\n    try:\n        go(r)\n    except Exception as e:\n"
            f"        {keep}\nlogger.info(errors)\n{then}")


REC = ("errors = []", "errors.append({'id': r['messageId'], 'error': str(e)})")
PAIR = ("errors = []", "errors.append((r['messageId'], str(e)))")
MAP = ("errors = {}", "errors[r['messageId']] = str(e)")
FAILS = "return {'batchItemFailures': [{'itemIdentifier': %s} for %s in %s]}"

OTHER_FIELD = {
    "comprehension": (*REC, FAILS % ("x['id']", "x", "errors")),
    "loop": (*REC, "out = []\nfor x in errors:\n    out.append({'itemIdentifier': x['id']})\nreturn {'batchItemFailures': out}"),
    "a field by get": (*REC, "return {'ids': [x.get('id') for x in errors]}"),
    "one item": (*REC, "return {'first': errors[0]['id']}"),
    "pairs": (*PAIR, FAILS % ("i", "i, _", "errors")),
    "pairs by index": (*PAIR, FAILS % ("x[0]", "x", "errors")),
    "keys walked": (*MAP, FAILS % ("i", "i", "errors")),
    "keys called": (*MAP, FAILS % ("i", "i", "errors.keys()")),
    "keys listed": (*MAP, "return {'ids': list(errors)}"),
    "a key beside": (*MAP, "return {'ids': [i for i, m in errors.items()]}"),
    "filtered on a flag": ("errors = []", "errors.append({'id': r['messageId'], 'ok': False, 'error': str(e)})",
                           FAILS % ("x['id']", "x", "errors if not x['ok']")),
    "a count": (*REC, "return {'failed': len(errors)}"),
    "one taken by index": (*REC, "first = errors[0]\nreturn {'first': first['id']}"),
    "one popped": (*REC, "item = errors.pop()\nreturn {'last': item['id']}"),
}

SENT = {
    "the record": (*REC, "return {'body': json.dumps([x for x in errors])}"),
    "the whole": (*REC, "return {'body': json.dumps(errors)}"),
    "the text field": (*REC, "return {'body': [x['error'] for x in errors]}"),
    "the text of a pair": (*PAIR, "return {'body': [m for _, m in errors]}"),
    "the values": (*MAP, "return {'body': list(errors.values())}"),
    "a value by items": (*MAP, "return {'body': [m for i, m in errors.items()]}"),
    "plain texts": ("errors = []", "errors.append(str(e))", "return {'body': [x for x in errors]}"),
    "sorted pairs by items": (*MAP, "return {'body': [m for i, m in sorted(errors.items())]}"),
    "one popped, whole": (*REC, "item = errors.pop()\nreturn {'body': item}"),
    "one value by key": (*MAP, "text = errors[NAME]\nreturn {'body': text}"),
}

UNPROVEN = {
    "an unread record": ("errors = []", "errors.append(build(r, str(e)))", "return {'ids': [x['id'] for x in errors]}"),
    "a key that is not known": (*REC, "return {'body': [x[NAME] for x in errors]}"),
}


@pytest.mark.parametrize("want,table", [("clean", OTHER_FIELD), ("sure", SENT), ("review", UNPROVEN)],
                         ids=["other field", "sent", "unproven"])
def test_collected_text(tmp_path, want, table):
    got = {name: both(tmp_path / str(i), collected(*row), "LMB-012") for i, (name, row) in enumerate(table.items())}
    assert got == {name: (want, want) for name in table}


# -- the message of a client error is the text of the error -------------------------------------

@pytest.mark.parametrize("lines,want", [
    ("return {'statusCode': 500, 'body': e.response['Error']['Message']}", "sure"),
    ("return {'body': json.dumps(e.response)}", "sure"),
    ("return {'body': e.response.get('Error', {}).get('Message')}", "sure"),
    ("msg = e.response['Error']['Message']\nreturn {'body': msg}", "sure"),
    ("error = e.response['Error']\nreturn {'body': error['Message']}", "sure"),
    ("return {'body': e.response['Error']['Code']}", "clean"),
    ("error = e.response['Error']\nreturn {'body': error['Code']}", "clean"),
    ("return {'statusCode': e.response['ResponseMetadata']['HTTPStatusCode']}", "clean"),
    ("return {'statusCode': e.response.status_code}", "clean"),
    ("logger.error(e.response['Error']['Message'])\nreturn {'statusCode': 500}", "clean"),
])
def test_client_error_message(tmp_path, lines, want):
    assert both(tmp_path, tried(lines, ""), "LMB-012") == (want, want)


# fields followed per container are capped as keys are: past the cap one is not known
def test_very_many_fields_of_one_container(tmp_path):
    keep = "\n".join(f"        errors.append({{'k{i}': r['messageId']}})" for i in range(300)).strip()
    lines = collected("errors = []", keep + "\n        errors.append({'late': str(e)})",
                      "return {'ids': [x['k0'] for x in errors]}")
    assert both(tmp_path, lines, "LMB-012") == ("review", "review")


# -- a skipped or broken-off mask: what decides it says whether it is doubt ----------------------

COPY = "safe = dict(event)\n"
BODY = "body = json.loads(event['body'])\n"

# decided by a test of the data, or by the failure of the very removal: the skipped path has nothing to hide
SKIPPED_FOR_THE_DATA = {
    "try del": COPY + "try:\n    del safe['headers']\nexcept KeyError:\n    pass\nprint(safe)",
    "try pop": COPY + "try:\n    safe.pop('headers')\nexcept KeyError:\n    pass\nprint(safe)",
    "try field write": COPY + "try:\n    safe['headers'] = mask(safe['headers'])\nexcept KeyError:\n    pass\nprint(safe)",
    "suppress": COPY + "with contextlib.suppress(KeyError):\n    del safe['headers']\nprint(safe)",
    "suppress, secret": BODY + "with contextlib.suppress(KeyError):\n    del body['password']\nprint(body)",
    "literal loop": BODY + "for k in ('password', 'token'):\n    if k in body:\n        body[k] = '***'\nprint(body)",
    "get is not None": BODY + "if body.get('password') is not None:\n    body['password'] = '***'\nprint(body)",
    "in and truth": BODY + "if 'password' in body and body['password']:\n    body['password'] = '***'\nprint(body)",
    "isinstance part": BODY + "if isinstance(body, dict):\n    body.pop('password', None)\nprint(body)",
    "elif": BODY + "if not body:\n    pass\nelif 'password' in body:\n    body['password'] = '***'\nprint(body)",
    "while": COPY + "while 'headers' in safe:\n    safe.pop('headers')\nprint(safe)",
    "headers is not None": COPY + "if safe.get('headers') is not None:\n    safe['headers'] = '***'\nprint(safe)",
    "headers is a dict": COPY + "if isinstance(safe.get('headers'), dict):\n    safe['headers'] = mask(safe['headers'])\nprint(safe)",
    "in the event, on the copy": COPY + "if 'headers' in event:\n    del safe['headers']\nprint(safe)",
    "another key": "if event.get('x'):\n    event.pop('headers', None)\nprint(event)",
    "mask if a dict": "if isinstance(event, dict):\n    event = mask(event)\nprint(event)",
    "mask if not None": "if event is not None:\n    event = mask(event)\nprint(event)",
    "mask if not empty": "if len(event) > 0:\n    event = mask(event)\nprint(event)",
    "mask on a match of the event": "match event:\n    case dict():\n        event = mask(event)\nprint(event)",
    "second name": "safe = event\nif isinstance(event, dict):\n    safe = mask(event)\nprint(safe)",
    "both arms": "if isinstance(event, dict):\n    safe = mask(event)\nelse:\n    safe = event\nprint(safe)",
    "ternary": "safe = mask(event) if isinstance(event, dict) else event\nprint(safe)",
    "and": "safe = event and mask(event)\nprint(safe)",
}

# decided by something else, or logged where the failed mask lands
SKIPPED_ANYWAY = {
    "switch": COPY + "if PROD:\n    del safe['headers']\nprint(safe)",
    "switch and test": COPY + "if PROD and 'headers' in safe:\n    del safe['headers']\nprint(safe)",
    "switch around the test": "if PROD:\n    if isinstance(event, dict):\n        event = mask(event)\nprint(event)",
    "test around the switch": "if isinstance(event, dict):\n    if PROD:\n        event = mask(event)\nprint(event)",
    "match of another value": "data = event\nmatch mode:\n    case 'a':\n        data = mask(data)\nprint(data)",
    "guard of a case": "match event:\n    case dict() if PROD:\n        event = mask(event)\nprint(event)",
    "ternary on a switch": "safe = mask(event) if PROD else event\nprint(safe)",
    "switch and mask": "safe = PROD and mask(event) or event\nprint(safe)",
    "in the except of a removal": COPY + "try:\n    safe['headers'] = mask(safe['headers'])\nexcept Exception:\n    print(safe)",
    "try around something else": COPY + "try:\n    emit()\n    del safe['headers']\nexcept Exception:\n    pass\nprint(safe)",
    "kept when the event says so": "out = None\nif event.get('x'):\n    out = event\nprint(out)",
    "empty default": "if not event:\n    event = {}\nprint(event)",
}


@pytest.mark.parametrize("name", SKIPPED_FOR_THE_DATA)
def test_mask_skipped_for_what_the_data_is(tmp_path, name):
    assert both(tmp_path, "import contextlib\n" + SKIPPED_FOR_THE_DATA[name], "LMB-007") == ("review", "review")


@pytest.mark.parametrize("name", SKIPPED_ANYWAY)
def test_mask_skipped_for_something_else(tmp_path, name):
    assert both(tmp_path, SKIPPED_ANYWAY[name], "LMB-007") == ("sure", "sure")


# -- a container after what held the event was taken out again -----------------------------------

PUT = "log = {'a': 1}\nlog['event'] = event\nsend(log)\n"

TAKEN_OUT = {
    "del": PUT + "del log['event']\nprint(log)",
    "pop": PUT + "log.pop('event')\nprint(log)",
    "overwritten": PUT + "log['event'] = mask(event)\nprint(log)",
    "from the literal": "log = {'event': event}\ndel log['event']\nprint(log)",
    "by update": "log = {'a': 1}\nlog.update(event=event)\ndel log['event']\nprint(log)",
    "tested": PUT + "if 'event' in log:\n    del log['event']\nprint(log)",
}

STILL_IN = {
    "under a switch": PUT + "if PROD:\n    del log['event']\nprint(log)",
    "under a second key": PUT + "log['raw'] = event\ndel log['event']\nprint(log)",
    "spread beside it": "log = {**event, 'a': 1}\ndel log['a']\nprint(log)",
    "a copy of the event": "log = dict(event)\nlog['x'] = event\ndel log['x']\nprint(log)",
    "through a second name": "log = {'a': 1}\nentry = log\nentry['event'] = event\nprint(log)",
    "a copy of a base": "log = BASE.copy()\nlog['event'] = event\nprint(log)",
    "a tuple write": "log = {'a': 1}\nlog['event'], log['x'] = event, 1\nprint(log)",
}


@pytest.mark.parametrize("name", TAKEN_OUT)
def test_taken_out_of_the_container_again(tmp_path, name):
    assert both(tmp_path, TAKEN_OUT[name], "LMB-007") == ("review", "review")


@pytest.mark.parametrize("name", STILL_IN)
def test_still_in_the_container(tmp_path, name):
    assert both(tmp_path, STILL_IN[name], "LMB-007") == ("sure", "sure")


# -- error text kept in a record: the field that is read decides ---------------------------------

INFO = "info = {'message': 'Internal error', 'cause': str(e)}\nlogger.error(info)\n"
EACH = "out = []\nfor x in errors:\n    y = x\n    out.append(y['%s'])\nreturn {'body': out}"
GROUPED = "errors = defaultdict(list)\n" + tried("errors[type(e).__name__].append(str(e))", "")
BY = "by = {x['id']: x for x in errors}\n"

FIELD_GONE = {
    "renamed item": collected(*REC, EACH % "id"),
    "renamed record": tried("result = {'id': 1, 'error': str(e)}\nlogger.error(result)\n"
                            "summary = result\nreturn {'id': summary['id']}", ""),
    "deleted": tried(INFO + "del info['cause']\nreturn {'body': json.dumps(info)}", ""),
    "popped": tried(INFO + "info.pop('cause', None)\nreturn info", ""),
    "status of a kept response": tried(
        "resp = e.response\nreturn {'statusCode': resp['ResponseMetadata']['HTTPStatusCode']}", ""),
    "request id of a kept response": tried(
        "resp = e.response\nreturn {'id': resp.get('ResponseMetadata', {}).get('RequestId')}", ""),
    "keys of a dictionary of records": collected(*REC, BY + "return {'ids': list(by)}"),
    "keys of a grouping": GROUPED + "\nreturn {'kinds': list(errors)}",
}

FIELD_READ = {
    "renamed item": collected(*REC, EACH % "error"),
    "deleted under a switch": tried(INFO + "if PROD:\n    del info['cause']\nreturn info", ""),
    "popped and returned": tried(INFO + "return {'body': info.pop('cause')}", ""),
    "popped, kept and returned": tried(INFO + "cause = info.pop('cause')\nreturn {'body': cause}", ""),
    "message of a kept response": tried("resp = e.response\nreturn {'body': resp['Error']['Message']}", ""),
    "kept response whole": tried("resp = e.response\nreturn {'body': json.dumps(resp)}", ""),
    "values of a dictionary of records": collected(*REC, BY + "return {'body': list(by.values())}"),
    "values of a grouping": GROUPED + "\nreturn {'body': list(errors.values())}",
    "copied whole": tried(INFO + "public = {k: v for k, v in info.items()}\nreturn public", ""),
    "one record handed on": tried("return reply(500, {'error': str(e)})", ""),
}

FIELD_NOT_KNOWN = {
    "mapped": collected(*REC, "return {'ids': list(map(lambda x: x['id'], errors))}"),
    "a reply helper": collected(*REC, "return reply(errors)"),
    "a filtered copy": tried(INFO + "public = {k: v for k, v in info.items() if k != 'cause'}\n"
                             "return {'body': json.dumps(public)}", ""),
}


@pytest.mark.parametrize("want,table", [("clean", FIELD_GONE), ("sure", FIELD_READ), ("review", FIELD_NOT_KNOWN)],
                         ids=["gone", "read", "not known"])
def test_field_of_a_record(tmp_path, want, table):
    got = {name: both(tmp_path / str(i), lines, "LMB-012") for i, (name, lines) in enumerate(table.items())}
    assert got == {name: (want, want) for name in table}
