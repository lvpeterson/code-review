"""A line in a helper gets the verdict the same line gets in the handler file, or the difference is
listed with its reason. Then the layouts and decorators a helper is found through."""
from __future__ import annotations

import pytest

import pytaint

H = "def lambda_handler(event, context):\n"
IMPORTS = "import copy\nimport json\nimport logging\nlogger = logging.getLogger()\n"


def verdicts(tmp_path, files, cid="LMB-007"):
    return sorted((str(f.file).replace("\\", "/"), f.line, "review" if f.confidence else "sure")
                  for f in pytaint.run(tmp_path, files, "lambda") if f.check_id == cid)


def verdict(tmp_path, files):
    got = {v for _f, _l, v in verdicts(tmp_path, files)}
    return "sure" if "sure" in got else "review" if got else "clean"


def body(text):
    return "".join("    " + line + "\n" for line in text.split("\n"))


def handled(lines):
    return {"app.py": IMPORTS + H + body(lines)}


def helped(param, lines, arg="event"):
    return {"app.py": "from u import a\n" + H + f"    a({arg})\n",
            "u.py": IMPORTS + f"def a({param}):\n" + body(lines)}


MASKED_SAME_NAME = "masked: never sure; the handler file does not look at a rebinding of its own event name"
UNREAD = "rebound to something not understood: REVIEW"
STRIPPED = "a field was stripped in place: the rest may still be logged, never sure"
ONE_PATH = "masked on one path only: never sure"

# name, handler lines, helper parameter, helper lines, handler verdict, helper verdict, reason
TWINS = [
    ("raw", "print(event)", "event", "print(event)", "sure", "sure", ""),
    ("json", "logger.info(json.dumps(event))", "event", "logger.info(json.dumps(event))", "sure", "sure", ""),
    ("concat", "print('e: ' + json.dumps(event, default=str))", "event",
     "print('e: ' + json.dumps(event, default=str))", "sure", "sure", ""),
    ("percent", "logger.info('e %s' % event)", "event", "logger.info('e %s' % event)", "sure", "sure", ""),
    ("field", "print(event['path'], event.get('httpMethod'))", "event",
     "print(event['path'], event.get('httpMethod'))", "clean", "clean", ""),
    ("keys", "print(list(event.keys()))", "event", "print(list(event.keys()))", "clean", "clean", ""),
    ("masked inline", "print(redact(event))", "event", "print(redact(event))", "clean", "clean", ""),
    ("format", "print('e {}'.format(event))", "event", "print('e {}'.format(event))", "clean", "clean", ""),
    ("dict copy", "print(dict(event))", "event", "print(dict(event))", "clean", "clean", ""),
    ("alias", "e = event\nprint(e)", "event", "e = event\nprint(e)", "clean", "clean", ""),
    ("in a dict", "logger.info({'event': event})", "event", "logger.info({'event': event})", "clean", "clean", ""),
    ("mask under a new name", "payload = mask(event)\nlogger.info(payload)",
     "payload", "payload = mask(payload)\nlogger.info(payload)", "clean", "clean", ""),
    ("copy and pop", "data = dict(event)\ndata.pop('headers', None)\ndata.pop('body', None)\nprint(json.dumps(data))",
     "data", "data = dict(data)\ndata.pop('headers', None)\ndata.pop('body', None)\nprint(json.dumps(data))",
     "clean", "clean", ""),
    ("deep copy and del", "data = copy.deepcopy(event)\ndel data['headers']\nprint(data)",
     "data", "data = copy.deepcopy(data)\ndel data['headers']\nprint(data)", "clean", "clean", ""),
    ("one field of the body", "body = json.loads(event['body']).get('id')\nprint(body)",
     "data", "data = json.loads(data).get('id')\nprint(data)", "clean", "clean", ""),
    ("filtered copy", "safe = {k: v for k, v in event.items() if k != 'headers'}\nprint(safe)",
     "event", "safe = {k: v for k, v in event.items() if k != 'headers'}\nprint(safe)", "clean", "clean", ""),
    ("records", "for record in event['Records']:\n    print(record)", "event",
     "for record in event['Records']:\n    print(record)", "clean", "clean", ""),
    ("masked copy, original logged", "safe = mask(event)\nprint(event)", "event",
     "safe = mask(event)\nprint(event)", "sure", "sure", ""),
    ("mask after the log", "print(event)\nevent = mask(event)", "event",
     "print(event)\nevent = mask(event)", "sure", "sure", ""),
    ("parsed, same data", "event = json.loads(json.dumps(event))\nprint(event)", "event",
     "event = json.loads(json.dumps(event))\nprint(event)", "sure", "sure", ""),
    ("default for a missing event", "if not event:\n    event = {}\nprint(event)", "event",
     "if not event:\n    event = {}\nprint(event)", "sure", "sure", ""),
    ("body parsed in place", "event['body'] = json.loads(event['body'])\nprint(event)", "event",
     "event['body'] = json.loads(event['body'])\nprint(event)", "sure", "sure", ""),
    ("unrelated key popped", "event.pop('source', None)\nprint(event)", "event",
     "event.pop('source', None)\nprint(event)", "sure", "sure", ""),
    ("rebound, same name", "event = redact(event)\nprint(event)", "event",
     "event = redact(event)\nprint(event)", "sure", "clean", MASKED_SAME_NAME),
    ("comprehension, same name", "event = {k: v for k, v in event.items() if k != 'headers'}\nprint(event)",
     "event", "event = {k: v for k, v in event.items() if k != 'headers'}\nprint(event)",
     "sure", "clean", MASKED_SAME_NAME),
    ("headers overwritten", "event = {**event, 'headers': None}\nprint(event)", "event",
     "event = {**event, 'headers': None}\nprint(event)", "sure", "clean", MASKED_SAME_NAME),
    ("loop variable takes the name", "for event in event['Records']:\n    print(event)", "event",
     "for event in event['Records']:\n    print(event)", "sure", "clean", "the name is one record there"),
    ("unread call", "event = prepare(event)\nprint(event)", "event",
     "event = prepare(event)\nprint(event)", "sure", "review", UNREAD),
    ("popped in place", "event.pop('headers', None)\nprint(event)", "event",
     "event.pop('headers', None)\nprint(event)", "sure", "review", STRIPPED),
    ("deleted in place", "del event['headers']\nprint(event)", "event",
     "del event['headers']\nprint(event)", "sure", "review", STRIPPED),
    ("popped by a loop", "for k in SECRET:\n    event.pop(k, None)\nprint(event)", "event",
     "for k in SECRET:\n    event.pop(k, None)\nprint(event)", "sure", "review", STRIPPED),
    ("stripped through a part", "h = event.get('headers') or {}\nh.pop('Authorization', None)\nprint(event)",
     "event", "h = event.get('headers') or {}\nh.pop('Authorization', None)\nprint(event)",
     "sure", "review", STRIPPED),
    ("masked in place by a call", "redact(event)\nprint(event)", "event", "redact(event)\nprint(event)",
     "sure", "review", STRIPPED),
    ("mask in one branch", "if event.get('x'):\n    event = mask(event)\nprint(event)", "event",
     "if event.get('x'):\n    event = mask(event)\nprint(event)", "sure", "review", ONE_PATH),
    ("mask in a try", "try:\n    event = mask(event)\nexcept ValueError:\n    pass\nprint(event)", "event",
     "try:\n    event = mask(event)\nexcept ValueError:\n    pass\nprint(event)", "sure", "review", ONE_PATH),
    ("mask or the event", "event = mask(event) if PROD else event\nprint(event)", "event",
     "event = mask(event) if PROD else event\nprint(event)", "sure", "review", ONE_PATH),
    ("mask under suppress", "with contextlib.suppress(Exception):\n    event = mask(event)\nprint(event)", "event",
     "with contextlib.suppress(Exception):\n    event = mask(event)\nprint(event)", "sure", "review", ONE_PATH),
    ("log in a finally", "try:\n    event = mask(event)\nfinally:\n    print(event)", "event",
     "try:\n    event = mask(event)\nfinally:\n    print(event)", "sure", "review", ONE_PATH),
    ("masked by its own method", "event.redact()\nprint(event)", "event", "event.redact()\nprint(event)",
     "sure", "review", STRIPPED),
    ("masked through nonlocal", "def hide():\n    nonlocal event\n    event = mask(event)\nhide()\nprint(event)",
     "event", "def hide():\n    nonlocal event\n    event = mask(event)\nhide()\nprint(event)",
     "sure", "review", ONE_PATH),
    ("masked or itself", "event = mask(event) or event\nprint(event)", "event",
     "event = mask(event) or event\nprint(event)", "sure", "review", ONE_PATH),
    ("secret set through a part", "h = event['headers']\nh['Authorization'] = '***'\nprint(event)", "event",
     "h = event['headers']\nh['Authorization'] = '***'\nprint(event)", "sure", "review", STRIPPED),
    ("copy stripped, original logged", "d = event.copy()\nd.pop('headers')\nprint(event)", "event",
     "d = event.copy()\nd.pop('headers')\nprint(event)", "sure", "sure", ""),
]


@pytest.mark.parametrize("name,hl,param,ul,in_handler,in_helper,reason", TWINS, ids=[t[0] for t in TWINS])
def test_helper_against_handler_file(tmp_path, name, hl, param, ul, in_handler, in_helper, reason):
    assert verdict(tmp_path / "h", handled(hl)) == in_handler
    assert verdict(tmp_path / "u", helped(param, ul)) == in_helper
    assert in_handler == in_helper or reason


# a part of the event, or a value made from it, handed on
HANDED = [
    ("headers overwritten", "event['headers']", "def a(headers):\n    headers = {**headers, 'Authorization': '***'}\n"
     "    print(headers)\n", "clean"),
    ("claim", "event['requestContext']['authorizer']['claims']['sub']", "def a(uid):\n    print(uid)\n", "clean"),
    ("request id", "event['requestContext']['requestId']", "def a(rid):\n    print(rid)\n", "clean"),
    ("parsed body", "json.loads(event['body'])", "def a(order):\n    print(order)\n", "sure"),
    ("headers", "event.get('headers') or {}", "def a(h):\n    print(h)\n", "sure"),
    ("field then on", "event", "def a(data):\n    data = data.get('id')\n    b(data)\ndef b(y):\n    print(y)\n", "clean"),
    ("mask then on", "event", "def a(data):\n    data = mask(data)\n    b(data)\ndef b(y):\n    print(y)\n", "clean"),
    ("alias then on", "event", "def a(e):\n    x = e\n    b(x)\ndef b(y):\n    print(y)\n", "sure"),
    ("unread then on", "event", "def a(e):\n    e = prepare(e)\n    b(e)\ndef b(y):\n    print(y)\n", "review"),
    ("stripped then on", "event", "def a(e):\n    e.pop('headers')\n    b(e)\ndef b(y):\n    print(y)\n", "review"),
    ("masked in a nested def", "event", "def a(event):\n    def show():\n        print(event)\n"
     "    event = mask(event)\n    show()\n", "review"),
    ("nested def", "event", "def a(event):\n    def show():\n        print(event)\n    show()\n", "sure"),
]


@pytest.mark.parametrize("name,arg,util,want", HANDED, ids=[t[0] for t in HANDED])
def test_parts_and_handing_on(tmp_path, name, arg, util, want):
    assert verdict(tmp_path, {"app.py": "import json\nfrom u import a\n" + H + f"    a({arg})\n", "u.py": util}) == want


def deco(wrapper):
    return "def d(fn):\n" + body(wrapper) + "    return wrapper\n"


WRAPPERS = [
    ("args item", "def wrapper(*args, **kwargs):\n    event = args[0]\n    print(event)\n    return fn(*args, **kwargs)", "sure"),
    ("args unpacked", "def wrapper(*args):\n    event, context = args\n    print(event)\n    return fn(event, context)", "sure"),
    ("kwargs get", "def wrapper(**kwargs):\n    event = kwargs.get('event')\n    print(event)\n    return fn(**kwargs)", "sure"),
    ("kwargs key", "def wrapper(*args, **kwargs):\n    event = args[0] if args else kwargs['event']\n    print(event)\n"
     "    return fn(*args, **kwargs)", "sure"),
    ("context only", "def wrapper(*args):\n    event, context = args\n    print(context)\n    return fn(*args)", "clean"),
]


@pytest.mark.parametrize("name,wrapper,want", WRAPPERS, ids=[t[0] for t in WRAPPERS])
def test_decorator_names_the_event_as_the_handler_file_does(tmp_path, name, wrapper, want):
    one = {"app.py": deco(wrapper) + "@d\n" + H + "    return {}\n"}
    two = {"app.py": "from deco import d\n@d\n" + H + "    return {}\n", "deco.py": deco(wrapper)}
    assert verdict(tmp_path / "h", one) == want
    assert verdict(tmp_path / "u", two) == want


LOG = "def a(event):\n    print(event)\n"
DATA = "def a(data):\n    print(data)\n"


def app(imp, call="a(event)"):
    return imp + "\n" + H + f"    {call}\n"


# one project file matches the import: called; several, or a match by name only: REVIEW
LAYOUTS = [
    ("src root", {"src/handlers/app.py": app("from utils.log import a"), "src/utils/log.py": DATA},
     [("src/utils/log.py", 2, "sure")]),
    ("layer", {"src/app.py": app("from common.log import a"), "layers/s/python/common/log.py": DATA},
     [("layers/s/python/common/log.py", 2, "sure")]),
    ("layer, module import", {"src/app.py": app("import common.log", "common.log.a(event)"),
                              "layers/s/python/common/log.py": DATA}, [("layers/s/python/common/log.py", 2, "sure")]),
    ("layer package re-export", {"src/app.py": app("from common import a"),
                                 "layers/s/python/common/__init__.py": "from .log import a\n",
                                 "layers/s/python/common/log.py": DATA},
     [("layers/s/python/common/log.py", 2, "sure")]),
    ("layer absolute re-export", {"src/app.py": app("from common import a"),
                                  "layers/s/python/common/__init__.py": "from common.log import a\n",
                                  "layers/s/python/common/log.py": DATA},
     [("layers/s/python/common/log.py", 2, "sure")]),
    ("layer star", {"src/app.py": app("from shared import *"), "layer/python/shared.py": DATA},
     [("layer/python/shared.py", 2, "sure")]),
    ("two layers", {"src/app.py": app("from common.log import a"), "layers/s/python/common/log.py": DATA,
                    "layers/t/python/common/log.py": DATA},
     [("layers/s/python/common/log.py", 2, "review"), ("layers/t/python/common/log.py", 2, "review")]),
    ("by name only", {"fns/a/handlers/app.py": app("from tools.log import a"), "fns/a/tools/log.py": DATA},
     [("fns/a/tools/log.py", 2, "review")]),
    ("standard module name", {"src/app.py": app("from logging import a"), "layers/s/python/logging.py": DATA},
     [("layers/s/python/logging.py", 2, "review")]),
    ("standard module, not ours", {"src/app.py": app("import json", "json.dumps(event)"),
                                   "lib/x/json.py": "def dumps(data):\n    print(data)\n"}, []),
    ("relative", {"fn/__init__.py": "", "fn/app.py": app("from .helpers import a"), "fn/helpers.py": DATA},
     [("fn/helpers.py", 2, "sure")]),
    ("layer, instance method", {"src/app.py": app("from common.log import log", "log.a(event)"),
                                "layers/s/python/common/log.py": "class L:\n    def a(self, event):\n"
                                "        print(event)\nlog = L()\n"},
     [("layers/s/python/common/log.py", 3, "review")]),
    ("layer decorator", {"src/app.py": "from deco import d\n@d\n" + H + "    return {}\n",
                         "layers/s/python/deco.py": deco("def wrapper(event, context):\n    print(event)\n"
                                                         "    return fn(event, context)")},
     [("layers/s/python/deco.py", 3, "sure")]),
    # dispatch tables and routers outside the handler module: seen, not proven
    ("table elsewhere", {"app.py": app("from routes import ROUTES", "return ROUTES[event['path']](event)"),
                         "routes.py": LOG + "ROUTES = {'/a': a}\n"}, [("routes.py", 2, "review")]),
    ("router module", {"app.py": app("from router import dispatch", "return dispatch(event)"),
                       "router.py": "from views import a\nR = {'/a': a}\ndef dispatch(e):\n    return R[e['k']](e)\n",
                       "views.py": LOG}, [("views.py", 2, "review")]),
    ("register call", {"app.py": app("from setup import router", "return router.dispatch(event)"),
                       "setup.py": "from views import a\nfrom router import Router\nrouter = Router()\n"
                                   "router.add('/a', a)\n",
                       "router.py": "class Router:\n    def add(self, p, f):\n        pass\n"
                                    "    def dispatch(self, event):\n        pass\n",
                       "views.py": "def a(evt):\n    print(evt)\n"}, [("views.py", 2, "review")]),
    ("table, lambda_event", {"app.py": app("import routes"),
                             "routes.py": "def a(lambda_event):\n    print(lambda_event)\nR = [a]\n"},
     [("routes.py", 2, "review")]),
    ("registered by decorator", {"app.py": app("import views"),
                                 "views.py": "from router import r\n@r.route('/a')\ndef a(evt):\n    print(evt)\n"},
     [("views.py", 4, "review")]),
    ("evt nobody registers", {"app.py": app("import views"), "views.py": "def a(evt):\n    print(evt)\n"}, []),
]


@pytest.mark.parametrize("name,files,want", LAYOUTS, ids=[t[0] for t in LAYOUTS])
def test_layouts(tmp_path, name, files, want):
    assert verdicts(tmp_path, files) == want


TRY = "try:\n    pass\nexcept Exception as e:\n    "


def replying(call, util):
    return {"app.py": "import json\nfrom u import a\nimport logging\n" + H + body(call), "u.py": util}


# LMB-012: sure only when the text is shown to reach the reply
REPLIES = [
    ("returned", TRY + "return a(e)", "def a(e):\n    return {'body': str(e)}\n", "sure"),
    ("through a name", TRY + "r = a(e)\n    return r", "def a(e):\n    return {'body': str(e)}\n", "sure"),
    ("also logged", "try:\n    return {'body': a(1)}\nexcept Exception as e:\n    logging.error(a(e))\n"
     "    return {'body': 'x'}", "def a(v):\n    return str(v)\n", "review"),
    ("unpacked", "ok, err = a()\nif not ok:\n    return {'body': 'failed'}\nreturn {'body': ok}",
     "def a():\n    try:\n        return 1, None\n    except Exception as e:\n        return 0, str(e)\n", "review"),
    ("one key read", "r = a()\nreturn {'body': json.dumps({'count': r['count']})}",
     "def a():\n    try:\n        return {'count': 1}\n    except Exception as e:\n"
     "        return {'count': 0, 'error': str(e)}\n", "review"),
]


@pytest.mark.parametrize("name,call,util,want", REPLIES, ids=[t[0] for t in REPLIES])
def test_exception_text_is_sure_only_when_it_reaches_the_reply(tmp_path, name, call, util, want):
    got = verdicts(tmp_path, replying(call, util), "LMB-012")
    assert [v for _f, _l, v in got] == [want], got


def test_past_the_visit_cap_is_review(tmp_path):
    ps = ",".join(f"p{i}" for i in range(30))
    shift = ", ".join(["p0"] + [f"p{i}" for i in range(29)])
    util = f"def a({ps}):\n    a({shift})\n    print(p29)\n"
    assert verdicts(tmp_path, {"app.py": app("from u import a"), "u.py": util}) == [("u.py", 3, "review")]


def test_past_the_depth_cap_is_review(tmp_path):
    util = "".join(f"def f{i}(x):\n    f{i + 1}(x)\n" for i in range(80)) + "def f80(x):\n    print(x)\n"
    assert verdicts(tmp_path, {"app.py": app("from u import f0", "f0(event)"), "u.py": util}) == [("u.py", 162, "review")]
