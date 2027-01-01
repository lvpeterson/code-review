"""JS-PROTO-001, JS-RES-004, JS-DESER-001 and JS-XXE-001 from the source text. Both frontends; the
degraded one gives REVIEW only."""
import json
import time

import pytest

from checks.jsengine import project, routes_express, rules_objects

_EXPRESS = ("const express = require('express');\nconst _ = require('lodash');\nconst yaml = require('js-yaml');\n"
            "const app = express();\nconst store = {};\n")
_LODASH_OLD = {"package.json": '{"dependencies": {"lodash": "4.17.4", "js-yaml": "3.13.0"}}'}
_NEW = {"package.json": '{"dependencies": {"lodash": "^4.17.21", "js-yaml": "^4.1.0"}}'}


def _scan(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    model = project.get_model(tmp_path)
    routes, _ = routes_express.discover(model)
    return rules_objects.check(model, routes)


def _handler(tmp_path, body, head="", files=_LODASH_OLD):
    code = _EXPRESS + head + "app.post('/a/:id', (req, res) => {\n" + body + "\n});\n"
    return _scan(tmp_path, {**files, "server.js": code})


def _expect(findings, rule, expected, js_mode):
    """expected: None (quiet), "certain" or "review"."""
    found = [f for f in findings if f.check_id == rule]
    if expected is None:
        assert not found, [f.description for f in found]
        return
    assert found, [(f.check_id, f.description) for f in findings]
    review = expected == "review" or js_mode == "degraded"
    assert (found[0].confidence == "REVIEW") == review, found[0].description


# -- prototype pollution: nested writes ------------------------------------------

_STOP = "if (k === '__proto__' || k === 'constructor' || k === 'prototype') return res.end();\n"


@pytest.mark.parametrize("body,expected", [
    ("store[req.body.a][req.body.b] = req.body.v;", "certain"),
    ("const { a, b, v } = req.body;\nstore[a][b] = v;", "certain"),
    ("store[req.params.id][req.body.b] = 1;", "certain"),
    ("store[req.body.a] = store[req.body.a] || {};\nstore[req.body.a][req.body.b] = req.body.v;", "certain"),
    ("store[req.params.id].name = req.body.name;", "review"),
    ("const u = store[req.body.a];\nu[req.body.b] = req.body.v;", "certain"),
    ("const u = store[req.body.a];\nu.name = req.body.v;", "review"),
    ("let cur = store;\nfor (const k of req.body.path.split('.')) {\n  cur[k] = cur[k] || {};\n  cur = cur[k];\n}\n"
     "cur[req.body.last] = req.body.v;", "certain"),
    ("store[req.body.a] = req.body.v;", None),
    ("store.users[req.body.a] = req.body.v;", None),
    ("store['x'][req.body.b] = req.body.v;", None),
    ("store[0][req.body.b] = req.body.v;", None),
    ("store[Number(req.body.a)][req.body.b] = 1;", None),
    ("store['user_' + req.body.a].name = 1;", None),
    ("const m = new Map();\nm.get(req.body.a).x = 1;", None),
    ("const o = Object.create(null);\no[req.body.a][req.body.b] = 1;", None),
    ("const k = req.body.a;\n" + _STOP + "store[k][req.body.b] = 1;", None),
    ("const k = req.body.a;\nif (k === '__proto__') return res.end();\nstore[k][req.body.b] = 1;", None),
    ("const k = req.body.a;\nif (['__proto__', 'constructor'].includes(k)) return res.end();\nstore[k][req.body.b] = 1;",
     None),
    ("const k = req.body.a;\nif (k !== '__proto__') {\n  store[k][req.body.b] = 1;\n}", None),
    ("const k = req.body.a;\nif (!Object.prototype.hasOwnProperty.call(store, k)) return res.end();\n"
     "store[k][req.body.b] = 1;", "review"),
    ("const k = req.body.a;\nif (k === '__proto__') console.log(k);\nstore[k][req.body.b] = 1;", "review"),
    ("const k = req.body.a;\nstore[k][req.body.b] = 1;\n" + _STOP, "review"),
])
def test_nested_writes(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-PROTO-001", expected, js_mode)


@pytest.mark.parametrize("body", [
    "for (const k in req.body) {\n  for (const j in req.body[k]) store[k][j] = req.body[k][j];\n}",
    "Object.entries(req.body).forEach(([k, v]) => {\n  for (const j in v) store[k][j] = v[j];\n});",
    "require('lodash').mergeWith(store, req.body, () => undefined);",
])
def test_other_ways_to_write(tmp_path, js_mode, body):
    assert [f for f in _handler(tmp_path, body) if f.check_id == "JS-PROTO-001"]


@pytest.mark.parametrize("head", [
    "import _ from 'lodash';\n_.merge(store, req.body);",
    "import { merge } from 'lodash';\nmerge(store, req.body);",
    "import merge from 'lodash/merge';\nmerge(store, req.body);",
])
def test_imported_merges(tmp_path, js_mode, head):
    imported, call = head.split("\n")
    code = (f"import express from 'express';\n{imported}\nconst app = express();\nconst store = {{}};\n"
            f"app.post('/a', (req, res) => {{\n  {call}\n}});\n")
    _expect(_scan(tmp_path, {**_LODASH_OLD, "server.js": code}), "JS-PROTO-001", "certain", js_mode)


def test_a_merge_method_and_a_name_used_twice(tmp_path, js_mode):
    head = ("class Tools {\n  merge(to, from) {\n    for (const k of Object.keys(from)) {\n"
            "      if (typeof from[k] === 'object') this.merge(to[k], from[k]);\n      else to[k] = from[k];\n"
            "    }\n  }\n}\nconst tools = new Tools();\n"
            "function other() { const re = /a/; return re; }\n")
    _expect(_handler(tmp_path, "tools.merge(store, req.body);", head), "JS-PROTO-001", "certain", js_mode)
    found = _handler(tmp_path / "again", "const re = /^(a+)+$/;\nre.test(req.query.q);", head)
    _expect(found, "JS-RES-004", "certain", js_mode)


def test_a_key_passed_to_a_helper(tmp_path, js_mode):
    head = "function put(a, b, v) { store[a][b] = v; }\n"
    _expect(_handler(tmp_path, "put(req.body.a, req.body.b, req.body.v);", head), "JS-PROTO-001", "certain", js_mode)


def test_a_key_given_a_prefix_on_the_way(tmp_path, js_mode):
    head = "function put(a, b) { store[a][b] = 1; }\n"
    _expect(_handler(tmp_path, "put('u_' + req.body.a, req.body.b);", head), "JS-PROTO-001", "review", js_mode)


def test_a_frozen_prototype_leaves_doubt(tmp_path, js_mode):
    head = "Object.freeze(Object.prototype);\n"
    _expect(_handler(tmp_path, "store[req.body.a][req.body.b] = 1;", head), "JS-PROTO-001", "review", js_mode)


# -- prototype pollution: merges ----------------------------------------------------

@pytest.mark.parametrize("body,expected", [
    ("_.merge(store, req.body);", "certain"),
    ("_.merge({}, store, req.body.settings);", "certain"),
    ("_.defaultsDeep(store, JSON.parse(req.query.j));", "certain"),
    ("_.merge(store, { s: req.body.s });", "certain"),
    ("_.set(store, req.body.path, req.body.v);", "certain"),
    ("require('lodash/merge')(store, req.body);", "certain"),
    ("_.merge(store, { name: String(req.body.name) });", None),
    ("_.merge(req.body, store);", None),
    ("Object.assign(store, req.body);\nconst o = { ...req.body };", None),
    ("_.merge(Object.create(null), req.body);", "review"),
])
def test_library_merges(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-PROTO-001", expected, js_mode)


@pytest.mark.parametrize("files,expected", [
    (_NEW, None),
    ({"package.json": '{"dependencies": {"lodash": "^4.17.4"}}'}, "review"),
    ({}, "review"),
    ({"package.json": '{"dependencies": {"lodash": "^4.0.0"}}',
      "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
          "node_modules/lodash": {"version": "4.17.4"}}})}, "certain"),
    ({"package.json": '{"dependencies": {"lodash": "^4.0.0"}}',
      "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
          "node_modules/lodash": {"version": "4.17.21"}}})}, None),
    ({"package.json": '{"dependencies": {"lodash": "^4.0.0"}}',
      "yarn.lock": 'lodash@^4.0.0:\n  version "4.17.4"\n'}, "certain"),
    ({"package.json": '{"dependencies": {"lodash": "^4.0.0"}}',
      "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {}\n"}, None),
])
def test_lodash_versions(tmp_path, js_mode, files, expected):
    found = _handler(tmp_path, "_.merge(store, req.body);", files=files)
    _expect(found, "JS-PROTO-001", expected, js_mode)


def test_a_package_with_no_fix(tmp_path, js_mode):
    head = "const set = require('lodash.set');\n"
    _expect(_handler(tmp_path, "set(store, req.body.p, 1);", head, _NEW), "JS-PROTO-001", "certain", js_mode)


_MERGE = ("function merge(target, source) {\n  for (const key in source) {\n"
          "    if (typeof source[key] === 'object') {\n      if (!target[key]) target[key] = {};\n"
          "      merge(target[key], source[key]);\n    } else {\n      target[key] = source[key];\n    }\n  }\n"
          "  return target;\n}\n")
_KEYS = ("function merge(target, source) {\n  Object.keys(source).forEach(key => {\n"
         "    if (isObject(source[key])) target[key] = merge(target[key] || {}, source[key]);\n"
         "    else target[key] = source[key];\n  });\n  return target;\n}\n")
_SPREAD = ("function deep(target, ...sources) {\n  const source = sources.shift();\n  for (const key in source) {\n"
           "    deep(target[key], source[key]);\n    target[key] = source[key];\n  }\n}\n")


@pytest.mark.parametrize("head,body,expected", [
    (_MERGE, "merge(store, req.body);", "certain"),
    (_KEYS, "merge(store, req.body);", "certain"),
    (_SPREAD, "deep(store, req.body);", "certain"),
    (_MERGE, "merge(req.body, store);", None),
    (_MERGE, "merge(store, { a: 'x' });", None),
    (_MERGE.replace("{\n    if (typeof", "{\n    if (key === '__proto__' || key === 'constructor') continue;\n"
                    "    if (typeof"), "merge(store, req.body);", None),
    (_MERGE.replace("{\n    if (typeof", "{\n    if (key === '__proto__') continue;\n    if (typeof"),
     "merge(store, req.body);", "review"),
    # a copy into a new object pollutes nothing
    ("function clone(o) {\n  const out = {};\n  for (const k in o) out[k] = typeof o[k] === 'object' ? clone(o[k]) : o[k];\n"
     "  return out;\n}\n", "clone(req.body);", None),
])
def test_merges_written_in_the_code(tmp_path, js_mode, head, body, expected):
    _expect(_handler(tmp_path, body, head), "JS-PROTO-001", expected, js_mode)


# -- regular expressions ----------------------------------------------------------

@pytest.mark.parametrize("pattern,expected", [
    (r"/^(a+)+$/", "certain"),
    (r"/(\w*)*$/", "certain"),
    (r"/^(\d+\s*)+$/", "certain"),
    (r"/^([a-zA-Z0-9]+([._-]?[a-zA-Z0-9]+)*)@x$/", "certain"),
    (r"/^(\w+\.?)+$/", "certain"),
    (r'/^"(?:[^"\\]+|\\.)*"$/', "certain"),
    (r"/(?:a+)+b/i", "certain"),
    (r"/^(a|a)*$/", "suspect"),
    (r"/^(\w|\d)+$/", "suspect"),
    (r"/^(a+a)+$/", "suspect"),
    (r"/(a+)+/", "suspect"),
    (r"/^(a+)\1+(b*)*$/", "suspect"),
    (r"/^[^\s@]+@[^\s@]+\.[^\s@]+$/", None),
    (r"/^(a+b)+$/", None),
    (r"/^([a-z0-9]+\.)+[a-z]{2,}$/", None),
    (r"/^[a-z]+(\.[a-z]+)*$/", None),
    (r"/^\d+(,\d+)*$/", None),
    (r"/^(?:\s*,\s*\w+)*$/", None),
    (r"/^([a-zA-Z0-9_.-])+@(([a-zA-Z0-9-])+\.)+([a-zA-Z0-9]{2,4})+$/", "suspect"),
    (r"/^\s*(.*?)\s*$/", None),
    (r'/^(\\.|[^"\\])*$/', None),
    (r"/(\/[\w-]+)+\/?$/", None),
    (r"/^(https?):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/", None),
    (r"/(a{1,3})+$/", "suspect"),
    (r"/^(\d{3})+$/", None),
    (r"/^\d{1,3}(\.\d{1,3}){3}$/", None),
    (r"/^([a-z]{2,4}-)+$/", None),
])
def test_pattern_shapes(pattern, expected):
    assert rules_objects.backtracking(pattern) == expected


def test_the_recogniser_is_quick_on_long_patterns():
    for pattern in ("/" + "a*" * 400 + "$/", "/(" + "a?" * 400 + ")+$/", "/" + "(" * 300 + ")" * 300 + "/",
                    "/" + "a" * 100000 + "/"):
        rules_objects.backtracking(pattern)


@pytest.mark.parametrize("body,expected", [
    ("new RegExp(req.query.q);", "certain"),
    ("RegExp(req.query.q, 'i').test('x');", "certain"),
    ("new RegExp('^' + req.query.q);", "certain"),
    ("new RegExp(_.escapeRegExp(req.query.q));", None),
    ("new RegExp(require('escape-string-regexp')(req.query.q));", None),
    ("new RegExp(req.query.q.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&'));", None),
    ("new RegExp(req.query.q.replace(/a/g, 'b'));", "review"),
    ("new RegExp('^a+$').test(req.query.q);", None),
    ("/^(a+)+$/.test(req.query.q);", "certain"),
    ("req.query.q.match(/^(\\d+\\s*)+$/);", "certain"),
    ("BAD.exec(req.body.name);", "certain"),
    ("new RegExp('^(a+)+$').test(req.query.q);", "certain"),
    ("/^(a|a)*$/.test(req.query.q);", "review"),
    ("if (req.query.q.length > 20) return res.end();\n/^(a+)+$/.test(req.query.q);", "review"),
    ("/^(a+)+$/.test(store.name);", None),
    ("/^[a-z]+$/.test(req.query.q);", None),
])
def test_regular_expressions(tmp_path, js_mode, body, expected):
    found = _handler(tmp_path, body, "const BAD = /^(a+)+$/;\n")
    _expect(found, "JS-RES-004", expected, js_mode)


# -- deserialization ---------------------------------------------------------------

_DESER = ("const serialize = require('node-serialize');\nconst v8 = require('v8');\nconst YAML = require('yaml');\n"
          "const funcster = require('funcster');\n")


@pytest.mark.parametrize("body,files,expected", [
    ("serialize.unserialize(req.body.data);", _NEW, "certain"),
    ("serialize.unserialize(Buffer.from(req.cookies.p, 'base64').toString());", _NEW, "certain"),
    ("funcster.deepDeserialize(req.body);", _NEW, "certain"),
    ("require('serialize-to-js').deserialize(req.body.data);", _NEW, "certain"),
    ("v8.deserialize(Buffer.from(req.body.data, 'base64'));", _NEW, "certain"),
    ("yaml.load(req.body.data);", _LODASH_OLD, "certain"),
    ("yaml.load(req.body.data);", _NEW, None),
    ("yaml.load(req.body.data);", {}, "review"),
    ("yaml.safeLoad(req.body.data);", _LODASH_OLD, None),
    ("yaml.load(req.body.data, { schema: yaml.JSON_SCHEMA });", _LODASH_OLD, None),
    ("yaml.load(req.body.data, req.app.locals.opts);", _LODASH_OLD, "review"),
    ("JSON.parse(req.body.data);", _NEW, None),
    ("YAML.parse(req.body.data);", _NEW, None),
    ("YAML.parse(req.body.data, { customTags: tags });", _NEW, "review"),
    ("serialize.unserialize('{}');", _NEW, None),
])
def test_deserialization(tmp_path, js_mode, body, files, expected):
    _expect(_handler(tmp_path, body, _DESER, files), "JS-DESER-001", expected, js_mode)


# -- XML -------------------------------------------------------------------------------

_XML = ("const libxml = require('libxmljs2');\nconst { XMLParser } = require('fast-xml-parser');\n"
        "const xml2js = require('xml2js');\n")


@pytest.mark.parametrize("body,expected", [
    ("libxml.parseXml(req.body.xml, { noent: true });", "certain"),
    ("libxml.parseXmlString(req.body.xml, { noent: true, noblanks: true });", "certain"),
    ("const o = { noent: true };\nlibxml.parseXml(req.body.xml, o);", "certain"),
    ("libxml.parseXml(req.body.xml);", None),
    ("libxml.parseXml(req.body.xml, { noent: false });", None),
    ("new XMLParser({ processEntities: true }).parse(req.body.xml);", "review"),
    ("const p = new XMLParser({ processEntities: true });\np.parse(req.body.xml);", "review"),
    ("new XMLParser().parse(req.body.xml);", None),
    ("xml2js.parseString(req.body.xml, () => {});", None),
])
def test_xml(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body, _XML), "JS-XXE-001", expected, js_mode)


# -- prototype pollution: paths walked by `reduce` and by recursion -------------------

_PATH = "const keys = req.body.path.split('.');\nconst last = keys.pop();\n"


@pytest.mark.parametrize("body,expected", [
    (_PATH + "keys.reduce((o, k) => o[k], store)[last] = req.body.v;", "certain"),
    (_PATH + "const t = keys.reduce((o, k) => o[k], store);\nt[last] = req.body.v;", "certain"),
    (_PATH + "const t = keys.reduce((o, k) => (o[k] = o[k] || {}), store);\nt[last] = req.body.v;", "certain"),
    (_PATH + "const t = keys.reduce((acc, p) => {\n  if (!acc[p]) acc[p] = {};\n  return acc[p];\n}, store);\n"
     "t[last] = req.body.v;", "certain"),
    ("req.body.path.split('.').reduce((o, k, i, all) => {\n  if (i === all.length - 1) o[k] = req.body.v;\n"
     "  return o[k];\n}, store);", "certain"),
    (_PATH + "const t = keys.reduce((o, k) => o[k], store);\nt.name = req.body.v;", "review"),
    (_PATH + "if (keys.includes('__proto__')) return res.end();\n"
     "keys.reduce((o, k) => o[k], store)[last] = req.body.v;", "review"),
    # nothing is written: a read
    (_PATH + "const t = keys.reduce((o, k) => o[k], store);\nres.json(t);", None),
    (_PATH + "res.json(keys.reduce((o, k) => (o && o[k]), store));", None),
    ("const t = ['a', 'b'].reduce((o, k) => o[k], store);\nt.x = req.body.v;", None),
    # a reduce that sums is no walk
    ("const sum = req.body.items.reduce((acc, i) => acc + i.price, 0);\nstore.total = sum;", None),
    ("const by = req.body.items.reduce((acc, i) => {\n  acc[i.id] = i;\n  return acc;\n}, {});\nstore.by = by;",
     None),
])
def test_paths_walked_by_reduce(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-PROTO-001", expected, js_mode)


_DEEP = ("function setDeep(o, keys, v) {\n  const [h, ...rest] = keys;\n  if (!rest.length) { o[h] = v; return; }\n"
         "  o[h] = o[h] || {};\n  setDeep(o[h], rest, v);\n}\n")
_SHIFT = ("function setDeep(o, keys, v) {\n  const h = keys.shift();\n  if (!keys.length) { o[h] = v; return; }\n"
          "  if (!o[h]) o[h] = {};\n  setDeep(o[h], keys, v);\n}\n")
_INDEX = ("function setDeep(o, keys, i, v) {\n  const k = keys[i];\n  if (i === keys.length - 1) { o[k] = v; return; }\n"
          "  setDeep(o[k] = o[k] || {}, keys, i + 1, v);\n}\n")
_GET = ("function getDeep(o, keys) {\n  const [h, ...rest] = keys;\n  if (!rest.length) return o[h];\n"
        "  return getDeep(o[h], rest);\n}\n")
_SPLIT = "setDeep(store, req.body.path.split('.'), req.body.v);"


@pytest.mark.parametrize("head,body,expected", [
    (_DEEP, _SPLIT, "certain"),
    (_SHIFT, _SPLIT, "certain"),
    (_INDEX, "setDeep(store, req.body.path.split('.'), 0, req.body.v);", "certain"),
    (_DEEP, "setDeep(store, ['a', 'b'], req.body.v);", None),
    (_DEEP, "setDeep(req.body, ['a'], 1);", None),
    (_DEEP.replace("  if (!rest", "  if (h === '__proto__' || h === 'constructor') return;\n  if (!rest"),
     _SPLIT, None),
    (_DEEP.replace("  if (!rest", "  if (h === '__proto__') return;\n  if (!rest"), _SPLIT, "review"),
    (_GET, "res.json(getDeep(store, req.body.path.split('.')));", None),
])
def test_paths_set_by_recursion(tmp_path, js_mode, head, body, expected):
    _expect(_handler(tmp_path, body, head), "JS-PROTO-001", expected, js_mode)


# -- regular expressions: query operators and string methods ---------------------------

_MONGO = "const mongoose = require('mongoose');\nconst User = mongoose.model('User', new mongoose.Schema({}));\n"


@pytest.mark.parametrize("body,expected", [
    ("User.find({ name: { $regex: req.query.q, $options: 'i' } });", "certain"),
    ("User.findOne({ $or: [{ name: { $regex: req.query.q } }] });", "certain"),
    ("const filter = {};\nif (req.query.q) filter.name = { $regex: req.query.q };\nUser.find(filter);", "certain"),
    ("User.find({ name: { $regex: new RegExp(req.query.q, 'i') } });", "certain"),
    ("User.find({ name: {\n  $regex: new RegExp(req.query.q),\n} });", "certain"),
    ("User.find({ name: { $regex: _.escapeRegExp(req.query.q) } });", None),
    ("User.find({ name: { $regex: '^a', $options: req.query.o } });", None),
    ("User.find({ name: req.query.q });", None),
])
def test_regex_query_operator(tmp_path, js_mode, body, expected):
    found = _handler(tmp_path, body, _MONGO)
    _expect(found, "JS-RES-004", expected, js_mode)
    assert len([f for f in found if f.check_id == "JS-RES-004"]) <= 1


def test_regex_query_of_a_collection(tmp_path, js_mode):
    head = ("const { MongoClient } = require('mongodb');\nconst client = new MongoClient('x');\n"
            "const users = client.db('a').collection('users');\n")
    found = _handler(tmp_path, "users.find({ name: { $regex: req.query.q } });", head)
    _expect(found, "JS-RES-004", "certain", js_mode)


@pytest.mark.parametrize("body,expected", [
    ("'abc'.match(req.query.q);", "certain"),
    ("const s = 'abc';\ns.search(req.query.q);", "certain"),
    ("'abc'.matchAll(req.query.q);", "certain"),
    ("req.body.name.match(req.query.q);", "review"),
    ("store.title.search(req.query.q);", "review"),
    ("router.match(req.url);", "review"),
    ("'abc'.match(_.escapeRegExp(req.query.q));", None),
    ("'abc'.match('a');\nrouter.match(store.path);", None),
    ("router.match(req.method, req.url);", None),
    ("index.search({ query: req.query.q });", None),
    ("const c = new (require('@elastic/elasticsearch').Client)();\nc.search(req.query.q);", None),
    ("const svc = { search(q) { return q; } };\nsvc.search(req.query.q);", None),
])
def test_request_patterns_given_to_string_methods(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-RES-004", expected, js_mode)


def test_a_string_method_in_a_helper(tmp_path, js_mode):
    head = "const has = (s, p) => s.match(p);\n"
    _expect(_handler(tmp_path, "has(store.name, req.query.q);", head), "JS-RES-004", "review", js_mode)


# -- prototype pollution: assigning into an object picked by the request -----------------

@pytest.mark.parametrize("body,expected", [
    ("Object.assign(store[req.params.id], req.body);", "certain"),
    ("_.assign(store[req.body.a], req.body.v);", "certain"),
    ("_.extend(store[req.body.a], req.body);", "certain"),
    ("_.merge(store[req.body.a], { seen: true });", "review"),
    ("const rec = store[req.params.id];\nObject.assign(rec, req.body);", "certain"),
    ("const rec = store[req.params.id] || {};\nObject.assign(rec, req.body);", "certain"),
    ("Object.assign(store[req.body.a] = store[req.body.a] || {}, req.body.v);", "certain"),
    ("Object.assign(store[req.params.id], { name: req.body.name });", "review"),
    ("Object.assign(store[req.params.id], store.defaults);", "review"),
    ("const k = req.body.a;\nif (k === '__proto__') return res.end();\nObject.assign(store[k], req.body);", None),
    ("const k = req.body.a;\nif (!['a', 'b'].includes(k)) return res.end();\nObject.assign(store[k], req.body);",
     None),
    ("const k = req.body.a;\nif (!Object.hasOwn(store, k)) return res.end();\nObject.assign(store[k], req.body);",
     "review"),
    ("Object.assign({}, req.body);", None),
    ("Object.assign(store, req.body);", None),
    ("const record = store.current;\nObject.assign(record, req.body);", None),
    ("Object.assign({}, store[req.params.id], req.body);", None),
    ("Object.assign(store[0], req.body);", None),
    ("Object.assign(store['user_' + req.params.id], req.body);", None),
    ("const i = store.list.findIndex((x) => x.id === req.params.id);\nObject.assign(store.list[i], req.body);", None),
])
def test_assigning_into_a_picked_object(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body, files=_NEW), "JS-PROTO-001", expected, js_mode)


# -- recursion that writes nothing by the walked key is no merge -------------------------

_EQUAL = ("function isEqual(a, b) {\n  for (const k of Object.keys(a)) {\n"
          "    if (typeof a[k] === 'object') { if (!isEqual(a[k], b[k])) return false; }\n"
          "    else if (a[k] !== b[k]) return false;\n  }\n  return true;\n}\n")
_VALIDATE = ("function validate(data, schema) {\n  for (const k in data) {\n"
             "    if (!schema[k]) throw new Error('unknown ' + k);\n"
             "    if (typeof data[k] === 'object') validate(data[k], schema[k]);\n  }\n}\n")
_DIFF = ("function diff(a, b, out) {\n  for (const k in a) {\n    if (typeof a[k] === 'object') diff(a[k], b[k], out);\n"
         "    else if (a[k] !== b[k]) out.push(k);\n  }\n}\n")


@pytest.mark.parametrize("head,body", [
    (_EQUAL, "if (!isEqual(req.body, store)) res.end();"),
    (_VALIDATE, "validate(req.body, store);"),
    (_DIFF, "diff(req.body, store, []);"),
])
def test_a_recursive_reader_is_no_merge(tmp_path, js_mode, head, body):
    _expect(_handler(tmp_path, body, head), "JS-PROTO-001", None, js_mode)


@pytest.mark.parametrize("write,expected", [
    ("Object.assign(target, { [key]: source[key] });", "certain"),
    ("_.set(target, key, source[key]);", "certain"),
    ("Object.defineProperty(target, key, { value: source[key] });", "certain"),
    # what the helper does with them is not followed
    ("assignValue(target, key, source[key]);", "review"),
    ("apply(target, key, source[key]);", "review"),
    ("const out = target || {};\n      out[key] = source[key];", "certain"),
])
def test_merges_that_write_in_other_ways(tmp_path, js_mode, write, expected):
    head = ("function merge(target, source) {\n  for (const key in source) {\n"
            "    if (typeof source[key] === 'object') merge(target[key], source[key]);\n"
            "    else {\n      " + write + "\n    }\n  }\n}\n")
    # a release of lodash that is free of it: only the merge itself is left
    _expect(_handler(tmp_path, "merge(store, req.body);", head, _NEW), "JS-PROTO-001", expected, js_mode)


# -- judging time grows with the size of a file, not with its square -------------------

def test_judging_one_large_file_is_quick(tmp_path):
    head = _EXPRESS + "const { XMLParser } = require('fast-xml-parser');\nconst shared = new XMLParser();\n"
    one = ("app.post('/r%d', (req, res) => {\n  store[req.body.a][req.body.b] = req.body.v;\n"
           "  _.merge(store, req.body);\n  new RegExp(req.query.q);\n  /^(a+)+$/.test(req.body.v);\n"
           "  yaml.load(req.body.y);\n  shared.parse(req.body.x);\n});\n")
    code = head + "".join(one % i for i in range(300))
    for rel, text in {**_LODASH_OLD, "server.js": code}.items():
        (tmp_path / rel).write_text(text, encoding="utf-8")
    model = project.get_model(tmp_path)
    routes, _ = routes_express.discover(model)
    solver = rules_objects._Solver(model, routes)
    solver.solve()
    started = time.process_time()
    found = rules_objects.findings_of(model, routes, solver)
    spent = time.process_time() - started
    assert len(found) == 1500
    assert spent < 6, f"{spent:.1f}s of processor time"


@pytest.mark.parametrize("body,expected", [
    ("/^(a+)+$/.test(req.body.v.slice(0, 10));", "review"),
    ("const s = req.body.v.substring(0, 20);\n/^(a+)+$/.test(s);", "review"),
    ("/^(a+)+$/.test(req.body.v.substr(2, 8));", "review"),
    ("/^(a+)+$/.test(req.body.v.slice(-12));", "review"),
    ("req.body.v.slice(0, 10).match(/^(a+)+$/);", "review"),
    ("const s = req.body.v.slice(1);\n/^(a+)+$/.test(s);", "certain"),
    ("store.list.slice(0, 5);\n/^(a+)+$/.test(req.body.v);", "certain"),
])
def test_a_pattern_on_text_cut_short(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-RES-004", expected, js_mode)


@pytest.mark.parametrize("package,release,expected", [
    ("extend", "2.0.1", "certain"), ("extend", "2.0.2", None), ("extend", "3.0.1", "certain"),
    ("extend", "3.0.2", None), ("set-value", "2.0.0", "certain"), ("set-value", "2.0.1", None),
    ("set-value", "3.0.0", "certain"), ("set-value", "4.0.0", "certain"), ("set-value", "4.0.1", None),
])
def test_releases_with_two_fixed_lines(tmp_path, js_mode, package, release, expected):
    call = "change(true, store, req.body);" if package == "extend" else "change(store, req.body.p, 1);"
    files = {"package.json": json.dumps({"dependencies": {package: release}})}
    found = _handler(tmp_path, call, f"const change = require('{package}');\n", files)
    _expect(found, "JS-PROTO-001", expected, js_mode)


_AFTER = "const k = req.body.a;\n"
_REFUSE = "if (k === '__proto__' || k === 'constructor') return res.end();\n"


@pytest.mark.parametrize("body,expected", [
    ("store[req.body.a][req.body.b]++;", "certain"),
    ("store[req.body.a][req.body.b]--;", "certain"),
    ("const u = store[req.body.a];\nu.count++;", "review"),
    (_AFTER + "if (req.body.strict) {\n  " + _REFUSE + "}\nstore[k][req.body.b] = 1;", "review"),
    (_AFTER + "if (req.body.strict) {\n  " + _REFUSE + "  store[k][req.body.b] = 1;\n}", None),
    (_AFTER + "if (typeof k === 'string') {\n  " + _REFUSE + "}\nstore[k][req.body.b] = 1;", None),
])
def test_increments_and_a_refusal_on_one_way_only(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body), "JS-PROTO-001", expected, js_mode)


@pytest.mark.parametrize("body,files,expected", [
    ("yaml.load(req.body.y, { schema: yaml.JSON_SCHEMA, ...req.body.opts });", _LODASH_OLD, "review"),
    ("yaml.load(req.body.y, { schema: yaml.JSON_SCHEMA, ...req.body.opts });", _NEW, "review"),
    ("yaml.load(req.body.y, { ...req.body.opts, schema: yaml.JSON_SCHEMA });", _LODASH_OLD, None),
])
def test_yaml_options_the_request_can_replace(tmp_path, js_mode, body, files, expected):
    _expect(_handler(tmp_path, body, files=files), "JS-DESER-001", expected, js_mode)


# -- `$regex` nested deeply in a query -------------------------------------------------

_NAME = "{ name: { $regex: req.query.q, $options: 'i' } }"


@pytest.mark.parametrize("body,expected", [
    ("User.aggregate([{ $match: { $or: [" + _NAME + "] } }]);", "certain"),
    ("const match = { $or: [" + _NAME + "] };\nUser.aggregate([{ $match: match }, { $limit: 5 }]);", "certain"),
    ("User.find({ $and: [{ owner: req.params.id }, { $or: [" + _NAME + "] }] });", "certain"),
    ("User.aggregate([{ $facet: { rows: [{ $match: { $and: [{ $or: [{ a: { $elemMatch: { b: { $not: "
     "{ $regex: req.query.q } } } } }] }] } }] } }]);", "certain"),
    ("const q = req.query.q;\nconst or = [];\nor.push({ name: { $regex: q } });\nUser.find({ $and: [{ $or: or }] });",
     "certain"),
    ("const filter = { $and: [] };\nfilter.$and.push({ $or: [" + _NAME + "] });\nUser.find(filter);", "certain"),
    ("const pipeline = [{ $match: { $or: [" + _NAME + "] } }];\nUser.aggregate(pipeline);", "certain"),
    ("const stage = { $match: { $or: [" + _NAME + "] } };\nconst opts = [stage];\nUser.aggregate(opts);", "certain"),
    ("User.find({ $and: [{ $or: ['a', 'b'].map(f => ({ [f]: { $regex: req.query.q } })) }] });", "certain"),
    ("User.aggregate([{ $match: { $or: [{ name: { $regex: _.escapeRegExp(req.query.q) } }] } }]);", None),
    ("User.aggregate([{ $match: { $or: [{ name: { $regex: '^a' } }, { owner: req.params.id }] } }]);", None),
    ("User.find({ $and: [{ $or: [{ owner: req.params.id }, { title: String(req.query.q) }] }] });", None),
])
def test_regex_query_nested_deeply(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body, _MONGO), "JS-RES-004", expected, js_mode)


def test_regex_query_built_by_a_helper(tmp_path, js_mode):
    head = _MONGO + "const byName = q => ({ name: { $regex: q } });\n"
    body = "User.find({ $and: [{ $or: [byName(req.query.q)] }] });"
    _expect(_handler(tmp_path, body, head), "JS-RES-004", "certain", js_mode)


# -- a recursive merge whose target is chosen first -------------------------------------

_CHOSEN = ("const isObj = v => v && typeof v === 'object';\n"
           "function merge(dst, src) {\n  DECL\n  for (const k in src) {\n"
           "    if (isObj(src[k])) out[k] = merge(FROM[k], src[k]);\n    else out[k] = src[k];\n  }\n"
           "  return out;\n}\n")


@pytest.mark.parametrize("declared", [
    "const out = isObj(dst) ? dst : {};",
    "const out = !isObj(dst) ? {} : dst;",
    "const out = dst || {};",
    "const out = dst ?? {};",
    "const out = isObj(dst) && dst || {};",
    "let out;\n  out = dst;",
    "let out;\n  out = isObj(dst) ? dst : {};",
    "let out = dst;\n  if (!isObj(out)) out = {};",
    "const base = dst || {};\n  const out = isObj(base) ? base : {};",
])
@pytest.mark.parametrize("read", ["dst", "out"])
def test_a_merge_into_a_chosen_target(tmp_path, js_mode, declared, read):
    head = _CHOSEN.replace("DECL", declared).replace("FROM", read)
    _expect(_handler(tmp_path, "merge(store, req.body);", head), "JS-PROTO-001", "certain", js_mode)


@pytest.mark.parametrize("declared", [
    "const out = {};", "const out = { ...dst };", "const out = Object.assign({}, dst);",
])
def test_a_merge_into_a_new_object(tmp_path, js_mode, declared):
    head = _CHOSEN.replace("DECL", declared).replace("FROM", "dst")
    _expect(_handler(tmp_path, "merge(store, req.body);", head), "JS-PROTO-001", None, js_mode)


# -- a recursive merge guarded by a helper -----------------------------------------------

_GUARDED = ("const isObj = v => v && typeof v === 'object';\nHELPER\n"
            "function merge(t, s) {\n  for (const k in s) {\n    GUARD\n"
            "    if (isObj(s[k])) {\n      if (!t[k]) t[k] = {};\n      merge(t[k], s[k]);\n    } else t[k] = s[k];\n"
            "  }\n}\n")
_BAD = "const bad = k => k === '__proto__' || k === 'constructor' || k === 'prototype';"


@pytest.mark.parametrize("helper,guard", [
    (_BAD, "if (bad(k)) continue;"),
    ("function bad(key) {\n  return ['__proto__', 'constructor', 'prototype'].includes(key);\n}", "if (bad(k)) continue;"),
    ("const BLOCKED = new Set(['__proto__', 'constructor']);\nconst bad = k => BLOCKED.has(k);", "if (bad(k)) continue;"),
    ("function bad(k) {\n  if (k === '__proto__' || k === 'constructor') return true;\n  return false;\n}",
     "if (bad(k)) continue;"),
    ("const isSafeKey = k => k !== '__proto__' && k !== 'constructor';", "if (!isSafeKey(k)) continue;"),
    ("function isSafeKey(k) {\n  if (typeof k !== 'string') return false;\n"
     "  if (k === '__proto__' || k === 'constructor') return false;\n  return true;\n}", "if (!isSafeKey(k)) continue;"),
    (_BAD + "\nconst isSafeKey = k => !bad(k);", "if (!isSafeKey(k)) continue;"),
    (_BAD, "const skip = bad(k);\n    if (skip) continue;"),
    ("function check(k) {\n  if (k === '__proto__' || k === 'constructor') throw new Error('key');\n}", "check(k);"),
    (_BAD, "if (bad(k)) throw new Error('key');"),
])
def test_a_merge_guarded_by_a_helper_that_refuses(tmp_path, js_mode, helper, guard):
    head = _GUARDED.replace("HELPER", helper).replace("GUARD", guard)
    _expect(_handler(tmp_path, "merge(store, req.body);", head), "JS-PROTO-001", None, js_mode)


def test_a_merge_guarded_by_an_imported_helper(tmp_path, js_mode):
    head = _GUARDED.replace("HELPER", "const { bad } = require('./keys');\nconst keys = require('./keys');")
    keys = _BAD + "\nmodule.exports = { bad };\n"
    for i, guard in enumerate(("if (bad(k)) continue;", "if (keys.bad(k)) continue;")):
        found = _handler(tmp_path / str(i), "merge(store, req.body);", head.replace("GUARD", guard),
                         {**_LODASH_OLD, "keys.js": keys})
        _expect(found, "JS-PROTO-001", None, js_mode)


@pytest.mark.parametrize("helper,guard", [
    ("const { isSafeKey } = require('some-guard');", "if (!isSafeKey(k)) continue;"),
    ("", "if (!isSafeKey(k)) return;"),
    ("const bad = k => k.startsWith('__');", "if (bad(k)) continue;"),
    ("const bad = k => k === '__proto__';", "if (bad(k)) continue;"),
    ("const bad = k => String(k).toLowerCase() === 'x';", "if (bad(k)) continue;"),
    (_BAD, "if (!bad(k)) continue;"),
    (_BAD, "if (strict && bad(k)) continue;"),
    (_BAD, "if (bad(k.trim())) continue;"),
    (_BAD, "if (bad(k)) console.log(k);"),
    ("function check(k) { verify(k); }", "assertKey(k);"),
])
def test_a_merge_guarded_by_a_helper_not_understood(tmp_path, js_mode, helper, guard):
    head = _GUARDED.replace("HELPER", helper).replace("GUARD", guard)
    _expect(_handler(tmp_path, "merge(store, req.body);", head), "JS-PROTO-001", "review", js_mode)


@pytest.mark.parametrize("helper,guard", [
    (_BAD, "if (isObj(s[k]) && bad(s[k])) continue;"),
    ("const empty = v => v === '';", "if (empty(s[k])) continue;"),
    ("const isText = v => typeof v === 'string';", "if (!isText(k)) continue;"),
    ("const note = k => console.log(k);", "note(k);"),
    ("", "if (verbose(k)) console.log(k);"),
])
def test_a_helper_that_is_no_guard_silences_nothing(tmp_path, js_mode, helper, guard):
    head = _GUARDED.replace("HELPER", helper).replace("GUARD", guard)
    _expect(_handler(tmp_path, "merge(store, req.body);", head), "JS-PROTO-001", "certain", js_mode)


def test_a_nested_write_guarded_by_a_helper(tmp_path, js_mode):
    body = "const k = req.body.a;\nif (bad(k)) return res.sendStatus(400);\nstore[k][req.body.b] = 1;"
    _expect(_handler(tmp_path, body, _BAD + "\n"), "JS-PROTO-001", None, js_mode)


# -- a key check that throws only silences where it stops the write ------------------------

_CHK = ("function chk(k) {\n  if (k === '__proto__' || k === 'constructor' || k === 'prototype') "
        "throw new Error('key');\n}")
_WRITE = "if (isObj(s[k])) {\n      if (!t[k]) t[k] = {};\n      merge(t[k], s[k]);\n    } else t[k] = s[k];"
_AROUND = ("const isObj = v => v && typeof v === 'object';\n" + _CHK + "\nconst defaults = { a: 1 };\n"
           "function merge(t, s) {\n  for (const k in s) {\n    BODY\n  }\n}\n")


@pytest.mark.parametrize("body", [
    "try { chk(k); } catch (e) { console.warn(e.message); }\n    " + _WRITE,
    "try { chk(k); } catch (e) {}\n    " + _WRITE,
    _WRITE + "\n    chk(k);",
    "t[k] = s[k];\n    chk(k);\n    merge(t[k], s[k]);",
    "setImmediate(() => { chk(k); });\n    " + _WRITE,
    "Object.keys(defaults).forEach(k => { chk(k); });\n    " + _WRITE,
    "for (const k of Object.keys(defaults)) { chk(k); }\n    " + _WRITE,
    "try { chk(k); log(s[k]); } catch (e) { log(e); }\n    " + _WRITE,
])
def test_a_throwing_check_that_does_not_stop_the_write(tmp_path, js_mode, body):
    _expect(_handler(tmp_path, "merge(store, req.body);", _AROUND.replace("BODY", body)),
            "JS-PROTO-001", "review", js_mode)


@pytest.mark.parametrize("body", [
    "chk(k);\n    " + _WRITE,
    "{ chk(k); }\n    " + _WRITE,
    "try { chk(k); } catch (e) { return; }\n    " + _WRITE,
    "try { chk(k); } catch (e) { log(e); throw e; }\n    " + _WRITE,
    "try {\n    chk(k);\n    " + _WRITE + "\n    } catch (e) { log(e); }",
    "const v = s[k];\n    chk(k);\n    if (isObj(v)) merge(t[k] || {}, v); else t[k] = v;",
    "chk(k);\n    if (isObj(s[k])) merge(t[k], s[k]); else Object.assign(t, { [k]: s[k] });",
    "[1].forEach(() => { chk(k); " + _WRITE.replace("\n", " ") + " });",
    "chk(k);\n    [1].forEach(() => { t[k] = s[k]; });\n    merge(t[k], s[k]);",
])
def test_a_throwing_check_that_stops_the_write(tmp_path, js_mode, body):
    _expect(_handler(tmp_path, "merge(store, req.body);", _AROUND.replace("BODY", body)),
            "JS-PROTO-001", None, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("chk(k);\nstore[k][req.body.b] = 1;", None),
    ("try { chk(k); } catch (e) { return res.sendStatus(400); }\nstore[k][req.body.b] = 1;", None),
    ("chk(k);\nconst o = store[k];\no.x = req.body.v;", None),
    ("chk(k);\n[1].forEach(x => { store[k][x] = 1; });", None),
    ("chk(k);\nObject.assign(store[k], req.body);", None),
    ("try { chk(k); } catch (e) { console.warn(e); }\nstore[k][req.body.b] = 1;", "review"),
    ("store[k][req.body.b] = 1;\nchk(k);", "review"),
    ("const o = store[k];\no.x = req.body.v;\nchk(k);", "review"),
])
def test_a_throwing_check_of_a_nested_write(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, "const k = req.body.a;\n" + body, _CHK + "\n"), "JS-PROTO-001", expected, js_mode)


# -- a helper that only looks as if it refused keys ----------------------------------------

_SAFE = "k !== '__proto__' && k !== 'constructor' && k !== 'prototype'"
_NAMED = "k === '__proto__' || k === 'constructor' || k === 'prototype'"


@pytest.mark.parametrize("helper,guard", [
    ("const isSafe = async k => " + _SAFE + ";", "if (!isSafe(k)) continue;"),
    ("async function bad(k) { return " + _NAMED + "; }", "if (bad(k)) continue;"),
    ("const isSafe = async k => " + _SAFE + ";", "const ok = isSafe(k);\n    if (!ok) continue;"),
    ("const isSafe = async k => " + _SAFE + ";\nconst bad = k => !isSafe(k);", "if (bad(k)) continue;"),
    ("async " + _CHK, "chk(k);"),
    ("function bad(k) {\n  if (typeof k === 'string') return false;\n  return " + _NAMED + ";\n}",
     "if (bad(k)) continue;"),
    ("function bad(k) {\n  if (typeof k !== 'number') return false;\n  return " + _NAMED + ";\n}",
     "if (bad(k)) continue;"),
    ("function bad(k) {\n  if (typeof k === 'string' || k === 'id') return false;\n  return " + _NAMED + ";\n}",
     "if (bad(k)) continue;"),
    ("function bad(k) {\n  if (k === 'id' || k.startsWith('_')) return false;\n  return " + _NAMED + ";\n}",
     "if (bad(k)) continue;"),
])
def test_a_merge_guarded_by_a_helper_that_refuses_nothing(tmp_path, js_mode, helper, guard):
    head = _GUARDED.replace("HELPER", helper).replace("GUARD", guard)
    _expect(_handler(tmp_path, "merge(store, req.body);", head), "JS-PROTO-001", "review", js_mode)


@pytest.mark.parametrize("helper,guard", [
    ("function bad(k) {\n  if (typeof k !== 'string') return false;\n  return " + _NAMED + ";\n}",
     "if (bad(k)) continue;"),
    ("function bad(k) {\n  if (typeof k === 'symbol' || typeof k === 'number') return false;\n  return "
     + _NAMED + ";\n}", "if (bad(k)) continue;"),
])
def test_a_helper_that_first_lets_a_key_of_another_type_through(tmp_path, js_mode, helper, guard):
    head = _GUARDED.replace("HELPER", helper).replace("GUARD", guard)
    _expect(_handler(tmp_path, "merge(store, req.body);", head), "JS-PROTO-001", None, js_mode)


def test_an_awaited_throwing_check(tmp_path, js_mode):
    head = _GUARDED.replace("HELPER", "async " + _CHK).replace("GUARD", "await chk(k);")
    head = head.replace("function merge", "async function merge")
    _expect(_handler(tmp_path, "merge(store, req.body);", head), "JS-PROTO-001", None, js_mode)


_LINE = ("const isObj = v => v && typeof v === 'object';\nconst bad = k => " + _NAMED + ";\n"
         "const isSafe = k => " + _SAFE + ";\n"
         "function merge(t, s) { for (const k in s) { BODY } }\n")
_PUT = "t[k] = isObj(s[k]) ? merge(t[k] || {}, s[k]) : s[k];"


@pytest.mark.parametrize("body,expected", [
    ("if (!bad(k)) console.log(k); " + _PUT, "review"),
    ("if (isSafe(k)) console.log(k); " + _PUT, "review"),
    ("if (isSafe(k)) { log(k); } " + _PUT, "review"),
    ("if (isSafe(k)) { t[k] = s[k]; } " + _PUT, "review"),
    ("if (isSafe(k)) { " + _PUT + " }", None),
    ("if (!bad(k)) { " + _PUT + " }", None),
])
def test_a_check_in_a_merge_on_one_line(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, "merge(store, req.body);", _LINE.replace("BODY", body)),
            "JS-PROTO-001", expected, js_mode)


# -- a filter property that is replaced ----------------------------------------------------

_FILTER = "const f = { $or: [{ name: { $regex: req.query.q } }] };\n"


@pytest.mark.parametrize("body,expected", [
    (_FILTER + "f.$or = [{ name: 'x' }];\nUser.find(f);", None),
    (_FILTER + "f['$or'] = [];\nUser.find(f);", None),
    ("const f = { name: { $regex: req.query.q } };\nf.name = 'x';\nUser.find(f);", None),
    ("const q = { filter: { $or: [{ name: { $regex: req.query.q } }] } };\nq.filter.$or = [];\n"
     "User.find(q.filter);", None),
    (_FILTER + "f.$or[0] = { name: 'x' };\nUser.find(f);", None),
    (_FILTER + "User.find({ ...f, $or: [{ name: 'x' }] });", None),
    (_FILTER + "f.owner = req.user.id;\nUser.find(f);", "certain"),
    (_FILTER + "if (req.query.x) f.$or = [{ name: 'x' }];\nUser.find(f);", "certain"),
    (_FILTER + "f.$or = [{ name: { $regex: req.query.q } }];\nUser.find(f);", "certain"),
    (_FILTER + "f[req.query.k] = 'x';\nUser.find(f);", "certain"),
    ("const f = { $or: [{ name: { $regex: req.query.q } }], $and: [{ n: { $regex: req.query.q } }] };\n"
     "f.$or = [];\nUser.find(f);", "certain"),
    ("const q = { filter: { $or: [{ name: { $regex: req.query.q } }] } };\nq.filter.limit = 1;\n"
     "User.find(q.filter);", "certain"),
    ("const f = { $and: [{ $or: [{ $and: [{ $or: [{ name: { $regex: req.query.q } }] }] }] }] };\n"
     "f.limit = 1;\nUser.find(f);", "certain"),
    (_FILTER + "User.find({ ...f, limit: 1 });", "certain"),
])
def test_a_replaced_filter_property(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, body, _MONGO), "JS-RES-004", expected, js_mode)


# -- what may protect is never certain -----------------------------------------------------

@pytest.mark.parametrize("body", [
    "setImmediate(() => chk(k));\n    " + _WRITE,
    "chk(k).catch(() => {});\n    " + _WRITE,
    "const ok = await safeKey(k);\n    if (!ok) continue;\n    " + _WRITE,
    "[1].map(() => chk(k));\n    " + _WRITE,
])
def test_a_key_check_run_in_some_other_way(tmp_path, js_mode, body):
    head = _AROUND.replace("BODY", body).replace("function chk", "async function chk") \
        .replace("function merge", "async function safeKey(k) { return " + _SAFE + "; }\nasync function merge")
    _expect(_handler(tmp_path, "merge(store, req.body);", head), "JS-PROTO-001", "review", js_mode)


@pytest.mark.parametrize("loop,expected", [
    ("Object.keys(s).forEach(chk);", "review"),
    ("Object.keys(s).forEach(name => chk(name));", "review"),
    ("Object.keys(s).forEach(name => { chk(name); });", "review"),
    ("Object.keys(s).forEach(name => { console.log(name); });", "certain"),
    ("Object.keys(s).forEach(name => { seen.push(name); });", "certain"),
])
def test_names_looked_at_before_the_merge(tmp_path, js_mode, loop, expected):
    head = _AROUND.replace("BODY", _WRITE).replace("  for (const k in s)", "  " + loop + "\n  for (const k in s)")
    _expect(_handler(tmp_path, "merge(store, req.body);", "const seen = [];\n" + head), "JS-PROTO-001",
            expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("[1].forEach(() => { chk(k); });\nstore[k][req.body.b] = 1;", "review"),
    ("setImmediate(() => chk(k));\nstore[k][req.body.b] = 1;", "review"),
    ("[1].forEach(() => { console.log(k); });\nstore[k][req.body.b] = 1;", "certain"),
])
def test_a_nested_write_with_its_check_in_a_callback(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, "const k = req.body.a;\n" + body, _CHK + "\n"), "JS-PROTO-001", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("Object.assign(f, { $or: [] });\nUser.find(f);", "review"),
    ("Object.assign(f, limits);\nUser.find(f);", "review"),
    ("Object.assign(f, { limit: 1 });\nUser.find(f);", "certain"),
    ("f.$or = f.$or.filter(Boolean);\nUser.find(f);", "review"),
    ("f.$or = f.$or.concat([{ a: 1 }]);\nUser.find(f);", "certain"),
])
def test_a_filter_that_may_have_been_replaced(tmp_path, js_mode, body, expected):
    _expect(_handler(tmp_path, _FILTER + body, _MONGO + "const limits = require('./limits');\n"),
            "JS-RES-004", expected, js_mode)


@pytest.mark.parametrize("body,noted", [
    ("if (bad(k)) continue;\n    " + _WRITE, True),
    (_WRITE + "\n    if (bad(k)) continue;", True),
    ("chk(k);\n    " + _WRITE, False),
    (_WRITE, False),
])
def test_a_merge_read_as_safe_is_noted(tmp_path, js_mode, body, noted):
    """Where an `if` on the key stands is not checked, so the scan says which ones it relied on."""
    code = _EXPRESS + _BAD + "\n" + _AROUND.replace("BODY", body) + "app.post('/a', (req, res) => merge(store, req.body));\n"
    (tmp_path / "server.js").write_text(code, encoding="utf-8")
    model = project.get_model(tmp_path)
    rules_objects.check(model, routes_express.discover(model)[0])
    rules_objects.check(model, routes_express.discover(model)[0])
    found = [n for n in model.notes if "prototype pollution" in n.lower()]
    assert len(found) == noted, model.notes
    assert not noted or "server.js:" in found[0]


@pytest.mark.parametrize("before,expected", [
    # the change is made to something else
    ("const opts = Object.assign({}, req.session.paging);", "certain"),
    ("Object.assign(res.locals, req.session.paging);", "certain"),
    ("_.assign(res.locals, req.session.paging);", "certain"),
    ("req.body.tags = req.body.tags.map(String);", "certain"),
    ("const u = { e: req.body.e };\nu.e = u.e.toLowerCase();", "certain"),
    # to the filter, a part of it, or what it may be by another name
    ("Object.assign(f, req.session.extra);", "review"),
    ("f.name = pick(f.name);", "review"),
    ("const g = f;\nObject.assign(g, req.session.extra);", "review"),
    ("const n = f.name;\nObject.assign(n, req.session.extra);", "review"),
    ("let g;\nconst all = [(g = f)];\nObject.assign(g, req.session.extra);", "review"),
    ("const o = { where: f };\nObject.assign(o.where, req.session.extra);", "review"),
    ("for (const part of [f]) { Object.assign(part, req.session.extra); }", "review"),
    ("const parts = [];\nparts.push(f);\nObject.assign(parts[0], req.session.extra);", "review"),
    ("Object.assign(pick(f), req.session.extra);", "review"),
    # where the filter may be known by another way that is not followed
    ("const b = new Box();\nb.put(f);\nObject.assign(b.q, { name: 'a' });", "review"),
    ("const m = new Map();\nm.set('f', f);\nconst o = m.get('f');\nObject.assign(o, { name: 'a' });", "review"),
    ("const o = {};\n_.set(o, 'q', f);\nObject.assign(o.q, { name: 'a' });", "review"),
    ("const get = () => f;\nObject.assign(get(), { name: 'a' });", "review"),
    ("const o = {};\n[1].forEach(() => { o.q = f; });\nObject.assign(o.q, { name: 'a' });", "review"),
    ("const o = { get q() { return f; } };\nObject.assign(o.q, { name: 'a' });", "review"),
    ("res.locals.q = keep(f);\nObject.assign(res.locals.q, { name: 'a' });", "review"),
    ("const q = User.find(f);\nObject.assign(q.getFilter(), { name: 'a' });", "review"),
    ("Object.assign(stored(), { name: 'a' });", "review"),
    ("const { where } = { where: f };\nObject.assign(where, { name: 'a' });", "review"),
])
def test_only_a_change_of_the_filter_may_drop_its_pattern(tmp_path, js_mode, before, expected):
    body = "const f = { name: { $regex: req.query.q } };\n" + before + "\nUser.find(f);"
    _expect(_handler(tmp_path, body, _MONGO), "JS-RES-004", expected, js_mode)


@pytest.mark.parametrize("body", [
    "const f = { name: { $regex: req.query.q } };\nconst g = Object.assign({}, f, req.session.extra);\nUser.find(g);",
    "const f = { name: { $regex: req.query.q } };\nUser.find(Object.assign({}, f, req.session.extra));",
    "const name = { $regex: req.query.q };\nObject.assign(name, req.session.extra);\nUser.find({ name });",
    "const field = req.query.f === 'a' ? 'a' : 'b';\nconst f = { name: { $regex: req.query.q } };\n"
    "Object.assign(f, { name: 'a' });\nUser.distinct(field, f);",
])
def test_a_filter_made_by_an_assign_is_review(tmp_path, js_mode, body):
    _expect(_handler(tmp_path, body, _MONGO), "JS-RES-004", "review", js_mode)


def test_the_options_of_a_query_are_not_its_filter(tmp_path, js_mode):
    body = ("const f = { name: { $regex: req.query.q } };\nconst opts = Object.assign({}, req.session.paging);\n"
            "User.find(f, null, opts);")
    _expect(_handler(tmp_path, body, _MONGO), "JS-RES-004", "certain", js_mode)


@pytest.mark.parametrize("before,expected", [
    # handed to a helper or a callback, which may have changed it
    ("run(f);", "review"),
    ("run.call(f);", "review"),
    ("const o = { where: f };\nrun(o);", "review"),
    ("const part = f.name;\nrun(part);", "review"),
    ("[f].forEach((o) => { Object.assign(o, { name: 'a' }); });", "review"),
    ("const all = [f];\nall.forEach((o) => { o.name = 'a'; });", "review"),
    ("Promise.resolve(f).then((o) => { Object.assign(o, { name: 'a' }); });", "review"),
    # nothing could have changed it
    ("", "certain"),
    ("run({ page: 1 });", "certain"),
    ("run(req.query.q);", "certain"),
    ("const q = req.query.q;\nrun(q);", "certain"),
    ("console.log(f);\nconst text = JSON.stringify(f);", "certain"),
    ("const n = User.countDocuments(f);", "certain"),
])
def test_a_filter_handed_to_other_code_is_review(tmp_path, js_mode, before, expected):
    head = _MONGO + "function run(o) { Object.assign(o, { name: 'a' }); }\n"
    body = "const f = { name: { $regex: req.query.q } };\n" + before + "\nUser.find(f);"
    _expect(_handler(tmp_path, body, head), "JS-RES-004", expected, js_mode)
