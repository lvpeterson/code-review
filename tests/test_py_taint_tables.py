import ast
from checks.py import taint_tables as T


def call(src):
    return next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call))


def test_sql_and_lambda_rule():
    s = T.match_sink("*.execute", call("cur.execute(q)"))
    assert (s.rule, s.kind, s.args, s.lambda_rule) == ("SQLI-001", "sql", (0,), "LMB-004")


def test_yaml_safe_loader_is_not_a_sink():
    assert T.match_sink("yaml.load", call("yaml.load(f, Loader=yaml.SafeLoader)")) is None
    assert T.match_sink("yaml.load", call("yaml.load(f)")).rule == "DESER-001"


def test_subprocess_list_literal_program_safe_unless_arg_injection():
    assert T.match_sink("subprocess.run", call("subprocess.run(['ls', x])")) is None
    assert T.match_sink("subprocess.run", call("subprocess.run(['git', x])")).rule == "CMD-001"
    assert T.match_sink("subprocess.run", call("subprocess.run(x, shell=True)")).rule == "CMD-001"


def test_log_only_when_message_is_built():
    assert T.match_sink("logging.info", call("logging.info('u %s', u)")) is None
    assert T.match_sink("logging.info", call("logging.info(f'u {u}')")).rule == "PY-LOG-001"


def test_sources_and_sanitizers():
    assert T.GLOBAL_SOURCES["flask.request.args"] == "request"
    assert "GET" in T.REQUEST_OBJECT_ATTRS and "query_params" in T.REQUEST_OBJECT_ATTRS
    assert "shlex.quote" in T.SANITIZERS["cmd"] and "int" in T.TYPE_SANITIZERS
    assert T.match_upstream(call("requests.get(u).json()"))


def test_every_rule_id_is_mapped():
    from core.owasp_web import RULES
    assert all(s in RULES for s in T.all_rule_ids())


# --- extra coverage ---------------------------------------------------------

def sink(q, src, **kw):
    return T.match_sink(q, call(src), **kw)


def test_wildcard_and_prefix_rows():
    assert sink("os.execvp", "os.execvp(p, a)").rule == "CMD-001"
    assert sink("os.spawnl", "os.spawnl(m, p)").args == ("*",)
    assert sink("shutil.copy", "shutil.copy(a, b)").rule == "PATH-001"
    assert sink("cPickle.loads", "cPickle.loads(b)").rule == "DESER-001"
    assert sink("os.path.join", "os.path.join(a, b)") is None


def test_subprocess_shapes():
    assert sink("subprocess.run", "subprocess.run(['ls', x])") is None
    assert sink("subprocess.run", "subprocess.run(['/usr/bin/tar', x])").rule == "CMD-001"
    assert sink("subprocess.run", "subprocess.run(['bash', '-c', x])").rule == "CMD-001"
    assert sink("subprocess.run", "subprocess.run([x, 'a'])").rule == "CMD-001"
    assert sink("subprocess.run", "subprocess.run(cmd)").rule == "CMD-001"
    assert sink("subprocess.run", "subprocess.run(['ls', x], shell=flag)").args == ("*",)
    assert sink("subprocess.run", "subprocess.run(['ls', x], shell=False)") is None
    assert sink("subprocess.getoutput", "subprocess.getoutput(c)").rule == "CMD-001"


def test_yaml_numpy_torch_conditions():
    assert sink("yaml.load", "yaml.load(f, yaml.CSafeLoader)") is None
    assert sink("yaml.load", "yaml.load(f, Loader=L)").rule == "DESER-001"
    assert sink("yaml.unsafe_load", "yaml.unsafe_load(f)").rule == "DESER-001"
    assert sink("numpy.load", "numpy.load(f)") is None
    assert sink("numpy.load", "numpy.load(f, allow_pickle=True)").rule == "DESER-001"
    assert sink("torch.load", "torch.load(f)").rule == "DESER-001"
    assert sink("torch.load", "torch.load(f, weights_only=True)") is None


def test_xml_conditions():
    assert sink("lxml.etree.fromstring", "lxml.etree.fromstring(s)").rule == "XML-001"
    assert sink("lxml.etree.fromstring", "lxml.etree.fromstring(s, parser=lxml.etree.XMLParser(resolve_entities=False))") is None
    assert sink("xml.sax.parseString", "xml.sax.parseString(s, h)").rule == "XML-001"
    assert sink("xml.sax.parseString", "xml.sax.parseString(s, h)", module_imports=frozenset({"defusedxml.sax"})) is None


def test_nosql_receiver_heuristic():
    assert sink("*.find", "db.users.find(q)").rule == "PY-INJ-002"
    assert sink("*.find", "name.find(q)") is None
    s = sink("*.update_one", "thing.update_one(q, u)")
    assert s.rule == "PY-INJ-002" and s.review_only
    assert not sink("pymongo.collection.Collection.find", "c.find(q)").review_only


def test_ssrf_rows():
    assert sink("requests.get", "requests.get(u)").args == (0, "url")
    assert sink("requests.request", "requests.request('GET', u)").args == (1, "url")
    s = sink("*.get", "sess.get(u)")
    assert s.rule == "SSRF-001" and s.review_only
    assert not sink("requests.Session.get", "s.get(u)").review_only
    assert sink("boto3.client", "boto3.client('s3', endpoint_url=u)").args == ("endpoint_url",)
    assert sink("urllib3.PoolManager.request", "p.request('GET', u)").args == (1, "url")


def test_extra_yields_sql_and_sort():
    rules = {s.rule for s in T.match_sinks("*.extra", call("qs.extra(where=[w], order_by=[o])"))}
    assert rules == {"SQLI-001", "SORT-001"}


def test_ldap_xpath_redos_assume_role():
    assert sink("*.search_s", "c.search_s(b, s, f)").args[0] == 1
    assert sink("*.xpath", "t.xpath(q)").rule == "PY-INJ-004"
    assert sink("re.compile", "re.compile(p)").rule == "PY-RES-004"
    s = sink("*.assume_role", "sts.assume_role(RoleArn=a)")
    assert s.rule == "LMB-016" and s.lambda_only


def test_log_shapes():
    for src in ("logger.info('a' + b)", "logger.info('a %s' % b)", "logger.info('a {}'.format(b))"):
        assert sink("*.info", src).rule == "PY-LOG-001"
    assert sink("*.info", "logger.info('a' + 'b')") is None
    assert sink("logging.log", "logging.log(lvl, f'x{y}')").args == (1,)


def test_upstream():
    assert T.match_upstream(ast.parse("httpx.get(u).text", mode="eval").body)
    assert T.match_upstream(ast.parse("requests.get(u).content", mode="eval").body)
    assert T.match_upstream(call("urllib.request.urlopen(u).read()"))
    assert not T.match_upstream(call("d.get(k).strip()"))


def test_type_sanitizers():
    assert T.is_type_sanitizer("datetime.datetime.fromisoformat")
    assert T.is_type_sanitizer("uuid.UUID") and not T.is_type_sanitizer("str")


# --- fix round 1 --------------------------------------------------------------

def test_non_name_receivers_still_match():
    assert sink("", "conn.cursor().execute(q)").rule == "SQLI-001"
    assert sink("", "get_conn().execute(q)").rule == "SQLI-001"
    assert {s.rule for s in T.match_sinks("", call("session.query(M).extra(where=[w])"))} == {"SQLI-001", "SORT-001"}


def test_upstream_rejects_inbound_request_objects():
    for src in ("request.args.get('x')", "request.files.get('f').read()", "self.api.get(u).json()"):
        assert not T.match_upstream(ast.parse(src, mode="eval").body)
    for src in ("requests.get(u).json()", "httpx.get(u).text", "requests.Session().get(u).json()"):
        assert T.match_upstream(ast.parse(src, mode="eval").body)
    # a receiver is a client only when the solver saw it built from a client constructor (no name guessing)
    client_call = ast.parse("client.get(u).json()", mode="eval").body
    assert not T.match_upstream(client_call)
    assert T.match_upstream(client_call, None, frozenset({"client"}))


def test_defusedxml_does_not_cover_lxml():
    imp = frozenset({"defusedxml.ElementTree"})
    assert sink("lxml.etree.fromstring", "lxml.etree.fromstring(s)", module_imports=imp).rule == "XML-001"
    assert sink("xml.etree.ElementTree.fromstring", "x.fromstring(s)", module_imports=imp) is None


def test_subprocess_kwargs_and_log_msg_kw_and_aliases():
    assert sink("subprocess.run", "subprocess.run(['ls', x], **opts)").args == ("*",)
    assert sink("*.info", "logger.info(msg=f'u {u}')").rule == "PY-LOG-001"
    assert sink("flask.templating.render_template_string", "f(s)").rule == "PY-SSTI-001"
    assert sink("django.http.response.HttpResponseRedirect", "f(u)").rule == "REDIRECT-001"
    assert sink("flask.helpers.send_file", "f(p)").rule == "PATH-001"
    assert sink("werkzeug.utils.redirect", "f(u)").rule == "REDIRECT-001"
