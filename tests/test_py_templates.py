from pathlib import Path

from pytaint import run
from checks.py.project import get_project
from checks.py.templates import find_template, scan_text, template_roots


def _xss(fs):
    return [(f.check_id, f.file.replace("\\", "/"), f.line, f.confidence, f.severity)
            for f in fs if f.check_id.startswith("PY-XSS")]


def test_safe_filter_with_tainted_context(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/p.html": "<p>{{ bio|safe }}</p>\n<p>{{ name }}</p>\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/p')\ndef p():\n    return render_template('p.html', bio=request.args['b'], name='x')\n"}, "flask")
    hits = [(f.check_id, f.file.replace("\\", "/"), f.line, f.confidence) for f in fs if f.check_id.startswith("PY-XSS")]
    assert ("PY-XSS-001", "templates/p.html", 1, None) in hits
    assert not any(h[2] == 2 for h in hits)
    f = next(f for f in fs if f.check_id == "PY-XSS-001")
    assert f.severity == "high" and f.route is not None and "Reached from: GET /p" in f.description


def test_href_attribute_context(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/l.html": "<a href=\"{{ url }}\">x</a>\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/l')\ndef l():\n    return render_template('l.html', url=request.args['u'])\n"}, "flask")
    assert any(f.check_id == "PY-XSS-001" and f.line == 1 for f in fs)


def test_attribute_context_untainted_is_not_reported(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/l.html": "<a href=\"{{ url }}\">x</a>\n<script>var a = {{ data }};</script>\n",
        "app.py": "from flask import Flask, render_template\napp = Flask(__name__)\n"
                  "@app.route('/l')\ndef l():\n    return render_template('l.html', url='/x', data=1)\n"}, "flask")
    assert not _xss(fs)


def test_script_block_context(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/s.html": "<script>\n  var q = '{{ q }}';\n</script>\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/s')\ndef s():\n    return render_template('s.html', q=request.args['q'])\n"}, "flask")
    assert ("PY-XSS-001", "templates/s.html", 2, None, "high") in _xss(fs)


def test_tojson_in_script_is_clean(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/s.html": "<script>var q = {{ q|tojson }};</script>\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/s')\ndef s():\n    return render_template('s.html', q=request.args['q'])\n"}, "flask")
    assert not _xss(fs)


def test_safe_untainted_is_review_medium(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/p.html": "<p>{{ banner|safe }}</p>\n",
        "app.py": "from flask import Flask, render_template\napp = Flask(__name__)\n"
                  "@app.route('/p')\ndef p():\n    return render_template('p.html', banner='<b>hi</b>')\n"}, "flask")
    assert ("PY-XSS-001", "templates/p.html", 1, "REVIEW", "medium") in _xss(fs)


def test_safe_never_rendered_is_review(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/orphan.html": "{{ thing|safe }}\n",
        "app.py": "from flask import Flask\napp = Flask(__name__)\n"}, "flask")
    assert ("PY-XSS-001", "templates/orphan.html", 1, "REVIEW", "medium") in _xss(fs)


def test_escape_before_safe_is_clean_of_high(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/p.html": "{{ bio|e|safe }}\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/p')\ndef p():\n    return render_template('p.html', bio=request.args['b'])\n"}, "flask")
    assert not _xss(fs)


def test_escaped_in_code_then_safe_is_not_high(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/p.html": "{{ bio|safe }}\n",
        "app.py": "from flask import Flask, request, render_template\nfrom markupsafe import escape\napp = Flask(__name__)\n"
                  "@app.route('/p')\ndef p():\n    return render_template('p.html', bio=escape(request.args['b']))\n"}, "flask")
    assert not any(h[4] == "high" for h in _xss(fs))


def test_unsplittable_context_is_conservative(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/p.html": "{{ bio|safe }}\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/p')\ndef p():\n    ctx = {'bio': request.args['b']}\n"
                  "    return render_template('p.html', **ctx)\n"}, "flask")
    assert ("PY-XSS-001", "templates/p.html", 1, None, "high") in _xss(fs)


def test_helper_function_render(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/p.html": "{{ bio|safe }}\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "def show(b):\n    return render_template('p.html', bio=b)\n"
                  "@app.route('/p')\ndef p():\n    return show(request.args['b'])\n"}, "flask")
    assert ("PY-XSS-001", "templates/p.html", 1, None, "high") in _xss(fs)


def test_included_template_safe_is_found(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/page.html": "<div>{% include 'part.html' %}</div>\n",
        "templates/part.html": "<p>\n{{ note|safe }}\n</p>\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/p')\ndef p():\n    return render_template('page.html', note=request.args['n'])\n"}, "flask")
    assert ("PY-XSS-001", "templates/part.html", 2, None, "high") in _xss(fs)


def test_django_autoescape_off_block(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "django\n",
        "app/templates/t.html": "{% autoescape off %}\n<p>{{ x }}</p>\n{% endautoescape %}\n<p>{{ y }}</p>\n",
        "app/views.py": "from django.shortcuts import render\n"
                        "def t(request):\n    return render(request, 't.html', {'x': request.GET['x'], 'y': request.GET['y']})\n",
        "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('t/', views.t)]\n"}, "django")
    hits = _xss(fs)
    assert ("PY-XSS-001", "app/templates/t.html", 2, None, "high") in hits
    assert not any(h[2] == 4 for h in hits)


def test_jinja_autoescape_false_block():
    scan = scan_text("{% autoescape false %}{{ a }}{% endautoescape %}{{ b }}")
    assert list(scan.safe_vars) == ["a"]


def test_django_safe_untainted_review(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "django\n",
        "app/templates/t.html": "{{ x|safe }}\n",
        "app/views.py": "from django.shortcuts import render\n"
                        "def t(request):\n    return render(request, 't.html', {'x': 'lit'})\n",
        "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('t/', views.t)]\n"}, "django")
    assert ("PY-XSS-001", "app/templates/t.html", 1, "REVIEW", "medium") in _xss(fs)


def test_fastapi_template_response(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "fastapi\njinja2\n",
        "templates/h.html": "<p>{{ msg|safe }}</p>\n",
        "main.py": "from fastapi import FastAPI, Request\nfrom fastapi.templating import Jinja2Templates\n"
                   "app = FastAPI()\ntemplates = Jinja2Templates(directory='templates')\n"
                   "@app.get('/h')\ndef h(request: Request, m: str):\n"
                   "    return templates.TemplateResponse(request, 'h.html', {'msg': m})\n"}, "fastapi")
    assert ("PY-XSS-001", "templates/h.html", 1, None, "high") in _xss(fs)


def test_fastapi_old_style_template_response(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "fastapi\njinja2\n",
        "templates/h.html": "<p>{{ msg|safe }}</p>\n",
        "main.py": "from fastapi import FastAPI, Request\nfrom fastapi.templating import Jinja2Templates\n"
                   "app = FastAPI()\ntemplates = Jinja2Templates(directory='templates')\n"
                   "@app.get('/h')\ndef h(request: Request, m: str):\n"
                   "    return templates.TemplateResponse('h.html', {'request': request, 'msg': m})\n"}, "fastapi")
    assert ("PY-XSS-001", "templates/h.html", 1, None, "high") in _xss(fs)


def test_request_variable_in_template(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/r.html": "{{ request.args.get('q')|safe }}\n",
        "app.py": "from flask import Flask\napp = Flask(__name__)\n"}, "flask")
    assert ("PY-XSS-001", "templates/r.html", 1, None, "high") in _xss(fs)


def test_template_folder_literal_root(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "views/p.html": "{{ bio|safe }}\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__, template_folder='views')\n"
                  "@app.route('/p')\ndef p():\n    return render_template('p.html', bio=request.args['b'])\n"}, "flask")
    assert ("PY-XSS-001", "views/p.html", 1, None, "high") in _xss(fs)


def test_find_template_and_roots(tmp_path):
    from pyfix import make_tree
    from checks.py.project import clear_project_cache
    clear_project_cache()
    make_tree(tmp_path, {"app/templates/a/x.html": "x", "other/y.html": "y",
                         "settings.py": "BASE_DIR = 1\nTEMPLATES = [{'DIRS': [BASE_DIR / 'other']}]\n"})
    project = get_project(tmp_path)
    at = ("settings.py", 1)
    assert find_template(project, "a/x.html", at) == tmp_path / "app" / "templates" / "a" / "x.html"
    assert find_template(project, "y.html", at) is not None
    assert find_template(project, "../settings.py", at) is None
    assert len(template_roots(project)) == 2


def test_autoescape_off_environment(tmp_path):
    fs = run(tmp_path, {"t.py": "import jinja2\nenv = jinja2.Environment(loader=None)\n"}, "generic")
    assert any(f.check_id == "PY-XSS-002" and f.line == 2 for f in fs)


def test_autoescape_on_environment_is_clean(tmp_path):
    fs = run(tmp_path, {"t.py": "import jinja2\nfrom jinja2 import select_autoescape\n"
                                "a = jinja2.Environment(autoescape=True)\n"
                                "b = jinja2.Environment(autoescape=select_autoescape())\n"
                                "c = jinja2.Environment(autoescape=False)\n"}, "generic")
    assert [f.line for f in fs if f.check_id == "PY-XSS-002"] == [5]


def test_django_settings_autoescape_false(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "django\n", "settings.py":
        "TEMPLATES = [{'BACKEND': 'django.template.backends.django.DjangoTemplates', 'DIRS': [],\n"
        "              'OPTIONS': {'autoescape': False}}]\n"}, "django")
    assert any(f.check_id == "PY-XSS-002" for f in fs)


def test_raw_html_response(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "from fastapi import FastAPI\nfrom fastapi.responses import HTMLResponse\napp = FastAPI()\n"
        "@app.get('/h')\ndef h(n: str):\n    return HTMLResponse(f'<h1>{n}</h1>')\n"}, "fastapi")
    assert any(f.check_id == "PY-XSS-003" and f.line == 6 and f.severity == "high" for f in fs)


def test_escaped_html_response_is_clean(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "from fastapi import FastAPI\nfrom fastapi.responses import HTMLResponse\nfrom markupsafe import escape\n"
        "app = FastAPI()\n"
        "@app.get('/h')\ndef h(n: str):\n    return HTMLResponse(f'<h1>{escape(n)}</h1>')\n"}, "fastapi")
    assert not any(f.check_id == "PY-XSS-003" for f in fs)


def test_django_httpresponse_and_json_content_type(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "django\n",
        "app/views.py": "from django.http import HttpResponse\n"
                        "def a(request):\n    return HttpResponse('<p>' + request.GET['x'])\n"
                        "def b(request):\n    return HttpResponse(request.GET['x'], content_type='application/json')\n",
        "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('a/', views.a), path('b/', views.b)]\n"},
        "django")
    lines = [f.line for f in fs if f.check_id == "PY-XSS-003"]
    assert lines == [3]


def test_flask_view_returns_built_string(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask, request, jsonify\napp = Flask(__name__)\n"
        "@app.route('/a')\ndef a():\n    return '<h1>' + request.args['n'] + '</h1>'\n"
        "@app.route('/b')\ndef b():\n    return jsonify({'n': f\"{request.args['n']}\"})\n"
        "@app.route('/c')\ndef c():\n    page = f\"<p>{request.args['n']}</p>\"\n    return page\n"}, "flask")
    assert sorted(f.line for f in fs if f.check_id == "PY-XSS-003") == [5, 12]


def test_flask_render_template_result_is_not_xss003(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/p.html": "{{ n }}\n",
        "app.py": "from flask import Flask, request, render_template, make_response\napp = Flask(__name__)\n"
                  "@app.route('/p')\ndef p():\n    return make_response(render_template('p.html', n=request.args['n']))\n"}, "flask")
    assert not any(f.check_id == "PY-XSS-003" for f in fs)


def test_markup_with_tainted_argument(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask, request\nfrom markupsafe import Markup\napp = Flask(__name__)\n"
        "@app.route('/m')\ndef m():\n    banner = Markup(request.args['b'])\n    return str(len(banner))\n"}, "flask")
    assert any(f.check_id == "PY-XSS-001" and f.line == 6 and f.severity == "high" for f in fs)


def test_mark_safe_untainted_is_quiet(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "django\n", "app/views.py":
        "from django.utils.safestring import mark_safe\n"
        "def v(request):\n    return mark_safe('<b>x</b>')\n"}, "django")
    assert not any(f.check_id == "PY-XSS-001" for f in fs)


def test_ssti(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask, request, render_template_string\napp = Flask(__name__)\n"
        "@app.route('/t')\ndef t():\n    return render_template_string(request.args['t'])\n"}, "flask")
    assert any(f.check_id == "PY-SSTI-001" and f.severity == "high" for f in fs)


def test_one_finding_per_template_line(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/p.html": "{{ a|safe }} {{ b|safe }}\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/p')\ndef p():\n    return render_template('p.html', a=request.args['a'], b=request.args['b'])\n"}, "flask")
    assert len([f for f in fs if f.check_id == "PY-XSS-001"]) == 1


def test_flask_bare_tainted_returns(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask, request, jsonify\napp = Flask(__name__)\n"
        "def build(q):\n    return '<b>' + q\n"
        "@app.route('/a')\ndef a():\n    return request.args['x']\n"
        "@app.route('/b')\ndef b():\n    x = request.args['x']\n    return x\n"
        "@app.route('/c')\ndef c():\n    return build(request.args['q'])\n"
        "@app.route('/d')\ndef d():\n    return jsonify(request.args)\n"
        "@app.route('/e')\ndef e():\n    return {'q': request.args['q']}\n"}, "flask")
    got = sorted((f.line, f.severity) for f in fs if f.check_id == "PY-XSS-003")
    assert got == [(7, "high"), (11, "high"), (14, "high")]


def test_dict_literal_context_resolved_per_key(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "django\n",
        "app/templates/t.html": "{{ title|safe }}\n{{ q|safe }}\n",
        "app/views.py": "from django.shortcuts import render\n"
                        "def t(request):\n    context = {'title': 'T', 'q': request.GET['q']}\n"
                        "    return render(request, 't.html', context)\n",
        "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('t/', views.t)]\n"}, "django")
    hits = _xss(fs)
    assert ("PY-XSS-001", "app/templates/t.html", 1, "REVIEW", "medium") in hits
    assert ("PY-XSS-001", "app/templates/t.html", 2, None, "high") in hits


def test_dict_literal_kwargs_per_key(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/p.html": "{{ title|safe }}\n{{ q|safe }}\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/p')\ndef p():\n    c = {'title': 'T', 'q': request.args['q']}\n"
                  "    return render_template('p.html', **c)\n"}, "flask")
    hits = _xss(fs)
    assert ("PY-XSS-001", "templates/p.html", 1, "REVIEW", "medium") in hits
    assert ("PY-XSS-001", "templates/p.html", 2, None, "high") in hits


def test_escape_after_safe_is_clean():
    assert not scan_text("{{ x|safe|e }}").safe_vars


def test_request_user_is_review_not_high(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/r.html": "{{ request.user.username|safe }}\n{{ request.GET.q|safe }}\n",
        "app.py": "from flask import Flask\napp = Flask(__name__)\n"}, "flask")
    hits = _xss(fs)
    assert ("PY-XSS-001", "templates/r.html", 1, "REVIEW", "medium") in hits
    assert ("PY-XSS-001", "templates/r.html", 2, None, "high") in hits


def test_roots_ignore_called_names_and_kwarg_names():
    assert list(scan_text("{{ f(a=b)|safe }}").safe_vars) == ["b"]
