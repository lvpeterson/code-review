"""Test helper: run one Python framework analyzer end to end on a fixture tree."""
from __future__ import annotations

from pyfix import make_tree
from checks.py.project import clear_project_cache
from languages import python as _py
from languages.python.django_analyzer import DjangoAnalyzer
from languages.python.fastapi_analyzer import FastAPIAnalyzer
from languages.python.flask_analyzer import FlaskAnalyzer
from languages.python.generic_analyzer import GenericAnalyzer
from languages.python.lambda_analyzer import LambdaAnalyzer

_ANALYZERS = {"flask": FlaskAnalyzer, "fastapi": FastAPIAnalyzer, "django": DjangoAnalyzer,
              "generic": GenericAnalyzer, "lambda": LambdaAnalyzer}


def run(tmp_path, files: dict, framework: str) -> list:
    clear_project_cache()
    make_tree(tmp_path, files)
    analyzer = _ANALYZERS[framework](tmp_path)
    analyzer.peer_frameworks = [analyzer.framework]  # "lambda" runs as aws_lambda
    results = _py.postprocess([analyzer.analyze()])
    return [f for r in results for f in r.findings]


def run_results(tmp_path, files: dict, frameworks: list) -> list:
    """Every named analyzer run on one tree (each knows the others, as in a scan), after postprocess."""
    clear_project_cache()
    make_tree(tmp_path, files)
    analyzers = [_ANALYZERS[f](tmp_path) for f in frameworks]
    for a in analyzers:
        a.peer_frameworks = [x.framework for x in analyzers]
    return _py.postprocess([a.analyze() for a in analyzers])
