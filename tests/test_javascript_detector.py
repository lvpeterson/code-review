import json

import pytest

from languages.javascript.detector import detect_frameworks


def test_hono_detected_via_package_json_dependency(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"hono": "^4.0.0", "@hono/node-server": "^1.0.0"}}),
        encoding="utf-8",
    )
    assert detect_frameworks(tmp_path) == ["hono"]


def test_hono_detected_via_import_fallback_with_no_package_json(tmp_path):
    (tmp_path / "server.js").write_text("import { Hono } from 'hono'\n", encoding="utf-8")
    assert detect_frameworks(tmp_path) == ["hono"]


def test_next_config_in_workspace_and_hono_scope(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"workspaces": ["apps/*"]}), encoding="utf-8")
    (tmp_path / "apps/web").mkdir(parents=True)
    (tmp_path / "apps/web/package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "apps/web/next.config.mjs").write_text("export default {}\n", encoding="utf-8")
    (tmp_path / "apps/api").mkdir(parents=True)
    (tmp_path / "apps/api/package.json").write_text(
        json.dumps({"devDependencies": {"@hono/node-server": "^1"}}), encoding="utf-8")
    assert detect_frameworks(tmp_path) == ["hono", "nextjs"]


def _write(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


@pytest.mark.parametrize("files, expected", [
    ({"server.js": "require('http').createServer((req, res) => res.end()).listen(1);\n"}, ["node"]),
    ({"package.json": '{"dependencies": {"restify": "1"}}'}, ["node"]),
    ({"package.json": "{}", "s.mjs": "import { createSecureServer } from 'node:http2';\n"
                                     "createSecureServer({}, (q, r) => r.end()).listen(1);\n"}, ["node"]),
    ({"package.json": '{"dependencies": {"express": "4"}}',
      "server.js": "const express = require('express');\nconst app = express();\n"
                   "http.createServer(app).listen(1);\nhttps.createServer(options, app).listen(2);\n"}, ["express"]),
    ({"package.json": '{"dependencies": {"koa": "2"}}',
      "server.js": "const app = new Koa();\nhttp.createServer(app.callback()).listen(1);\n"}, ["koa"]),
    ({"package.json": '{"dependencies": {"express": "4"}}',
      "server.js": "const app = express();\n",
      "health.js": "http.createServer((req, res) => res.end()).listen(2);\n"}, ["express", "node"]),
    ({"package.json": '{"dependencies": {"express": "4"}}',
      "app.test.js": "http.createServer(app).listen(0);\n"}, ["express"]),
    ({"server.js": "const app = require('fastify')();\n"}, ["fastify"]),
    ({"server.js": "import Koa from 'koa';\n"}, ["koa"]),
    ({"server.js": "import Router from \"@koa/router\";\n"}, ["koa"]),
    ({"main.ts": "import { NestFactory } from '@nestjs/core';\n"}, ["nestjs"]),
])
def test_node_signal_and_source_fallbacks(tmp_path, files, expected):
    _write(tmp_path, files)
    assert detect_frameworks(tmp_path) == expected
