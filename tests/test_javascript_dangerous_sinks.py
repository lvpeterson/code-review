from checks.jsengine import project, rules_injection, rules_places


def _write(tmp_path, name, content):
    (tmp_path / name).write_text(content, encoding="utf-8")


# The command detector is now the data-flow rule JS-INJ-003; each line it reported is still reported.

def _commands(tmp_path, content):
    _write(tmp_path, "server.js", content)
    return [f.line for f in rules_injection.check(project.get_model(tmp_path), []) if f.check_id == "JS-INJ-003"]


def test_exec_with_non_literal_command_is_flagged(tmp_path, js_mode):
    assert _commands(
        tmp_path,
        "const { exec } = require('child_process')\n\n"
        "function run(userInput) {\n"
        "  exec(userInput)\n"
        "}\n",
    ) == [4]


def test_exec_with_literal_command_is_not_flagged(tmp_path, js_mode):
    assert not _commands(
        tmp_path,
        "const { exec } = require('child_process')\n\n"
        "exec('ls -la')\n",
    )


def test_spawn_without_shell_option_is_not_flagged(tmp_path, js_mode):
    assert not _commands(
        tmp_path,
        "const { spawn } = require('child_process')\n\n"
        "function run(userInput) {\n"
        "  spawn('ls', [userInput])\n"
        "}\n",
    )


def test_spawn_with_shell_true_is_flagged(tmp_path, js_mode):
    assert _commands(
        tmp_path,
        "const { spawn } = require('child_process')\n\n"
        "function run(userInput) {\n"
        "  spawn(userInput, [], { shell: true })\n"
        "}\n",
    ) == [4]


# The path, outbound address and redirect detectors are now the rules of `rules_places`; each line they
# reported is still reported, at the same line.

def _places(tmp_path, rule):
    return [f.line for f in rules_places.check(project.get_model(tmp_path), []) if f.check_id == rule]


def test_read_file_with_non_literal_path_is_flagged(tmp_path, js_mode):
    _write(
        tmp_path,
        "server.js",
        "const fs = require('fs')\n\n"
        "function read(userPath) {\n"
        "  fs.readFile(userPath, 'utf8', () => {})\n"
        "}\n",
    )
    assert _places(tmp_path, "JS-PATH-001") == [4]


def test_read_file_with_literal_path_is_not_flagged(tmp_path, js_mode):
    _write(
        tmp_path,
        "server.js",
        "const fs = require('fs')\n\n"
        "fs.readFile('config.json', 'utf8', () => {})\n",
    )
    assert not _places(tmp_path, "JS-PATH-001")


def test_path_join_argument_passed_to_read_file_is_flagged(tmp_path, js_mode):
    _write(
        tmp_path,
        "server.js",
        "const fs = require('fs')\n"
        "const path = require('path')\n\n"
        "function read(userFile) {\n"
        "  fs.readFileSync(path.join(__dirname, userFile))\n"
        "}\n",
    )
    assert _places(tmp_path, "JS-PATH-001") == [5]


def test_fetch_with_non_literal_url_is_flagged(tmp_path, js_mode):
    _write(
        tmp_path,
        "server.js",
        "async function proxy(targetUrl) {\n"
        "  return fetch(targetUrl)\n"
        "}\n",
    )
    assert _places(tmp_path, "JS-SSRF-001") == [2]


def test_express_res_redirect_with_non_literal_target_is_flagged(tmp_path, js_mode):
    _write(
        tmp_path,
        "server.js",
        "function handler(req, res) {\n"
        "  res.redirect(req.query.next)\n"
        "}\n",
    )
    assert _places(tmp_path, "JS-REDIR-001") == [2]


def test_hono_c_redirect_with_non_literal_target_is_flagged(tmp_path, js_mode):
    _write(
        tmp_path,
        "server.js",
        "function handler(c) {\n"
        "  return c.redirect(c.req.query('next'))\n"
        "}\n",
    )
    assert _places(tmp_path, "JS-REDIR-001") == [2]


def test_redirect_with_literal_target_is_not_flagged(tmp_path, js_mode):
    _write(
        tmp_path,
        "server.js",
        "function handler(req, res) {\n"
        "  res.redirect('/login')\n"
        "}\n",
    )
    assert not _places(tmp_path, "JS-REDIR-001")


def test_route_registration_get_call_is_not_flagged_as_ssrf(tmp_path, js_mode):
    _write(
        tmp_path,
        "server.js",
        "const express = require('express')\n"
        "const app = express()\n\n"
        "app.get('/users/:userId', (req, res) => res.json({}))\n",
    )
    assert not _places(tmp_path, "JS-SSRF-001")


def test_fetch_with_literal_url_is_not_flagged(tmp_path, js_mode):
    _write(
        tmp_path,
        "server.js",
        "async function get() {\n"
        "  return fetch('https://api.example.com/data')\n"
        "}\n",
    )
    assert not _places(tmp_path, "JS-SSRF-001")


def test_axios_get_with_non_literal_url_is_flagged(tmp_path, js_mode):
    _write(
        tmp_path,
        "server.js",
        "const axios = require('axios')\n\n"
        "function proxy(targetUrl) {\n"
        "  return axios.get(targetUrl)\n"
        "}\n",
    )
    assert _places(tmp_path, "JS-SSRF-001") == [4]
