from pathlib import Path

import pytest

from languages.go.detector import (
    detect_frameworks,
    detect_language,
    unrecognised_routers,
)


def _w(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


@pytest.mark.parametrize("mod,fw", [
    ("github.com/gin-gonic/gin v1.10.0", "gin"),
    ("github.com/labstack/echo/v4 v4.12.0", "echo"),
    ("github.com/go-chi/chi/v5 v5.1.0", "chi"),
    ("github.com/gorilla/mux v1.8.1", "gorilla_mux"),
    ("github.com/gofiber/fiber/v2 v2.52.5", "fiber"),
    ("google.golang.org/grpc v1.67.0", "grpc"),
])
def test_framework_from_go_mod(tmp_path, mod, fw):
    _w(tmp_path, "go.mod", f"module x\n\ngo 1.22\n\nrequire (\n\t{mod}\n)\n")
    assert fw in detect_frameworks(tmp_path)


def test_single_line_require_and_nested_module(tmp_path):
    _w(tmp_path, "svc/go.mod", "module x\nrequire github.com/go-chi/chi/v5 v5.1.0\n")
    assert detect_frameworks(tmp_path) == sorted(["config", "chi"])


def test_import_without_go_mod_is_enough(tmp_path):
    _w(tmp_path, "main.go", 'package main\n\nimport (\n\t"fmt"\n\tr "github.com/go-chi/chi/v5"\n)\n')
    assert detect_frameworks(tmp_path) == sorted(["config", "chi"])
    assert detect_language(tmp_path)


def test_single_and_blank_imports(tmp_path):
    _w(tmp_path, "a.go", 'package a\nimport "github.com/gin-gonic/gin"\n')
    _w(tmp_path, "b.go", 'package a\nimport (\n\t_ "github.com/labstack/echo/v4"\n)\n')
    assert detect_frameworks(tmp_path) == sorted(["config", "echo", "gin"])


def test_vendor_and_testdata_are_ignored(tmp_path):
    _w(tmp_path, "vendor/x/a.go", 'package a\nimport "github.com/gin-gonic/gin"\n')
    _w(tmp_path, "testdata/a.go", 'package a\nimport "github.com/gin-gonic/gin"\n')
    _w(tmp_path, "vendor/go.mod", "module v\nrequire github.com/gin-gonic/gin v1\n")
    assert detect_frameworks(tmp_path) == []
    assert not detect_language(tmp_path)


def test_frameworks_are_not_exclusive(tmp_path):
    _w(tmp_path, "a.go", 'package a\nimport "github.com/gin-gonic/gin"\n')
    _w(tmp_path, "b.go", 'package a\nimport "net/http"\nfunc f() { http.HandleFunc("/", nil) }\n')
    assert detect_frameworks(tmp_path) == sorted(["config", "gin", "net_http"])


def test_net_http_requires_import(tmp_path):
    _w(tmp_path, "a.go", 'package a\nfunc f() { x.HandleFunc("/", nil) }\n')
    assert detect_frameworks(tmp_path) == ["config"]


def test_go_work_is_language(tmp_path):
    _w(tmp_path, "go.work", "go 1.22\n")
    assert detect_language(tmp_path)


def test_unrecognised_router_is_reported(tmp_path):
    _w(tmp_path, "a.go", 'package a\nimport "example.com/fastrouter"\nfunc f(r *fastrouter.R) { r.GET("/", h) }\n')
    assert unrecognised_routers(tmp_path) == ["example.com/fastrouter"]


def test_recognised_router_not_reported(tmp_path):
    _w(tmp_path, "a.go", 'package a\nimport "github.com/gin-gonic/gin"\nfunc f(r *gin.Engine) { r.GET("/", h) }\n')
    assert unrecognised_routers(tmp_path) == []


def test_target_under_build_and_target_dirs_is_detected(tmp_path):
    root = tmp_path / "build" / "target" / "proj"
    _w(root, "main.go", 'package main\nimport "github.com/gin-gonic/gin"\n')
    assert detect_language(root)
    assert detect_frameworks(root) == sorted(["config", "gin"])


def test_package_dir_named_build_is_scanned(tmp_path):
    _w(tmp_path, "internal/build/a.go", 'package build\nimport "github.com/go-chi/chi/v5"\n')
    assert detect_frameworks(tmp_path) == sorted(["config", "chi"])


def test_go_mod_under_node_modules_ignored(tmp_path):
    _w(tmp_path, "node_modules/x/go.mod", "module v\nrequire github.com/gin-gonic/gin v1\n")
    _w(tmp_path, ".hidden/go.mod", "module v\nrequire github.com/gin-gonic/gin v1\n")
    assert detect_frameworks(tmp_path) == []


@pytest.mark.parametrize("mod,fw", [
    ("github.com/labstack/echo v3.3.10+incompatible", "echo"),
    ("github.com/labstack/echo/v3 v3.3.10", "echo"),
    ("github.com/gofiber/fiber v1.14.6", "fiber"),
    ("github.com/gofiber/fiber/v2 v2.52.5", "fiber"),
])
def test_legacy_unversioned_paths(tmp_path, mod, fw):
    _w(tmp_path, "go.mod", f"module x\nrequire {mod}\n")
    assert detect_frameworks(tmp_path) == sorted(["config", fw])


def test_slash_star_in_string_does_not_hide_calls(tmp_path):
    _w(tmp_path, "a.go", 'package a\nimport "net/http"\nfunc f() {\n\tp := "/static/*"\n\thttp.HandleFunc(p, nil)\n}\n// end */\n')
    assert detect_frameworks(tmp_path) == sorted(["config", "net_http"])


def test_line_comment_with_block_opener_before_imports(tmp_path):
    _w(tmp_path, "a.go", 'package a\n// see /*\nimport (\n\t"github.com/labstack/echo/v4"\n)\n')
    assert detect_frameworks(tmp_path) == sorted(["config", "echo"])


def test_commented_import_not_counted(tmp_path):
    _w(tmp_path, "a.go", 'package a\n/* import "github.com/gin-gonic/gin" */\n')
    assert detect_frameworks(tmp_path) == ["config"]


def test_dot_import_net_http_bare_call(tmp_path):
    _w(tmp_path, "a.go", 'package a\nimport . "net/http"\nfunc f() { HandleFunc("/", nil) }\n')
    assert detect_frameworks(tmp_path) == sorted(["config", "net_http"])


def test_config_is_detected_on_every_go_project(tmp_path):
    _w(tmp_path, "main.go", "package main\n\nfunc main() {}\n")
    assert detect_frameworks(tmp_path) == ["config"]
    _w(tmp_path, "go.mod", "module x\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n")
    assert detect_frameworks(tmp_path) == ["config", "gin"]


def test_config_is_not_detected_without_go(tmp_path):
    _w(tmp_path, "a.py", "print(1)\n")
    assert detect_frameworks(tmp_path) == []
