"""GO-SCA-005: module checksum protection switched off in build and CI files (synthetic fixtures)."""
from __future__ import annotations

from pathlib import Path

import pytest

from languages.go import buildfiles
from languages.go.buildfiles import check, env_settings, iter_build_files


def _scan(tmp_path: Path, files: dict[str, str | bytes], gomod: bool = True):
    if gomod:
        (tmp_path / "go.mod").write_text("module example.test/app\n\ngo 1.22\n")
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body if isinstance(body, bytes) else body.encode())
    return check(tmp_path)


def _one(tmp_path, rel, body):
    f, notes = _scan(tmp_path, {rel: body})
    assert notes == []
    return f


def test_no_go_module_no_finding(tmp_path):
    f, notes = _scan(tmp_path, {"Dockerfile": "ENV GOSUMDB=off\n"}, gomod=False)
    assert f == [] and notes == []


@pytest.mark.parametrize("body,line", [
    ("FROM golang\nENV GOSUMDB=off\n", 2),
    ("FROM golang\nENV GOSUMDB off\n", 2),
    ("FROM golang\nENV A=1 \\\n    GOSUMDB=off\n", 3),
    ("FROM golang\nRUN go build ./... && \\\n  GOSUMDB=off go build ./...\n", 3),
    ("FROM golang\nRUN GOSUMDB=off go build ./...\n", 2),
    ("FROM golang\nRUN go env -w GOSUMDB=off\n", 2),
    ("FROM golang\r\nENV GOSUMDB=off\r\n", 2),
    ('FROM golang\nENV GOSUMDB="off"\n', 2),
    ("FROM golang\nRUN go get -insecure example.test/x\n", 2),
    ("FROM golang\nRUN go mod download && go get -u -insecure x\n", 2),
    ("FROM golang\nENV GOFLAGS=\"-mod=mod -insecure\"\n", 2),
])
def test_definite_dockerfile(tmp_path, body, line):
    f = _one(tmp_path, "Dockerfile", body)
    assert len(f) == 1
    assert (f[0].check_id, f[0].severity, f[0].confidence, f[0].file, f[0].line) == ("GO-SCA-005", "medium", None, "Dockerfile", line)


@pytest.mark.parametrize("body", [
    "ENV GOSUMDB=sum.golang.org\n",
    'ENV GOFLAGS="-mod=vendor"\n',
    "ENV GOPRIVATE=github.com/acme\n",
    "ENV GONOSUMDB=git.corp.example\n",
    "ENV GONOSUMDB=github.com/acme/*,git.corp.example/*\n",
    "# ENV GOSUMDB=off\n",
    "   # RUN GOSUMDB=off go build\n",
    "RUN go build ./... # GOSUMDB=off\n",
    "ENV GOSUMDB=\n",
    "RUN go get example.test/x\n",
    "ENV GOFLAGS=$GOFLAGS\n",
])
def test_nothing(tmp_path, body):
    assert _one(tmp_path, "Dockerfile", body) == []


@pytest.mark.parametrize("val", ["github.com/*", "*", "github.com", "gopkg.in/*", "github.com/acme/*,*", "git.corp.example,github.com/**", "*/*", "golang.org"])
def test_public_pattern_definite(tmp_path, val):
    f = _one(tmp_path, "Dockerfile", f"ENV GOPRIVATE={val}\n")
    assert [(x.severity, x.confidence) for x in f] == [("medium", None)]


@pytest.mark.parametrize("name", ["GONOSUMDB", "GONOSUMCHECK", "GOPRIVATE", "GOINSECURE"])
def test_names(tmp_path, name):
    f = _one(tmp_path, "Dockerfile", f"ENV {name}=*\n")
    assert len(f) == 1 and name in f[0].description


def test_comma_list_org_only_nothing(tmp_path):
    assert _one(tmp_path, "Dockerfile", "ENV GOPRIVATE=github.com/acme/*,gitlab.com/acme\n") == []


@pytest.mark.parametrize("body", [
    "ENV GOPRIVATE=$PRIV\n",
    "ENV GONOSUMDB=${NOSUM}\n",
    "ENV GOSUMDB=$SUMDB\n",
    "ENV GOPRIVATE=github.com/acme,$EXTRA\n",
    "RUN GOPRIVATE=$(cat priv.txt) go build\n",
])
def test_unsettled_is_review(tmp_path, body):
    f = _one(tmp_path, "Dockerfile", body)
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


def test_goinsecure_private_host_review(tmp_path):
    f = _one(tmp_path, "Dockerfile", "ENV GOINSECURE=git.corp.example\n")
    assert [(x.severity, x.confidence) for x in f] == [("low", "REVIEW")]


def test_same_setting_twice_one_finding_per_line(tmp_path):
    f = _one(tmp_path, "Dockerfile", "ENV GOSUMDB=off\nRUN GOSUMDB=off go build\nRUN GOSUMDB=off GOSUMDB=off go test\n")
    assert [x.line for x in f] == [1, 2, 3]


def test_two_names_on_one_line(tmp_path):
    f = _one(tmp_path, "Dockerfile", "ENV GOSUMDB=off GOPRIVATE=*\n")
    assert len(f) == 2 and {x.line for x in f} == {1}


def test_yaml_env_map_and_list(tmp_path):
    body = (
        "jobs:\n  b:\n    env:\n      GOSUMDB: off\n      GOFLAGS: \"-mod=mod\"\n"
        "    steps:\n      - run: go build\n        env:\n          GOPRIVATE: 'github.com/*'  # why\n"
        "  c:\n    environment:\n      - GONOSUMDB=*\n      - GOSUMDB=sum.golang.org\n"
    )
    f = _one(tmp_path, ".github/workflows/ci.yml", body)
    assert sorted(x.line for x in f) == [4, 9, 12]
    assert all(x.file == ".github/workflows/ci.yml" for x in f)


def test_yaml_expression_is_review(tmp_path):
    f = _one(tmp_path, ".github/workflows/ci.yml", "env:\n  GOPRIVATE: ${{ vars.PRIV }}\n")
    assert [(x.severity, x.confidence, x.line) for x in f] == [("low", "REVIEW", 2)]


@pytest.mark.parametrize("rel", [
    ".circleci/config.yml", ".gitlab/ci.yml", ".azure-pipelines/b.yaml", ".buildkite/p.yml", ".drone/x.yml",
    "docker-compose.yml", "Taskfile.yml", "sub/Taskfile.yaml", "Makefile", "sub/build.mk", "scripts/build.sh",
    "Jenkinsfile", ".env", ".env.ci", "go.env", "build/app.dockerfile", "Containerfile", "Dockerfile.prod",
])
def test_file_kinds(tmp_path, rel):
    body = "GOSUMDB: off\n" if rel.endswith(("yml", "yaml")) else "GOSUMDB=off\n"
    if rel.endswith("Taskfile.yml") or rel.endswith("Taskfile.yaml"):
        body = "env:\n  GOSUMDB: off\n"
    f = _one(tmp_path, rel, body)
    assert len(f) == 1 and f[0].file == rel


def test_makefile_forms(tmp_path):
    f = _one(tmp_path, "Makefile", "export GOSUMDB := off\nGOFLAGS ?= -insecure\nbuild:\n\tGOSUMDB=off go build\n\tgo build \\\n\t  -o x\n")
    assert [x.line for x in f] == [1, 2, 4]


def test_shell_export(tmp_path):
    f = _one(tmp_path, "run.sh", "#!/bin/sh\nexport GOSUMDB=off\n")
    assert [x.line for x in f] == [2]


def test_skipped_dirs_and_unrelated_yaml(tmp_path):
    files = {f"{d}/Dockerfile": "ENV GOSUMDB=off\n" for d in ("vendor/x", "node_modules/y", "testdata/z", ".git/hooks")}
    files["pkg/other.yml"] = "GOSUMDB: off\n"
    files["README.md"] = "GOSUMDB=off\n"
    f, notes = _scan(tmp_path, files)
    assert f == [] and notes == []


def test_dot_directory_build_file_is_read(tmp_path):
    f = _one(tmp_path, ".devcontainer/Dockerfile", "ENV GOSUMDB=off\n")
    assert len(f) == 1 and f[0].file == ".devcontainer/Dockerfile"


def test_large_file_skipped_with_note(tmp_path):
    f, notes = _scan(tmp_path, {"Dockerfile": b"ENV GOSUMDB=off\n" + b"#" * (1024 * 1024 + 1)})
    assert f == [] and len(notes) == 1 and "Dockerfile" in notes[0]


def test_unreadable_file_gives_note(tmp_path, monkeypatch):
    (tmp_path / "go.mod").write_text("module m\n")
    (tmp_path / "Dockerfile").write_text("ENV GOSUMDB=off\n")
    orig = Path.read_bytes

    def boom(self):
        if self.name == "Dockerfile":
            raise PermissionError("no")
        return orig(self)
    monkeypatch.setattr(Path, "read_bytes", boom)
    f, notes = check(tmp_path)
    assert f == [] and len(notes) == 1 and "Dockerfile" in notes[0]


def test_bom_and_crlf_yaml(tmp_path):
    f = _one(tmp_path, "ci.yml", b"\xef\xbb\xbfenv:\r\n  GOSUMDB: off\r\n")
    assert [x.line for x in f] == [2]


def test_long_input_is_fast(tmp_path):
    body = ("RUN go get " * 50000) + "\n" + ("ENV A=" + "," * 100000 + "\n") + ("ENV " + "A=1 " * 50000 + "\n")
    import time
    t = time.time()
    _one(tmp_path, "Dockerfile", body)
    assert time.time() - t < 5


def test_env_settings_shapes():
    got = env_settings("NAME=a\nexport B='b c'\nENV C d e\nENV X=1 Y=\"2\"\nZ: \"z\" # c\n# W=1\n- Q=q\n")
    assert got == [("NAME", "a", 1), ("B", "b c", 2), ("C", "d e", 3), ("X", "1", 4), ("Y", "2", 4), ("Z", "z", 5), ("Q", "q", 7)]


def test_iter_build_files_relative_skip(tmp_path):
    (tmp_path / "x").mkdir()
    (tmp_path / "x" / "Dockerfile").write_text("")
    assert [p.name for p in iter_build_files(tmp_path)] == ["Dockerfile"]
