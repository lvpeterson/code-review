"""The bundled Python advisory table: its shape, and one literal case for each affected release line of each row."""
import json
from datetime import date

import pytest

from pytaint import run
from checks.py import manifests, rules_sca
from checks.py.pep440 import in_range, parse_specifier, parse_version

PACKAGES = {
    "django", "flask", "werkzeug", "jinja2", "markupsafe", "itsdangerous", "starlette", "fastapi",
    "python-multipart", "pyyaml", "requests", "urllib3", "cryptography", "pyjwt", "python-jose", "pillow", "lxml",
    "gunicorn", "uvicorn", "sqlalchemy", "psycopg2", "djangorestframework", "aiohttp", "paramiko",
}

# (ghsa, package, a version inside one affected release line, the first patched version of that line or None when
# the record lists none). Written from the published record of each advisory.
CASES = [
    ("GHSA-c7wh-8726-4mmj", "django", "5.2.19", "5.2.20"),
    ("GHSA-c7wh-8726-4mmj", "django", "6.0.10", "6.0.11"),
    ("GHSA-c7wh-8726-4mmj", "django", "6.1.3", "6.1.4"),
    ("GHSA-frmv-pr5f-9mcr", "django", "4.2.25", "4.2.26"),
    ("GHSA-frmv-pr5f-9mcr", "django", "5.1.13", "5.1.14"),
    ("GHSA-frmv-pr5f-9mcr", "django", "5.2.7", "5.2.8"),
    ("GHSA-pv4p-cwwg-4rph", "django", "4.2.14", "4.2.15"),
    ("GHSA-pv4p-cwwg-4rph", "django", "5.0.7", "5.0.8"),
    ("GHSA-6w2r-r2m5-xq5w", "django", "4.2.23", "4.2.24"),
    ("GHSA-6w2r-r2m5-xq5w", "django", "5.1.11", "5.1.12"),
    ("GHSA-6w2r-r2m5-xq5w", "django", "5.2.5", "5.2.6"),
    ("GHSA-gvg8-93h5-g6qq", "django", "4.2.27", "4.2.28"),
    ("GHSA-gvg8-93h5-g6qq", "django", "5.2.10", "5.2.11"),
    ("GHSA-gvg8-93h5-g6qq", "django", "6.0.1", "6.0.2"),
    ("GHSA-mvfq-ggxm-9mc5", "django", "4.2.29", "4.2.30"),
    ("GHSA-mvfq-ggxm-9mc5", "django", "5.2.12", "5.2.13"),
    ("GHSA-mvfq-ggxm-9mc5", "django", "6.0.3", "6.0.4"),
    ("GHSA-wvqv-fj8w-qmhm", "django", "5.2.16", "5.2.17"),
    ("GHSA-wvqv-fj8w-qmhm", "django", "6.0.7", "6.0.8"),
    ("GHSA-2gwj-7jmv-h26r", "django", "2.2.27", "2.2.28"),
    ("GHSA-2gwj-7jmv-h26r", "django", "3.2.12", "3.2.13"),
    ("GHSA-2gwj-7jmv-h26r", "django", "4.0.3", "4.0.4"),

    ("GHSA-m2qf-hxjv-5gpq", "flask", "2.2.4", "2.2.5"),
    ("GHSA-m2qf-hxjv-5gpq", "flask", "2.3.1", "2.3.2"),
    ("GHSA-5wv5-4vpf-pj6m", "flask", "0.12.5", "1.0"),
    ("GHSA-68rp-wp8r-4726", "flask", "3.1.2", "3.1.3"),

    ("GHSA-2g68-c3qc-8985", "werkzeug", "3.0.2", "3.0.3"),
    ("GHSA-xg9f-g7g7-2323", "werkzeug", "2.2.2", "2.2.3"),
    ("GHSA-g6x2-hccm-hh4m", "werkzeug", "3.1.8", "3.1.9"),

    ("GHSA-462w-v97r-4m45", "jinja2", "2.10", "2.10.1"),
    ("GHSA-cpwx-vrp4-4pq7", "jinja2", "3.1.5", "3.1.6"),
    ("GHSA-h75v-3vvj-5mfj", "jinja2", "3.1.3", "3.1.4"),

    ("GHSA-82w8-qh3p-5jfq", "starlette", "1.3.0", "1.3.1"),
    ("GHSA-wqp7-x3pw-xc5r", "starlette", "1.0.1", "1.1.0"),
    ("GHSA-7f5h-v6xp-fcq8", "starlette", "0.49.0", "0.49.1"),
    ("GHSA-f96h-pmfr-66vw", "starlette", "0.39.2", "0.40.0"),
    ("GHSA-74m5-2c7w-9w3x", "starlette", "0.24.0", "0.25.0"),

    ("GHSA-8h2j-cgx8-6xv7", "fastapi", "0.65.1", "0.65.2"),

    ("GHSA-5rvq-cxj2-64vf", "python-multipart", "0.0.29", "0.0.30"),
    ("GHSA-wp53-j4wj-2cfg", "python-multipart", "0.0.21", "0.0.22"),
    ("GHSA-59g5-xgcq-4qw3", "python-multipart", "0.0.17", "0.0.18"),

    ("GHSA-8q59-q68h-6hv4", "pyyaml", "5.3.1", "5.4"),
    ("GHSA-6757-jp84-gxfx", "pyyaml", "5.3", "5.3.1"),
    ("GHSA-rprw-h62v-c2w7", "pyyaml", "3.13", "5.1"),
    ("GHSA-3pqx-4fqf-j49f", "pyyaml", "5.1.2", "5.2"),

    ("GHSA-x84v-xcm2-53pg", "requests", "2.19.1", "2.20.0"),
    ("GHSA-9wx4-h78v-vm56", "requests", "2.31.0", "2.32.0"),
    ("GHSA-9hjg-9r4m-mvj7", "requests", "2.32.3", "2.32.4"),

    ("GHSA-www2-v7xj-xrc6", "urllib3", "1.22", "1.23"),
    ("GHSA-vxq7-64xx-v4gw", "urllib3", "2.7.0", "2.8.0"),
    ("GHSA-gm62-xv2j-4w53", "urllib3", "2.5.0", "2.6.0"),
    ("GHSA-v845-jxx5-vc9f", "urllib3", "1.26.16", "1.26.17"),
    ("GHSA-v845-jxx5-vc9f", "urllib3", "2.0.5", "2.0.6"),
    ("GHSA-qccp-gfcp-xxvc", "urllib3", "2.6.3", "2.7.0"),

    ("GHSA-537c-gmf6-5ccf", "cryptography", "48.0.0", "48.0.1"),
    ("GHSA-r6ph-v2qm-q3c2", "cryptography", "46.0.4", "46.0.5"),
    ("GHSA-g6cj-pr64-35w5", "cryptography", "49.0.0", "50.0.0"),
    ("GHSA-3ww4-gg4f-jr7f", "cryptography", "41.0.7", "42.0.0"),
    ("GHSA-x4qr-2fvf-3mr5", "cryptography", "39.0.0", "39.0.1"),

    ("GHSA-ffc3-869f-jxw9", "pyjwt", "2.13.0", "2.14.0"),
    ("GHSA-pxh4-856f-4h89", "pyjwt", "2.13.0", "2.14.0"),
    ("GHSA-xgmm-8j9v-c9wx", "pyjwt", "2.12.1", "2.13.0"),
    ("GHSA-p4g4-x82p-q773", "pyjwt", "2.13.0", "2.14.0"),
    ("GHSA-ffqj-6fqr-9h24", "pyjwt", "2.3.0", "2.4.0"),

    ("GHSA-3qf3-8w2g-rqmx", "python-jose", "3.5.0", None),
    ("GHSA-6c5p-j8vq-pqhj", "python-jose", "3.3.0", "3.4.0"),
    ("GHSA-w799-prg3-cx77", "python-jose", "1.3.1", "1.3.2"),

    ("GHSA-5x8w-8jj5-q52h", "pillow", "12.3.0", "13.0.0"),
    ("GHSA-8g5g-8vmr-9782", "pillow", "12.3.0", "13.0.0"),
    ("GHSA-3f63-hfp8-52jq", "pillow", "10.1.0", "10.2.0"),
    ("GHSA-8vj2-vxx3-667w", "pillow", "9.0.0", "9.0.1"),
    ("GHSA-j7hp-h8jx-5ppr", "pillow", "10.0.0", "10.0.1"),

    ("GHSA-vfmq-68hx-4jfw", "lxml", "6.0.2", "6.1.0"),
    ("GHSA-55x5-fj6c-h6m8", "lxml", "4.6.4", "4.6.5"),

    ("GHSA-hc5x-x2vx-497g", "gunicorn", "21.2.0", "22.0.0"),
    ("GHSA-w3h3-4rj7-4ph4", "gunicorn", "21.2.0", "22.0.0"),

    ("GHSA-f97h-2pfx-f59f", "uvicorn", "0.11.6", "0.11.7"),
    ("GHSA-33c7-2mpw-hg34", "uvicorn", "0.11.6", "0.11.7"),

    ("GHSA-hfg2-wf6j-x53p", "sqlalchemy", "0.7.0b3", "0.7.0b4"),
    ("GHSA-887w-45rq-vxgf", "sqlalchemy", "1.3.0b2", "1.3.0b3"),
    ("GHSA-38fc-9xqv-7f7q", "sqlalchemy", "1.2.18", "1.2.19"),

    ("GHSA-3547-9m27-7rxg", "djangorestframework", "3.18.1", "3.18.2"),
    ("GHSA-33wh-fxxf-88vv", "djangorestframework", "3.18.1", "3.18.2"),
    ("GHSA-xw6w-gcfp-cf8m", "djangorestframework", "3.18.1", "3.18.2"),

    ("GHSA-5h86-8mv2-jq9f", "aiohttp", "3.9.1", "3.9.2"),
    ("GHSA-5m98-qgg9-wh84", "aiohttp", "3.9.3", "3.9.4"),
    ("GHSA-6mq8-rvhq-8wgg", "aiohttp", "3.13.2", "3.13.3"),
    ("GHSA-xgw8-8ccx-rmqh", "aiohttp", "3.14.3", "3.14.4"),
    ("GHSA-9xw5-w5jj-pvcg", "aiohttp", "3.14.3", "3.14.4"),

    ("GHSA-232r-66cg-79px", "paramiko", "1.17.5", "1.17.6"),
    ("GHSA-232r-66cg-79px", "paramiko", "1.18.4", "1.18.5"),
    ("GHSA-232r-66cg-79px", "paramiko", "2.0.7", "2.0.8"),
    ("GHSA-232r-66cg-79px", "paramiko", "2.1.4", "2.1.5"),
    ("GHSA-232r-66cg-79px", "paramiko", "2.2.2", "2.2.3"),
    ("GHSA-232r-66cg-79px", "paramiko", "2.3.1", "2.3.2"),
    ("GHSA-232r-66cg-79px", "paramiko", "2.4.0", "2.4.1"),
    ("GHSA-f2j6-wrhh-v25m", "paramiko", "2.0.8", "2.0.9"),
    ("GHSA-f2j6-wrhh-v25m", "paramiko", "2.1.5", "2.1.6"),
    ("GHSA-f2j6-wrhh-v25m", "paramiko", "2.2.3", "2.2.4"),
    ("GHSA-f2j6-wrhh-v25m", "paramiko", "2.3.2", "2.3.3"),
    ("GHSA-f2j6-wrhh-v25m", "paramiko", "2.4.1", "2.4.2"),
    ("GHSA-45x7-px36-x8w8", "paramiko", "3.3.1", "3.4.0"),
]


@pytest.fixture(scope="module")
def raw():
    return json.loads(rules_sca.ADVISORY_PATH.read_text(encoding="utf-8"))


def test_file_parses_with_a_date(raw):
    date.fromisoformat(raw["as_of"])
    assert raw["advisories"]


def test_loader_accepts_without_notes(raw):
    table, notes = rules_sca.load_advisories()
    assert notes == [] and table["as_of"] == raw["as_of"]
    assert sum(map(len, table["packages"].values())) == len(raw["advisories"])


def test_no_duplicate_package_advisory(raw):
    keys = [(r["package"], r["ghsa"]) for r in raw["advisories"]]
    assert len(keys) == len(set(keys))


def test_rows_well_formed(raw):
    for r in raw["advisories"]:
        assert r["package"] in PACKAGES and manifests.canonical_name(r["package"]) == r["package"], r
        assert r["url"] == "https://github.com/advisories/" + r["ghsa"], r
        assert r["severity"] in ("critical", "high", "moderate", "low"), r
        assert r["affected"] and all(parse_specifier(part) for part in r["affected"].split("||")), r
        for fixed in r["fixed"]:
            assert parse_version(fixed) is not None, r
            assert in_range(r["affected"], parse_version(fixed)) is False, (r["ghsa"], fixed)
        assert 1 <= len(r["summary"].strip()) <= 160 and "\n" not in r["summary"], r


def test_every_row_has_a_case_and_every_case_a_row(raw):
    assert {(r["ghsa"], r["package"]) for r in raw["advisories"]} == {(g, p) for g, p, _, _ in CASES}


def test_every_affected_line_has_a_case(raw):
    for r in raw["advisories"]:
        mine = [parse_version(v) for g, p, v, _ in CASES if (g, p) == (r["ghsa"], r["package"])]
        for part in r["affected"].split("||"):
            assert any(in_range(part, v) for v in mine), (r["ghsa"], part)


@pytest.mark.parametrize("ghsa,package,vulnerable,fixed", CASES,
                         ids=[f"{g}-{p}-{v}" for g, p, v, _ in CASES])
def test_case_end_to_end(tmp_path, ghsa, package, vulnerable, fixed):
    def naming(folder, version):
        found = run(tmp_path / folder, {"requirements.txt": f"{package}=={version}\n"}, "generic")
        return [f for f in found if f.check_id == "PY-SCA-001" and ghsa in f.description]

    assert naming("old", vulnerable)
    if fixed is not None:
        assert not naming("new", fixed)


def test_at_least_twenty_packages(raw):
    assert len({r["package"] for r in raw["advisories"]}) >= 20
