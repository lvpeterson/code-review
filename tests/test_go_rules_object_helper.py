"""GO-AUTHZ-003/005/006 over the real helper's facts for the taint_objects app, through the analyzers."""
import pytest

from enumerator import enumerate_target
from languages.go import model

pytestmark = pytest.mark.needs_go

RETIRED = {"CMD-001", "PATH-001", "SSRF-001", "REDIRECT-001", "IDOR-001"}


@pytest.fixture(scope="module")
def findings(apps, go_helper):
    model.clear_cache()
    res = enumerate_target(apps / "taint_objects", allow_degraded=False)
    model.clear_cache()
    go = [r for r in res if r.language == "go"]
    assert go and not any(r.degraded for r in go)
    return [f for r in go for f in r.findings]


def _by(findings, rid):
    return [f for f in findings if f.check_id == rid]


def test_no_retired_id_is_emitted(findings):
    assert not {f.check_id for f in findings} & RETIRED


def test_object_id_findings_on_the_two_routes(findings):
    routed = {f.route.path: f for f in _by(findings, "GO-AUTHZ-003") if f.route is not None}
    assert set(routed) == {"/owned/:id", "/users/:id"}
    owned, users = routed["/owned/:id"], routed["/users/:id"]
    assert owned.file == "ginapp/identity.go" and owned.confidence == "REVIEW"
    assert "ownership check may exist but could not be proven" in owned.description
    assert users.file == "ginapp/identity.go" and users.confidence == "REVIEW"      # compare, by name only
    assert "name only" in users.description
    # both routes have flows, so no "no object access seen" REVIEW appears for them
    assert not any("no object access" in f.title.lower() or "no ownership check was judged" in f.title
                   for f in _by(findings, "GO-AUTHZ-003") if f.route is not None)
    # flows outside any route are still reported (by the owner), none of them silent
    assert any(f.route is None for f in _by(findings, "GO-AUTHZ-003"))


def test_model_write_findings(findings):
    w = _by(findings, "GO-AUTHZ-005")
    users = [f for f in w if "models.User," in f.description]
    assert users and all("OwnerID" in f.description and "Role" in f.description for f in users)
    assert any("bound to a map" in f.description for f in w)
    assert any("models.Account" in f.description and "UserID" in f.description for f in w)
    # a DTO whose Role is kept out of binding is not reported
    assert not any("UserInput" in f.description for f in w)


def test_response_findings(findings):
    allr = _by(findings, "GO-AUTHZ-006")
    # RespAny (resp.go:42) writes a value of unknown type: one REVIEW at that call site
    unk = [f for f in allr if f.file == "ginapp/resp.go" and f.line == 42]
    assert len(unk) == 1 and unk[0].confidence == "REVIEW" and "could not be determined" in unk[0].description
    r = [f for f in allr if f not in unk]
    assert r and all("PasswordHash" in f.description for f in r)
    assert all("Secret" not in f.description for f in r)    # json:"-" is exempt
    direct = [f for f in r if f.file == "ginapp/resp.go" and f.line == 14]
    nested = [f for f in r if f.file == "ginapp/resp.go" and f.line == 37]      # Profile nests *User
    assert len(direct) == 1 and len(nested) == 1 and "models.Profile" in nested[0].description
    assert not any(f.file == "ginapp/resp.go" and f.line in (32, 47) for f in r)   # DTO, gin.H{"ok": true}


def test_every_object_finding_is_medium(findings):
    for rid in ("GO-AUTHZ-003", "GO-AUTHZ-005", "GO-AUTHZ-006"):
        assert {f.severity for f in _by(findings, rid)} == {"medium"}
