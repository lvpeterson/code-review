"""RB-MASS-001: the keys nested in `permit` are judged by the same names as the top level."""
import pytest

from tests.rb_code_util import build, code_findings, levels
from tests.test_rb_code_data import action


@pytest.mark.parametrize("permitted, path", [
    ("membership: [:role]", "membership.role"),
    ("invites_attributes: [:id, :role]", "invites_attributes.role"),
    (":name, team_attributes: [:name, members_attributes: [:id, :admin]]", "team_attributes.members_attributes.admin"),
    ("a: {b: {c: [:owner_id]}}", "a.b.c.owner_id"),
    ("{members: [:role_ids]}", "members.role_ids"),
    ("[{members: [{is_admin: []}]}]", "members.is_admin"),
    ("membership: :role", "membership.role"),
    ('"membership" => ["role"]', "membership.role"),
    ("tags: [], membership: {permissions: []}", "membership.permissions"),
])
def test_a_nested_key_is_reported_with_its_path(tmp_path, permitted, path):
    files = action(f"    p = params.require(:team).permit({permitted})")
    got = [f for f in code_findings(build(tmp_path, files), []) if f.check_id == "RB-MASS-001"]
    assert [f.confidence for f in got] == ["REVIEW"]
    assert path in got[0].description


def test_top_level_and_nested_are_one_finding(tmp_path):
    body = "    p = params.permit(:user_id, membership: [:role])"
    assert levels(tmp_path, action(body), "RB-MASS-001") == ["review"]


@pytest.mark.parametrize("body", [
    "    p = params.require(:team).permit(membership: [:title, :level])",
    "    p = params.require(:team).permit(roles_attributes: [:id, :name])",
    "    p = params.require(:team).permit(items_attributes: [:id, :category_id], meta: {})",
    "    p = options.permit(membership: [:role])",
    "    p = params.permit(membership: [:role]).slice(:name)",
])
def test_the_look_alikes_are_quiet(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-MASS-001") == []
