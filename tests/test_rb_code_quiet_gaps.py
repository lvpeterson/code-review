"""Password digests told by the column they go to, whole-record JSON without a schema, and the notes about what
the code rules can miss."""
import pytest

from enumerator import enumerate_target
from tests.rb_code_util import klass, levels, scan
from tests.rb_config_util import write

M = "app/models/user.rb"
C = "app/controllers/users_controller.rb"


def model(line, arg="pw"):
    return {M: klass(f"  def run({arg})\n    {line}\n  end", "User", "ApplicationRecord")}


# -- CRY-001: the column is enough ------------------------------------------------
@pytest.mark.parametrize("arg", ["pw", "pass", "plain", "x"])
@pytest.mark.parametrize("line", [
    "update(password_digest: Digest::SHA1.hexdigest({0}))",
    "password_digest == Digest::MD5.hexdigest({0})",
    "Digest::MD5.hexdigest({0}) == password_digest",
    "update_column(:password_digest, Digest::SHA1.hexdigest({0}))",
    "update_columns(crypted_password: Digest::SHA256.hexdigest({0}))",
    "assign_attributes(password_hash: Digest::SHA1.hexdigest({0}))",
    "User.create(password_digest: Digest::SHA1.hexdigest({0}))",
    "User.create({{ password_digest: Digest::SHA1.hexdigest({0}) }})",
    "User.where(id: 1).update_all(password_digest: Digest::SHA1.hexdigest({0}))",
    "self[:password_digest] = Digest::SHA1.hexdigest({0})",
    "self.password_digest = Digest::SHA1.hexdigest({0})",
    "self.password_digest = Digest::SHA1.hexdigest({0} + salt).upcase",
    "@password_digest = Digest::SHA1.hexdigest({0})",
    "User.find_by(login: 1, passwd: Digest::MD5.hexdigest({0}))",
    "ActiveSupport::SecurityUtils.secure_compare(password_digest, Digest::SHA256.hexdigest({0}))",
])
def test_digest_into_a_password_column(tmp_path, line, arg):
    assert levels(tmp_path, model(line.format(arg), arg), "RB-CRY-001") == ["review"]


@pytest.mark.parametrize("line", [
    "update(content_digest: Digest::SHA1.hexdigest(pw))",
    "update(file_hash: Digest::SHA256.hexdigest(pw))",
    "update(reset_password_token: Digest::SHA256.hexdigest(pw))",
    "update(password_cache_key: Digest::MD5.hexdigest(pw))",
    "etag == Digest::MD5.hexdigest(pw)",
    "update(password_digest: BCrypt::Password.create(Digest::SHA256.hexdigest(pw)))",
    "update(password: Digest::SHA1.hexdigest(SecureRandom.hex))",
])
def test_digest_into_another_column(tmp_path, line):
    assert levels(tmp_path, model(line), "RB-CRY-001") == []


# -- MASS-002 without a schema ----------------------------------------------------
def app(user="", show="render json: User.find(params[:id])", **more):
    return {"Gemfile": "gem 'rails', '~> 7.1'\n", M: klass(user, "User", "ApplicationRecord"),
            "config/routes.rb": "Rails.application.routes.draw do\n  resources :users, only: :show\nend\n",
            C: klass(f"  def show\n    {show}\n  end", "UsersController", "ActionController::Base"), **more}


def notes(root, files):
    write(root, files)
    return [n for r in enumerate_target(root, force_language="ruby") for n in r.notes]


SCHEMA = ("ActiveRecord::Schema[7.1].define(version: 1) do\n  create_table \"{0}\" do |t|\n"
          "    t.string \"name\"\n  end\nend\n")


def test_has_secure_password_without_a_schema(tmp_path):
    assert [f[3] for f in scan(tmp_path, app("  has_secure_password"), "RB-MASS-002")] == ["review"]


@pytest.mark.parametrize("body", [
    "  has_secure_password\n  def as_json(*)\n    super(only: [:id])\n  end",
    "",
])
def test_no_finding_without_a_schema(tmp_path, body):
    assert scan(tmp_path, app(body), "RB-MASS-002") == []


@pytest.mark.parametrize("files", [
    app(),
    app("  devise :database_authenticatable"),
    app(**{"db/structure.sql": "CREATE TABLE users (id int, api_token text);\n"}),
    app(**{"db/schema.rb": SCHEMA.format("accounts")}),
])
def test_unread_table_is_noted(tmp_path, files):
    (n,) = [n for n in notes(tmp_path, files) if "RB-MASS-002: " in n]
    assert "User" in n and "db/schema.rb" in n


@pytest.mark.parametrize("files", [
    app(**{"db/schema.rb": SCHEMA.format("users")}),
    app(show="render json: { ok: true }"),
])
def test_nothing_unread_to_note(tmp_path, files):
    assert not [n for n in notes(tmp_path, files) if "RB-MASS-002: " in n]


# -- what the rules can miss is in the scan, not only in the README ----------------
def test_limits_are_in_the_notes_once(tmp_path):
    got = [n for n in notes(tmp_path, app()) if n.startswith("Ruby code rules")]
    assert len(got) == 1
    assert all(rule in got[0] for rule in ("RB-INT-003", "RB-ERR-003", "RB-RES-001", "RB-AUTH-002"))


def test_limits_are_noted_without_the_config_result(tmp_path):
    write(tmp_path, app())
    got = [n for r in enumerate_target(tmp_path, force_language="ruby", force_framework="rails") for n in r.notes]
    assert len([n for n in got if n.startswith("Ruby code rules")]) == 1


@pytest.mark.parametrize("name,parent,table", [("Admin", "User", "users"), ("Billing::Card", "ApplicationRecord",
                                                                            "billing_cards")])
def test_table_of_a_parent_or_a_namespace(tmp_path, name, parent, table):
    schema = SCHEMA.format(table).replace('"name"', '"api_token"')
    files = app(show=f"render json: {name}.find(params[:id])",
                **{"db/schema.rb": schema, "app/models/other.rb": klass("", name, parent)})
    assert [f[3] for f in scan(tmp_path, files, "RB-MASS-002")] == ["review"]
