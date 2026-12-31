"""RB-XXE-001, RB-CRY-001..003, RB-INT-002, RB-AUTH-004."""
import pytest

from tests.rb_code_util import found, levels, method

F = "app/models/thing.rb"


def one(body, args="t", name="run"):
    return {F: method(body, name, args)}


@pytest.mark.parametrize("body", [
    "    Nokogiri::XML(t) { |c| c.noent }",
    "    Nokogiri::XML(t) do |config|\n      config.strict.noent.nonet\n    end",
    "    Nokogiri::XML::Document.parse(t, nil, nil, Nokogiri::XML::ParseOptions::NOENT)",
    "    Nokogiri::XML.parse(t) { |c| c.options = Nokogiri::XML::ParseOptions::NOENT | 1 }",
])
def test_xxe_certain(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-XXE-001") == ["certain"]


@pytest.mark.parametrize("body", [
    "    Nokogiri::XML(t) { |c| c.dtdload }",
    "    opts = Nokogiri::XML::ParseOptions::NOENT",
    "    LibXML::XML.default_substitute_entities = true",
    "    REXML::Security.entity_expansion_limit = 10_000_000",
])
def test_xxe_review(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-XXE-001") == ["review"]


@pytest.mark.parametrize("body", [
    "    Nokogiri::XML(t) { |c| c.strict.nonet }",
    "    Nokogiri::XML(t)",
    "    o = 3 & ~Nokogiri::XML::ParseOptions::NOENT",
    "    LibXML::XML.default_substitute_entities = false",
    "    REXML::Security.entity_expansion_limit = 100",
    "    settings.noent",
])
def test_xxe_harmless(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-XXE-001") == []


@pytest.mark.parametrize("body", [
    "    self.password_hash = Digest::MD5.hexdigest(password)",
    "    user.password_digest == Digest::SHA1.hexdigest(params[:password])",
    "    User.find_by(email: t, password: Digest::MD5.hexdigest(\"#{salt}#{password}\"))",
    "    self.encrypted_password = OpenSSL::Digest::SHA256.hexdigest(password)",
    "    @user.update(password_hash: OpenSSL::Digest.new('md5').hexdigest(new_password))",
])
def test_weak_password_hash_certain(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-CRY-001") == ["certain"]


@pytest.mark.parametrize("body", [
    "    Digest::MD5.hexdigest(password)",
    "    self.password_hash = Digest::SHA256.hexdigest(salt + password)",
    "    self.reset_token = Digest::SHA1.hexdigest(\"#{Time.now}#{email}\")",
])
def test_weak_hash_review(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-CRY-001") == ["review"]


@pytest.mark.parametrize("body", [
    "    cache_key = Digest::MD5.hexdigest(query)",
    "    etag = Digest::SHA1.hexdigest(File.read(path))",
    "    url = \"https://gravatar.com/avatar/#{Digest::MD5.hexdigest(email.downcase)}\"",
    "    Digest::MD5.file(path).hexdigest",
    "    OpenSSL::HMAC.hexdigest('SHA1', secret, body)",
    "    signature = Digest::SHA1.hexdigest(params_string + api_secret)",
    "    self.password_hash = BCrypt::Password.create(password)",
    "    Digest::MD5.hexdigest(Dir.pwd)",
    "    self.password_cache_key = Digest::MD5.hexdigest(updated_at.to_s)",
])
def test_hash_harmless(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-CRY-001") == []


@pytest.mark.parametrize("body", [
    "    c = OpenSSL::Cipher.new('des-cbc')\n    c.encrypt",
    "    c = OpenSSL::Cipher.new('aes-256-ecb')\n    c.encrypt",
    "    c = OpenSSL::Cipher::AES.new(128, :ECB)\n    c.encrypt",
    "    c = OpenSSL::Cipher.new('RC4')",
    "    c = OpenSSL::Cipher.new('aes-256-cbc')\n    c.encrypt\n    c.key = k\n    c.iv = '0000000000000000'",
    "    c = OpenSSL::Cipher.new('aes-256-cbc')\n    c.encrypt\n    c.iv = \"\\0\" * 16",
])
def test_weak_cipher_or_fixed_iv(tmp_path, body):
    assert levels(tmp_path, one(body, "k"), "RB-CRY-002") == ["review"]


@pytest.mark.parametrize("body", [
    "    c = OpenSSL::Cipher.new('des-ede3-cbc')\n    c.encrypt\n    c.random_iv",
    "    c = OpenSSL::Cipher.new('des-cbc')\n    c.decrypt",
    "    c = OpenSSL::Cipher.new('aes-256-cbc')\n    c.encrypt\n    c.key = k\n    c.update(k) + c.final",
])
def test_cipher_review(tmp_path, body):
    assert levels(tmp_path, one(body, "k"), "RB-CRY-002") == ["review"]


@pytest.mark.parametrize("body", [
    "    c = OpenSSL::Cipher.new('aes-256-gcm')\n    c.encrypt\n    iv = c.random_iv",
    "    c = OpenSSL::Cipher.new('aes-256-cbc')\n    c.decrypt\n    c.iv = '0000000000000000'",
    "    c = OpenSSL::Cipher.new('aes-256-cbc')\n    c.encrypt\n    c.iv = k",
    "    c = OpenSSL::Cipher.new('aes-256-cbc')\n    c.encrypt\n    setup(c)",
    "    OpenSSL::HMAC.hexdigest('SHA256', k, k)",
])
def test_cipher_harmless(tmp_path, body):
    assert levels(tmp_path, one(body, "k"), "RB-CRY-002") == []


@pytest.mark.parametrize("body,name", [
    ("    self.reset_token = rand(36**10).to_s(36)", "run"),
    ("    otp = Random.rand(100000..999999)", "run"),
    ("    (0...8).map { ('a'..'z').to_a[rand(26)] }.join", "generate_password"),
    ("    invite_code = CHARS.sample(8).join", "run"),
    ("    self.api_key = Array.new(32) { CHARS.sample }.join", "run"),
])
def test_weak_random(tmp_path, body, name):
    assert levels(tmp_path, one(body, "", name), "RB-CRY-003") == ["review"]


@pytest.mark.parametrize("body,name", [
    ("    sleep(rand * 2)", "run"),
    ("    token_retry_jitter = rand(5)", "run"),
    ("    color = COLORS.sample", "run"),
    ("    token = SecureRandom.hex(16)", "run"),
    ("    sample_password = Faker.sample", "run"),
    ("    question_token = questions.sample", "run"),
    ("    rand(10)", "shuffle_tips"),
])
def test_random_harmless(tmp_path, body, name):
    assert levels(tmp_path, one(body, "", name), "RB-CRY-003") == []


@pytest.mark.parametrize("body", [
    "    Net::HTTP.start(h, 443, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE)",
    "    HTTParty.get(t, verify: false)",
    "    Faraday.new(t, ssl: { verify: false })",
    "    RestClient::Request.execute(url: t, verify_ssl: false)",
    "    Excon.new(t, ssl_verify_peer: false)",
])
def test_tls_certain(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-INT-002") == ["certain"]


@pytest.mark.parametrize("body", [
    "    http.verify_mode = OpenSSL::SSL::VERIFY_NONE if t",
    "    http.verify_mode = t ? OpenSSL::SSL::VERIFY_PEER : OpenSSL::SSL::VERIFY_NONE",
    "    client.request(t, verify_peer: false)",
    "    http.verify_mode = OpenSSL::SSL::VERIFY_NONE",
    "    Typhoeus.get(t, ssl_verifypeer: false)",
    "    ActionMailer::Base.smtp_settings = { address: t, openssl_verify_mode: 'none' }",
])
def test_tls_review(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-INT-002") == ["review"]


@pytest.mark.parametrize("body", [
    "    http.verify_mode = OpenSSL::SSL::VERIFY_PEER",
    "    HTTParty.get(t, verify: true)",
    "    token.decode(t, verify: false)",
    "    http.verify_mode = OpenSSL::SSL::VERIFY_NONE if Rails.env.development?",
    "    if Rails.env.test?\n      http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n    end",
])
def test_tls_harmless(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-INT-002") == []


@pytest.mark.parametrize("path", [
    "spec/support/http.rb", "test/http_test.rb", "db/seeds.rb", "config/environments/development.rb",
    "vendor/gems/x/lib/x.rb", "lib/generators/thing/templates/t.rb", "lib/client_pb.rb", "engines/a/spec/x.rb",
])
def test_not_production_code_is_not_read(tmp_path, path):
    assert found(tmp_path, {path: "http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"}, "RB-INT-002") == []


def test_generated_file_is_not_read(tmp_path):
    body = "# This file is auto-generated. Do not edit.\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"
    assert found(tmp_path, {"lib/api.rb": body}, "RB-INT-002") == []


@pytest.mark.parametrize("body", [
    "    data = JWT.decode(params[:token], nil, false).first\n    User.find(data['sub'])",
    "    session[:user_id] = JWT.decode(t, key, false)[0]['sub']",
])
def test_jwt_on_a_login(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-AUTH-004") == ["review"]


@pytest.mark.parametrize("body", [
    "    JWT.decode(t, nil, false).first['exp']",
    "    JWT.decode(t, key, true, algorithm: header['alg'])",
    "    JWT.decode(t, key, !t)",
    "    JWT.decode(t, nil, false)",
    "    JWT.decode(t, key, false)",
    "    JWT.decode(t, key, true, algorithm: 'none')",
    "    JWT.encode({ id: 1 }, nil, 'none')",
])
def test_jwt_review(tmp_path, body):
    got = levels(tmp_path, one(body), "RB-AUTH-004")
    assert got in (["review"], []) and (got or "!t" in body)


def test_a_peek_before_the_verification_is_quiet(tmp_path):
    body = "    header = JWT.decode(t, nil, false)\n    JWT.decode(t, key_for(header), true, algorithm: 'RS256')"
    assert levels(tmp_path, one(body), "RB-AUTH-004") == []


@pytest.mark.parametrize("body", [
    "    JWT.decode(t, key)",
    "    JWT.decode(t, key, true, algorithm: 'HS256')",
    "    JWT.encode({ id: 1 }, key, 'HS256')",
    "    Base64.decode(t, nil, false)",
])
def test_jwt_harmless(tmp_path, body):
    assert levels(tmp_path, one(body), "RB-AUTH-004") == []


def test_secret_values_are_not_quoted(tmp_path):
    from languages.ruby.engine.rules_code import code_findings
    from tests.rb_config_util import build
    body = "    c = OpenSSL::Cipher.new('aes-256-cbc')\n    c.encrypt\n    c.iv = 'Zq8vLmN3pRs7TuWx'"
    (f,) = code_findings(build(tmp_path, one(body)), [])
    assert "Zq8vLmN3pRs7TuWx" not in f.description + f.title
