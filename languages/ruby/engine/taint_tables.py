"""Data of the taint engine: sources, pass-through methods, cleansers, mutators and client libraries."""
from __future__ import annotations

SINK_KINDS = ("sql", "cmd", "code", "template", "ldap", "html", "unquoted", "url", "script", "path", "redirect", "ssrf",
              "deser", "log")

# -- sources -----------------------------------------------------------------
REQUEST_ATTRS = frozenset(
    "headers env body raw_post query_string params path fullpath url referer referrer user_agent host format "
    "original_url original_fullpath query_parameters request_parameters path_parameters GET POST cookies "
    "host_with_port path_info remote_ip ip cookie_jar".split())
# client-influenced, but shaped by the server's routing / host checks: an origin from one of these is weak
WEAK_REQUEST_ATTRS = frozenset(
    ("host host_with_port path fullpath url original_url original_fullpath path_info format referer referrer "
     "remote_ip ip").split())

# methods on `params` (or on a value read from it) that hand the input on at full strength
PARAMS_METHODS = frozenset(
    "[] fetch dig require expect permit permit! to_unsafe_h to_unsafe_hash to_h to_hash slice values_at except merge "
    "deep_dup values keys extract! without".split())
# those that return a hash (the evaluator tags the result "hash")
PARAMS_HASH_METHODS = frozenset("permit permit! to_unsafe_h to_unsafe_hash to_h to_hash slice except".split())

# `params` keys the Rails router sets: no client value there. In Sinatra and Grape they are ordinary request data
ROUTE_PARAMS = frozenset({"controller", "action"})

UPLOAD_ATTRS = frozenset("original_filename content_type read headers".split())    # client values
SAFE_UPLOAD_ATTRS = frozenset("path tempfile size".split())     # the server's own temporary file: no client value

# -- calls that keep, drop or clean a value ----------------------------------
PASS_THROUGH = frozenset(
    "strip lstrip rstrip chomp chop downcase upcase capitalize swapcase to_s to_str to_sym intern dup clone freeze "
    "presence squish squeeze gsub gsub! sub sub! tr delete delete_prefix delete_suffix split join first last reverse "
    "concat + % * [] slice fetch dig values keys to_a to_h merge map flat_map select filter reject compact flatten "
    "uniq sort sort_by min max sample truncate encode force_encoding scrub unpack unpack1 pack humanize titleize "
    "camelize underscore dasherize classify pluralize singularize center ljust rjust unicode_normalize each_char "
    "chars lines bytes scan match format sprintf strip_heredoc indent remove from to at then tap itself b unescape "
    "unescapeHTML decode64 encode64 strict_decode64 urlsafe_decode64 b64decode b64encode parse read string".split())

# the result carries nothing of the receiver or the arguments
CLEAN_METHODS = frozenset(
    "count size length empty? present? blank? nil? include? == != < > <= >= === =~ !~ ! eql? equal? is_a? kind_of? "
    "respond_to? start_with? end_with? match? any? all? none? object_id hexdigest digest to_time to_date to_datetime "
    "persisted? valid? exists? key? has_key? member? zero? positive? negative? even? odd? index rindex ord abs round "
    "floor ceil between? instance_of? new_record? destroyed? frozen? cover?".split())

_ALL = frozenset({"*"})
_SQL = frozenset({"sql"})
_CMD = frozenset({"cmd"})
_HTML = frozenset({"html"})
_URLISH = frozenset({"redirect", "ssrf", "url", "path", "html"})
_LOG = frozenset({"log"})
_JS = frozenset({"script", "jsstring"})           # not HTML: `<` passes

# these quote what they bind and give a string back unchanged (`Results.sanitized`)
SQL_SANITIZERS = frozenset("sanitize_sql sanitize_sql_array sanitize_sql_for_conditions sanitize_sql_for_order "
                           "sanitize_sql_for_assignment".split())

# `name` (any receiver) or `Const.name` (looked up first) -> the sink kinds the result is safe for. An empty set only
# says: the value passes on unchanged.
CLEANSERS: dict[str, frozenset[str]] = {
    **{n: _ALL for n in ("to_i", "to_f", "to_d", "to_r", "Integer", "Float", "BigDecimal")},
    **{n: _SQL for n in (*sorted(SQL_SANITIZERS), "quote", "quote_string", "quote_column_name", "quote_table_name")},
    **{n: _CMD for n in ("shellescape", "shelljoin", "Shellwords.escape", "Shellwords.shellescape",
                         "Shellwords.join", "Shellwords.shelljoin")},
    **{n: _HTML for n in ("html_escape", "h", "sanitize", "strip_tags", "escape_once", "escapeHTML",
                          "ERB::Util.html_escape", "CGI.escapeHTML")},
    "Regexp.escape": frozenset(), "Regexp.quote": frozenset(),
    "Net::LDAP::Filter.escape": frozenset({"ldap"}),
    "File.basename": frozenset({"path"}),
    "url_from": frozenset({"redirect", "url"}),     # Rails: nil unless the address is of this host
    "CGI.escape": _URLISH, "ERB::Util.url_encode": _URLISH, "URI.encode_www_form_component": _URLISH,
    "j": _JS, "escape_javascript": _JS,
    "inspect": _LOG, "to_json": _LOG, "dump": _LOG,
    "parameterize": frozenset({"sql", "cmd", "path", "html", "unquoted", "redirect", "ssrf", "log", "ldap", "url", "script"}),
}

# change their receiver: the arguments flow into the receiver's variable
MUTATORS = frozenset(
    "<< concat push append prepend insert unshift replace store merge! update []= deep_merge! reverse_merge! fill add "
    "gsub! sub! tr!".split())

# -- records -----------------------------------------------------------------
# `first` / `last` / `take` / `find` are records only on a model or a relation
FINDERS = frozenset(
    "find find_by find_by! find_sole_by sole first last take find_by_id find_signed find_signed! find_or_create_by "
    "find_or_create_by! find_or_initialize_by first_or_create first_or_initialize".split())
RELATION_METHODS = frozenset(
    "where not order reorder joins left_joins left_outer_joins includes preload eager_load references select group "
    "having limit offset distinct from lock readonly all unscoped none rewhere or and merge extending".split())
SAFE_RECORD_ATTRS = frozenset("id created_at updated_at".split())      # and every `?` predicate

# -- outbound HTTP -----------------------------------------------------------
_VERBS = "get post put patch delete head"
HTTP_CALLS: dict[str, frozenset[str]] = {k: frozenset(v.split()) for k, v in {
    "Net::HTTP": "get get_response get_print post post_form start new",
    "URI": "open", "OpenURI": "open_uri",
    "Faraday": _VERBS + " new",
    "HTTParty": _VERBS + " options",
    "RestClient": _VERBS + " execute",
    "RestClient::Resource": "new",
    "RestClient::Request": "execute new",
    "Excon": _VERBS + " new",
    "Typhoeus": _VERBS,
    "Typhoeus::Request": "new",
    "HTTP": _VERBS,
}.items()}
# constructors whose result is a client (the evaluator tags it "http_client"); so is a chain on `HTTP`
HTTP_CLIENTS = frozenset({"Faraday.new", "Net::HTTP.new", "Excon.new", "RestClient::Resource.new", "HTTP.headers",
                          "HTTP.auth", "HTTP.timeout", "HTTP.follow", "HTTP.persistent", "HTTP.basic_auth"})
HTTP_VERBS = frozenset(_VERBS.split()) | {"request_get", "request_post"}
# reading a response gives `external` data
HTTP_READERS = frozenset("body parsed_response read to_s to_str parse body_str [] dig fetch".split())
