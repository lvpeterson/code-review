"""Names the value engine knows: sources, dangerous calls and safe forms. Data only; `flow.py` reads it.

The safe forms and the settings that are not client input are the design's lists. Adding one is a change of the
design. A name here has its meaning only for code that is certainly not the project's.
"""
from __future__ import annotations

import re
from enum import Enum


class Use(Enum):
    SQL = "SQL"                 # SQL text outside quotes
    SQL_QUOTED = "SQL_QUOTED"   # SQL text between quotes
    COMMAND = "COMMAND"
    HTML = "HTML"               # HTML text, and an attribute in double quotes
    HTML_ATTR = "HTML_ATTR"     # an attribute in quotes of either kind
    URL = "URL"
    PATH_READ = "PATH_READ"
    PATH_WRITE = "PATH_WRITE"
    REGEX = "REGEX"
    CODE = "CODE"
    INCLUDE = "INCLUDE"
    SERIAL = "SERIAL"
    TEMPLATE = "TEMPLATE"
    HEADER = "HEADER"            # a redirect target
    LOG = "LOG"
    UPLOAD = "UPLOAD"            # the name under which an upload is kept
    PHAR = "PHAR"                # the start of a path, which may name a phar archive
    LDAP = "LDAP"
    XPATH = "XPATH"
    MONGO = "MONGO"              # an element of a MongoDB filter, which may be an array of operators
    VARS = "VARS"                # names of variables
    SORT = "SORT"
    XML = "XML"                  # a document parsed with entities or a DTD switched on
    # Places of a page, beside HTML (text, a plain attribute in double quotes) and HTML_ATTR (in single quotes)
    URL_START = "URL_START"      # a URL attribute that the value begins: it chooses the scheme
    URL_AFTER = "URL_AFTER"      # a URL attribute, in double quotes, after a constant scheme and host or path
    URL_AFTER_SINGLE = "URL_AFTER_SINGLE"
    DATA_ATTR = "DATA_ATTR"      # an attribute that scripts may run, or one not on the plain list
    DATA_ATTR_SINGLE = "DATA_ATTR_SINGLE"
    EVENT = "EVENT"              # an event handler, or an address that runs script
    JS = "JS"                    # in a script, outside a string
    JS_SQ = "JS_SQ"              # in a string of a script, by its quote
    JS_DQ = "JS_DQ"
    JS_TPL = "JS_TPL"
    JS_DATA = "JS_DATA"          # in a script that does not run: JSON, a template
    MARKUP = "MARKUP"            # where no escaping helps: a tag, an unquoted attribute, style, srcdoc
    UNPLACED = "UNPLACED"        # the branches before left different places open
    __hash__ = object.__hash__   # members are only equal to themselves, and sets of them are asked very often


ALL_USES = frozenset(Use)
JS_USES = frozenset({Use.JS, Use.JS_SQ, Use.JS_DQ, Use.JS_TPL, Use.JS_DATA})
XSS_USES = JS_USES | {Use.HTML, Use.HTML_ATTR, Use.URL_START, Use.URL_AFTER, Use.URL_AFTER_SINGLE, Use.DATA_ATTR,
                      Use.DATA_ATTR_SINGLE, Use.EVENT, Use.MARKUP, Use.UNPLACED}
# What a number or a boolean is safe for. A number the client chose is still a name the client chose.
NUMBER_SAFE = ALL_USES - {Use.PATH_WRITE}

# ---------------------------------------------------------------- sources

SUPERGLOBALS = frozenset({"_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "HTTP_GET_VARS", "HTTP_POST_VARS",
                          "HTTP_COOKIE_VARS", "HTTP_POST_FILES", "HTTP_RAW_POST_DATA"})
# keys of $_SERVER and of the environment that the client sets
REQUEST_KEY = re.compile(r"HTTP_\w*|REQUEST_URI|QUERY_STRING|PATH_INFO|PHP_SELF")
SERVER_ARRAYS = frozenset({"_SERVER", "HTTP_SERVER_VARS"})
ENV_ARRAYS = frozenset({"_ENV", "HTTP_ENV_VARS"})
# the parts of an upload that the server makes up; the rest comes from the client
UPLOAD_SERVER_KEYS = frozenset({"tmp_name", "size", "error"})
SOURCE_FUNCTIONS = frozenset({"getallheaders", "apache_request_headers", "filter_input", "filter_input_array"})
STREAM_READERS = frozenset({"file_get_contents", "fopen", "file", "stream_get_contents"})

# methods that read the request: of `$request`, `request()` and their bags, and of the two facades
REQUEST_READERS = frozenset({
    "input", "get", "query", "post", "header", "cookie", "all", "only", "except", "json", "file", "route", "string",
    "str", "getcontent", "toarray", "getpayload", "validated", "safe", "collect", "keys", "segment", "path", "url",
    "fullurl", "getrequesturi", "getpathinfo", "getquerystring", "bearertoken", "useragent"})
REQUEST_RECEIVERS = re.compile(r"(\$request|\$this->request|request\(\))(->(query|request|attributes|headers|cookies"
                               r"|files|server))?")
REQUEST_FACADES = frozenset({"request", "input"})
# framework helpers that make a number or a boolean of a request value
TYPED_READERS = frozenset({"integer", "float", "boolean", "getint", "getboolean"})

# ---------------------------------------------------------------- safe forms

NUMBER_CASTS = frozenset({"int", "integer", "float", "double", "real", "bool", "boolean"})
NUMBER_FUNCTIONS = frozenset({"intval", "floatval", "doubleval", "boolval"})
NUMBER_TYPES = frozenset({"int", "float", "bool"})
INT_FILTERS = frozenset({"FILTER_VALIDATE_INT"})
# filters that validate a number or a boolean but are not on the list: not certain either way
OTHER_NUMBER_FILTERS = frozenset({"FILTER_VALIDATE_FLOAT", "FILTER_VALIDATE_BOOLEAN", "FILTER_VALIDATE_BOOL"})
SQL_ESCAPERS = frozenset({"mysqli_real_escape_string", "mysqli_escape_string"})
SQL_ESCAPE_METHODS = {"mysqli": frozenset({"real_escape_string", "escape_string"}), "pdo": frozenset({"quote"})}
# escapers that are not on the list: inside quotes "cannot tell", outside them as if there were none
OTHER_SQL_ESCAPERS = frozenset({"mysql_real_escape_string", "mysql_escape_string", "pg_escape_string",
                                "sqlite_escape_string", "db2_escape_string"})
OTHER_SQL_QUOTERS = frozenset({"pg_escape_literal", "pg_escape_identifier"})     # these add their own quotes
HTML_ESCAPERS = frozenset({"htmlspecialchars", "htmlentities"})
# what these give stays escaped when the text they get was
KEEP_ESCAPED = frozenset({"trim", "ltrim", "rtrim", "nl2br", "strtolower", "strtoupper", "mb_strtolower",
                          "mb_strtoupper", "ucfirst", "lcfirst", "ucwords", "substr", "mb_substr", "wordwrap",
                          "str_pad", "str_repeat", "strval", "array_values", "array_slice"})
# every value in what these give is percent-encoded
URL_ENCODERS = frozenset({"urlencode", "rawurlencode", "http_build_query"})
# filters that change or test text: not on the list, so what they let through is not certain
TEXT_FILTERS = re.compile(r"FILTER_(?:SANITIZE|VALIDATE)_\w+")
# content types that browsers never run; SVG and XML are not among them
PLAIN_TYPES = frozenset({"application/json", "application/csv", "text/plain", "text/csv", "application/octet-stream",
                         "application/pdf"} | {f"image/{t}" for t in
                         ("png", "jpeg", "jpg", "pjpeg", "gif", "webp", "bmp", "avif", "tiff", "x-icon",
                          "vnd.microsoft.icon")})
SHELL_ESCAPERS = frozenset({"escapeshellarg"})

# ---------------------------------------------------------------- settings that are not the client's

SETTING_FUNCTIONS = frozenset({"config", "env"})        # their second argument is what they may give instead
SETTING_CONSTANTS = frozenset({"__DIR__", "__FILE__", "__LINE__", "__CLASS__", "__FUNCTION__", "__METHOD__",
                               "__NAMESPACE__", "__TRAIT__", "DIRECTORY_SEPARATOR", "PATH_SEPARATOR", "PHP_EOL",
                               "PHP_VERSION", "PHP_INT_MAX", "PHP_INT_MIN", "PHP_INT_SIZE", "PHP_OS",
                               "PHP_OS_FAMILY", "E_ALL", "E_ERROR"})
URL_HELPERS = frozenset({"route", "url"})       # Laravel
# folders that the program names itself: the function and the folder below the project it gives
FOLDER_HELPERS = {"public_path": "/public/", "storage_path": "/", "base_path": "/", "resource_path": "/",
                  "app_path": "/", "database_path": "/"}
FOLDER_FUNCTIONS = frozenset({"sys_get_temp_dir", "getcwd"})

# ---------------------------------------------------------------- what other built-in functions give back

# a boolean or a small number, whatever they are given
PREDICATES = frozenset({
    "is_int", "is_integer", "is_long", "is_numeric", "is_string", "is_array", "is_bool", "is_float", "is_null",
    "is_object", "is_scalar", "is_callable", "is_resource", "is_file", "is_dir", "is_readable", "is_writable",
    "file_exists", "isset", "empty", "in_array", "array_key_exists", "function_exists", "class_exists",
    "method_exists", "property_exists", "defined", "str_contains", "str_starts_with", "str_ends_with", "preg_match",
    "ctype_digit", "ctype_alpha", "ctype_alnum", "ctype_xdigit", "password_verify", "hash_equals", "checkdate"})
# text that only depends on the text given: plain when everything given is plain
PURE = frozenset({
    "trim", "ltrim", "rtrim", "strtolower", "strtoupper", "mb_strtolower", "mb_strtoupper", "ucfirst", "lcfirst",
    "ucwords", "str_replace", "str_ireplace", "substr", "mb_substr", "str_pad", "str_repeat", "explode", "dirname",
    "basename", "realpath", "nl2br", "addslashes", "strip_tags", "urlencode", "rawurlencode", "urldecode",
    "rawurldecode", "stripslashes", "html_entity_decode", "htmlspecialchars", "htmlentities", "str_split", "strrev",
    "substr_replace", "preg_replace", "array_keys", "array_values", "array_merge", "range", "array_fill",
    "array_combine", "array_flip", "strval", "array_slice", "array_unique", "array_reverse", "array_filter",
    "array_column", "preg_quote", "escapeshellarg", "escapeshellcmd", "json_encode", "nl_langinfo", "pathinfo",
    "parse_url"})
# these pick or move whole values and change none of them
SELECTORS = frozenset({"array_values", "array_slice", "array_unique", "array_reverse", "array_filter", "array_pop",
                       "array_shift", "current", "reset", "end", "next", "prev", "array_merge", "array_column",
                       "strval", "array_merge_recursive", "array_replace", "array_diff", "array_intersect"})
# numbers and digests: harmless in fact, but not on the list, so never certain and never safe
MEASURES = frozenset({
    "md5", "sha1", "hash", "hash_hmac", "crc32", "password_hash", "crypt", "bin2hex", "base64_encode", "strlen",
    "mb_strlen", "count", "sizeof", "strpos", "stripos", "strrpos", "time", "microtime", "rand", "mt_rand",
    "random_int", "abs", "round", "floor", "ceil", "number_format", "array_sum", "uniqid", "strtotime", "ord",
    "substr_count", "str_word_count"})

# functions that may replace a variable given to them: name -> the positions (None after the first listed one)
BY_REF = {
    "xmlrpc_decode_request": (1,),
    "preg_match": (2,), "preg_match_all": (2,), "parse_str": (1,), "mb_parse_str": (1,), "exec": (1, 2),
    "system": (1,), "passthru": (1,), "proc_open": (2,), "fsockopen": (2, 3), "pfsockopen": (2, 3),
    "getimagesize": (1,), "getimagesizefromstring": (1,), "similar_text": (2,), "str_replace": (3,),
    "str_ireplace": (3,), "preg_replace": (4,), "preg_filter": (4,), "preg_replace_callback": (4,), "preg_replace_callback_array": (3,),
    "curl_multi_exec": (1,), "curl_multi_info_read": (1,), "flock": (2,), "settype": (0,), "headers_sent": (0, 1),
    "openssl_sign": (1,), "openssl_random_pseudo_bytes": (1,), "openssl_public_encrypt": (1,),
    "openssl_private_encrypt": (1,), "openssl_public_decrypt": (1,), "openssl_private_decrypt": (1,),
    "openssl_encrypt": (5,), "openssl_seal": (1, 2), "openssl_open": (1,), "openssl_x509_export": (1,),
    "openssl_pkey_export": (1,), "openssl_csr_export": (1,), "openssl_pkcs12_read": (1,),
    "xml_parse_into_struct": (2, 3), "mysqli_stmt_bind_result": (1,), "bind_result": (0,), "bindcolumn": (1,),
    "bindparam": (1,), "mysqli_poll": (0, 1, 2), "stream_select": (0, 1, 2), "socket_select": (0, 1, 2),
    "array_push": (0,), "array_unshift": (0,), "array_splice": (0,), "sscanf": (2,), "fscanf": (2,),
    "msg_receive": (2, 4, 7), "dns_get_record": (2, 3), "getmxrr": (1, 2), "mb_convert_variables": (2,),
    "apcu_fetch": (1,), "apc_fetch": (1,), "stream_socket_client": (1, 2), "stream_socket_server": (1, 2),
    "stream_socket_accept": (2,), "pcntl_wait": (0,), "pcntl_waitpid": (1,), "ldap_get_option": (2,),
    "ldap_parse_result": (2, 3, 4, 5, 6), "oci_bind_by_name": (2,), "sqlsrv_prepare": (), "socket_recv": (1,),
    "socket_recvfrom": (1, 4, 5), "mb_ereg": (2,), "mb_eregi": (2,), "ereg": (2,), "eregi": (2,),
    "stream_socket_recvfrom": (3,), "is_callable": (2,), "getopt": (2,), "socket_getpeername": (1, 2),
    "socket_getsockname": (1, 2), "socket_create_pair": (3,), "socket_recvmsg": (1,), "pcntl_sigprocmask": (2,),
    "pcntl_sigwaitinfo": (1,), "pcntl_sigtimedwait": (1,), "ldap_parse_exop": (2, 3), "ldap_exop": (3, 4),
    "oci_fetch_all": (1,), "oci_define_by_name": (2,), "oci_bind_array_by_name": (2,), "odbc_fetch_into": (1,),
    "msg_send": (5,), "apcu_inc": (2,), "apcu_dec": (2,), "yaml_parse": (2,), "yaml_parse_file": (2,),
    "yaml_parse_url": (2,), "exif_thumbnail": (1, 2, 3), "openssl_csr_new": (1,), "openssl_pkcs7_read": (1,),
    "openssl_cms_read": (1,), "openssl_pkcs12_export": (1,), "numfmt_parse": (3,), "numfmt_parse_currency": (2, 3),
    "datefmt_parse": (2,), "datefmt_localtime": (2,), "grapheme_extract": (4,), "idn_to_ascii": (3,),
    "idn_to_utf8": (3,), "sodium_memzero": (0,), "sodium_increment": (0,), "sodium_add": (0,)}
MATCHERS = frozenset({"preg_match", "preg_match_all", "mb_ereg", "mb_eregi", "ereg", "eregi"})
# these move or remove elements of the array given to them
REORDERS = frozenset({"sort", "rsort", "usort", "uasort", "uksort", "asort", "arsort", "ksort", "krsort", "natsort",
                      "natcasesort", "shuffle", "array_multisort", "array_shift", "array_pop", "array_unshift",
                      "array_splice"})
BY_REF_REST = frozenset({"sscanf", "fscanf", "bind_result", "mysqli_stmt_bind_result", "mb_convert_variables",
                         "array_push", "array_unshift"})       # every argument from the listed one on
# these can change any variable of the function
CLOBBERS = frozenset({"extract", "eval", "import_request_variables"})

# ---------------------------------------------------------------- dangerous calls

# function -> the positions of its SQL text
SQL_FUNCTIONS = {
    "mysqli_query": (1,), "mysqli_real_query": (1,), "mysqli_multi_query": (1,), "mysqli_prepare": (1,),
    "mysqli_execute_query": (1,), "mysqli_stmt_prepare": (1,), "mysql_query": (0,), "mysql_unbuffered_query": (0,),
    "mysql_db_query": (1,), "sqlite_query": (0, 1), "sqlite_exec": (0, 1), "odbc_exec": (1,), "odbc_prepare": (1,),
    "odbc_do": (1,), "oci_parse": (1,), "sqlsrv_query": (1,), "sqlsrv_prepare": (1,), "ibase_query": (0, 1),
    "mssql_query": (0,), "cubrid_query": (0,), "db2_exec": (1,), "db2_prepare": (1,), "maxdb_query": (1,)}
# the text is the last of these many arguments at most; the connection before it may be left out
SQL_LAST = {"pg_query": 2, "pg_send_query": 2, "pg_query_params": -1, "pg_send_query_params": -1, "pg_prepare": -2}
SQL_METHODS = frozenset({"query", "exec", "prepare", "real_query", "multi_query", "execute_query", "querysingle"})
SQL_CLASSES = frozenset({"pdo", "mysqli", "mysqli_stmt", "sqlite3"})
# names that are SQL on whatever they are called
SQL_RAW_METHODS = frozenset({"whereraw", "orwhereraw", "orderbyraw", "selectraw", "havingraw", "orhavingraw",
                             "fromraw", "groupbyraw", "createquery", "createnativequery"})
# string expressions of a query builder; a use only when the text is built and looks like SQL
SQL_EXPRESSION_METHODS = frozenset({"where", "andwhere", "orwhere", "having", "andhaving", "orhaving", "join",
                                    "innerjoin", "leftjoin"})
SQL_FACADE = frozenset({"raw", "select", "selectone", "statement", "unprepared", "insert", "update", "delete",
                        "affectingstatement", "scalar", "cursor"})
SQL_FACADE_CLASSES = frozenset({"db", "illuminate\\support\\facades\\db"})
SQL_TEXT = re.compile(r"\b(select|insert\s+into|update|delete\s+from|replace\s+into|from|where|order\s+by|group\s+by"
                      r"|drop|alter|create\s+table|union|values|limit|having)\b|[=<>]", re.I)
SQL_WORDS = re.compile(r"\b(?:select|insert|update|delete)\b", re.I)
XPATH_NAMES = re.compile(r"(?:\$|->)(?:xp|xpath)$", re.I)     # an object that is named after XPath
SQL_NAMES = re.compile(r"(db|dbh|pdo|conn|con|connection|mysqli|sql|link|database|wpdb)$", re.I)

COMMAND_FUNCTIONS = {"exec": (0,), "system": (0,), "passthru": (0,), "shell_exec": (0,), "popen": (0,),
                     "proc_open": (0,), "pcntl_exec": (0, 1), "mail": (4,), "mb_send_mail": (4,)}
MAIL_FUNCTIONS = frozenset({"mail", "mb_send_mail"})
ARRAY_COMMANDS = frozenset({"proc_open"})       # an array is run without a shell
PROCESS_CLASSES = frozenset({"process", "symfony\\component\\process\\process",
                             "illuminate\\support\\facades\\process"})
PROCESS_METHODS = frozenset({"run", "start", "fromshellcommandline"})
# programs that cannot start another one or write where an argument says
SAFE_PROGRAMS = frozenset({"ls", "cat", "head", "tail", "wc", "stat", "du", "df", "whoami", "id", "echo", "printf",
                           "pwd", "uname", "ping", "dig", "nslookup", "host", "md5sum", "sha1sum", "sha256sum",
                           "grep", "basename", "dirname", "uptime"})
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "cmd", "powershell", "pwsh", "php",
                    "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "lua"})
CODE_OPTIONS = frozenset({"-c", "-r", "/c", "/k", "-e", "-command", "-encodedcommand", "-enc", "-eval", "--eval"})
SHELL_CODE = re.compile(r"(?:^|[\s;&|(/\\\"'])(?:" + "|".join(sorted(SHELLS, key=len, reverse=True))
                        + r")(?:\.exe)?[\"']?\s+(?:\S+\s+){0,3}?(?:-[a-z]{0,6}c|-r|-e|/c|/k|-command)\s+[\"']?$", re.I)

CODE_FUNCTIONS = {"eval": (0,), "assert": (0,), "create_function": (0, 1)}
# functions that run what they are given: name -> the position of the callback
CALLBACKS = {"call_user_func": 0, "call_user_func_array": 0, "forward_static_call": 0, "forward_static_call_array": 0,
             "register_shutdown_function": 0, "array_map": 0, "array_filter": 1, "array_reduce": 1, "array_walk": 1,
             "array_walk_recursive": 1, "usort": 1, "uasort": 1, "uksort": 1, "preg_replace_callback": 1,
             "iterator_apply": 1}
CALLERS = frozenset({"call_user_func", "call_user_func_array", "forward_static_call", "forward_static_call_array"})

# ---------------------------------------------------------------- what is made up or changed on the way

# names the program makes up itself: not the client's, whatever they are made of
GENERATORS = frozenset({"random_bytes", "random_int", "uniqid", "time", "microtime", "hrtime", "rand", "mt_rand",
                        "bin2hex", "md5", "sha1", "hash", "hash_hmac", "crc32", "tempnam"})
GENERATOR_METHODS = frozenset({"random", "uuid", "ulid", "ordereduuid"})      # of `Str`
# these take characters out. Not on the list of safe forms: what they give is never certain in the newer uses
FILTERS = frozenset({"preg_replace", "preg_replace_callback", "str_replace", "str_ireplace", "strtr", "urlencode",
                     "rawurlencode"})
FILTER_DOUBT = frozenset({Use.LOG, Use.URL, Use.HEADER, Use.PATH_READ, Use.PATH_WRITE, Use.UPLOAD, Use.PHAR, Use.LDAP,
                          Use.XPATH, Use.SORT, Use.REGEX}) | XSS_USES
# string functions: what they give is no array
TEXT_FUNCTIONS = frozenset({"trim", "ltrim", "rtrim", "strtolower", "strtoupper", "htmlspecialchars", "strip_tags",
                            "addslashes", "substr", "mb_substr", "ucfirst", "basename", "strval"})
# a value derived from another by one of these: a check of it casts doubt on the value it came from
DERIVERS = frozenset({"parse_url", "pathinfo", "explode", "end", "strtolower", "strtoupper", "substr", "strrchr",
                      "basename", "trim", "hash_hmac", "mb_strtolower"})
# checks that are not on the list, of the first argument
TEXT_CHECKS = frozenset({"strpos", "stripos", "str_starts_with", "str_ends_with", "str_contains", "strncmp", "substr",
                         "mb_substr", "dirname", "basename"})
SIGNATURE_CHECKS = frozenset({"hash_equals", "openssl_verify", "sodium_crypto_sign_verify_detached"})
PART_FUNCTIONS = frozenset({"parse_url", "pathinfo", "explode", "end", "substr", "mb_substr", "strrchr", "basename",
                            "dirname"})
# what a check of a part of a value (`TEXT_CHECKS`, or of a value taken from it) has to do with: paths and addresses
PART_USES = frozenset({Use.PATH_READ, Use.PATH_WRITE, Use.UPLOAD, Use.PHAR, Use.URL, Use.HEADER})

# ---------------------------------------------------------------- the other dangerous calls

# file functions: name -> ((position of a path, "r" read or "w" written or removed), ...)
FILE_FUNCTIONS = {
    "file_get_contents": ((0, "r"),), "file": ((0, "r"),), "readfile": ((0, "r"),), "fopen": ((0, "r"),),
    "highlight_file": ((0, "r"),), "show_source": ((0, "r"),), "php_strip_whitespace": ((0, "r"),),
    "parse_ini_file": ((0, "r"),), "simplexml_load_file": ((0, "r"),), "opendir": ((0, "r"),),
    "scandir": ((0, "r"),), "readgzfile": ((0, "r"),), "gzfile": ((0, "r"),), "gzopen": ((0, "r"),),
    "copy": ((0, "r"), (1, "w")), "rename": ((0, "w"), (1, "w")), "unlink": ((0, "w"),), "rmdir": ((0, "w"),),
    "mkdir": ((0, "w"),), "touch": ((0, "w"),), "file_put_contents": ((0, "w"),), "chmod": ((0, "w"),),
    "chown": ((0, "w"),), "symlink": ((0, "r"), (1, "w")), "link": ((0, "r"), (1, "w"))}
OPENERS = frozenset({"fopen", "gzopen"})        # their second argument says whether they write
WRITE_MODE = re.compile(r"[waxc+]")
FETCHERS = frozenset({"file_get_contents", "fopen"})    # these also fetch a URL
# only ask about a file; with the others, what PHP 7 unpacks from a phar:// path. name -> position of the path
FILE_QUESTIONS = {"file_exists": 0, "is_file": 0, "is_dir": 0, "filesize": 0, "filemtime": 0, "fileperms": 0,
                  "stat": 0, "lstat": 0, "is_readable": 0, "is_writable": 0, "md5_file": 0, "sha1_file": 0,
                  "hash_file": 1, "getimagesize": 0, "exif_read_data": 0, "mime_content_type": 0, "finfo_file": 1,
                  "fileatime": 0, "filectime": 0, "filetype": 0, "fileowner": 0, "exif_imagetype": 0}
URL_START = re.compile(r"\s*(?:(?:https?|ftps?):|//)", re.I)

STORAGE_CLASSES = frozenset({"storage", "illuminate\\support\\facades\\storage"})
STORAGE_METHODS = {"get": "r", "readstream": "r", "download": "r", "response": "r", "put": "w", "append": "w",
                   "prepend": "w", "delete": "w", "writestream": "w", "deletedirectory": "w", "makedirectory": "w",
                   "copy": "w", "move": "w"}
# methods of the `File` facade: "r" or "w" for the first argument, two letters for the first two
FILE_FACADE = frozenset({"file", "illuminate\\support\\facades\\file"})
FILE_FACADE_METHODS = {"get": "r", "sharedget": "r", "lines": "r", "json": "r", "put": "w", "replace": "w",
                       "append": "w", "prepend": "w", "delete": "w", "deletedirectory": "w", "cleandirectory": "w",
                       "makedirectory": "w", "ensuredirectoryexists": "w", "copy": "rw", "move": "ww"}
# uses of the path that an upload object stands for: where the server keeps it, not what the client calls it
UPLOAD_PATH_USES = frozenset({Use.PATH_READ, Use.PATH_WRITE, Use.PHAR, Use.URL})
# results of these, on something that does not hold client data, are records of a database
RECORD_METHODS = frozenset({"find", "findorfail", "first", "firstorfail", "findoneby", "findby", "sole", "fetch",
                            "fetchall", "fetchrow", "fetchone", "fetchassoc", "fetchobject", "fetchassociative",
                            "fetch_assoc", "fetch_array", "fetch_object", "fetch_row", "fetch_all"})
RECORD_FUNCTIONS = re.compile(r"(?:mysql|mysqli|pg|sqlite|oci)_fetch_\w+")
MODEL_BASE = "illuminate\\database\\eloquent\\model"
# methods of a request that give a whole array of it; logged, that is context and no message
WHOLE_READERS = frozenset({"all", "only", "except", "validated", "toarray"})
# methods that name a column: certain on what is visibly a query builder, otherwise to be checked
COLUMN_METHODS = frozenset({"latest", "oldest", "groupby"})
BUILDER = re.compile(r"::|\bDB\b|->(?:where\w*|query|table|select\w*|with|join\w*|from)\(|\$(?:query|builder)\b")
NOT_BUILDER = re.compile(r"->get\(|::all\(|\bcollect\(")
# methods of an uploaded file that do not give what the client calls it
UPLOAD_NOT_NAMES = frozenset({"hashname", "extension", "guessextension", "getmimetype", "getsize", "getrealpath",
                              "getpathname", "path", "getclientsize", "isvalid", "geterror"})

HTTP_CLASSES = frozenset({"guzzlehttp\\client", "guzzlehttp\\clientinterface",
                          "symfony\\contracts\\httpclient\\httpclientinterface",
                          "symfony\\component\\httpclient\\httpclient", "httpclient", "http",
                          "illuminate\\support\\facades\\http"})
HTTP_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "getasync", "postasync", "putasync",
                        "deleteasync", "baseurl"})
HTTP_REQUESTS = frozenset({"request", "requestasync", "send"})      # the URL is their second argument
# what a reply says about itself
REPLY_NUMBERS = frozenset({"getstatuscode", "status", "successful", "ok", "failed"})
REPLY_FUNCTIONS = frozenset({"curl_exec", "curl_multi_getcontent"})
# The only curl calls that a handle may be given to for its address to stay known: the function and where it gets it
CURL_KEEPS = {"curl_exec": 0, "curl_close": 0, "curl_errno": 0, "curl_error": 0, "curl_getinfo": 0,
              "curl_copy_handle": 0, "curl_multi_getcontent": 0, "curl_multi_add_handle": 1,
              "curl_multi_remove_handle": 1, "curl_setopt": 0, "curl_setopt_array": 0}
# ... and the only options that may be set on it: none of them changes who answers. CURLOPT_URL is judged by its value
CURL_KEEPING_OPTIONS = frozenset("CURLOPT_" + name for name in """
    URL RETURNTRANSFER BINARYTRANSFER HEADER HTTPHEADER HEADEROPT POST POSTFIELDS POSTREDIR HTTPGET NOBODY UPLOAD PUT
    INFILE INFILESIZE CUSTOMREQUEST TIMEOUT TIMEOUT_MS CONNECTTIMEOUT CONNECTTIMEOUT_MS DNS_CACHE_TIMEOUT NOSIGNAL
    SSL_VERIFYPEER SSL_VERIFYHOST SSLVERSION SSLCERT SSLKEY KEYPASSWD CAINFO CAPATH CERTINFO USERAGENT REFERER
    AUTOREFERER USERPWD HTTPAUTH XOAUTH2_BEARER COOKIE COOKIEFILE COOKIEJAR ENCODING ACCEPT_ENCODING HTTP_VERSION
    FOLLOWLOCATION MAXREDIRS FAILONERROR VERBOSE STDERR NOPROGRESS FILE WRITEFUNCTION HEADERFUNCTION BUFFERSIZE
    IPRESOLVE FRESH_CONNECT FORBID_REUSE TCP_KEEPALIVE""".split())
REPLY = "the reply "        # starts the label of what an outbound call answered
CHOSEN_REPLY = REPLY + "of a server named by the request "   # the only reply that is certain
STORED_REPLY = REPLY + "of a server at a stored address "

LOG_METHODS = frozenset({"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug", "log"})
LOG_RECEIVERS = re.compile(r"(?:^|>|\$)(?:log|logger)(?:\(\))?$", re.I)
PATTERN_FUNCTIONS = frozenset({"preg_match", "preg_match_all", "preg_replace", "preg_replace_callback", "preg_split",
                               "preg_grep"})
LDAP_FUNCTIONS = frozenset({"ldap_search", "ldap_list", "ldap_read"})       # the filter is their third argument
MONGO_METHODS = frozenset({"find", "findone", "updateone", "updatemany", "deleteone", "deletemany", "replaceone",
                           "countdocuments", "findoneandupdate", "findoneanddelete", "findoneandreplace",
                           "aggregate"})
ORDER_METHODS = frozenset({"orderby", "orderbydesc", "addorderby", "reorder"})
XML_FLAGS = re.compile(r"\bLIBXML_(?:NOENT|DTDLOAD|DTDATTR|DTDVALID)\b")
# classes whose first argument is a language or a date, which their objects do not give back as it was typed
FORMATTERS = frozenset({"numberformatter", "datetime", "datetimeimmutable"})
# marks that say what an object is, kept when values are put together
OBJECT_MARKS = frozenset({"http", "phar", "storage", "doctrine", "mongo", "upload", "based", "outstream",
                          "foreign",      # made from request data, of one of FORMATTERS
                          "facade"})      # of Laravel's HTTP facade, whose verbs take no options
