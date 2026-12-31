"""The tables of the data-flow rules: where request data must not arrive (`SINKS`), what makes a value
clean (`SANITIZERS`) and which library calls hand their input to their result (`MODELS`). Data only.

Symbols are written as `taint_types` describes. A `*` in a member path stands for any chain of members,
an empty one too: `npm:knex#*.raw` is `knex.raw`, `knex(cfg).raw` and `db.transaction().raw`.

Only what is known is listed. A call with no entry keeps the taint and leaves the flow doubtful, so a
missing entry costs certainty, never a finding. A wrong sanitizer would hide a finding, so a value is
clean only for the kinds named.
"""
from __future__ import annotations

from checks.jsengine.taint_types import Model, Sanitizer, Sink

SQL, NOSQL, COMMAND, CODE, TEMPLATE, XPATH, LDAP = "sql", "nosql", "command", "code", "template", "xpath", "ldap"
OPTIONS = "options"  # the solver reads these as the object itself, not what is written into it


def _sinks(kind: str, rule: str, package: str, members: str, args: tuple = (0,), when=None) -> list[Sink]:
    return [Sink(f"{package}#{m}", args, kind, rule, when) for m in members.split()]


# -- SQL text ------------------------------------------------------------------
# A member reached by a longer chain than the one listed matches `*.` entries as doubtful only, so the
# usual ways to get at a connection are written out: they are the ones a flow can be certain about.

def _on(holders: str, members: str) -> str:
    """Each member on each holder, and on anything else."""
    return " ".join([f"{h}.{m}" for h in holders.split() for m in members.split()] + [f"*.{m}" for m in members.split()])


_MYSQL = "createConnection createPool createPool.getConnection createPoolCluster"
_SQLITE_RUN = "run get all each exec prepare"

_SQL = [
    ("npm:pg", _on("Pool Client Pool.connect", "query")),
    ("npm:@neondatabase/serverless", _on("Pool Client", "query")),
    ("npm:@vercel/postgres", _on("sql db", "query")),
    ("npm:postgres", "*.unsafe"),
    ("npm:mysql", _on(_MYSQL, "query")),
    ("npm:mysql2", _on(_MYSQL, "query execute")),
    ("npm:mysql2/promise", _on(_MYSQL, "query execute")),
    ("npm:mariadb", _on(_MYSQL, "query execute batch queryStream")),
    ("npm:sqlite3", _on("Database verbose.Database", _SQLITE_RUN)),
    ("npm:sqlite", _on("open", _SQLITE_RUN)),
    ("npm:better-sqlite3", "*.prepare *.exec *.pragma"),
    ("node:sqlite", _on("DatabaseSync", "prepare exec")),
    ("npm:@libsql/client", _on("createClient", "execute executeMultiple")),
    ("npm:mssql", _on("Request ConnectionPool connect ConnectionPool.request connect.request "
                      "ConnectionPool.connect.request Transaction.request", "query batch")),
    ("npm:tedious", "Request"),
    ("npm:oracledb", _on("getConnection getPool.getConnection createPool.getConnection",
                         "execute executeMany queryStream")),
    ("npm:pg-promise", "*.query *.any *.one *.none *.many *.oneOrNone *.manyOrNone *.result *.multi *.multiResult"),
    ("npm:sequelize", _on("Sequelize", "query literal")),
    ("npm:sequelize-typescript", _on("Sequelize", "query literal")),
    ("npm:@sequelize/core", _on("Sequelize", "query literal")),
    ("npm:knex", _on("knex", "raw whereRaw andWhereRaw orWhereRaw orderByRaw groupByRaw havingRaw "
                             "orHavingRaw joinRaw fromRaw")),
    ("npm:@prisma/client", _on("PrismaClient", "$queryRawUnsafe $executeRawUnsafe") + " Prisma.raw"),
    ("npm:@clickhouse/client", _on("createClient", "query exec command")),
    ("npm:@clickhouse/client-web", _on("createClient", "query exec command")),
    ("npm:typeorm", _on("DataSource Connection EntityManager Repository QueryRunner getConnection getManager "
                        "getRepository DataSource.manager DataSource.getRepository", "query")
                    + " *.where *.andWhere *.orWhere *.having *.andHaving *.orHaving *.orderBy *.addOrderBy "
                      "*.groupBy *.addGroupBy"),
    ("npm:drizzle-orm", "sql.raw"),
]

# -- NoSQL filters ---------------------------------------------------------------

# methods whose first argument is a filter (or an id that mongoose puts into one)
_FILTERS = ("find findOne findById findOneAndUpdate findOneAndDelete findOneAndRemove findOneAndReplace "
            "findByIdAndUpdate findByIdAndDelete findByIdAndRemove updateOne updateMany deleteOne deleteMany "
            "replaceOne countDocuments exists aggregate")
_COLLECTION = ("MongoClient.db.collection MongoClient.connect.db.collection Db.collection Collection")
# names that documents, arrays and builders also have: only straight on a model or collection
_NEAR = "remove count update"
_NOSQL = [
    ("npm:mongoose", _on("model Model", _FILTERS) + " model.where model.remove model.count model.update "
                                                     "Model.remove Model.count Model.update"),
    ("npm:mongodb", _on(_COLLECTION, _FILTERS) + " " + " ".join(
        f"{h}.{m}" for h in _COLLECTION.split() for m in _NEAR.split())),
    ("npm:@typegoose/typegoose", _on("getModelForClass", _FILTERS)),
]

_NOSQL_SINKS = [
    *[s for package, members in _NOSQL for s in _sinks(NOSQL, "JS-INJ-002", package, members)],
    *_sinks(NOSQL, "JS-INJ-002", "npm:mongoose", "model.distinct Model.distinct", (1,)),
    *_sinks(NOSQL, "JS-INJ-002", "npm:mongodb", _on(_COLLECTION, "distinct"), (1,)),
    *_sinks(NOSQL, "JS-INJ-002", "npm:mongodb", _on("MongoClient.db Db", "command")),
    # code that the database runs
    *_sinks(CODE, "JS-INJ-002", "npm:mongoose", _on("model Model", "$where")),
    *_sinks(CODE, "JS-INJ-002", "npm:mongodb", _on(_COLLECTION, "mapReduce"), (0, 1)),
]

# -- commands --------------------------------------------------------------------

def _program(package: str, members: str) -> list[Sink]:
    """`run(program, args, options)`: the program always; everything when a shell is asked for (`shell`
    with any value that is not false). The arguments of a fixed program are listed too: the rule keeps
    them only when the program may read them as code (`sh -c`)."""
    return [*_sinks(COMMAND, "JS-INJ-003", package, members),
            *_sinks(COMMAND, "JS-INJ-003", package, members, (1,)),
            *_sinks(COMMAND, "JS-INJ-003", package, members, (0, 1), ("shell", True))]


_COMMANDS = [
    *_sinks(COMMAND, "JS-INJ-003", "node:child_process", "exec execSync fork"),
    *_program("node:child_process", "spawn spawnSync execFile execFileSync"),
    *_sinks(COMMAND, "JS-INJ-003", "npm:child-process-promise", "exec"),
    *_program("npm:child-process-promise", "spawn execFile"),
    *_program("npm:cross-spawn", "default sync spawn"),
    *_program("npm:execa", "default execa execaSync sync execaNode node"),
    *_sinks(COMMAND, "JS-INJ-003", "npm:execa", "execaCommand execaCommandSync command commandSync shell "
                                                "shellSync"),
    *_sinks(COMMAND, "JS-INJ-003", "npm:shelljs", "exec"),
    *_sinks(COMMAND, "JS-INJ-003", "npm:ssh2", _on("Client", "exec")),
    *_sinks(COMMAND, "JS-INJ-003", "npm:node-ssh", _on("NodeSSH", "execCommand")),
    *_program("npm:node-pty", "spawn"),
]

# -- code, templates, XPath, LDAP --------------------------------------------------

_CODE_SINKS = [
    Sink("global:eval", (0,), CODE, "JS-INJ-004"),
    Sink("global:Function", (), CODE, "JS-INJ-004"),
    Sink("global:setTimeout", (0,), CODE, "JS-INJ-004"),
    Sink("global:setInterval", (0,), CODE, "JS-INJ-004"),
    Sink("global:require", (0,), CODE, "JS-INJ-004"),
    Sink("global:import", (0,), CODE, "JS-INJ-004"),
    *_sinks(CODE, "JS-INJ-004", "node:vm", "runInNewContext runInThisContext runInContext compileFunction "
                                           "Script SourceTextModule"),
    *_sinks(CODE, "JS-INJ-004", "npm:vm2", _on("VM NodeVM", "run")),
    *_sinks(CODE, "JS-INJ-004", "npm:safe-eval", "default"),
]


def _templates(package: str, members: str, args: tuple = (0,)) -> list[Sink]:
    return _sinks(TEMPLATE, "JS-INJ-005", package, members, args)


_TEMPLATE_SINKS = [
    # the template text
    *_templates("npm:ejs", "render compile"),
    *_templates("npm:pug", "render compile compileClient"),
    *_templates("npm:jade", "render compile"),
    *_templates("npm:handlebars", "*.compile *.precompile"),
    *_templates("npm:hbs", "*.compile *.precompile"),
    *_templates("npm:nunjucks", _on("configure Environment", "renderString compile")),
    *_templates("npm:lodash", "template"),
    *_templates("npm:lodash-es", "template"),
    *_templates("npm:lodash.template", "default"),
    *_templates("npm:underscore", "template"),
    *_templates("npm:dot", "template compile"),
    *_templates("npm:eta", "*.renderString"),
    # the object a template is rendered with: values written into it are data, the object itself also
    # sets the options of the engine
    *_sinks(OPTIONS, "JS-INJ-005", "npm:express", "Response.render", (1,)),
    *_sinks(OPTIONS, "JS-INJ-005", "npm:koa", "Context.render", (1,)),
    *_sinks(OPTIONS, "JS-INJ-005", "npm:fastify", "Reply.view", (1,)),
    *_sinks(OPTIONS, "JS-INJ-005", "npm:ejs", "render renderFile", (1,)),
]

_XPATH_SINKS = [
    *_sinks(XPATH, "JS-INJ-007", "npm:xpath", "select select1 evaluate parse"),
    *_sinks(XPATH, "JS-INJ-007", "npm:xpath.js", "default", (1,)),
    *_sinks(XPATH, "JS-INJ-007", "npm:libxmljs", _on("parseXml parseXmlString", "find get")),
    *_sinks(XPATH, "JS-INJ-007", "npm:libxmljs2", _on("parseXml parseXmlString", "find get")),
]

_LDAP_SINKS = [
    *_sinks(LDAP, "JS-INJ-007", "npm:ldapjs", _on("createClient", "search"), (0, 1)),
    *_sinks(LDAP, "JS-INJ-007", "npm:ldapts", _on("Client", "search"), (0, 1)),
]

SINKS: tuple = tuple(
    [s for package, members in _SQL for s in _sinks(SQL, "JS-INJ-001", package, members)]
    + _NOSQL_SINKS + _COMMANDS + _CODE_SINKS + _TEMPLATE_SINKS + _XPATH_SINKS + _LDAP_SINKS)


# -- sanitizers ------------------------------------------------------------------

def _clean(symbols: str, *kinds: str) -> list[Sanitizer]:
    return [Sanitizer(s, kinds) for s in symbols.split()]


# The solver already reads `String(x)`, templates and joined text as no query operator, and keeps its own
# doubt about `encodeURIComponent` and `JSON.stringify`: they are not repeated here.
SANITIZERS: tuple = tuple(
    # a number, a boolean or an object id holds nothing an interpreter reads
    _clean("global:Number global:parseInt global:parseFloat global:Number.parseInt global:Number.parseFloat "
           "global:Boolean global:Math.abs global:Math.ceil global:Math.floor global:Math.round "
           "global:Math.trunc npm:validator#toInt npm:validator#toFloat npm:validator#toBoolean "
           "npm:mongoose#Types.ObjectId npm:mongodb#ObjectId npm:bson#ObjectId "
           "npm:zod#number.parse npm:zod#z.number.parse npm:zod#coerce.number.parse "
           "npm:zod#z.coerce.number.parse", "*")
    # text is no query operator object; it is still text for everything else
    + _clean("node:util#format node:path#join node:path#resolve node:path#normalize node:path#basename "
             "node:path#dirname node:querystring#stringify node:querystring#parse npm:qs#stringify "
             "npm:lodash#toString npm:lodash#trim npm:lodash#toLower npm:lodash#toUpper npm:lodash#join "
             "npm:zod#string.parse npm:zod#z.string.parse", NOSQL)
    + _clean("npm:mongo-sanitize#default npm:express-mongo-sanitize#sanitize npm:mongoose#sanitizeFilter",
             NOSQL)
    + _clean("npm:sqlstring#escape npm:sqlstring#escapeId npm:mysql#*.escape npm:mysql#*.escapeId "
             "npm:mysql2#*.escape npm:mysql2#*.escapeId npm:mysql2/promise#*.escape "
             "npm:mysql2/promise#*.escapeId npm:pg#*.escapeLiteral npm:pg#*.escapeIdentifier", SQL)
    + _clean("npm:shell-quote#quote npm:shell-escape#default", COMMAND)
)


# -- library models ----------------------------------------------------------------
# A model says the result is made of these arguments, so nothing is in doubt about it. No function that
# parses text into objects is one: its result would still count as text, which is no query operator.

def _passes(package: str, members: str, passes: tuple | None = (0,)) -> list[Model]:
    return [Model(f"{package}#{m}", passes) for m in members.split()]


MODELS: tuple = tuple(
    [m for package in ("npm:lodash", "npm:lodash-es") for m in
     _passes(package, "get", (0, 2))
     + _passes(package, "cloneDeep clone pick omit split values flatten compact uniq first head last")
     + _passes(package, "merge assign defaults defaultsDeep concat", None)]
    + _passes("node:querystring", "escape unescape")
    + _passes("node:util", "inspect")
)
