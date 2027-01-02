"""The records shared by the data-flow solver (`taint.py`), its tables (`taint_tables.py`) and the
rule modules.

Symbols (`symbol` of Sink, Sanitizer and Model) are written as

- `npm:<spec>#<export>[.member...]` for a package. `default` stands for the default import,
  `require()` and the namespace, and is left out before a member (`npm:mysql2#createConnection.query`;
  `npm:knex#default` is the package itself). Calls and `new` along the way are not written:
  `new Pool().query` is `npm:pg#Pool.query`.
- `node:<module>#<export>` for a Node built-in; it also matches `require('<module>')`.
- `global:<name>[.member]` for a global: `global:eval`, `global:Function`, `global:JSON.parse`.
- The objects a route handler is given are `npm:express#Request` / `npm:express#Response`,
  `npm:koa#Context`, `npm:hono#Context`, `npm:fastify#Request` / `npm:fastify#Reply`,
  `npm:next#Request` / `npm:next#Response` (pages API), so `npm:express#Response.render` is a sink.
  A Node response is `npm:http#ServerResponse`. `ctx.x()` and `ctx.response.x()` are both
  `npm:koa#Context.x`, `c.x()` is `npm:hono#Context.x`; a NestJS `@Res()` parameter is the Express
  response, or the Fastify reply when it is declared `FastifyReply`. These are kept when the object is
  given to a first-party function.
- A symbol that ends in `=` is a write to that property: `npm:koa#Context.body=` for `ctx.body = x`,
  `any:innerHTML=` for the property on whatever object (always doubtful). `args` is not read for it.
- `return:<framework>` is what a route handler of that framework returns, and `return:<framework>#a.b` the
  property `a.b` inside it: `return:nestjs` (HTTP handlers only), `return:fastify`, `return:hono`, and for
  Next.js `return:nextjs.app_route`, `.server_props`, `.static_props` (`#redirect.destination`). Which of
  them is sent is for the rule module to read (`@Redirect`, `@Res`, ...). A property sink sees only objects
  whose properties are known (a literal, also through a name or a helper, or one with a spread or a computed
  key); a value returned whole (`return dto`) is for the sink without a path.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Sink:
    symbol: str
    args: tuple = (0,)  # positions that must not hold request data; () means every argument
    # sql, nosql, command, code, template, xpath, ldap; `options`: only the object itself is checked,
    # not the values written into a literal
    kind: str = ""
    rule: str = ""  # the finding id
    # None, or (option, value): the sink applies when an object argument of the call has that property
    # with that value, e.g. ("shell", True). Options that cannot be read keep the flow, as doubtful.
    when: tuple | None = None


@dataclass(frozen=True)
class Sanitizer:
    symbol: str
    kinds: tuple = ()  # the sink kinds the result is clean for; ("*",) means all


@dataclass(frozen=True)
class Model:
    symbol: str
    passes: tuple | None = None  # argument positions that reach the result; -1 the receiver; None all


@dataclass
class Flow:
    sink: Sink
    file: str
    line: int
    source: tuple | None  # (file, line, text) of the request read; None: not traced, not constant
    steps: list = field(default_factory=list)  # (file, line, text)
    certain: bool = False
    doubts: list = field(default_factory=list)  # plain-language reasons it is not certain
