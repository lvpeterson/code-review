"""JS-AUTHZ-004, -005 and -006 from the source text. Both frontends; the degraded one gives REVIEW only."""
import pytest

from checks.jsengine import (auth, project, routes_express, routes_fastify, routes_hono, routes_koa, routes_nestjs,
                             routes_nextjs, rules_records)

_HEAD = ("const express = require('express');\n"
         "const mongoose = require('mongoose');\nconst app = express();\napp.use(express.json());\n"
         "const userSchema = new mongoose.Schema({ name: String, email: String, password: String, role: String });\n"
         "const User = mongoose.model('User', userSchema);\n"
         "const Order = mongoose.model('Order', new mongoose.Schema({ owner: String, total: Number }));\n"
         "const Product = mongoose.model('Product', new mongoose.Schema({ title: String }));\n"
         "function login(req, res, next) {\n  if (!req.session.user) return res.sendStatus(401);\n"
         "  req.user = req.session.user;\n  next();\n}\n")


def _login_state(model, route, context):
    """What the authentication engine would record: the rules only read it."""
    text = (model.root / route.source_file).read_text(encoding="utf-8")
    line = text.splitlines()[route.line - 1]
    protected = "login" in line or "Guard" in text or "getServerSession" in text
    route.meta["auth"] = {"state": "protected" if protected else "unprotected", "source": "", "reasons": []}


def _scan(tmp_path, files, discover=routes_express.discover, resolve=_login_state):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    model = project.get_model(tmp_path)
    routes, context = discover(model)
    for route in routes:
        resolve(model, route, context)
    return rules_records.check(model, routes)


def _express(tmp_path, code, extra=None):
    return _scan(tmp_path, {"server.js": _HEAD + code, **(extra or {})})


def _expect(findings, rule, expected, js_mode):
    """expected: None (quiet) or "review": none of these rules calls a finding certain."""
    found = [f for f in findings if f.check_id == rule]
    if expected is None:
        assert not found, [f.description for f in found]
        return None
    assert found, [(f.check_id, f.description) for f in findings]
    assert expected == "review" and all(f.confidence == "REVIEW" for f in found), found[0].description
    return found[0]


def _route(body, verb="delete", guard="login, ", path="/orders/:id"):
    return f"app.{verb}('{path}', {guard}async (req, res) => {{\n{body}\n}});\n"


# -- ownership ----------------------------------------------------------------

@pytest.mark.parametrize("body,expected", [
    ("await Order.findByIdAndDelete(req.params.id);\nres.sendStatus(204);", "review"),
    ("await Order.deleteOne({ _id: req.params.id });\nres.end();", "review"),
    ("const { id } = req.params;\nawait Order.findByIdAndUpdate(id, { total: 1 });\nres.end();", "review"),
    ("const o = await Order.findById(req.params.id);\nawait o.deleteOne();\nres.end();", "review"),
    # tied to the user
    ("await Order.deleteOne({ _id: req.params.id, owner: req.user.id });\nres.end();", None),
    ("const where = { _id: req.params.id };\nwhere.owner = req.user.id;\nawait Order.deleteOne(where);", None),
    ("const owner = req.user._id;\nawait Order.findOneAndDelete({ _id: req.params.id, owner });", None),
    ("const o = await Order.findById(req.params.id);\nif (o.owner.toString() !== req.user.id) return res.sendStatus(403);\n"
     "await o.deleteOne();", None),
    ("const o = await Order.findById(req.params.id);\nif (!o.owner.equals(req.user._id)) throw new Error('no');\n"
     "await Order.findByIdAndDelete(req.params.id);", None),
    ("if (req.params.id !== req.user.id) return res.sendStatus(403);\nawait User.findByIdAndDelete(req.params.id);",
     None),
    ("await User.findByIdAndDelete(req.user.id);", None),
    # looks tied but is not
    ("await Order.deleteOne({ _id: req.params.id, owner: req.body.owner });", "review"),
    ("await Order.deleteOne({ $or: [{ _id: req.params.id }, { owner: req.user.id }] });", "review"),
    ("const o = await Order.findByIdAndDelete(req.params.id);\nif (o.owner !== req.user.id) return res.sendStatus(403);",
     "review"),
    ("console.log(req.user.id);\nawait Order.findByIdAndDelete(req.params.id);", "review"),
    ("if (!req.user) return res.sendStatus(401);\nawait Order.findByIdAndDelete(req.params.id);", "review"),
    ("if (req.user.role !== 'admin') return res.sendStatus(403);\nawait Order.findByIdAndDelete(req.params.id);",
     "review"),
    ("const o = await Order.findById(req.params.id);\nif (!can(req.user, o)) return res.sendStatus(403);\n"
     "await o.deleteOne();", "review"),
    # a check of something else does not tie this record
    ("if (req.user === undefined) return res.end();\nawait Order.findByIdAndDelete(req.params.id);", "review"),
    ("if (req.params.userId !== req.user.id) return res.end();\nawait Order.findByIdAndDelete(req.params.id);",
     "review"),
    ("const p = await Product.findById(req.params.pid);\nif (p.owner !== req.user.id) return res.end();\n"
     "await Order.findByIdAndDelete(req.params.id);", "review"),
    ("const m = await Product.findOne({ owner: req.user.id, _id: req.body.pid });\nif (!m) return res.end();\n"
     "await Order.findByIdAndDelete(req.params.id);", "review"),
    # tied through the record it belongs to, or inside the branch
    ("const o = await Order.findById(req.params.id);\nconst p = await Product.findById(o.total);\n"
     "if (p.owner !== req.user.id) return res.end();\nawait o.deleteOne();", None),
    ("const o = await Order.findById(req.params.id);\nif (o.owner == req.user.id) {\n  await o.deleteOne();\n}\n"
     "res.end();", None),
    # not an id from the request
    ("await Order.deleteMany({ total: 0 });", None),
    ("await User.findOne({ email: req.body.email });", None),
])
def test_ownership(tmp_path, js_mode, body, expected):
    _expect(_express(tmp_path, _route(body)), "JS-AUTHZ-004", expected, js_mode)


def test_route_without_a_login_is_review_and_names_001(tmp_path, js_mode):
    found = _expect(_express(tmp_path, _route("await Order.findByIdAndDelete(req.params.id);", guard="")),
                    "JS-AUTHZ-004", "review", js_mode)
    assert "JS-AUTHZ-001" in found.description and found.severity == "high"


def test_read_is_low_review(tmp_path, js_mode):
    found = _expect(_express(tmp_path, _route("res.json(await Order.findById(req.params.id));", verb="get")),
                    "JS-AUTHZ-004", "review", js_mode)
    assert found.severity == "low"


def test_ownership_checked_in_a_middleware(tmp_path, js_mode):
    code = ("async function mine(req, res, next) {\n  const o = await Order.findById(req.params.id);\n"
            "  if (o.owner !== req.user.id) return res.sendStatus(403);\n  next();\n}\n"
            + _route("await Order.findByIdAndDelete(req.params.id);", guard="login, mine, "))
    _expect(_express(tmp_path, code), "JS-AUTHZ-004", None, js_mode)


def test_ownership_checked_in_a_helper(tmp_path, js_mode):
    code = ("async function assertMine(id, user) {\n  const o = await Order.findById(id);\n"
            "  if (o.owner !== user.id) throw new Error('no');\n}\n"
            + _route("await assertMine(req.params.id, req.user);\nawait Order.findByIdAndDelete(req.params.id);"))
    _expect(_express(tmp_path, code), "JS-AUTHZ-004", None, js_mode)


@pytest.mark.parametrize("guard", ["login, requireAdmin, ", "login, checkRole('admin'), "])
def test_role_guard_is_one_grouped_review(tmp_path, js_mode, guard):
    head = "const { requireAdmin, checkRole } = require('some-guards');\n"
    code = head + "".join(_route(f"await Order.findByIdAndDelete(req.params.id); // {n}", guard=guard,
                                 path=f"/a{n}/:id") for n in range(5))
    found = [f for f in _express(tmp_path, code) if f.check_id == "JS-AUTHZ-004"]
    assert len(found) == 1 and found[0].confidence == "REVIEW" and found[0].severity == "low"
    assert "5 routes" in found[0].description and "role check" in found[0].description


def test_a_crud_app_with_correct_checks_is_not_flooded(tmp_path, js_mode):
    code = ""
    for n in range(20):
        code += (_route("res.json(await Order.find({ owner: req.user.id }));", "get", path=f"/r{n}")
                 + _route("res.json(await Order.findOne({ _id: req.params.id, owner: req.user.id }));", "get",
                          path=f"/r{n}/:id")
                 + _route("res.json(await Order.create({ total: req.body.total, owner: req.user.id }));", "post",
                          path=f"/r{n}")
                 + _route("await Order.updateOne({ _id: req.params.id, owner: req.user.id }, "
                          "{ total: req.body.total });\nres.end();", "put", path=f"/r{n}/:id")
                 + _route("res.json(await Product.findById(req.params.id));", "get", guard="",
                          path=f"/p{n}/:id"))
    found = _express(tmp_path, code)
    assert len(found) == 1, [f.description for f in found]
    assert found[0].severity == "low" and "20 routes" in found[0].description


@pytest.mark.parametrize("head,body,expected", [
    ("const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();\n",
     "await prisma.order.delete({ where: { id: Number(req.params.id) } });", "review"),
    ("const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();\n",
     "await prisma.order.delete({ where: { id: parseInt(req.params.id), userId: req.user.id } });", None),
    ("const { Sequelize } = require('sequelize');\nconst db = new Sequelize('x');\n"
     "const Item = db.define('Item', { userId: 1 });\n",
     "await Item.destroy({ where: { id: req.params.id } });", "review"),
    ("const { Sequelize } = require('sequelize');\nconst db = new Sequelize('x');\n"
     "const Item = db.define('Item', { userId: 1 });\n",
     "await Item.destroy({ where: { id: req.params.id, userId: req.user.id } });", None),
    ("const { Pool } = require('pg');\nconst pool = new Pool();\n",
     "await pool.query('DELETE FROM orders WHERE id = $1', [req.params.id]);", "review"),
    ("const { Pool } = require('pg');\nconst pool = new Pool();\n",
     "await pool.query('DELETE FROM orders WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);", None),
    ("const knex = require('knex')({ client: 'pg' });\n",
     "await knex('orders').where({ id: req.params.id }).del();", "review"),
    ("const knex = require('knex')({ client: 'pg' });\n",
     "await knex('orders').where('id', req.params.id).andWhere('user_id', req.user.id).del();", None),
    ("const { drizzle } = require('drizzle-orm/node-postgres');\nconst { eq, and } = require('drizzle-orm');\n"
     "const db = drizzle(url);\nconst { orders } = require('./schema');\n",
     "await db.delete(orders).where(eq(orders.id, req.params.id));", "review"),
    ("const { drizzle } = require('drizzle-orm/node-postgres');\nconst { eq, and } = require('drizzle-orm');\n"
     "const db = drizzle(url);\nconst { orders } = require('./schema');\n",
     "await db.delete(orders).where(and(eq(orders.id, req.params.id), eq(orders.userId, req.user.id)));", None),
    ("const { MongoClient, ObjectId } = require('mongodb');\nconst c = new MongoClient(url);\n"
     "const coll = c.db('a').collection('orders');\n",
     "await coll.deleteOne({ _id: new ObjectId(req.params.id) });", "review"),
])
def test_data_layers(tmp_path, js_mode, head, body, expected):
    findings = _express(tmp_path, head + _route(body))
    found = [f for f in findings if f.check_id == "JS-AUTHZ-004"]
    if expected is None:
        assert not found, [f.description for f in found]
    else:
        assert found, findings
        assert found[0].confidence == "REVIEW", found[0].description


_NEST_HEAD = ("import { Controller, Delete, Get, Post, Body, Param, UseGuards, Req } from '@nestjs/common';\n"
              "import { AuthGuard } from '@nestjs/passport';\n")


def _nest(tmp_path, controller, service, extra=None):
    files = {
        "orders.controller.ts": _NEST_HEAD + "import { OrdersService } from './orders.service';\n"
        "@UseGuards(AuthGuard('jwt'))\n@Controller('orders')\nexport class OrdersController {\n"
        "  constructor(private readonly orders: OrdersService) {}\n" + controller + "}\n",
        "orders.service.ts": "import { Injectable } from '@nestjs/common';\n"
        "import { InjectRepository } from '@nestjs/typeorm';\nimport { Repository } from 'typeorm';\n"
        "import { Order } from './order.entity';\n@Injectable()\nexport class OrdersService {\n"
        "  constructor(@InjectRepository(Order) private repo: Repository<Order>) {}\n" + service + "}\n",
        "order.entity.ts": "import { Entity, Column } from 'typeorm';\n@Entity()\nexport class Order {\n"
        "  @Column() total: number;\n  @Column() ownerId: string;\n}\n",
        "package.json": '{"dependencies": {"@nestjs/core": "10.0.0", "@nestjs/common": "10.0.0", '
        '"typeorm": "0.3.0"}}',
        **(extra or {}),
    }
    return _scan(tmp_path, files, routes_nestjs.discover)


@pytest.mark.parametrize("controller,service,expected", [
    ("  @Delete(':id')\n  remove(@Param('id') id: string) { return this.orders.remove(id); }\n",
     "  remove(id: string) { return this.repo.delete(id); }\n", "review"),
    ("  @Delete(':id')\n  remove(@Param('id') id: string, @Req() req) { return this.orders.remove(id, req.user.id); }\n",
     "  remove(id: string, ownerId: string) { return this.repo.delete({ id, ownerId }); }\n", None),
    ("  @Delete(':id')\n  remove(@Param('id') id: string, @Req() req) { return this.orders.remove(id, req.user); }\n",
     "  async remove(id: string, user) {\n    const order = await this.repo.findOneBy({ id });\n"
     "    if (order.ownerId !== user.id) throw new Error('no');\n    return this.repo.remove(order);\n  }\n", None),
])
def test_nest_service(tmp_path, js_mode, controller, service, expected):
    found = [f for f in _nest(tmp_path, controller, service) if f.check_id == "JS-AUTHZ-004"]
    if expected is None:
        assert not found, [f.description for f in found]
    else:
        assert found


def test_next_app_route(tmp_path, js_mode):
    code = ("import { PrismaClient } from '@prisma/client';\nimport { getServerSession } from 'next-auth';\n"
            "const prisma = new PrismaClient();\n"
            "export async function DELETE(request, { params }) {\n"
            "  const session = await getServerSession();\n"
            "  if (!session) return new Response(null, { status: 401 });\n"
            "  await prisma.post.delete({ where: { id: params.id } });\n"
            "  return new Response(null);\n}\n"
            "export async function PUT(request, { params }) {\n"
            "  const session = await getServerSession();\n"
            "  if (!session) return new Response(null, { status: 401 });\n"
            "  const body = await request.json();\n"
            "  await prisma.post.update({ where: { id: params.id, authorId: session.user.id }, "
            "data: { title: body.title } });\n  return new Response(null);\n}\n")
    found = _scan(tmp_path, {"app/api/posts/[id]/route.js": code,
                             "package.json": '{"dependencies": {"next": "14.0.0"}}'},
                  routes_nextjs.discover)
    owned = [f for f in found if f.check_id == "JS-AUTHZ-004"]
    assert len(owned) == 1 and "DELETE" in owned[0].description, [f.description for f in found]
    assert not [f for f in found if f.check_id == "JS-AUTHZ-005"]


# -- mass assignment ----------------------------------------------------------

@pytest.mark.parametrize("body,expected", [
    ("await User.create(req.body);", "review"),
    ("await new User(req.body).save();", "review"),
    ("await User.create({ ...req.body, name: 'x' });", "review"),
    ("await User.findByIdAndUpdate(req.user.id, req.body);", None),
    ("await User.findOneAndUpdate({ _id: req.user.id }, { $set: req.body });", "review"),
    ("const u = await User.findById(req.user.id);\nObject.assign(u, req.body);\nawait u.save();", "review"),
    ("const u = await User.findById(req.user.id);\nu.set(req.body);\nawait u.save();", "review"),
    ("const data = req.body;\nawait User.create(data);", "review"),
    ("await User.create({ name: req.body.name, email: req.body.email });", None),
    ("const { name, email } = req.body;\nawait User.create({ name, email });", None),
    ("await User.create(_.pick(req.body, ['name']));", None),
    ("await User.create(z.object({ name: z.string() }).parse(req.body));", None),
    ("await User.create(z.object({ name: z.string() }).passthrough().parse(req.body));", "review"),
    ("const data = clean(req.body);\nawait User.create(data);", "review"),
    ("const { role, ...rest } = req.body;\nawait User.create(rest);", "review"),
    ("delete req.body.role;\nawait User.create(req.body);", "review"),
    ("const schema = require('./s');\nawait User.create(schema.parse(req.body));", "review"),
])
def test_mass(tmp_path, js_mode, body, expected):
    head = "const _ = require('lodash');\nconst { z } = require('zod');\nconst { clean } = require('cleaner');\n"
    findings = _express(tmp_path, head + _route(body, "put", path="/me"))
    # `req.user.id` with the body as the data needs a flow from the body
    if body.startswith("await User.findByIdAndUpdate(req.user.id"):
        expected = "review"
    _expect(findings, "JS-AUTHZ-005", expected, js_mode)


def test_first_party_picker(tmp_path, js_mode):
    head = "function pickName(b) { return { name: b.name }; }\n"
    _expect(_express(tmp_path, head + _route("await User.create(pickName(req.body));", "post")),
            "JS-AUTHZ-005", None, js_mode)


def test_nest_dto(tmp_path, js_mode):
    controller = "  @Post()\n  create(@Body() dto: any) { return this.orders.create(dto); }\n"
    service = "  create(dto) { return this.repo.save(dto); }\n"
    _expect(_nest(tmp_path, controller, service), "JS-AUTHZ-005", "review", js_mode)


def test_nest_whitelist_pipe(tmp_path, js_mode):
    controller = "  @Post()\n  create(@Body() dto: CreateOrder) { return this.orders.create(dto); }\n"
    controller = controller
    extra = {"main.ts": "import { ValidationPipe } from '@nestjs/common';\n"
                        "async function main() { app.useGlobalPipes(new ValidationPipe({ whitelist: true })); }\n",
             "create.dto.ts": "import { IsInt } from 'class-validator';\n"
                              "export class CreateOrder {\n  @IsInt() total: number;\n}\n"}
    files_head = "import { CreateOrder } from './create.dto';\n"
    service = "  create(dto) { return this.repo.save(dto); }\n"
    extra["orders.controller.ts"] = (_NEST_HEAD + files_head + "import { OrdersService } from './orders.service';\n"
                                     "@Controller('orders')\nexport class OrdersController {\n"
                                     "  constructor(private readonly orders: OrdersService) {}\n" + controller + "}\n")
    _expect(_nest(tmp_path, controller, service, extra), "JS-AUTHZ-005", None, js_mode)


# -- exposure -----------------------------------------------------------------

@pytest.mark.parametrize("body,expected", [
    ("res.json(await User.findById(req.user.id));", "review"),
    ("const u = await User.findById(req.user.id);\nres.status(200).json({ user: u });", "review"),
    ("const users = await User.find().lean();\nres.send(users);", "review"),
    ("const u = await User.create({ name: req.body.name });\nres.json(u);", "review"),
    ("res.json(await User.findById(req.user.id).select('-password'));", None),
    ("res.json(await User.findById(req.user.id).select('name email'));", None),
    ("res.json(await User.findById(req.user.id, '-password'));", None),
    ("const u = await User.findById(req.user.id);\nres.json({ name: u.name });", None),
    ("const u = await User.findById(req.user.id).lean();\nconst { password, ...safe } = u;\nres.json(safe);", None),
    ("const u = await User.findById(req.user.id);\nu.password = undefined;\nres.json(u);", None),
    ("const u = await User.findById(req.user.id);\nres.json(toDto(u));", None),
    ("res.json(await Order.findById(req.params.id));", None),
    ("res.json(await User.countDocuments());", None),
])
def test_exposure(tmp_path, js_mode, body, expected):
    head = "function toDto(u) { return { name: u.name }; }\n"
    _expect(_express(tmp_path, head + _route(body, "get", path="/me")), "JS-AUTHZ-006", expected, js_mode)


@pytest.mark.parametrize("schema,expected", [
    ("const s = new mongoose.Schema({ password: { type: String, select: false } });\n", None),
    ("const s = new mongoose.Schema({ password: String });\ns.set('toJSON', { transform: f });\n", "review"),
    ("const s = new mongoose.Schema({ password: String });\ns.methods.toJSON = function () { return {}; };\n", None),
    ("const s = new mongoose.Schema({ resetToken: String });\n", "review"),
    ("const s = new mongoose.Schema({ tokenCount: Number, fileHashAt: Date });\n", None),
])
def test_exposure_schema(tmp_path, js_mode, schema, expected):
    code = schema + "const M = mongoose.model('Thing', s);\n" + _route("res.json(await M.find());", "get")
    _expect(_express(tmp_path, code), "JS-AUTHZ-006", expected, js_mode)


def test_exposure_populate_and_prisma_include(tmp_path, js_mode):
    code = ("const Post = mongoose.model('Post', new mongoose.Schema({ author: { type: 1, ref: 'User' } }));\n"
            + _route("res.json(await Post.find().populate('author'));", "get"))
    _expect(_express(tmp_path, code), "JS-AUTHZ-006", "review", js_mode)


@pytest.mark.parametrize("query,expected", [
    ("prisma.user.findMany()", "review"),
    ("prisma.user.findMany({ select: { id: true, name: true } })", None),
    ("prisma.user.findMany({ omit: { password: true } })", None),
    ("prisma.post.findMany({ include: { author: true } })", "review"),
    ("prisma.post.findMany({ include: { author: { select: { name: true } } } })", None),
])
def test_exposure_prisma(tmp_path, js_mode, query, expected):
    head = "const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();\n"
    schema = ("model User {\n  id Int @id\n  name String\n  password String\n  posts Post[]\n}\n"
              "model Post {\n  id Int @id\n  author User\n}\n")
    findings = _express(tmp_path, head + _route(f"res.json(await {query});", "get"), {"prisma/schema.prisma": schema})
    _expect(findings, "JS-AUTHZ-006", expected, js_mode)


def test_exposure_without_a_schema(tmp_path, js_mode):
    code = ("const express = require('express');\nconst { User, Widget } = require('./models');\n"
            "const app = express();\n"
            + _route("res.json(await User.findByPk(req.params.id));", "get", path="/u/:id")
            + _route("res.json(await Widget.findByPk(req.params.id));", "get", path="/w/:id"))
    files = {"server.js": code, "models.js": "const { Sequelize } = require('sequelize');\nmodule.exports = load();\n"}
    found = [f for f in _scan(tmp_path, files) if f.check_id == "JS-AUTHZ-006"]
    assert len(found) == 1 and found[0].confidence == "REVIEW", found


@pytest.mark.parametrize("query,expected", [
    ("db.select().from(users)", "review"),
    ("db.query.users.findMany()", "review"),
    ("db.select({ id: users.id }).from(users)", None),
    ("db.query.users.findMany({ columns: { id: true } })", None),
])
def test_exposure_drizzle(tmp_path, js_mode, query, expected):
    head = ("const { drizzle } = require('drizzle-orm/node-postgres');\nconst db = drizzle(url);\n"
            "const { users } = require('./schema');\n")
    schema = ("const { pgTable, text } = require('drizzle-orm/pg-core');\n"
              "const users = pgTable('users', { id: text(), passwordHash: text() });\nmodule.exports = { users };\n")
    findings = _express(tmp_path, head + _route(f"res.json(await {query});", "get"), {"schema.js": schema})
    _expect(findings, "JS-AUTHZ-006", expected, js_mode)


def test_models_or_model_is_one_model(tmp_path, js_mode):
    code = ("const M = mongoose.models.Thing || mongoose.model('Thing', new mongoose.Schema({ a: String, role: String }));\n"
            + _route("await M.create(req.body);", "post"))
    _expect(_express(tmp_path, code), "JS-AUTHZ-005", "review", js_mode)


def test_reading_a_parameter_is_no_param_callback(tmp_path, js_mode):
    code = _route("await Order.findByIdAndDelete(req.param('id', 0));")
    _expect(_express(tmp_path, code), "JS-AUTHZ-004", "review", js_mode)


def test_a_name_that_feeds_itself_ends(tmp_path, js_mode):
    steps = "".join(f"q = wrap(q, q.a{n}, q);\n" for n in range(40))
    code = _route("let q = req.query;\n" + steps + "await Order.findByIdAndDelete(req.params.id, q);\n"
                  "await Order.create(q);")
    _expect(_express(tmp_path, code), "JS-AUTHZ-004", "review", js_mode)


# -- a field written on the context or the request --------------------------------

_KOA_HEAD = ("const Koa = require('koa');\nconst Router = require('@koa/router');\n"
             "const mongoose = require('mongoose');\nconst app = new Koa();\nconst router = new Router();\n"
             "const User = mongoose.model('User', new mongoose.Schema({ name: String, role: String }));\n"
             "const Order = mongoose.model('Order', new mongoose.Schema({ owner: String, total: Number }));\n"
             "const login = async (ctx, next) => { if (!ctx.session.user) ctx.throw(401); "
             "ctx.state.user = ctx.session.user; await next(); };\n")


def _koa(tmp_path, body, verb="del"):
    code = (_KOA_HEAD + f"router.{verb}('/orders/:id', login, async (ctx) => {{\n{body}\n}});\n"
            "app.use(router.routes());\n")
    return _scan(tmp_path, {"server.js": code}, routes_koa.discover)


def test_a_response_field_does_not_hide_the_context(tmp_path, js_mode):
    body = ("const o = await Order.findById(ctx.params.id);\nif (o.owner !== ctx.state.user.id) ctx.throw(403);\n"
            "await o.deleteOne();\nctx.body = { ok: 1 };")
    _expect(_koa(tmp_path, body), "JS-AUTHZ-004", None, js_mode)


def test_a_response_field_does_not_hide_a_delete_by_id(tmp_path, js_mode):
    found = [f for f in _koa(tmp_path, "await Order.findByIdAndDelete(ctx.params.id);\nctx.status = 204;")
             if f.check_id == "JS-AUTHZ-004"]
    assert len(found) == 1, found


def test_a_response_field_does_not_hide_the_body(tmp_path, js_mode):
    findings = _koa(tmp_path, "await User.create(ctx.request.body);\nctx.body = 1;", "post")
    _expect(findings, "JS-AUTHZ-005", "review", js_mode)


def test_a_field_on_the_request_does_not_hide_the_body(tmp_path, js_mode):
    code = _route("req.started = Date.now();\nawait User.create(req.body);\nres.end();", "post")
    _expect(_express(tmp_path, code), "JS-AUTHZ-005", "review", js_mode)


# -- ownership is never certain ------------------------------------------------

def _owned(findings):
    return [f for f in findings if f.check_id == "JS-AUTHZ-004"]


def _real(tmp_path, code, extra=None):
    """With the login engine of the analyzers, which also says what runs in front of a route."""
    return _scan(tmp_path, {"server.js": _HEAD + code, **(extra or {})}, resolve=auth.resolve)


def test_a_delete_by_id_of_an_owned_record_is_high_review(tmp_path, js_mode):
    found = _owned(_express(tmp_path, _route("await Order.findByIdAndDelete(req.params.id);")))
    assert len(found) == 1 and found[0].confidence == "REVIEW" and found[0].severity == "high", found
    assert "was found" in found[0].description


_DELETE = "await Order.findByIdAndDelete(req.params.id);\nres.end();"
_ADMIN = ("function requireAdmin(req, res, next) {\n"
          "  if (req.user.role !== 'admin') return res.sendStatus(403);\n  next();\n}\n")


@pytest.mark.parametrize("code", [
    _ADMIN + "const r = express.Router();\nr.delete('/:id', async (req, res) => {\n" + _DELETE
    + "\n});\napp.use('/admin/orders', login, requireAdmin, r);\n",
    _ADMIN + "const r = express.Router();\nr.use(login);\nr.use(requireAdmin);\n"
    "r.delete('/:id', async (req, res) => {\n" + _DELETE + "\n});\napp.use('/admin/orders', r);\n",
    _ADMIN + "app.use(login);\napp.use('/orders', requireAdmin);\n" + _route(_DELETE, guard=""),
    "function gate(req, res, next) { if (!req.session.user || !req.session.user.isAdmin) return res.sendStatus(403); "
    "next(); }\n" + _route(_DELETE, guard="gate, "),
])
def test_a_role_check_in_front_of_the_route_is_seen(tmp_path, js_mode, code):
    found = _owned(_real(tmp_path, code))
    assert len(found) == 1 and found[0].severity == "low" and "role check" in found[0].description, \
        [f.description for f in found]


@pytest.mark.parametrize("code", [
    "const own = async ({ params, user }, res, next) => {\n"
    "  const o = await Order.findOne({ _id: params.id, owner: user.id });\n"
    "  if (!o) return res.sendStatus(404);\n  next();\n};\napp.use('/orders/:id', login, own);\n" + _route(_DELETE),
    "async function own(req, res, done) {\n  const o = await Order.findById(req.params.id);\n"
    "  if (o.owner !== req.user.id) return res.sendStatus(403);\n  done();\n}\n"
    "const r = express.Router();\nr.use('/:id', login, own);\nr.delete('/:id', async (req, res) => {\n" + _DELETE
    + "\n});\napp.use('/orders', r);\n",
])
def test_ownership_checked_in_front_of_the_route_is_seen(tmp_path, js_mode, code):
    found = _owned(_real(tmp_path, code))
    assert not found, [f.description for f in found]


def test_ownership_checked_in_a_fastify_hook(tmp_path, js_mode):
    code = ("const fastify = require('fastify')();\nconst mongoose = require('mongoose');\n"
            "const Order = mongoose.model('Order', new mongoose.Schema({ owner: String }));\n"
            "const load = async (request, reply) => {\n  const o = await Order.findById(request.params.id);\n"
            "  if (o.owner !== request.user.id) return reply.code(403).send();\n};\n"
            "fastify.delete('/o/:id', { preHandler: [load] }, async (request, reply) => {\n"
            "  await Order.findByIdAndDelete(request.params.id);\n  return 1;\n});\n")
    found = _owned(_scan(tmp_path, {"server.js": code}, routes_fastify.discover))
    assert not found, [f.description for f in found]


_COMPARE_WITH = ("const o = await Order.findById(req.params.id);\nif (o.owner !== {}) return res.sendStatus(403);\n"
                 "await o.deleteOne();\nres.end();")


@pytest.mark.parametrize("head,body", [
    ("", _COMPARE_WITH.format("res.locals.user.id")),
    ("", _COMPARE_WITH.format("req.decoded.id")),
    ("", _COMPARE_WITH.format("req.oidc.user.sub")),
    ("async function whoami(req) { const s = await Order.findOne({ sid: req.cookies.sid }); return s.person; }\n",
     "const me = await whoami(req);\n" + _COMPARE_WITH.format("me.id")),
    ("const { als } = require('./context');\n", _COMPARE_WITH.format("als.getStore().userId")),
    ("const { getServerSession } = require('next-auth');\nconst mine = () => getServerSession(options);\n",
     "const s = await mine();\n" + _COMPARE_WITH.format("s.user.id")),
])
def test_the_user_under_another_name(tmp_path, js_mode, head, body):
    found = _owned(_express(tmp_path, head + _route(body)))
    assert not found, [f.description for f in found]


def test_the_user_in_a_hono_context_variable(tmp_path, js_mode):
    code = ("import { Hono } from 'hono';\nimport mongoose from 'mongoose';\nconst app = new Hono();\n"
            "const Order = mongoose.model('Order', new mongoose.Schema({ owner: String }));\n"
            "app.delete('/o/:id', async (c) => {\n  const o = await Order.findById(c.req.param('id'));\n"
            "  if (o.owner !== c.var.jwtPayload.sub) return c.text('no', 403);\n  await o.deleteOne();\n"
            "  return c.text('ok');\n});\n")
    found = _owned(_scan(tmp_path, {"server.ts": code}, routes_hono.discover))
    assert not found, [f.description for f in found]


def test_an_app_that_keeps_the_user_in_res_locals_is_quiet(tmp_path, js_mode):
    head = ("const jwt = require('jsonwebtoken');\n"
            "app.use((req, res, next) => { res.locals.user = jwt.verify(req.headers.authorization, 'k'); next(); });\n")
    code = "".join(f"app.put('/o{n}/:id', async (req, res) => {{\n"
                   "  await Order.updateOne({ _id: req.params.id, owner: res.locals.user.id }, "
                   "{ total: req.body.total });\n  res.end();\n});\n" for n in range(12))
    assert not _owned(_express(tmp_path, head + code))


@pytest.mark.parametrize("setup", [
    "const s2 = new mongoose.Schema({ owner: String });\ns2.pre('deleteOne', function () { this.where(scope()); });\n",
    "mongoose.plugin(require('./tenant-plugin'));\n",
    "const pool = require('./pool');\napp.use(async (req, res, next) => {\n"
    "  await pool.query(`SET LOCAL app.current_user_id = '1'`);\n  next();\n});\n",
    "const Item = require('./item');\nItem.addHook('beforeBulkDestroy', (o) => { o.where.userId = current(); });\n",
])
def test_scoping_in_the_data_layer_is_named(tmp_path, js_mode, setup):
    found = _owned(_express(tmp_path, setup + _route("await Order.deleteOne({ _id: req.params.id });")))
    assert len(found) == 1 and found[0].severity == "medium" and "may limit the records" in found[0].description, \
        [f.description for f in found]


def test_records_nobody_owns_are_one_review_for_each_model(tmp_path, js_mode):
    head = ("const Category = mongoose.model('Category', new mongoose.Schema({ title: String }));\n"
            "const Tag = mongoose.model('Tag', new mongoose.Schema({ color: String }));\n")
    code = "".join(_route(f"await {model}.findByIdAndDelete(req.params.id);", path=f"/{model}{n}/:id")
                   for model in ("Category", "Tag") for n in range(3))
    found = _owned(_express(tmp_path, head + code))
    assert len(found) == 2, [f.description for f in found]
    assert all(f.severity == "medium" and f.confidence == "REVIEW" and "3 routes" in f.description for f in found)
    assert "no field that names a user" in found[0].description


def test_logout_by_the_session_cookie_is_not_high(tmp_path, js_mode):
    head = "const Session = mongoose.model('Session', new mongoose.Schema({ userId: String }));\n"
    body = "await Session.findByIdAndDelete(req.cookies.sessionId);\nres.end();"
    found = _owned(_express(tmp_path, head + _route(body, "post", path="/logout")))
    assert len(found) == 1 and found[0].severity == "medium" and "cookie" in found[0].description


# -- a check that does not decide the write ------------------------------------

_LOAD = "const o = await Order.findById(req.params.id);\n"
_GO = "\nawait o.deleteOne();\nres.end();"


@pytest.mark.parametrize("head,body", [
    ("", _LOAD + "console.log(o.owner === req.user.id ? 'owner' : 'other');" + _GO),
    ("function isMine(o, user) { return o.owner === user.id; }\n",
     _LOAD + "const label = isMine(o, req.user) ? 'you' : 'them';\nconsole.log(label);" + _GO),
    ("", "const mine = await Order.exists({ _id: req.params.id, owner: req.user.id });\nconsole.log(mine);\n"
     "await Order.findByIdAndDelete(req.params.id);"),
    ("", _LOAD + "if (o.owner !== req.user.id) { res.status(200); }" + _GO),
    ("", _LOAD + "if (o.owner !== req.user.id) { res.sendStatus(403); }" + _GO),
    ("", _LOAD + "if (o.owner !== req.user.id) {\n  console.log('not yours');\n}" + _GO),
    ("async function removeOrder(id) { return Order.findByIdAndDelete(id); }\n",
     "const o = await removeOrder(req.params.id);\nif (o.owner !== req.user.id) return res.sendStatus(403);"),
    # the owner is refused and the others get through
    ("", _LOAD + "if (o.owner === req.user.id) return res.status(400).send('not your own');\no.total = 0;\n"
     "await o.save();"),
    ("", _LOAD + "if (o.voters.includes(req.user.id)) return res.status(400).send('already');\n"
     "await Order.findByIdAndUpdate(req.params.id, { total: 0 });"),
    ("", "const mine = await Order.findOne({ _id: req.params.id, owner: req.user.id });\n"
     "if (mine) return res.sendStatus(400);\nawait Order.findByIdAndDelete(req.params.id);"),
    # the user may be replaced by the request
    ("", "let userId = req.user.id;\nif (req.body.userId) userId = req.body.userId;\n"
     "await Order.deleteOne({ _id: req.params.id, owner: userId });"),
    ("", "let o;\ntry { o = await Order.findById(req.params.id); } catch (e) { return res.end(); }" + _GO),
])
def test_a_comparison_that_decides_nothing_is_no_check(tmp_path, js_mode, head, body):
    found = _owned(_express(tmp_path, head + _route(body)))
    assert len(found) == 1 and found[0].severity != "low", [f.description for f in found]


@pytest.mark.parametrize("head,body", [
    ("", _LOAD + "if (o.owner !== req.user.id) return res.sendStatus(404);" + _GO),
    ("", _LOAD + "if (!o || o.owner !== req.user.id) throw new Error('no');" + _GO),
    ("", _LOAD + "if (o.owner !== req.user.id) {\n  return res.sendStatus(403);\n}" + _GO),
    ("", _LOAD + "if (!(o.owner === req.user.id)) return res.sendStatus(403);" + _GO),
    ("", _LOAD + "if (o.members.indexOf(req.user.id) === -1) return res.sendStatus(403);" + _GO),
    ("", _LOAD + "if (o.owner === req.user.id) {\n  await o.deleteOne();\n} else {\n  res.sendStatus(403);\n}"),
    ("function isMine(o, user) { return o.owner === user.id; }\n",
     _LOAD + "if (!isMine(o, req.user)) return res.sendStatus(403);" + _GO),
    ("", "const mine = await Order.exists({ _id: req.params.id, owner: req.user.id });\n"
     "if (!mine) return res.sendStatus(404);\nawait Order.findByIdAndDelete(req.params.id);"),
    ("", "const o = await Order.findOne({ _id: req.params.id, owner: req.user.id });\nawait o.deleteOne();"),
    ("async function mine(id, user) { return Order.findOne({ _id: id, owner: user.id }); }\n",
     "if (!(await mine(req.params.id, req.user))) return res.sendStatus(404);\n"
     "await Order.findByIdAndDelete(req.params.id);"),
    ("async function assertMine(id, user) {\n  const n = await Order.countDocuments({ _id: id, owner: user.id });\n"
     "  if (n === 0) throw new Error('no');\n}\n",
     "await assertMine(req.params.id, req.user);\nawait Order.findByIdAndDelete(req.params.id);"),
    ("", "let owner;\nowner = req.user.id;\nawait Order.deleteOne({ _id: req.params.id, owner });"),
])
def test_a_check_that_decides_the_write_is_quiet(tmp_path, js_mode, head, body):
    found = _owned(_express(tmp_path, head + _route(body)))
    assert not found, [f.description for f in found]


# -- writes by id that were silent ----------------------------------------------

_PG = "const { Pool } = require('pg');\nconst pool = new Pool();\n"


def test_a_value_written_by_sql_picks_no_record(tmp_path, js_mode):
    body = ("await pool.query('UPDATE orders SET total = $1, updated_by = $2 WHERE id = $3', "
            "[req.body.total, req.user.id, req.params.id]);")
    assert len(_owned(_express(tmp_path, _PG + _route(body, "put")))) == 1


def test_a_question_mark_filter_on_the_user_is_quiet(tmp_path, js_mode):
    head = "const mysql = require('mysql2');\nconst db = mysql.createConnection({});\n"
    body = "db.query('UPDATE orders SET total = ? WHERE id = ? AND user_id = ?', [1, req.params.id, req.user.id]);"
    assert not _owned(_express(tmp_path, head + _route(body, "put")))


@pytest.mark.parametrize("sql,values,expected", [
    ("DELETE FROM orders WHERE id = $1", "[req.params.id]", 1),
    ("DELETE FROM orders WHERE id = $1 AND user_id = $2", "[req.params.id, req.user.id]", 0),
])
def test_sql_through_a_wrapper(tmp_path, js_mode, sql, values, expected):
    db = _PG + "module.exports = { query: (text, params) => pool.query(text, params) };\n"
    code = "const db = require('./db');\n" + _route(f"await db.query('{sql}', {values});")
    found = _owned(_express(tmp_path, code, {"db.js": db}))
    assert len(found) == expected, [f.description for f in found]


def test_save_with_an_id_is_a_write_by_that_id(tmp_path, js_mode):
    head = ("const { DataSource } = require('typeorm');\nconst ds = new DataSource({});\n"
            "const repo = ds.getRepository('Order');\n")
    body = "await repo.save({ id: req.params.id, total: req.body.total });"
    found = _owned(_express(tmp_path, head + _route(body, "put")))
    assert len(found) == 1 and "changed" in found[0].description, [f.description for f in found]


@pytest.mark.parametrize("controller,service", [
    ("  @Delete(':id')\n  remove(@Param('id', ParseIntPipe) id: number) { return this.orders.remove(id); }\n",
     "  remove(id: number) { return this.repo.delete(id); }\n"),
    ("  @Delete(':id')\n  remove(@Param('id') id: string) { return this.orders.remove(+id); }\n",
     "  remove(id: number) { return this.repo.delete(id); }\n"),
])
def test_a_converted_id_is_still_the_clients(tmp_path, js_mode, controller, service):
    found = _owned(_nest(tmp_path, controller, service))
    assert len(found) == 1, [f.description for f in found]


def test_a_unary_plus_id_is_still_the_clients(tmp_path, js_mode):
    head = "const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();\n"
    body = "await prisma.order.delete({ where: { id: +req.params.id } });"
    assert len(_owned(_express(tmp_path, head + _route(body)))) == 1


# -- mass assignment that was silent or said too much --------------------------

_MINE = "const u = await User.findById(req.user.id);\n"


@pytest.mark.parametrize("body,expected", [
    (_MINE + "for (const k in req.body) u[k] = req.body[k];\nawait u.save();", "review"),
    (_MINE + "Object.keys(req.body).forEach((k) => { u[k] = req.body[k]; });\nawait u.save();", "review"),
    (_MINE + "for (const k of Object.keys(req.body)) {\n  if (k !== 'role') u[k] = req.body[k];\n}\n"
     "await u.save();", "review"),
    (_MINE + "for (const k of ['name']) u[k] = req.body[k];\nawait u.save();", None),
    ("Object.assign(req.user, req.body);\nawait req.user.save();", "review"),
    ("await req.user.update(req.body);", "review"),
    ("const { user } = req.body;\nawait User.create(user);", "review"),
    ("const { name, role } = req.body;\nawait User.create({ name, role });", "review"),
    ("await User.create(_.pick(req.body, ['name', 'role']));", "review"),
    ("await User.create(z.object({ name: z.string(), role: z.string() }).parse(req.body));", "review"),
    ("if (req.user.role !== 'admin') return res.sendStatus(403);\nconst { name, role } = req.body;\n"
     "await User.create({ name, role });", None),
    ("const { error, value } = Joi.object({ name: Joi.string() }).unknown().validate(req.body);\n"
     "await User.create(value);", "review"),
    ("const r = z.object({ name: z.string() }).passthrough().safeParse(req.body);\nawait User.create(r.data);",
     "review"),
    ("await Todo.create(req.body);", "review"),
])
def test_mass_by_other_ways(tmp_path, js_mode, body, expected):
    head = ("const _ = require('lodash');\nconst { z } = require('zod');\nconst Joi = require('joi');\n"
            "const Todo = mongoose.model('Todo', new mongoose.Schema({ title: String, done: Boolean }));\n")
    _expect(_express(tmp_path, head + _route(body, "put", path="/me")), "JS-AUTHZ-005", expected, js_mode)


def test_knex_update_takes_the_body_as_data(tmp_path, js_mode):
    head = "const knex = require('knex')({ client: 'pg' });\n"
    body = "await knex('users').where({ id: req.user.id }).update(req.body);"
    found = _expect(_express(tmp_path, head + _route(body, "put", path="/me")), "JS-AUTHZ-005", "review", js_mode)
    assert "params" not in found.description


def test_a_key_written_after_the_spread_is_not_the_clients(tmp_path, js_mode):
    body = "await User.create({ ...req.body, role: 'user' });"
    found = _expect(_express(tmp_path, _route(body, "post", path="/u")), "JS-AUTHZ-005", "review", js_mode)
    assert found.severity == "medium" and "check whether the client can set it" not in found.description


def test_a_closed_body_schema_counts_for_its_own_route_only(tmp_path, js_mode):
    code = ("const fastify = require('fastify')();\nconst mongoose = require('mongoose');\n"
            "const User = mongoose.model('User', new mongoose.Schema({ name: String, role: String }));\n"
            "fastify.post('/a', { schema: { body: { type: 'object', additionalProperties: false, "
            "properties: {} } } }, async (request) => { await User.create(request.body); return 1; });\n"
            "fastify.post('/users', { schema: { body: { type: 'object', properties: {} } } }, async (request) => "
            "{ await User.create(request.body); return 1; });\n")
    found = [f for f in _scan(tmp_path, {"server.js": code}, routes_fastify.discover)
             if f.check_id == "JS-AUTHZ-005"]
    assert len(found) == 1 and found[0].confidence == "REVIEW" and "/users" in found[0].description, found


def test_unread_middleware_before_the_write_is_review(tmp_path, js_mode):
    head = "const body = require('./missing');\n"
    code = head + _route("await User.create(req.body);", "post", guard="login, body(UserInput), ", path="/u")
    _expect(_express(tmp_path, code), "JS-AUTHZ-005", "review", js_mode)


def test_a_setting_in_a_comment_is_no_setting(tmp_path, js_mode):
    controller = "  @Post()\n  create(@Body() dto: any) { return this.orders.create(dto); }\n"
    service = "  create(dto) { return this.repo.save(dto); }\n"
    extra = {"main.ts": "import { ValidationPipe } from '@nestjs/common';\nasync function main() {\n"
                        "  app.useGlobalPipes(new ValidationPipe({ transform: true /* whitelist: true */ }));\n}\n"}
    _expect(_nest(tmp_path, controller, service, extra), "JS-AUTHZ-005", "review", js_mode)


def test_a_validator_that_lets_unknown_fields_through(tmp_path, js_mode):
    code = ("import { Hono } from 'hono';\nimport { zValidator } from '@hono/zod-validator';\n"
            "import { z } from 'zod';\nimport mongoose from 'mongoose';\nconst app = new Hono();\n"
            "const User = mongoose.model('User', new mongoose.Schema({ name: String, role: String }));\n"
            "app.post('/u', zValidator('json', z.object({ name: z.string() }).passthrough()), async (c) => {\n"
            "  await User.create(c.req.valid('json'));\n  return c.text('ok');\n});\n")
    found = [f for f in _scan(tmp_path, {"server.ts": code}, routes_hono.discover) if f.check_id == "JS-AUTHZ-005"]
    assert len(found) == 1, found


# -- what is sent after it was picked, removed, saved or taken out --------------

_HASH = "const { hash } = require('bcrypt');\n"
_ID = "const u = await User.findById(req.user.id);\n"
_LEAN = "const u = await User.findById(req.user.id).lean();\n"


@pytest.mark.parametrize("body,expected", [
    ("res.json((await User.find()).map((u) => ({ id: u.id, name: u.name })));", None),
    ("const list = (await User.find()).map((u) => ({ id: u.id, name: u.name }));\nres.json(list);", None),
    ("res.json(await User.findById(req.user.id).then((u) => ({ name: u.name })));", None),
    ("res.json((await User.find().lean()).map(({ password, ...u }) => u));", None),
    ("res.json((await User.find()).map((u) => u));", "review"),
    ("res.json({ ...(await User.findById(req.user.id).lean()), password: undefined });", None),
    (_LEAN + "res.json({ ...u, password: null });", None),
    (_LEAN + "u.password = '***';\nres.json(u);", None),
    ("const users = await User.find().lean();\nusers.forEach((u) => delete u.password);\nres.json(users);", None),
    (_LEAN + "res.json(exclude(u, ['password']));", "review"),
    (_LEAN + "scrub(u);\nres.json(u);", "review"),
    ("const u = new User({ name: req.body.name, password: hash(req.body.password) });\nawait u.save();\n"
     "res.status(201).json(u);", "review"),
    (_ID + "u.name = 'x';\nconst saved = await u.save();\nres.json(saved);", "review"),
    ("User.find().then((users) => res.json(users));", "review"),
    ("User.find({}, (err, users) => { res.json(users); });", "review"),
    (_ID + "delete u.password;\nres.json(u);", "review"),
    (_ID + "const { password, ...safe } = u;\nres.json(safe);", "review"),
    (_ID + "res.json({ ...u._doc, token: 'x' });", "review"),
    (_ID + "res.json({ ...u.toObject(), password: undefined });", None),
    ("const users = await User.find();\nres.json(users[0]);", "review"),
    ("const [n, users] = await Promise.all([User.countDocuments(), User.find()]);\nres.json({ n, users });",
     "review"),
    ("const [n] = await Promise.all([User.countDocuments(), User.find()]);\nres.json({ n });", None),
])
def test_exposure_after_it_was_handled(tmp_path, js_mode, body, expected):
    head = (_HASH + "const { scrub } = require('./scrub');\n"
            "function exclude(o, keys) { for (const k of keys) delete o[k]; return o; }\n")
    _expect(_express(tmp_path, head + _route(body, "get", path="/me")), "JS-AUTHZ-006", expected, js_mode)


@pytest.mark.parametrize("setup,expected", [
    ("const s = new mongoose.Schema({ password: String }, { toJSON: { virtuals: true } });\n", "review"),
    ("const s = new mongoose.Schema({ password: String }, "
     "{ toJSON: { transform(d, r) { delete r.__v; return r; } } });\n", "review"),
    ("const s = new mongoose.Schema({ password: String }, "
     "{ toJSON: { transform(d, r) { delete r.password; return r; } } });\n", None),
    ("const s = new mongoose.Schema({ password: String });\ns.plugin(require('mongoose-unique-validator'));\n",
     "review"),
    ("const s = new mongoose.Schema({ password: String });\ns.set('toJSON', { virtuals: true });\n", "review"),
])
def test_only_a_transform_that_removes_the_field_hides_it(tmp_path, js_mode, setup, expected):
    code = setup + "const M = mongoose.model('Thing', s);\n" + _route("res.json(await M.find());", "get")
    _expect(_express(tmp_path, code), "JS-AUTHZ-006", expected, js_mode)


def test_select_false_keeps_nothing_back_from_a_record_just_made(tmp_path, js_mode):
    code = ("const Acc = mongoose.model('Acc', new mongoose.Schema({ name: String, "
            "password: { type: String, select: false } }));\n"
            + _route("res.json(await Acc.create({ name: req.body.name, password: req.body.password }));", "post"))
    _expect(_express(tmp_path, code), "JS-AUTHZ-006", "review", js_mode)


def test_a_second_model_of_the_name_hides_nothing_for_the_first(tmp_path, js_mode):
    code = ("const legacy = mongoose.createConnection('x').model('User', "
            "new mongoose.Schema({ password: { type: String, select: false } }));\n"
            + _route("res.json(await User.findById(req.user.id));", "get", path="/me"))
    _expect(_express(tmp_path, code), "JS-AUTHZ-006", "review", js_mode)


_SEQ = ("const { Sequelize } = require('sequelize');\nconst db = new Sequelize('x');\n"
        "const Person = db.define('Person', { name: 1, passwordHash: 1 });\n"
        "const Post = db.define('Post', { title: 1 });\nPost.belongsTo(Person);\n")


@pytest.mark.parametrize("body,expected", [
    ("res.json(await Post.findAll({ include: [Person] }));", "review"),
    ("res.json(await Post.findAll({ include: [{ model: Person }] }));", "review"),
    ("res.json(await Post.findAll({ include: [{ model: Person, attributes: ['name'] }] }));", None),
    ("const { rows, count } = await Person.findAndCountAll();\nres.json({ rows, count });", "review"),
])
def test_exposure_of_related_and_counted_records(tmp_path, js_mode, body, expected):
    _expect(_express(tmp_path, _SEQ + _route(body, "get")), "JS-AUTHZ-006", expected, js_mode)


@pytest.mark.parametrize("query,expected", [
    ("prisma.post.findMany({ include: { comments: { include: { author: true } } } })", "review"),
    ("prisma.post.findMany({ select: { id: true, author: true } })", "review"),
    ("prisma.post.findMany({ select: { id: true, author: { select: { name: true } } } })", None),
])
def test_exposure_prisma_relations(tmp_path, js_mode, query, expected):
    head = "const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();\n"
    schema = ("model User {\n  id Int @id\n  password String\n  posts Post[]\n}\n"
              "model Post {\n  id Int @id\n  author User\n  comments Comment[]\n}\n"
              "model Comment {\n  id Int @id\n  author User\n}\n")
    findings = _express(tmp_path, head + _route(f"res.json(await {query});", "get"), {"prisma/schema.prisma": schema})
    _expect(findings, "JS-AUTHZ-006", expected, js_mode)


def test_a_record_returned_by_an_insert(tmp_path, js_mode):
    head = ("const { drizzle } = require('drizzle-orm/node-postgres');\n"
            "const { pgTable, text } = require('drizzle-orm/pg-core');\nconst db = drizzle('x');\n"
            "const users = pgTable('users', { id: text(), passwordHash: text() });\n")
    body = "const [u] = await db.insert(users).values({ id: '1' }).returning();\nres.json(u);"
    _expect(_express(tmp_path, head + _route(body, "get")), "JS-AUTHZ-006", "review", js_mode)


def test_a_knex_users_table_is_review(tmp_path, js_mode):
    head = "const knex = require('knex')({ client: 'pg' });\n"
    body = "res.json(await knex('users').select('*'));"
    _expect(_express(tmp_path, head + _route(body, "get")), "JS-AUTHZ-006", "review", js_mode)


def test_other_records_of_the_route_are_named(tmp_path, js_mode):
    head = "const Key = mongoose.model('Key', new mongoose.Schema({ apiKey: String }));\n"
    body = "res.json({ me: await User.findById(req.user.id), keys: await Key.find() });"
    found = _expect(_express(tmp_path, head + _route(body, "get")), "JS-AUTHZ-006", "review", js_mode)
    assert "User" in found.description and "Key" in found.description


# -- places that are close together ---------------------------------------------

def test_a_refusal_on_the_line_of_the_write_is_a_check(tmp_path, js_mode):
    code = ("app.delete('/o/:id', login, async (req, res) => { const o = await Order.findById(req.params.id); "
            "if (o.owner !== req.user.id) return res.sendStatus(403); await o.deleteOne(); res.end(); });\n")
    assert not _owned(_express(tmp_path, code))


def test_a_repository_that_updates_is_no_record(tmp_path, js_mode):
    controller = ("  @Patch(':id')\n  up(@Param('id') id: string, @Body() dto: any) "
                  "{ return this.orders.up(id, dto); }\n")
    service = "  up(id: string, dto: any) { return this.repo.update(id, dto); }\n"
    extra = {"orders.controller.ts": _NEST_HEAD.replace("Delete,", "Delete, Patch,")
             + "import { OrdersService } from './orders.service';\n@Controller('orders')\n"
             "export class OrdersController {\n  constructor(private readonly orders: OrdersService) {}\n"
             + controller + "}\n"}
    _expect(_nest(tmp_path, controller, service, extra), "JS-AUTHZ-005", "review", js_mode)


def test_a_prisma_record_is_plain_beside_a_model_of_its_name(tmp_path, js_mode):
    head = "const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();\n"
    body = "const u = await prisma.user.findUnique({ where: { id: 1 } });\nres.json({ ...u, password: undefined });"
    _expect(_express(tmp_path, head + _route(body, "get")), "JS-AUTHZ-006", None, js_mode)


# -- a new secret written to the field -------------------------------------------

_SECRETS = ("const bcrypt = require('bcrypt');\nconst jwt = require('jsonwebtoken');\n"
            "const MASK = '[hidden]';\n")


@pytest.mark.parametrize("body,expected", [
    (_ID + "u.password = await bcrypt.hash(req.body.password, 10);\nawait u.save();\nres.json(u);", "review"),
    (_ID + "u.password = jwt.sign({ id: u.id }, 'k');\nawait u.save();\nres.json(u);", "review"),
    ("const u = new User({ name: req.body.name });\nu.password = await bcrypt.hash(req.body.password, 10);\n"
     "await u.save();\nres.json(u);", "review"),
    (_ID + "u.password = req.body.password;\nawait u.save();\nres.json(u);", "review"),
    (_ID + "u.password = protect(u.password);\nres.json(u);", "review"),
    (_LEAN + "res.json({ ...u, password: await bcrypt.hash('x', 10) });", "review"),
    # these take it out
    (_ID + "u.password = null;\nres.json(u);", None),
    (_ID + "u.password = '';\nres.json(u);", None),
    (_ID + "u.password = MASK;\nres.json(u);", None),
    (_ID + "u.password = void 0;\nres.json(u);", None),
    (_LEAN + "res.json({ ...u, password: !!u.password });", None),
])
def test_a_new_secret_does_not_take_the_field_out(tmp_path, js_mode, body, expected):
    _expect(_express(tmp_path, _SECRETS + _route(body, "get", path="/me")), "JS-AUTHZ-006", expected, js_mode)


# -- what a check has to compare to tie a record ---------------------------------

_DEL = "await Order.findByIdAndDelete(req.params.id);\nres.end();"
_LOAD = "const o = await Order.findById(req.params.id);\n"
_AFTER = "await o.deleteOne();\nres.end();"
_HOOK = ("const jwt = require('jsonwebtoken');\nconst { Status } = require('./enums');\n"
         "const Session = mongoose.model('Session', new mongoose.Schema({ user: String, expiresAt: Date }));\n"
         "const ACTIVE = 'active';\n"
         "function extract(req) { return (req.headers.authorization || '').split(' ')[1]; }\n")
_DECODED = "  const decoded = jwt.verify(req.headers.authorization, 'k');\n"


@pytest.mark.parametrize("check", [
    "  if (req.session.csrfToken !== req.get('x-csrf-token')) return res.sendStatus(403);\n",
    "  if (req.session.ip !== req.ip) return res.sendStatus(401);\n",
    "  if (req.user.status !== ACTIVE) return res.sendStatus(403);\n",
    _DECODED + "  const s = await Session.findOne({ user: decoded.id, expiresAt: { $gt: Date.now() } });\n"
    "  if (!s) return res.sendStatus(401);\n",
    _DECODED + "  const u = await User.findOne({ _id: decoded.id, status: Status.ACTIVE });\n"
    "  if (!u) return res.sendStatus(401);\n",
    "  const token = extract(req);\n  const decoded = jwt.verify(token, 'k');\n"
    "  const u = await User.findOne({ _id: decoded.id, tokens: token });\n  if (!u) return res.sendStatus(401);\n",
])
def test_a_check_of_the_login_does_not_tie_a_record(tmp_path, js_mode, check):
    code = (_HOOK + "async function auth2(req, res, next) {\n  if (!req.session.user) return res.sendStatus(401);\n"
            "  req.user = req.session.user;\n" + check + "  next();\n}\n" + _route(_DEL, guard="login, auth2, "))
    found = _expect(_express(tmp_path, code), "JS-AUTHZ-004", "review", js_mode)
    assert found.severity == "high", found.description


@pytest.mark.parametrize("head,guard,body", [
    ("const restrictTo = (...roles) => (req, res, next) => {\n"
     "  if (!roles.includes(req.user.role)) return res.sendStatus(403);\n  next();\n};\n",
     "login, restrictTo('user', 'seller'), ", _DEL),
    ("const { SELLER } = require('./roles');\n"
     "function seller(req, res, next) { if (req.user.role !== SELLER) return res.sendStatus(403); next(); }\n",
     "login, seller, ", _DEL),
    ("const ALLOWED = ['user'];\n", "login, ",
     "if (!ALLOWED.includes(req.user.role)) return res.sendStatus(403);\n" + _DEL),
])
def test_a_role_check_through_a_list_or_a_constant_is_the_role_review(tmp_path, js_mode, head, guard, body):
    found = _expect(_express(tmp_path, head + _route(body, guard=guard)), "JS-AUTHZ-004", "review", js_mode)
    assert found.severity == "low" and "role check" in found.description, found.description


_OWN = ("function assertOwner(rec, user) { if (rec.owner !== user.id) throw new Error('no'); }\n"
        "async function checkOwner(rec, user) { if (rec.owner !== user.id) throw new Error('no'); }\n")


@pytest.mark.parametrize("body,expected", [
    # another record than the one written
    (_LOAD + "assertOwner(o, req.user);\nawait Product.findByIdAndUpdate(req.body.pid, { title: 'x' });\nres.end();",
     "review"),
    (_LOAD + "assertOwner(o, req.user);\n" + _AFTER, None),
    # a helper that is not awaited stops nothing
    (_LOAD + "checkOwner(o, req.user);\n" + _AFTER, "review"),
    (_LOAD + "await checkOwner(o, req.user);\n" + _AFTER, None),
    # a refusal that does not stop the handler
    (_LOAD + "if (o.owner !== req.user.id) {\n  next(new Error('no'));\n}\n" + _AFTER, "review"),
    (_LOAD + "if (o.owner !== req.user.id) return next(new Error('no'));\n" + _AFTER, None),
    # joined with something else
    (_LOAD + "if (o.total === 1 && o.owner !== req.user.id) return res.sendStatus(403);\n" + _AFTER, "review"),
    (_LOAD + "if (o.locked && o.owner !== req.user.id) return res.sendStatus(403);\n" + _AFTER, "review"),
    (_LOAD + "if (o.owner !== req.user.id && !req.user.isAdmin) return res.sendStatus(403);\n" + _AFTER, None),
    (_LOAD + "if (!o || o.owner !== req.user.id) return res.sendStatus(403);\n" + _AFTER, None),
    (_LOAD + "if (o && o.owner !== req.user.id) return res.sendStatus(403);\n" + _AFTER, None),
    (_LOAD + "if (o.owner === req.user.id && o.total === 1) {\n  await o.deleteOne();\n}\nres.end();", None),
    (_LOAD + "if (o.owner === req.user.id || o.total === 1) {\n  await o.deleteOne();\n}\nres.end();", "review"),
    # not about who owns it
    (_LOAD + "if (o.status !== req.user.id) return res.sendStatus(403);\n" + _AFTER, "review"),
    (_LOAD + "const by = o.createdBy.toString();\nif (by !== req.user.id) return res.sendStatus(403);\n" + _AFTER,
     None),
    (_LOAD + "if (!o.members.some((m) => m.user.equals(req.user._id))) return res.sendStatus(403);\n" + _AFTER, None),
])
def test_what_ties_the_record_that_is_written(tmp_path, js_mode, body, expected):
    code = _OWN + "app.delete('/orders/:id', login, async (req, res, next) => {\n" + body + "\n});\n"
    _expect(_express(tmp_path, code), "JS-AUTHZ-004", expected, js_mode)


def test_a_record_read_only_for_its_owner_is_quiet(tmp_path, js_mode):
    code = _route(_LOAD + "if (o.owner === req.user.id) return res.json(o);\nres.sendStatus(403);", "get")
    _expect(_express(tmp_path, code), "JS-AUTHZ-004", None, js_mode)


def test_a_record_also_sent_to_others_is_reported(tmp_path, js_mode):
    code = _route(_LOAD + "if (o.owner === req.user.id) return res.json(o);\nres.json(o);", "get")
    _expect(_express(tmp_path, code), "JS-AUTHZ-004", "review", js_mode)


def test_a_record_a_middleware_put_on_the_request(tmp_path, js_mode):
    code = ("async function load(req, res, next) {\n  req.order = await Order.findById(req.params.id);\n"
            "  if (req.order.owner !== req.user.id) return res.sendStatus(403);\n  next();\n}\n"
            + _route(_DEL, guard="login, load, "))
    _expect(_express(tmp_path, code), "JS-AUTHZ-004", None, js_mode)


# -- privileged fields, however they are written ---------------------------------

_MASS = ("const _ = require('lodash');\nconst { z } = require('zod');\n"
         "const Input = z.object({ name: z.string(), role: z.string() });\n")


@pytest.mark.parametrize("body,expected", [
    ("await User.create({ name: req.body.name, role: req.body.role || 'user' });", "review"),
    ("await User.create({ name: req.body.name, role: req.body.role ? req.body.role : 'user' });", "review"),
    ("const u = await User.findById(req.user.id);\nu.role = req.body.role;\nawait u.save();", "review"),
    ("const u = await User.findById(req.user.id);\nu.set('role', req.body.role);\nawait u.save();", "review"),
    ("await User.create({ ..._.pick(req.body, ['name', 'role']), active: true });", "review"),
    ("const v = Input.parse(req.body);\nawait User.create({ ...v, password: 'x' });", "review"),
    # the code chooses the value
    ("await User.create({ name: req.body.name, role: req.body.role === 'a' ? 'a' : 'b' });", None),
    ("const u = await User.findById(req.user.id);\nu.name = req.body.name;\nawait u.save();", None),
    ("if (req.user.role !== 'admin') return res.sendStatus(403);\n"
     "const u = await User.findById(req.user.id);\nu.role = req.body.role;\nawait u.save();", None),
])
def test_a_privileged_field_from_the_body(tmp_path, js_mode, body, expected):
    _expect(_express(tmp_path, _MASS + _route(body, "put", path="/me")), "JS-AUTHZ-005", expected, js_mode)


@pytest.mark.parametrize("body", [
    "req.body.role = 'user';\nawait User.create(req.body);",
    "const data = { ...req.body };\ndata.role = 'user';\nawait User.create(data);",
    "const u = new User(req.body);\nu.role = 'user';\nawait u.save();",
    "const u = await User.findById(req.user.id);\nObject.assign(u, req.body);\nu.role = 'user';\nawait u.save();",
])
def test_a_field_the_code_sets_afterwards_is_not_the_clients(tmp_path, js_mode, body):
    found = _expect(_express(tmp_path, _route(body, "put", path="/me")), "JS-AUTHZ-005", "review", js_mode)
    assert "check whether the client can set it" not in found.description and "No field that gives" not in found.description, \
        found.description
    assert found.severity == "medium", found.description


def test_an_upsert_that_takes_the_role_from_the_body(tmp_path, js_mode):
    head = "const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();\n"
    body = ("await prisma.user.upsert({ where: { id: req.user.id }, update: { role: req.body.role },\n"
            "  create: { name: req.body.name, role: req.body.role } });\nres.end();")
    _expect(_express(tmp_path, head + _route(body, "put", path="/me")), "JS-AUTHZ-005", "review", js_mode)


@pytest.mark.parametrize("setup", [
    "const { strip } = require('./strip');\napp.use(strip);\n",
    "app.use((req, res, next) => { delete req.body.role; next(); });\n",
])
def test_a_body_filter_for_the_whole_app_is_review(tmp_path, js_mode, setup):
    code = setup + _route("await User.create(req.body);", "post", path="/u")
    extra = {"strip.js": "exports.strip = (req, res, next) => { req.body = { name: req.body.name }; next(); };\n"}
    _expect(_express(tmp_path, code, extra), "JS-AUTHZ-005", "review", js_mode)


@pytest.mark.parametrize("decorator,main", [
    ("  @UsePipes(new ZodValidationPipe(createOrder))\n", ""),
    ("", "@Module({ providers: [{ provide: APP_PIPE, useClass: ZodValidationPipe }] })\nexport class App {}\n"),
    ("", "async function main() { app.useGlobalPipes(new TrimPipe()); }\n"),
])
def test_another_pipe_is_not_the_validation_pipe(tmp_path, js_mode, decorator, main):
    controller = decorator + "  @Post()\n  create(@Body() dto: any) { return this.orders.create(dto); }\n"
    service = "  create(dto) { return this.repo.save(dto); }\n"
    extra = {"main.ts": "import { ZodValidationPipe } from 'nestjs-zod';\n" + main}
    found = _expect(_nest(tmp_path, controller, service, extra), "JS-AUTHZ-005", "review", js_mode)
    assert "whitelist" not in found.description, found.description


# -- quiet only when the field is surely taken out -------------------------------

_FIELDS = {"fields.js": "exports.PUBLIC = ['name'];\nexports.SAFE = '-password';\n"}


@pytest.mark.parametrize("body,expected", [
    (_ID + "const { password, ...rest } = u._doc;\nres.json(rest);", None),
    (_ID + "res.json({ ...u._doc, password: undefined });", None),
    (_ID + "delete u._doc.password;\nres.json(u);", None),
    (_ID + "delete u.dataValues.password;\nres.json(u);", None),
    (_ID + "res.json(u.dataValues);", "review"),
    ("let u = await User.findById(req.user.id);\nu = u.toObject();\ndelete u.password;\nres.json(u);", None),
    ("let u = await User.findById(req.user.id);\nu = u.toObject();\nres.json(u);", "review"),
    ("let u = await User.findById(req.user.id);\nif (req.query.plain) u = u.toObject();\ndelete u.password;\n"
     "res.json(u);", "review"),
    ("let u = await User.findById(req.user.id);\ndelete u.password;\nu = u.toObject();\nres.json(u);", "review"),
    (_ID + "u.set('password', undefined);\nres.json(u);", None),
    (_ID + "u.set('password', await hash('x'));\nres.json(u);", "review"),
    ("const { PUBLIC } = require('./fields');\nres.json(await User.find().select(PUBLIC));", None),
    ("const { PUBLIC } = require('./fields');\nres.json(await User.find({}, PUBLIC));", None),
    ("const { PUBLIC } = require('./fields');\nres.json(await User.find().select(PUBLIC.join(' ')));", None),
    ("const { SAFE } = require('./fields');\nres.json(await User.find().select(SAFE));", None),
    ("const { NONE } = require('./other');\nres.json(await User.find().select(NONE));", "review"),
    ("const { NONE } = require('./other');\nres.json(await User.find({}, NONE));", "review"),
    ("res.json(await User.find().select(columnsFor(req)));", "review"),
    ("res.json(await User.find().select('password name'));", "review"),
])
def test_exposure_is_quiet_only_when_the_field_is_taken_out(tmp_path, js_mode, body, expected):
    head = "const { hash } = require('bcrypt');\nconst { columnsFor } = require('columns');\n"
    _expect(_express(tmp_path, head + _route(body, "get", path="/me"), _FIELDS), "JS-AUTHZ-006", expected, js_mode)


@pytest.mark.parametrize("select,expected", [
    ("require('./fields').PUBLIC", None),
    ("makeSelect()", "review"),
])
def test_a_prisma_select_held_elsewhere(tmp_path, js_mode, select, expected):
    head = ("const { PrismaClient } = require('@prisma/client');\nconst prisma = new PrismaClient();\n"
            "const { makeSelect } = require('selects');\n")
    extra = {"prisma/schema.prisma": "model User {\n  id Int @id\n  name String\n  password String\n}\n",
             "fields.js": "exports.PUBLIC = { id: true, name: true };\n"}
    body = f"res.json(await prisma.user.findMany({{ select: {select} }}));"
    _expect(_express(tmp_path, head + _route(body, "get"), extra), "JS-AUTHZ-006", expected, js_mode)


def test_a_response_that_is_rewritten_for_the_whole_app(tmp_path, js_mode):
    code = ("app.use((req, res, next) => { const send = res.json.bind(res); res.json = (b) => send(clean(b)); "
            "next(); });\n" + _route("res.json(await User.findById(req.user.id));", "get", path="/me"))
    _expect(_express(tmp_path, code), "JS-AUTHZ-006", "review", js_mode)


_PEOPLE = ("import { Controller, Get, Param, UseInterceptors, HttpCode } from '@nestjs/common';\n"
           "import { InjectModel } from '@nestjs/mongoose';\nimport { Model } from 'mongoose';\n"
           "import { Serialize } from './serialize';\nimport { Log } from './log';\n")


@pytest.mark.parametrize("decorator,main,expected", [
    ("", "", "review"),
    ("  @HttpCode(200)\n", "", "review"),
    ("  @UseInterceptors(new SerializeInterceptor(UserDto))\n", "", "review"),
    ("  @Serialize(UserDto)\n", "", "review"),
    ("", "async function main() { app.useGlobalInterceptors(new StripInterceptor()); }\n", "review"),
    ("", "@Module({ providers: [{ provide: APP_INTERCEPTOR, useClass: StripInterceptor }] })\n"
         "export class App {}\n", "review"),
])
def test_a_nest_interceptor_may_serialise(tmp_path, js_mode, decorator, main, expected):
    files = {
        "users.controller.ts": _PEOPLE + "@Controller('users')\nexport class UsersController {\n"
        "  constructor(@InjectModel('User') private users: Model<any>) {}\n" + decorator
        + "  @Get(':id')\n  one(@Param('id') id: string) { return this.users.findById(id); }\n}\n",
        "user.schema.ts": "import mongoose from 'mongoose';\n"
        "mongoose.model('User', new mongoose.Schema({ name: String, password: String }));\n",
        "serialize.ts": "import { UseInterceptors } from '@nestjs/common';\n"
        "export function Serialize(dto) { return UseInterceptors(new SerializeInterceptor(dto)); }\n",
        "main.ts": main,
        "package.json": '{"dependencies": {"@nestjs/core": "10.0.0", "@nestjs/common": "10.0.0"}}',
    }
    _expect(_scan(tmp_path, files, routes_nestjs.discover), "JS-AUTHZ-006", expected, js_mode)


@pytest.mark.parametrize("response,expected", [
    ("", "review"),
    ("{ 200: { type: 'object', properties: { id: { type: 'string' }, name: { type: 'string' } } } }", None),
    ("{ 200: { type: 'array', items: { type: 'object', properties: { name: { type: 'string' } } } } }", None),
    ("{ 200: { type: 'object', properties: { password: { type: 'string' } } } }", "review"),
    ("{ 200: { $ref: 'user#' } }", "review"),
    ("{ 200: Type.Object({ name: Type.String() }) }", "review"),
])
def test_a_fastify_response_schema(tmp_path, js_mode, response, expected):
    schema = f"{{ schema: {{ response: {response} }} }}, " if response else ""
    code = ("const fastify = require('fastify')();\nconst mongoose = require('mongoose');\n"
            "const { Type } = require('@sinclair/typebox');\n"
            "const User = mongoose.model('User', new mongoose.Schema({ name: String, password: String }));\n"
            f"fastify.get('/users/:id', {schema}async (request) => User.findById(request.params.id));\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_fastify.discover), "JS-AUTHZ-006", expected, js_mode)


_MEMBERS = ("const Project = mongoose.model('Project', new mongoose.Schema({ members: [String] }));\n"
            "const Task = mongoose.model('Task', new mongoose.Schema({ project: String }));\n"
            "async function member(req, res, next) {\n"
            "  const project = await Project.findById(req.params.pid);\n"
            "  if (!project.members.some((m) => m.equals(req.user._id))) return res.sendStatus(403);\n"
            "  req.project = project;\n  next();\n}\n")


@pytest.mark.parametrize("body,expected", [
    ("await Project.findByIdAndDelete(req.params.pid);", None),
    ("await Task.deleteOne({ _id: req.params.id, project: req.project._id });", None),
    # the membership says nothing about a task that is not of that project
    ("await Task.deleteOne({ _id: req.params.id });", "review"),
])
def test_membership_checked_for_the_project_a_task_is_in(tmp_path, js_mode, body, expected):
    code = _MEMBERS + _route(body + "\nres.end();", guard="login, member, ", path="/p/:pid/t/:id")
    _expect(_express(tmp_path, code), "JS-AUTHZ-004", expected, js_mode)


def test_role_checks_are_one_review_for_the_app(tmp_path, js_mode):
    code = ("const r = require('./more');\napp.use(r);\n"
            "function admin(req, res, next) { if (req.user.role !== 'admin') return res.sendStatus(403); next(); }\n"
            + _route("await Order.findByIdAndDelete(req.params.id);", guard="login, admin, "))
    more = ("const router = require('express').Router();\nconst { Order, login, admin } = require('./models');\n"
            "router.delete('/more/:id', login, checkRole('admin'), async (req, res) => {\n"
            "  await Order.findByIdAndDelete(req.params.id);\n});\nmodule.exports = router;\n")
    found = [f for f in _express(tmp_path, code, {"more.js": more}) if f.check_id == "JS-AUTHZ-004"]
    assert len(found) == 1 and found[0].severity == "low", [f.description for f in found]


@pytest.mark.parametrize("body,expected", [
    (_LOAD + "if (o.company !== req.user.company) return res.sendStatus(403);\n" + _AFTER, None),
    (_LOAD + "if (!req.user.orders.includes(o._id)) return res.sendStatus(403);\n" + _AFTER, None),
    ("if (!req.user.orders.includes(req.params.id)) return res.sendStatus(403);\n" + _DEL, None),
    (_LOAD + "if (o.status !== req.user.status) return res.sendStatus(403);\n" + _AFTER, "review"),
])
def test_what_of_the_user_can_tie_a_record(tmp_path, js_mode, body, expected):
    _expect(_express(tmp_path, _route(body)), "JS-AUTHZ-004", expected, js_mode)


# -- a schema lets out what the status that is sent declares ----------------------

_FASTIFY = ("const fastify = require('fastify')();\nconst mongoose = require('mongoose');\n"
            "const User = mongoose.model('User', new mongoose.Schema({ name: String, password: String, "
            "refreshToken: String }));\n")
_SHAPE = "{ type: 'object', properties: { id: { type: 'string' }, name: { type: 'string' } } }"
_FIND = "return User.findById(request.params.id);"


@pytest.mark.parametrize("response,body,expected", [
    ("{ 404: " + _SHAPE + " }", _FIND, "review"),
    ("{ 201: " + _SHAPE + " }", _FIND, "review"),
    ("{ 201: " + _SHAPE + " }", "reply.code(201);\n  " + _FIND, None),
    ("{ 200: " + _SHAPE + " }", "reply.code(201);\n  " + _FIND, "review"),
    ("{ '2xx': " + _SHAPE + " }", "reply.code(201);\n  " + _FIND, None),
    ("{ default: " + _SHAPE + " }", _FIND, None),
    ("{ 400: " + _SHAPE + " }", "const u = await User.findById(request.params.id);\n"
     "  if (!u) return reply.code(400).send({ error: 'no' });\n  return reply.send(u);", "review"),
    ("{ 200: " + _SHAPE + " }", "const u = await User.findById(request.params.id);\n"
     "  if (!u) return reply.code(404).send({ error: 'no' });\n  return reply.send(u);", None),
    ("{ 200: " + _SHAPE + " }", "reply.code(request.params.id);\n  " + _FIND, "review"),
    # names are matched where the record stands
    ("{ 200: { type: 'object', properties: { refreshToken: { type: 'string' }, user: " + _SHAPE + " } } }",
     "const user = await User.findById(request.params.id);\n  return { refreshToken: 'x', user };", "review"),
    ("{ 200: { type: 'object', properties: { password: { type: 'string' } } } }", _FIND, "review"),
])
def test_a_schema_counts_for_the_status_that_is_sent(tmp_path, js_mode, response, body, expected):
    code = (_FASTIFY + f"fastify.get('/users/:id', {{ schema: {{ response: {response} }} }}, "
            f"async (request, reply) => {{\n  {body}\n}});\n")
    _expect(_scan(tmp_path, {"server.js": code}, routes_fastify.discover), "JS-AUTHZ-006", expected, js_mode)


# -- a field is out only when it is taken out on every path, before the send -----

_TOOLS = ("const bcrypt = require('bcrypt');\nconst jwt = require('jsonwebtoken');\nconst _ = require('lodash');\n")


@pytest.mark.parametrize("body,expected", [
    # every value of a name is judged, and a later write puts the field back
    ("let hash = null;\nif (req.body.password) hash = await bcrypt.hash(req.body.password, 10);\n"
     + _ID + "u.password = hash;\nawait u.save();\nres.json(u);", "review"),
    ("let token = null;\ntry { token = jwt.sign({ a: 1 }, 'k'); } catch (e) { return res.sendStatus(500); }\n"
     + _ID + "u.password = token;\nres.json(u);", "review"),
    (_ID + "u.password = '';\nif (req.body.password) u.password = await bcrypt.hash(req.body.password, 10);\n"
     "res.json(u);", "review"),
    ("let none = null;\nif (req.query.x) none = '';\n" + _ID + "u.password = none;\nres.json(u);", None),
    (_ID + "u.password = await bcrypt.hash('x', 10);\nu.password = undefined;\nres.json(u);", None),
])
def test_what_a_field_is_left_with(tmp_path, js_mode, body, expected):
    _expect(_express(tmp_path, _TOOLS + _route(body, "get", path="/me")), "JS-AUTHZ-006", expected, js_mode)


@pytest.mark.parametrize("body,expected,seen", [
    (_LEAN + "if (u) delete u.password;\nres.json(u);", "review", "on some paths"),
    (_ID + "if (req.query.x) {\n  u.password = undefined;\n}\nres.json(u);", "review", "on some paths"),
    (_LEAN + "if (req.query.x) {\n  delete u.password;\n  return res.json(u);\n}\nres.json(u);", "review",
     "on some paths"),
    ("const us = await User.find().lean();\nfor (const u of us) {\n  if (u.name) delete u.password;\n}\n"
     "res.json(us);", "review", "on some paths"),
    ("const us = await User.find().lean();\nus.forEach((u) => { if (u.name) delete u.password; });\n"
     "res.json(us);", "review", "on some paths"),
    (_LEAN + "res.json(u);\ndelete u.password;", "review", "after it is sent"),
    (_LEAN + "Object.assign(u, { password: undefined });\nres.json(u);", "review", "Object.assign"),
    (_LEAN + "_.unset(u, 'password');\nres.json(u);", "review", "_.unset"),
    (_ID + "const d = u._doc;\ndelete d.password;\nres.json(u);", "review", "another name"),
    (_LEAN + "delete u.profile.password;\nres.json(u);", "review", "nested"),
    # plain: no condition, on what is sent, before it is sent
    ("const us = await User.find().lean();\nfor (const u of us) {\n  delete u.password;\n}\nres.json(us);", None, ""),
    ("const us = await User.find().lean();\nus.forEach((u) => { delete u.password; });\nres.json(us);", None, ""),
    (_LEAN + "if (req.query.x) {\n  delete u.password;\n  return res.json(u);\n}\nreturn res.sendStatus(404);",
     None, ""),
    (_ID + "u.password = undefined;\nif (req.query.x) return res.status(201).json(u);\nres.json(u);", None, ""),
    (_LEAN + "delete u.password;\nconsole.log(u);\nJSON.stringify(u);\nres.json(u);", None, ""),
])
def test_a_removal_that_is_not_plain_is_review(tmp_path, js_mode, body, expected, seen):
    found = _expect(_express(tmp_path, _TOOLS + _route(body, "get", path="/me")), "JS-AUTHZ-006", expected, js_mode)
    if found:
        assert seen in found.description, found.description


@pytest.mark.parametrize("helper,expected", [
    ("delete u.password;", None),
    ("if (u.name) delete u.password;", "review"),
])
def test_a_helper_that_takes_the_field_out(tmp_path, js_mode, helper, expected):
    code = f"function strip(u) {{ {helper} }}\n" + _route(_LEAN + "strip(u);\nres.json(u);", "get", path="/me")
    _expect(_express(tmp_path, code), "JS-AUTHZ-006", expected, js_mode)


# -- a shared loader, other ways out, checks under a condition -------------------

_LOADER = "const getOrder = async (id) => Order.findById(id);\n"


@pytest.mark.parametrize("body,expected", [
    ("const o = await getOrder(req.params.id);\nif (o.owner !== req.user.id) return res.sendStatus(403);\n"
     "await Order.findByIdAndUpdate(req.params.id, { total: 0 });", None),
    ("const from = await getOrder(req.params.id);\nconst to = await getOrder(req.body.toId);\n"
     "if (to.owner !== req.user.id) return res.sendStatus(403);\n"
     "await Order.findByIdAndUpdate(req.params.id, { total: 0 });", "review"),
])
def test_a_shared_loader_is_followed_for_its_own_call(tmp_path, js_mode, body, expected):
    _expect(_express(tmp_path, _LOADER + _route(body + "\nres.end();", "put")), "JS-AUTHZ-004", expected, js_mode)


@pytest.mark.parametrize("body,expected", [
    ("if (o.owner === req.user.id) return res.json({ order: o, canEdit: true });\nres.sendStatus(403);", None),
    ("if (o.owner === req.user.id) return res.render('edit', { o });\nres.status(403).json({ error: 'no' });", None),
    ("if (o.owner === req.user.id) return res.json({ order: o });\n"
     "const { __v, ...rest } = o.toObject();\nres.json({ order: rest });", "review"),
    ("if (o.owner === req.user.id) return res.render('edit', { o });\nres.render('show', { o });", "review"),
    ("if (o.owner === req.user.id) return res.json(o);\nconst copy = o.toObject();\n"
     "res.end(JSON.stringify(copy));", "review"),
])
def test_a_record_that_also_goes_to_others_in_another_form(tmp_path, js_mode, body, expected):
    _expect(_express(tmp_path, _route(_LOAD + body, "get")), "JS-AUTHZ-004", expected, js_mode)


_NOT_MINE = "if (o.owner !== req.user.id) return res.sendStatus(403);"


@pytest.mark.parametrize("body,expected", [
    ("if (o) {\n  " + _NOT_MINE + "\n}\n", None),
    ("if (!req.user.isAdmin) {\n  " + _NOT_MINE + "\n}\n", None),
    ("if (o.status === 'locked') {\n  " + _NOT_MINE + "\n}\n", "review"),
    ("if (req.query.strict) assertOwner(o, req.user);\n", "review"),
    ("if (o) assertOwner(o, req.user);\n", None),
    # whole-word owner fields, and a membership of this record
    ("if (o.membersOnly && o.owner !== req.user.id) return res.sendStatus(403);\n", "review"),
    ("if (o.ownerId && o.owner !== req.user.id) return res.sendStatus(403);\n", None),
    ("const m = await Order.findOne({ owner: req.user.id, org: req.body.orgId });\n"
     "if (o.owner !== req.user.id && !m) return res.sendStatus(403);\n", "review"),
    ("const m = await Order.findOne({ owner: req.user.id, org: o.org });\n"
     "if (o.owner !== req.user.id && !m) return res.sendStatus(403);\n", None),
])
def test_a_check_stands_on_every_path(tmp_path, js_mode, body, expected):
    code = _OWN + _route(_LOAD + body + _AFTER)
    _expect(_express(tmp_path, code), "JS-AUTHZ-004", expected, js_mode)


@pytest.mark.parametrize("filter_,expected", [
    ("{ _id: req.params.id, product: p._id }", None),
    ("{ _id: req.params.id, category: p.category }", "review"),
])
def test_only_a_link_of_ids_takes_a_check_to_another_record(tmp_path, js_mode, filter_, expected):
    body = ("const p = await Product.findById(req.body.pid);\n"
            "if (p.owner !== req.user.id) return res.sendStatus(403);\n"
            f"await Order.findOneAndDelete({filter_});\nres.end();")
    _expect(_express(tmp_path, _route(body)), "JS-AUTHZ-004", expected, js_mode)


# -- what the code really sets, and what may have changed it -----------------------

_PICKED = "const data = _.pick(req.body, ['name', 'role']);\n"


@pytest.mark.parametrize("body,expected", [
    (_PICKED + "data.role = 'user';\nawait User.create(data);", None),
    (_PICKED + "if (!data.role) data.role = 'user';\nawait User.create(data);", "review"),
    (_PICKED + "data.role = data.role || 'user';\nawait User.create(data);", "review"),
    (_PICKED + "data.role ??= 'user';\nawait User.create(data);", "review"),
    ("const data = Input.parse(req.body);\nif (data.role === undefined) data.role = 'user';\nawait User.create(data);",
     "review"),
    (_PICKED + "Object.assign(data, { role: 'user' });\nawait User.create(data);", None),
    # by name inside an operator
    ("const { name, role } = req.body;\nawait User.updateOne({ _id: req.user.id }, { $set: { name, role } });",
     "review"),
    ("const { name } = req.body;\nawait User.updateOne({ _id: req.user.id }, { $set: { name, role: 'user' } });",
     None),
])
def test_a_default_does_not_set_the_field(tmp_path, js_mode, body, expected):
    found = _expect(_express(tmp_path, _MASS + _route(body, "put", path="/me")), "JS-AUTHZ-005", expected, js_mode)
    if found:
        assert "sets role itself" not in found.description, found.description


@pytest.mark.parametrize("body,fixed", [
    ("await User.create(Object.assign({}, req.body, { role: 'user' }));", True),
    ("const u = new User(req.body);\nu.set('role', 'user');\nawait u.save();", True),
    ("const u = new User(req.body);\nu.set({ role: 'user' });\nawait u.save();", True),
    ("const u = new User(req.body);\nObject.assign(u, { role: 'user' });\nawait u.save();", True),
    ("await User.create({ ...req.body, role: req.body.role || 'user' });", False),
    ("if (!req.body.role) req.body.role = 'user';\nawait User.create(req.body);", False),
    ("await User.create(Object.assign({}, { role: 'user' }, req.body));", False),
])
def test_a_field_is_set_by_the_code_only_when_it_always_is(tmp_path, js_mode, body, fixed):
    found = [f for f in _express(tmp_path, _route(body, "put", path="/me")) if f.check_id == "JS-AUTHZ-005"]
    assert found, body
    said = "check whether the client can set it" not in found[0].description
    assert said == fixed and ("sets role itself" in found[0].description) == fixed, found[0].description
    assert found[0].severity == ("medium" if fixed else "high"), found[0].description


@pytest.mark.parametrize("body,expected", [
    ("await User.create(req.body);", "review"),
    ("console.log(req.body);\nawait User.create(req.body);", "review"),
    ("_.unset(req.body, 'role');\nawait User.create(req.body);", "review"),
    ("const u = new User(req.body);\nu.set(defaultsFor(u));\nawait u.save();", "review"),
])
def test_a_write_that_is_not_read_is_review(tmp_path, js_mode, body, expected):
    head = _MASS + "const { defaultsFor } = require('some-defaults');\n"
    _expect(_express(tmp_path, head + _route(body, "put", path="/me")), "JS-AUTHZ-005", expected, js_mode)


@pytest.mark.parametrize("body", [
    "const userId = req.user.id;\nawait User.create({ ...req.body, userId });",
    "const role = 'user';\nawait User.create({ ...req.body, role });",
    "await User.create({ ...req.body, role: req.user.role === 'admin' ? req.body.role : 'user' });",
    "const u = await User.findById(req.user.id);\nObject.assign(u, req.body, { role: u.role });\nawait u.save();",
])
def test_a_field_the_code_also_writes_is_not_said_to_be_the_clients(tmp_path, js_mode, body):
    found = _expect(_express(tmp_path, _route(body, "put", path="/me")), "JS-AUTHZ-005", "review", js_mode)
    assert "can then set" not in found.description, found.description


def test_the_other_write_of_a_route_is_named(tmp_path, js_mode):
    body = ("await Order.create(req.body);\nconst data = { ...req.body.profile };\n"
            "if (!data.role) data.role = 'user';\nawait User.create(data);")
    found = _expect(_express(tmp_path, _route(body, "post", path="/me")), "JS-AUTHZ-005", "review", js_mode)
    where = "The route also writes request data to a record at server.js:"
    assert where in found.description, found.description
    one = _expect(_express(tmp_path / "one", _route("await User.create(req.body);", "post", path="/me")),
                  "JS-AUTHZ-005", "review", js_mode)
    assert "also writes" not in one.description, one.description


# -- the one note for routes behind a role check ----------------------------------

_ADMIN = "function admin(req, res, next) { if (req.user.role !== 'admin') return res.sendStatus(403); next(); }\n"


def test_the_role_note_names_every_route_and_its_check(tmp_path, js_mode):
    head = "const { requireRole } = require('some-guards');\n" + _ADMIN
    routes = "".join(_route(_DEL, guard="login, admin, ", path=f"/a{n}/:id") for n in range(7))
    routes += _route(_DEL, guard="login, requireRole('customer', 'seller'), ", path="/shop/:id")
    found = [f for f in _express(tmp_path, head + routes) if f.check_id == "JS-AUTHZ-004"]
    assert len(found) == 1 and found[0].severity == "low", [f.description for f in found]
    text = found[0].description
    assert all(f"/a{n}/:id" in text for n in range(7)) and "/shop/:id" in text and " more" not in text, text
    assert "requireRole('customer', 'seller')" in text and "behind `admin`" in text, text


def test_a_long_role_note_is_one_for_each_file(tmp_path, js_mode):
    more = ("const router = require('express').Router();\nconst { Order, login, admin } = require('./models');\n"
            + "".join(f"router.delete('/more{n}/:id', login, checkRole('admin'), async (req, res) => {{\n"
                      "  await Order.findByIdAndDelete(req.params.id);\n});\n" for n in range(7))
            + "module.exports = router;\n")
    code = ("const r = require('./more');\napp.use(r);\n" + _ADMIN
            + "".join(_route(_DEL, guard="login, admin, ", path=f"/a{n}/:id") for n in range(7)))
    found = [f for f in _express(tmp_path, code, {"more.js": more}) if f.check_id == "JS-AUTHZ-004"]
    assert len(found) == 2 and {f.file for f in found} == {"server.js", "more.js"}, [f.description for f in found]


@pytest.mark.parametrize("check,role", [
    ("if (req.user.role !== 'admin') return res.sendStatus(403);\n", True),
    ("if (!isAdmin(req.user)) return res.sendStatus(403);\n", True),
    ("requireAdmin(req.user);\n", True),
    ("if (req.user.role === 'admin') console.log('by staff');\n", False),
    ("if (req.query.strict) {\n  if (req.user.role !== 'admin') return res.sendStatus(403);\n}\n", False),
    ("const staff = isAdmin(req.user);\n", False),
])
def test_a_role_check_is_one_that_refuses(tmp_path, js_mode, check, role):
    head = "const { isAdmin, requireAdmin } = require('some-guards');\n"
    found = _expect(_express(tmp_path, head + _route(check + _DEL)), "JS-AUTHZ-004", "review", js_mode)
    assert (found.severity == "low") == role and ("role check" in found.description) == role, found.description


@pytest.mark.parametrize("body,expected", [
    ("const u = await User.findById(req.user.id);\nif (req.user.role !== 'admin') return res.sendStatus(403);\n"
     "u.role = req.body.role;\nawait u.save();", None),
    ("const u = await User.findById(req.user.id);\nif (u.role !== req.body.role) {\n  u.role = req.body.role;\n"
     "  await u.save();\n}", "review"),
])
def test_a_test_against_the_clients_value_is_no_role_check(tmp_path, js_mode, body, expected):
    _expect(_express(tmp_path, _route(body, "put", path="/me")), "JS-AUTHZ-005", expected, js_mode)


@pytest.mark.parametrize("body,twice", [
    ("const u = repo.create(req.body);\nawait repo.save(u);", False),
    ("let u;\nu = repo.create(req.body);\nawait repo.save(u);", False),
    ("await repo.save(\n  repo.create(req.body)\n);", False),
    ("const u = repo.create(req.body);\nawait repo.save(u);\nawait logs.save(req.body);", True),
    ("let u = repo.create(req.body);\nif (req.query.x) u = req.body;\nawait repo.save(u);", True),
    ("const u = repo.create(req.body);\nawait logs.save(u);", True),
    ("await repo.save(req.body);\nawait logs.save(req.body);", True),
])
def test_an_object_that_is_built_and_then_saved_is_one_write(tmp_path, js_mode, body, twice):
    head = ("const { DataSource } = require('typeorm');\nconst ds = new DataSource({});\n"
            "const repo = ds.getRepository('User');\nconst logs = ds.getRepository('Log');\n")
    found = _expect(_express(tmp_path, head + _route(body, "post", path="/me")), "JS-AUTHZ-005", "review", js_mode)
    assert ("also writes" in found.description) == twice, found.description
