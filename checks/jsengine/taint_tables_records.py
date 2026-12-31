"""The tables of the rules about database records: the data-layer calls that load, change, delete or
create a record. Data only, written as `taint_tables` describes; which argument is the key and which
the written data is read from the call in `rules_records`.
"""
from __future__ import annotations

from checks.jsengine.taint_tables import MODELS as _MODELS
from checks.jsengine.taint_types import Model, Sink

RECORD = "record"
OWNERSHIP_RULE, MASS_RULE, EXPOSURE_RULE = "JS-AUTHZ-004", "JS-AUTHZ-005", "JS-AUTHZ-006"

# what a method does, whatever the library
BY_ID = {"findById", "findByPk", "findByIdAndUpdate", "findByIdAndDelete", "findByIdAndRemove", "findOneById"}
READS = {"findById", "findByPk", "findOne", "findOneBy", "findOneById", "findOneOrFail", "findOneByOrFail", "findUnique",
         "findUniqueOrThrow", "findFirst", "findFirstOrThrow", "find", "findBy", "findAll", "findMany",
         "findAndCount", "findAndCountBy"}
CHANGES = {"findByIdAndUpdate", "findOneAndUpdate", "findOneAndReplace", "update", "updateOne", "updateMany",
           "replaceOne", "upsert", "increment", "decrement", "restore", "preload"}
DELETES = {"findByIdAndDelete", "findByIdAndRemove", "findOneAndDelete", "findOneAndRemove", "delete",
           "deleteOne", "deleteMany", "destroy", "remove", "softDelete"}
CREATES = {"create", "createMany", "insert", "insertOne", "insertMany", "bulkCreate", "build", "save"}
# writes that take data for a record already at hand
SETS = {"set", "merge", "assign", "values"}
CHAINS = {"where", "andWhere", "whereIn"}
RAW = {"query", "execute"}


def _sinks(package: str, members) -> list[Sink]:
    return [Sink(f"{package}#*.{m}", (), RECORD, OWNERSHIP_RULE) for m in sorted(members)]


_MONGOOSE = (READS | CHANGES | DELETES | CREATES | SETS) - {"findUnique", "findUniqueOrThrow", "findFirst",
                                                           "findFirstOrThrow", "findMany", "values"}
_ORM = (READS | CHANGES | DELETES | CREATES | SETS) - {"values"}
_PRISMA = {"findUnique", "findUniqueOrThrow", "findFirst", "findFirstOrThrow", "findMany", "create", "createMany",
           "update", "updateMany", "upsert", "delete", "deleteMany"}

SINKS: tuple = tuple(
    _sinks("npm:mongoose", _MONGOOSE)
    + [Sink("npm:mongoose#model", (), RECORD, OWNERSHIP_RULE)]  # `new Model(data)`
    + _sinks("npm:@typegoose/typegoose", _MONGOOSE)
    + _sinks("npm:mongodb", (READS | CHANGES | DELETES | CREATES) - {"findById", "findByPk"})
    + [s for p in ("npm:sequelize", "npm:sequelize-typescript", "npm:@sequelize/core", "npm:typeorm")
       for s in _sinks(p, _ORM)]
    + _sinks("npm:@prisma/client", _PRISMA)
    + _sinks("npm:knex", CHAINS | {"insert", "update"})
    + [s for p in ("", "/node-postgres", "/postgres-js", "/mysql2", "/better-sqlite3", "/neon-http",
                   "/neon-serverless", "/planetscale-serverless", "/libsql", "/vercel-postgres", "/d1",
                   "/bun-sqlite", "/pglite") for s in _sinks(f"npm:drizzle-orm{p}", {"where", "values", "set"})]
    + [s for p in ("npm:pg", "npm:mysql", "npm:mysql2", "npm:mysql2/promise", "npm:@neondatabase/serverless",
                   "npm:@vercel/postgres", "npm:mariadb") for s in _sinks(p, RAW)]
    + [Sink("global:Object.assign", (), RECORD, OWNERSHIP_RULE)])

# A key stays a key through these: a converted id names a record just the same, so none of them cleans.
MODELS: tuple = tuple(_MODELS) + tuple(
    Model(s, (0,)) for s in ("global:Number", "global:parseInt", "global:Number.parseInt",
                             "npm:mongoose#Types.ObjectId", "npm:mongodb#ObjectId", "npm:bson#ObjectId")
) + tuple(Model(f"npm:drizzle-orm#{m}", None) for m in ("eq", "and", "or", "inArray"))
