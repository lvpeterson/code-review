// ts-ir helper entry point.
//   probe  proves Node and the pinned TypeScript compiler load.
//   ir     reads a request (JSON on stdin) and writes an IR v1 Response (JSON on stdout).
import fs from "node:fs";
import { createRequire } from "node:module";
import { lowerFile } from "./lower.mjs";
import { createSession } from "./symbols.mjs";

const SCHEMA_VERSION = 1;
const require = createRequire(import.meta.url);

function probe() {
  const ts = require("typescript");
  process.stdout.write(
    JSON.stringify({ ok: true, schema: SCHEMA_VERSION, typescript: ts.version, node: process.version }) + "\n",
  );
}

/** Type annotations in a .js file (Flow) that disappear when it runs: TypeScript reads them, but reports
 * each one. Not enums and namespaces, which are code. */
const ERASED_IN_JS = new Set([8004, 8005, 8008, 8010]);
function isErased(ts, d) {
  const text = ts.flattenDiagnosticMessageText(d.messageText, "\n");
  return ERASED_IN_JS.has(d.code) || (d.code === 8006 && /^'(interface|import type|export type)' /.test(text));
}

/** Does TypeScript read annotated plain JavaScript in another way than Flow and Babel may?
 *  - `(x): (T) => y => z`: Flow's return type ends at `(T)`, TypeScript's at `y`, one function less;
 *  - `c ? (a) : (b) => d : e`: a conditional, or an arrow function with a return type;
 *  - `f<T>(x)`: a call with a type argument, or two comparisons. */
function readsOtherwise(ts, sf) {
  const K = ts.SyntaxKind;
  const compares = (n, op) => n && ts.isBinaryExpression(n) && n.operatorToken.kind === op;
  const endsInFunction = (type) => {
    const todo = [type];
    while (todo.length) {
      const n = todo.pop();
      if ((ts.isFunctionTypeNode(n) || ts.isConstructorTypeNode(n)) && n.end === type.end) return true;
      ts.forEachChild(n, (c) => void todo.push(c));
    }
    return false;
  };
  const todo = [sf];
  while (todo.length) {
    const n = todo.pop();
    if (ts.isArrowFunction(n) && n.type &&
      (endsInFunction(n.type) || (ts.isConditionalExpression(n.parent) && n.parent.whenTrue === n))) return true;
    if (compares(n, K.GreaterThanToken)) {
      if (compares(n.left, K.LessThanToken)) return true;
      const list = n.parent.arguments || n.parent.elements || [];
      const before = compares(n.parent, K.CommaToken) ? n.parent.left : list[list.indexOf(n) - 1];
      const last = compares(before, K.CommaToken) ? before.right : before;
      if (compares(last, K.LessThanToken) || (compares(before, K.CommaToken) && compares(before.left, K.LessThanToken))) return true;
    }
    ts.forEachChild(n, (c) => void todo.push(c));
  }
  return false;
}

function runIr() {
  const ts = require("typescript");
  const started = Date.now();
  const request = JSON.parse(fs.readFileSync(0, "utf8"));
  const budget = { max_files: 20000, max_seconds: 600, ...(request.budget || {}) };
  const S = createSession(ts, request);
  const files = [];
  const failed = [];
  const notDone = [];
  let processed = 0;

  for (const group of S.groups) {
    for (const rel of group.files) {
      if (processed >= budget.max_files || Date.now() - started > budget.max_seconds * 1000) {
        notDone.push(rel);
        continue;
      }
      processed++;
      try {
        const entry = S.entry(rel);
        if (!entry) {
          failed.push({ file: rel, reason: S.nestedTooDeep(rel) ? "nested too deeply" : "file could not be read" });
          continue;
        }
        const all = entry.group.program.getSyntacticDiagnostics(entry.sf);
        const diags = all.filter((d) => !isErased(ts, d));
        if (diags.length) {
          failed.push({ file: rel, reason: ts.flattenDiagnosticMessageText(diags[0].messageText, "\n") });
          continue;
        }
        if (all.length && readsOtherwise(ts, entry.sf)) {
          failed.push({ file: rel, reason: "type annotations that can be read in more than one way" });
          continue;
        }
        files.push(lowerFile(ts, S, entry, rel));
      } catch (err) {
        failed.push({ file: rel, reason: String((err && err.message) || err) });
      }
    }
  }

  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  notDone.sort();
  const out = JSON.stringify({ schema: SCHEMA_VERSION, files, failed, not_done: notDone, approx: false });
  process.stdout.write(out, () => {});
}

const command = process.argv[2];
if (command === "probe") {
  probe();
} else if (command === "ir") {
  runIr();
} else {
  process.stderr.write(`usage: node src/index.mjs probe|ir\n`);
  process.exit(2);
}
