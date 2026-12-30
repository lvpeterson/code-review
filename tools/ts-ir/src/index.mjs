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
        const diags = entry.group.program.getSyntacticDiagnostics(entry.sf).filter((d) => !isErased(ts, d));
        if (diags.length) {
          failed.push({ file: rel, reason: ts.flattenDiagnosticMessageText(diags[0].messageText, "\n") });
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
