// ts-ir helper entry point. `probe` proves Node and the pinned TypeScript
// compiler load; `ir` arrives in a later task.
import { createRequire } from "node:module";

const SCHEMA_VERSION = 1;
const require = createRequire(import.meta.url);

function probe() {
  const ts = require("typescript");
  process.stdout.write(
    JSON.stringify({ ok: true, schema: SCHEMA_VERSION, typescript: ts.version, node: process.version }) + "\n",
  );
}

const command = process.argv[2];
if (command === "probe") {
  probe();
} else {
  process.stderr.write(`usage: node src/index.mjs probe\n`);
  process.exit(2);
}
