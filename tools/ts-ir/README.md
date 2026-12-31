# ts-ir

Node helper that lowers JavaScript/TypeScript to the scanner's IR using the
TypeScript compiler API (`typescript` pinned to 5.6.3).

## Setup

Node 18+ is required.

    cd tools/ts-ir && npm ci --omit=dev

The scanner installs it automatically on first use when `npm` is on PATH.

## Protocol

`node src/index.mjs probe` prints a one-line JSON status. The IR protocol is
documented in `SCHEMA.md` (added with the `ir` command).
