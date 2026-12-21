#!/usr/bin/env node
// npm/npx run the bin through node_modules/.bin; this file always starts the CLI.
import { main } from "../dist/cli.js";

main().then(
  (code) => {
    if (code !== 0) process.exitCode = code;
  },
  (error) => {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  },
);
