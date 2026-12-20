#!/usr/bin/env node
// The setup prompt has one source: docs/agent-setup-prompt.md. Every shown copy must match it.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const canonical = readFileSync(join(root, "docs/agent-setup-prompt.md"), "utf8").trim();
const files = [
  "README.md",
  "docs/README.md",
  "docs/install.md",
];
let failed = false;
const marker = /<!-- agent-setup-prompt:start -->\s*```[a-z]*\n([\s\S]*?)```\s*<!-- agent-setup-prompt:end -->/;
for (const file of files) {
  const full = join(root, file);
  if (!existsSync(full)) {
    console.error(`missing ${file}`);
    failed = true;
    continue;
  }
  const text = readFileSync(full, "utf8");
  const found = file === "docs/install.md" ? (text.includes(canonical) ? canonical : undefined) : marker.exec(text)?.[1]?.trim();
  if (found !== canonical) {
    console.error(`prompt mismatch in ${file}`);
    failed = true;
  }
}
if (failed) process.exit(1);
console.log("agent setup prompt matches in README.md, docs/README.md and docs/install.md");
