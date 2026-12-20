import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const canonical = readFileSync(join(root, "docs/agent-setup-prompt.md"), "utf8").trim();

test("the setup prompt is the one canonical text", () => {
  assert.match(canonical, /^Set up acrylmicrovmts for me\./);
  for (const file of ["README.md", "docs/README.md", "docs/install.md"]) {
    assert.ok(readFileSync(join(root, file), "utf8").includes(canonical), `${file} has the prompt`);
  }
});
