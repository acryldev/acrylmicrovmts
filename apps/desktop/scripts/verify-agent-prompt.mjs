import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const canonical = readFileSync(join(root, "docs/agent-setup-prompt.md"), "utf8").trim();
const repoPrompt = join(root, "..", "..", "docs", "agent-setup-prompt.md");
if (existsSync(repoPrompt) && readFileSync(repoPrompt, "utf8").trim() !== canonical) {
  console.error("app prompt differs from docs/agent-setup-prompt.md");
  process.exit(1);
}
const marker = /<!-- agent-setup-prompt:start -->\s*```[a-z]*\n([\s\S]*?)```\s*<!-- agent-setup-prompt:end -->/;
for (const file of ["README.md", "docs/README.md"]) {
  const text = readFileSync(join(root, file), "utf8");
  if (marker.exec(text)?.[1]?.trim() !== canonical) {
    console.error(`prompt mismatch in ${file}`);
    process.exit(1);
  }
}
if (!readFileSync(join(root, "docs/install.md"), "utf8").includes(canonical)) {
  console.error("prompt missing in docs/install.md");
  process.exit(1);
}
console.log("agent setup prompt matches in README.md, docs/README.md and docs/install.md");
