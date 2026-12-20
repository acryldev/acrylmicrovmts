import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
for (const [command, args] of [
  [process.execPath, [join(root, "scripts/verify-agent-prompt.mjs")]],
  [process.execPath, ["--test", ...readdirSync(join(root, "test")).filter((name) => name.endsWith(".test.mjs")).map((name) => join(root, "test", name))]],
]) {
  const result = spawnSync(command, args, { stdio: "inherit", cwd: root });
  if (result.status !== 0) process.exit(result.status ?? 1);
}
