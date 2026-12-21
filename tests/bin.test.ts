import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

describe("the packed npm bin", () => {
  let root = "";
  let bin = "";
  let version = "";

  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), "acrylmicrovmts-bin-"));
    const npm = process.platform === "win32" ? "npm.cmd" : "npm";
    execFileSync(npm, ["pack", "--pack-destination", root], { encoding: "utf8", shell: process.platform === "win32" });
    const filename = readdirSync(root).find((name) => name.endsWith(".tgz"));
    expect(filename, "npm pack wrote a tarball").toBeDefined();
    const tarball = join(root, filename!);
    const install = spawnSync(npm, ["install", "--prefix", root, "--no-audit", "--no-fund", "--ignore-scripts", "--omit=optional", tarball], { encoding: "utf8", shell: process.platform === "win32" });
    expect(install.status, install.stderr).toBe(0);
    bin = join(root, "node_modules", ".bin", process.platform === "win32" ? "acrylmicrovmts.cmd" : "acrylmicrovmts");
    version = (JSON.parse(readFileSync(join(process.cwd(), "package.json"), "utf8")) as { version: string }).version;
  }, 180_000);

  afterAll(() => {
    if (root !== "") rmSync(root, { recursive: true, force: true });
  });

  const run = (args: string[]) => spawnSync(bin, args, { encoding: "utf8", shell: process.platform === "win32" });

  it("runs doctor through node_modules/.bin and prints its line with exit code 0", () => {
    const result = run(["doctor"]);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toMatch(/^(OK|No):/);
    expect(result.stdout).toMatch(/microVMs|KVM|Apple Silicon|WSL2/);
  });

  it("prints the version through node_modules/.bin", () => {
    const result = run(["--version"]);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout.trim()).toBe(version);
  });
});
