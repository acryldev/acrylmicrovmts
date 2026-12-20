/**
 * Stdio MCP entry for the one-line agent command. Runs under Electron in Node
 * mode or under plain Node: `mcp.mjs --broker-url URL --token TOKEN`.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { runMcpServer } from "acrylmicrovmts/mcp";

function arg(name) {
  const index = process.argv.indexOf(name);
  return index >= 0 && index + 1 < process.argv.length ? process.argv[index + 1] : undefined;
}

let version = "0.1.0";
try {
  version = String(JSON.parse(readFileSync(join(import.meta.dirname, "package.json"), "utf8")).version ?? version);
} catch {
  // keep fallback version
}

await runMcpServer({
  brokerUrl: arg("--broker-url") ?? process.env.ACRYL_BROKER_URL ?? "http://127.0.0.1:14322",
  token: arg("--token") ?? process.env.ACRYL_AGENT_TOKEN ?? "",
  version,
});
process.exit(0);
