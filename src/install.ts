/**
 * One-command install and uninstall for the vault product.
 *
 * `up` stages a self-contained runtime under the home (so an npx cache never
 * has to survive), creates vault and broker state, chooses loopback ports, sets
 * TLS (Tailscale serve when the local user is allowed to configure it, otherwise
 * a generated localhost certificate), writes user services, starts them and
 * prints the URL plus a one-time setup code. `uninstall` stops and removes the
 * same services and (unless --keep-data) the home.
 */

import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createConnection } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { loadBrokerKeys, initBrokerState, loadBrokerPolicy } from "./broker/state.js";
import { unwrapUserKeyFromBroker } from "./vault/broker-key.js";
import { loadServerSecrets } from "./vault/secrets.js";
import { createSetupState, generateSetupCode, setupFileFor } from "./vault/setup.js";
import { FileVaultStore } from "./vault/store.js";

export interface InstallTlsConfig {
  mode: "local" | "tailscale";
  certFile: string;
  keyFile: string;
  tailscalePort?: number;
}

export interface AppConfig {
  version: 1;
  home: string;
  instance: string;
  vaultPort: number;
  brokerPort: number;
  url: string;
  brokerUrl: string;
  tls: InstallTlsConfig;
  createdAt: string;
  updatedAt: string;
}

export interface UpOptions {
  home?: string;
  instance?: string;
  policyFile?: string;
  vaultPort?: number;
  brokerPort?: number;
  publicUrl?: string;
  tlsCert?: string;
  tlsKey?: string;
  noTailscale?: boolean;
  removeAfterClaim?: string[];
  serviceMode?: "auto" | "none" | "systemd" | "launchd";
  unitDir?: string;
  env?: NodeJS.ProcessEnv;
}

export interface UpResult {
  config: AppConfig;
  setupCode: string;
  setupMode: "create" | "claim";
  setupFile: string;
  vaultPort: number;
  brokerPort: number;
  url: string;
  brokerUrl: string;
}

export interface UninstallOptions {
  home?: string;
  instance?: string;
  keepData?: boolean;
  serviceMode?: "auto" | "none" | "systemd" | "launchd";
  unitDir?: string;
  env?: NodeJS.ProcessEnv;
}

const packageRoot = dirname(fileURLToPath(new URL("../package.json", import.meta.url)));

export function defaultHome(env: NodeJS.ProcessEnv = process.env): string {
  if (env.ACRYLMICROVMTS_HOME && env.ACRYLMICROVMTS_HOME.trim() !== "") return resolve(env.ACRYLMICROVMTS_HOME);
  const dataHome = env.XDG_DATA_HOME && env.XDG_DATA_HOME.trim() !== "" ? env.XDG_DATA_HOME : join(homedir(), ".local", "share");
  return join(dataHome, "acrylmicrovmts");
}

export function sanitizeInstance(instance: string | undefined): string {
  const clean = (instance ?? "").trim().toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "");
  if (clean.length > 40) throw new Error("--instance must be 40 characters or fewer.");
  return clean;
}

export const servicePrefix = (instance: string): string => (instance ? `acrylmicrovmts-${instance}` : "acrylmicrovmts");
export const vaultUnitName = (instance: string): string => `${servicePrefix(instance)}-vault.service`;
export const brokerUnitName = (instance: string): string => `${servicePrefix(instance)}-broker.service`;
export const launchdLabel = (instance: string, part: "vault" | "broker"): string =>
  `com.acrylmicrovmts.${instance || "default"}.${part}`;

export const configFile = (home: string): string => join(home, "config.json");
export const vaultDir = (home: string): string => join(home, "vault");
export const brokerDir = (home: string): string => join(home, "broker");
export const tlsDir = (home: string): string => join(home, "tls");
export const appDir = (home: string): string => join(home, "app");

export function loadConfig(home: string): AppConfig | undefined {
  const file = configFile(home);
  if (!existsSync(file)) return undefined;
  const parsed = JSON.parse(readFileSync(file, "utf8")) as AppConfig;
  if (parsed.version !== 1 || typeof parsed.vaultPort !== "number" || typeof parsed.brokerPort !== "number") {
    throw new Error(`config ${file} is invalid`);
  }
  return parsed;
}

function writeConfig(home: string, config: AppConfig): void {
  mkdirSync(home, { recursive: true, mode: 0o700 });
  const temp = `${configFile(home)}.tmp`;
  writeFileSync(temp, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
  renameSync(temp, configFile(home));
}

const run = (command: string, args: string[], options: { cwd?: string; input?: string; timeout?: number; env?: NodeJS.ProcessEnv } = {}) =>
  spawnSync(command, args, {
    encoding: "utf8",
    timeout: options.timeout ?? 20_000,
    ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
    ...(options.input === undefined ? {} : { input: options.input }),
    ...(options.env === undefined ? {} : { env: options.env }),
  });

const commandExists = (command: string): boolean => {
  const probe = spawnSync(command, ["--version"], { stdio: "ignore" });
  return !probe.error && probe.status !== null;
};

function portFree(port: number): Promise<boolean> {
  return new Promise((resolvePort) => {
    const server = createConnection({ host: "127.0.0.1", port });
    server.once("connect", () => {
      server.destroy();
      resolvePort(false);
    });
    server.once("error", () => resolvePort(true));
    server.setTimeout(400, () => {
      server.destroy();
      resolvePort(true);
    });
  });
}

async function pickPort(preferred: number, taken: Set<number>): Promise<number> {
  if (!taken.has(preferred) && (await portFree(preferred))) return preferred;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const candidate = 20000 + Math.floor(Math.random() * 20000);
    if (!taken.has(candidate) && (await portFree(candidate))) return candidate;
  }
  throw new Error("Could not find a free loopback port.");
}

function waitForPort(port: number, timeoutMs = 15_000): Promise<void> {
  const started = Date.now();
  return new Promise((resolvePort, reject) => {
    const attempt = () => {
      const socket = createConnection({ host: "127.0.0.1", port });
      socket.once("connect", () => {
        socket.destroy();
        resolvePort();
      });
      socket.once("error", () => {
        socket.destroy();
        if (Date.now() - started > timeoutMs) reject(new Error(`Service on port ${port} did not start.`));
        else setTimeout(attempt, 150);
      });
    };
    attempt();
  });
}

// ---- staging a self-contained runtime -----------------------------------------

function findDependencyDir(name: string, fromDir: string): string | undefined {
  let dir = fromDir;
  for (;;) {
    const candidate = join(dir, "node_modules", ...name.split("/"));
    if (existsSync(join(candidate, "package.json"))) return candidate;
    const parent = dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

function copyPackage(source: string, destination: string): void {
  cpSync(source, destination, {
    recursive: true,
    filter: (path) => !relative(source, path).split(sep).includes("node_modules"),
  });
}

/** Copy dist/web + package.json + the production dependency closure into <home>/app. */
export function stageRuntime(home: string): void {
  const sourceDist = join(packageRoot, "dist");
  const sourcePkgFile = join(packageRoot, "package.json");
  if (!existsSync(join(sourceDist, "cli.js")) || !existsSync(sourcePkgFile)) {
    throw new Error("acrylmicrovmts is not built: dist/cli.js is missing (run npm run build).");
  }
  const target = appDir(home);
  const temp = `${target}.new-${randomBytes(4).toString("hex")}`;
  mkdirSync(temp, { recursive: true, mode: 0o700 });
  cpSync(sourceDist, join(temp, "dist"), { recursive: true });
  cpSync(sourcePkgFile, join(temp, "package.json"));
  for (const extra of ["README.md", "LICENSE", "NOTICE.md"]) {
    if (existsSync(join(packageRoot, extra))) cpSync(join(packageRoot, extra), join(temp, extra));
  }
  const rootPackage = JSON.parse(readFileSync(sourcePkgFile, "utf8")) as { dependencies?: Record<string, string> };
  const pending = Object.keys(rootPackage.dependencies ?? {});
  const copied = new Set<string>();
  while (pending.length > 0) {
    const name = pending.shift()!;
    if (copied.has(name)) continue;
    copied.add(name);
    const source = findDependencyDir(name, packageRoot);
    if (!source) continue;
    const destination = join(temp, "node_modules", ...name.split("/"));
    mkdirSync(dirname(destination), { recursive: true, mode: 0o700 });
    copyPackage(source, destination);
    const depPackage = JSON.parse(readFileSync(join(source, "package.json"), "utf8")) as {
      dependencies?: Record<string, string>;
    };
    for (const child of Object.keys(depPackage.dependencies ?? {})) if (!copied.has(child)) pending.push(child);
  }
  const previous = `${target}.old-${randomBytes(4).toString("hex")}`;
  if (existsSync(target)) renameSync(target, previous);
  renameSync(temp, target);
  if (existsSync(previous)) rmSync(previous, { recursive: true, force: true });
}

// ---- TLS ----------------------------------------------------------------------

function tailscaleDnsName(): string | undefined {
  const result = run("tailscale", ["status", "--json"], { timeout: 5000 });
  if (result.status !== 0) return undefined;
  try {
    const parsed = JSON.parse(result.stdout) as { Self?: { DNSName?: string } };
    const name = parsed.Self?.DNSName?.replace(/\.$/, "");
    return name && name.length > 0 ? name : undefined;
  } catch {
    return undefined;
  }
}

function ensureLocalCert(home: string): { certFile: string; keyFile: string } {
  const dir = tlsDir(home);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const certFile = join(dir, "cert.pem");
  const keyFile = join(dir, "key.pem");
  if (!existsSync(certFile) || !existsSync(keyFile)) {
    const result = run(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "825",
        "-keyout",
        keyFile,
        "-out",
        certFile,
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
      ],
      { timeout: 30_000 },
    );
    if (result.status !== 0) {
      throw new Error("Could not create a local TLS certificate; openssl is required. " + (result.stderr ?? "").trim());
    }
    writeFileSync(keyFile, readFileSync(keyFile), { mode: 0o600 });
    writeFileSync(certFile, readFileSync(certFile), { mode: 0o600 });
  }
  return { certFile, keyFile };
}

function setupTls(home: string, vaultPort: number, existing: AppConfig | undefined, options: UpOptions): {
  tls: InstallTlsConfig;
  url: string;
} {
  if (options.tlsCert && options.tlsKey) {
    const certFile = resolve(options.tlsCert);
    const keyFile = resolve(options.tlsKey);
    if (!existsSync(certFile) || !existsSync(keyFile)) throw new Error("--tls-cert and --tls-key must exist.");
    return {
      tls: { mode: "local", certFile, keyFile },
      url: options.publicUrl ?? `https://127.0.0.1:${vaultPort}`,
    };
  }
  if (existing && !options.publicUrl && !options.noTailscale) {
    return { tls: existing.tls, url: existing.url };
  }
  if (!options.noTailscale) {
    const dnsName = tailscaleDnsName();
    if (dnsName) {
      const dir = tlsDir(home);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const certFile = join(dir, "tailscale.crt");
      const keyFile = join(dir, "tailscale.key");
      const cert = run("tailscale", ["cert", "--cert-file", certFile, "--key-file", keyFile, dnsName], { timeout: 20_000 });
      if (cert.status === 0) {
        const tailPort = 8443;
        const serve = run(
          "tailscale",
          ["serve", "--bg", `--https=${tailPort}`, `https+insecure://localhost:${vaultPort}`],
          { timeout: 20_000 },
        );
        if (serve.status === 0) {
          return {
            tls: { mode: "tailscale", certFile, keyFile, tailscalePort: tailPort },
            url: `https://${dnsName}:${tailPort}`,
          };
        }
      }
    }
  }
  const { certFile, keyFile } = ensureLocalCert(home);
  return {
    tls: { mode: "local", certFile, keyFile },
    url: options.publicUrl ?? `https://127.0.0.1:${vaultPort}`,
  };
}

// ---- setup state ---------------------------------------------------------------

function ensureState(home: string, options: UpOptions): { setupCode: string; setupMode: "create" | "claim"; setupFile: string } {
  const dataDir = vaultDir(home);
  const brokerState = brokerDir(home);
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  mkdirSync(brokerState, { recursive: true, mode: 0o700 });
  const store = new FileVaultStore(dataDir);
  const users = store.listUsers();
  const keysFile = join(brokerState, "keys.json");
  if (!existsSync(keysFile)) {
    initBrokerState(brokerState, options.policyFile ? { policyFile: options.policyFile } : {});
  }
  const policyFile = join(brokerState, "policy.json");
  if (!existsSync(policyFile)) {
    writeFileSync(policyFile, `${JSON.stringify({ services: [] }, null, 2)}\n`, { mode: 0o600 });
  }
  if (options.policyFile && !existsSync(keysFile)) {
    // initBrokerState copied --policy above; keep the state directory private.
  }
  // Validate policy and make sure vault secrets exist before the services start.
  loadBrokerPolicy(brokerState);
  void loadServerSecrets(dataDir);

  const setupFile = setupFileFor(dataDir);
  const code = generateSetupCode();
  if (users.length === 0) {
    createSetupState(setupFile, { code, mode: "create" });
    return { setupCode: code, setupMode: "create", setupFile };
  }
  if (users.length > 1) throw new Error("This vault has several accounts; claim setup supports one account.");
  const user = users[0]!;
  if (!user.brokerKey) throw new Error("The existing account is not enrolled for the broker, so its key cannot be claimed.");
  const brokerKeys = loadBrokerKeys(brokerState);
  const userKey = unwrapUserKeyFromBroker(user.brokerKey, brokerKeys.brokerEncryption.privateKey);
  createSetupState(setupFile, {
    code,
    mode: "claim",
    userId: user.id,
    userKey,
    ...(options.removeAfterClaim && options.removeAfterClaim.length > 0 ? { removeAfterClaim: options.removeAfterClaim } : {}),
  });
  return { setupCode: code, setupMode: "claim", setupFile };
}

// ---- service installation -------------------------------------------------------

const systemdUnitDir = (env: NodeJS.ProcessEnv): string =>
  join(env.XDG_CONFIG_HOME && env.XDG_CONFIG_HOME.trim() !== "" ? env.XDG_CONFIG_HOME : join(homedir(), ".config"), "systemd", "user");

const systemdAvailable = (): boolean => spawnSync("systemctl", ["--user", "show-environment"], { stdio: "ignore" }).status === 0;

const launchAgentsDir = (): string => join(homedir(), "Library", "LaunchAgents");

const quoteExec = (value: string): string => (/\s/.test(value) ? `"${value.replace(/"/g, '\\"')}"` : value);

export function systemdVaultUnit(params: { node: string; home: string; vaultPort: number; brokerUrl: string; certFile: string; keyFile: string }): string {
  const cli = join(appDir(params.home), "dist", "cli.js");
  return `[Unit]
Description=acrylmicrovmts server (loopback only)
After=network.target

[Service]
Type=simple
WorkingDirectory=${appDir(params.home)}
ExecStart=${quoteExec(params.node)} ${quoteExec(cli)} serve --host 127.0.0.1 --port ${params.vaultPort} --home ${quoteExec(params.home)} --broker-url ${quoteExec(params.brokerUrl)} --tls-cert ${quoteExec(params.certFile)} --tls-key ${quoteExec(params.keyFile)} --no-registration --quiet
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=default.target
`;
}

export function systemdBrokerUnit(params: { node: string; home: string; brokerPort: number; instance?: string }): string {
  const cli = join(appDir(params.home), "dist", "cli.js");
  return `[Unit]
Description=acrylmicrovmts credential broker (loopback only)
After=network.target ${vaultUnitName(params.instance ?? "")}
Wants=${vaultUnitName(params.instance ?? "")}

[Service]
Type=simple
WorkingDirectory=${appDir(params.home)}
ExecStart=${quoteExec(params.node)} ${quoteExec(cli)} broker serve --state ${quoteExec(brokerDir(params.home))} --vault-data ${quoteExec(vaultDir(params.home))} --host 127.0.0.1 --port ${params.brokerPort}
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=default.target
`;
}

function xmlEscape(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function launchdPlist(params: { label: string; args: string[]; home: string; logName: string }): string {
  const logs = join(params.home, "logs");
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${xmlEscape(params.label)}</string>
  <key>ProgramArguments</key>
  <array>
${params.args.map((arg) => `    <string>${xmlEscape(arg)}</string>`).join("\n")}
  </array>
  <key>WorkingDirectory</key><string>${xmlEscape(appDir(params.home))}</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${xmlEscape(join(logs, `${params.logName}.out.log`))}</string>
  <key>StandardErrorPath</key><string>${xmlEscape(join(logs, `${params.logName}.err.log`))}</string>
</dict>
</plist>
`;
}

interface ServiceSpec {
  node: string;
  home: string;
  instance: string;
  vaultPort: number;
  brokerPort: number;
  brokerUrl: string;
  certFile: string;
  keyFile: string;
}

function vaultArgs(spec: ServiceSpec): string[] {
  return [
    join(appDir(spec.home), "dist", "cli.js"),
    "serve",
    "--host",
    "127.0.0.1",
    "--port",
    String(spec.vaultPort),
    "--home",
    spec.home,
    "--broker-url",
    spec.brokerUrl,
    "--tls-cert",
    spec.certFile,
    "--tls-key",
    spec.keyFile,
    "--no-registration",
    "--quiet",
  ];
}

function brokerArgs(spec: ServiceSpec): string[] {
  return [
    join(appDir(spec.home), "dist", "cli.js"),
    "broker",
    "serve",
    "--state",
    brokerDir(spec.home),
    "--vault-data",
    vaultDir(spec.home),
    "--host",
    "127.0.0.1",
    "--port",
    String(spec.brokerPort),
  ];
}

function writeSystemdUnits(spec: ServiceSpec, unitDir: string): void {
  mkdirSync(unitDir, { recursive: true });
  writeFileSync(join(unitDir, vaultUnitName(spec.instance)), systemdVaultUnit(spec), { mode: 0o600 });
  writeFileSync(join(unitDir, brokerUnitName(spec.instance)), systemdBrokerUnit(spec), { mode: 0o600 });
}

function installAndStartServices(spec: ServiceSpec, options: UpOptions, existing: AppConfig | undefined): "systemd" | "launchd" | "detached" {
  const mode = options.serviceMode ?? "auto";
  if (mode === "none") return "detached";
  const useLaunchd = mode === "launchd" || (mode === "auto" && process.platform === "darwin");
  const useSystemd = mode === "systemd" || (mode === "auto" && process.platform === "linux" && systemdAvailable());
  if (useLaunchd) {
    const dir = launchAgentsDir();
    mkdirSync(dir, { recursive: true });
    mkdirSync(join(spec.home, "logs"), { recursive: true, mode: 0o700 });
    const uid = process.getuid?.() ?? 0;
    const vaultLabel = launchdLabel(spec.instance, "vault");
    const brokerLabel = launchdLabel(spec.instance, "broker");
    const vaultPlist = join(dir, `${vaultLabel}.plist`);
    const brokerPlist = join(dir, `${brokerLabel}.plist`);
    writeFileSync(vaultPlist, launchdPlist({ label: vaultLabel, args: [spec.node, ...vaultArgs(spec)], home: spec.home, logName: "vault" }), { mode: 0o600 });
    writeFileSync(brokerPlist, launchdPlist({ label: brokerLabel, args: [spec.node, ...brokerArgs(spec)], home: spec.home, logName: "broker" }), { mode: 0o600 });
    run("launchctl", ["bootout", `gui/${uid}/${vaultLabel}`]);
    run("launchctl", ["bootout", `gui/${uid}/${brokerLabel}`]);
    run("launchctl", ["bootstrap", `gui/${uid}`, vaultPlist]);
    run("launchctl", ["bootstrap", `gui/${uid}`, brokerPlist]);
    return "launchd";
  }
  if (useSystemd) {
    const dir = options.unitDir ?? systemdUnitDir(options.env ?? process.env);
    // Stop a running previous install before swapping the unit files/runtime.
    if (existing) {
      run("systemctl", ["--user", "stop", vaultUnitName(spec.instance), brokerUnitName(spec.instance)]);
    }
    writeSystemdUnits(spec, dir);
    run("systemctl", ["--user", "daemon-reload"]);
    run("systemctl", ["--user", "enable", vaultUnitName(spec.instance), brokerUnitName(spec.instance)]);
    run("systemctl", ["--user", "restart", vaultUnitName(spec.instance), brokerUnitName(spec.instance)]);
    return "systemd";
  }
  // No service manager: detached background processes with pid files.
  const runDir = join(spec.home, "run");
  mkdirSync(runDir, { recursive: true, mode: 0o700 });
  for (const part of ["vault", "broker"] as const) {
    const pidFile = join(runDir, `${part}.pid`);
    if (existsSync(pidFile)) {
      const old = Number(readFileSync(pidFile, "utf8").trim());
      if (Number.isInteger(old) && old > 0) {
        try {
          process.kill(old, "SIGTERM");
        } catch {
          // already gone
        }
      }
    }
    const args = part === "vault" ? vaultArgs(spec) : brokerArgs(spec);
    const child = spawn(spec.node, args, { detached: true, stdio: "ignore", cwd: appDir(spec.home) });
    child.unref();
    writeFileSync(pidFile, `${child.pid ?? ""}\n`, { mode: 0o600 });
  }
  return "detached";
}

export function stopAndRemoveServices(options: UninstallOptions, home: string, instance: string, config: AppConfig | undefined): void {
  const mode = options.serviceMode ?? "auto";
  if (mode === "none") {
    // still remove detached pid files below
  } else if (mode === "launchd" || (mode === "auto" && process.platform === "darwin")) {
    const uid = process.getuid?.() ?? 0;
    const dir = launchAgentsDir();
    for (const part of ["vault", "broker"] as const) {
      const label = launchdLabel(instance, part);
      run("launchctl", ["bootout", `gui/${uid}/${label}`]);
      const plist = join(dir, `${label}.plist`);
      if (existsSync(plist)) rmSync(plist, { force: true });
    }
    return;
  } else if (mode === "systemd" || (mode === "auto" && process.platform === "linux" && systemdAvailable())) {
    const dir = options.unitDir ?? systemdUnitDir(options.env ?? process.env);
    const vaultUnit = vaultUnitName(instance);
    const brokerUnit = brokerUnitName(instance);
    run("systemctl", ["--user", "disable", "--now", vaultUnit, brokerUnit]);
    for (const unit of [vaultUnit, brokerUnit]) {
      const file = join(dir, unit);
      if (existsSync(file)) rmSync(file, { force: true });
    }
    run("systemctl", ["--user", "daemon-reload"]);
  }
  const runDir = join(home, "run");
  if (existsSync(runDir)) {
    for (const part of ["vault", "broker"]) {
      const pidFile = join(runDir, `${part}.pid`);
      if (!existsSync(pidFile)) continue;
      const pid = Number(readFileSync(pidFile, "utf8").trim());
      if (Number.isInteger(pid) && pid > 0) {
        try {
          process.kill(pid, "SIGTERM");
        } catch {
          // already gone
        }
      }
    }
    if (!config) rmSync(runDir, { recursive: true, force: true });
  }
}

// ---- public commands ------------------------------------------------------------

export async function up(options: UpOptions = {}): Promise<UpResult> {
  const env = options.env ?? process.env;
  const home = resolve(options.home ?? defaultHome(env));
  const instance = sanitizeInstance(options.instance);
  const existing = loadConfig(home);
  const taken = new Set<number>();
  if (options.vaultPort !== undefined) taken.add(options.vaultPort);
  const vaultPort =
    options.vaultPort ?? existing?.vaultPort ?? (await pickPort(18443, new Set()));
  taken.add(vaultPort);
  const brokerPort =
    options.brokerPort ?? existing?.brokerPort ?? (await pickPort(14322, taken));
  if (vaultPort === brokerPort) throw new Error("vault and broker ports must differ.");
  mkdirSync(home, { recursive: true, mode: 0o700 });

  if (existing && (options.serviceMode ?? "auto") !== "none") {
    // Stop the old processes before replacing the staged runtime and state files.
    try {
      stopAndRemoveServices({ ...options, keepData: true }, home, existing.instance ?? instance, existing);
    } catch {
      // best effort; restart will fail loudly if the old process still holds the port
    }
  }
  stageRuntime(home);
  const { tls, url } = setupTls(home, vaultPort, existing, options);
  const brokerUrl = `http://127.0.0.1:${brokerPort}`;
  const now = new Date().toISOString();
  const config: AppConfig = {
    version: 1,
    home,
    instance,
    vaultPort,
    brokerPort,
    url,
    brokerUrl,
    tls,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };
  writeConfig(home, config);
  const setup = ensureState(home, options);
  if (options.serviceMode !== "none") {
    const spec: ServiceSpec = {
      node: process.execPath,
      home,
      instance,
      vaultPort,
      brokerPort,
      brokerUrl,
      certFile: tls.certFile,
      keyFile: tls.keyFile,
    };
    installAndStartServices(spec, options, existing);
    await Promise.all([waitForPort(vaultPort), waitForPort(brokerPort)]);
  } else {
    // Prepare state/config only; callers can start the services themselves.
  }
  return {
    config,
    setupCode: setup.setupCode,
    setupMode: setup.setupMode,
    setupFile: setup.setupFile,
    vaultPort,
    brokerPort,
    url,
    brokerUrl,
  };
}

export function uninstall(options: UninstallOptions = {}): void {
  const env = options.env ?? process.env;
  const home = resolve(options.home ?? defaultHome(env));
  const config = existsSync(configFile(home)) ? loadConfig(home) : undefined;
  const instance = sanitizeInstance(options.instance ?? config?.instance);
  stopAndRemoveServices(options, home, instance, config);
  if (!options.keepData && existsSync(home)) rmSync(home, { recursive: true, force: true });
}
