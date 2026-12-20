/**
 * The local vault and broker supervised by the desktop app.
 *
 * No systemd, no user terminal: two child processes run on 127.0.0.1 only,
 * with Electron's own Node (the app's installer carries everything). State,
 * TLS, logs, pairing token and connection.json live under the OS app-data folder.
 */

import { spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { accessSync, closeSync, constants as fsConstants, existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { get as httpGet } from "node:http";
import { get as httpsGet } from "node:https";
import { createServer } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { initBrokerState } from "acrylmicrovmts/broker";

import { ensureLocalTls, type LocalTls } from "./local-tls.ts";

export interface IsolationStatus {
  readonly mode: "microvm" | "process";
  readonly reason?: string;
}

export interface ServicesOptions {
  readonly dataRoot: string;
  /** The @-mcp command template; {{brokerUrl}} and {{token}} are substituted when an agent is connected. */
  readonly mcpCommand: string;
  /** Packaged OCI guest image for the desktop microVM (vendor/microvm/rootfs). */
  readonly microvmRootfs?: string;
  readonly log?: (line: string) => void;
}

export interface RunningServices {
  readonly vaultUrl: string;
  readonly brokerUrl: string;
  readonly pairingToken: string;
  readonly tls: LocalTls;
  readonly isolation: IsolationStatus;
  readonly agentAccess: boolean;
  readonly connectionFile: string;
}

export interface AppConfigFile {
  vaultPort?: number;
  brokerPort?: number;
  startAtLogin?: boolean;
  /** Let AI agents use selected keys. Off by default; off means no broker port is open. */
  agentAccess?: boolean;
}

export const configFile = (dataRoot: string): string => join(dataRoot, "config.json");
export const connectionFile = (dataRoot: string): string => join(dataRoot, "connection.json");
export const pairingTokenFile = (dataRoot: string): string => join(homeDir(dataRoot), "pairing-token");
export const homeDir = (dataRoot: string): string => join(dataRoot, "home");
export const tlsDir = (dataRoot: string): string => join(homeDir(dataRoot), "tls");
export const logsDir = (dataRoot: string): string => join(dataRoot, "logs");

export function readAppConfig(dataRoot: string): AppConfigFile {
  try {
    const parsed = JSON.parse(readFileSync(configFile(dataRoot), "utf8")) as AppConfigFile;
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

export function writeAppConfig(dataRoot: string, config: AppConfigFile): void {
  mkdirSync(dataRoot, { recursive: true, mode: 0o700 });
  writeFileSync(configFile(dataRoot), `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
}

function cliPath(): string {
  const brokerUrl = import.meta.resolve("acrylmicrovmts/broker");
  const dist = dirname(dirname(fileURLToPath(brokerUrl)));
  return join(dist, "cli.js");
}

function portFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const server = createServer();
    server.once("error", () => resolve(false));
    server.listen(port, "127.0.0.1", () => server.close(() => resolve(true)));
  });
}

function randomFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address !== null ? address.port : 0;
      server.close(() => (port > 0 ? resolve(port) : reject(new Error("no free loopback port"))));
    });
  });
}

async function choosePort(preferred: number | undefined, taken: Set<number>): Promise<number> {
  if (typeof preferred === "number" && Number.isInteger(preferred) && preferred > 0 && !taken.has(preferred) && (await portFree(preferred))) {
    return preferred;
  }
  for (let attempt = 0; attempt < 30; attempt += 1) {
    const port = await randomFreePort();
    if (!taken.has(port)) return port;
  }
  throw new Error("No free loopback port is available.");
}

function ensurePairingToken(dataRoot: string): string {
  const file = pairingTokenFile(dataRoot);
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  if (existsSync(file)) {
    const existing = readFileSync(file, "utf8").trim();
    if (existing.length >= 32) return existing;
  }
  const token = randomBytes(32).toString("base64url");
  writeFileSync(file, `${token}\n`, { mode: 0o600 });
  return token;
}

function writePolicy(brokerDir: string, vaultPort: number): void {
  mkdirSync(brokerDir, { recursive: true, mode: 0o700 });
  const file = join(brokerDir, "policy.json");
  let policy: { services: Array<Record<string, unknown>> } = { services: [] };
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8")) as { services?: Array<Record<string, unknown>> };
    if (Array.isArray(parsed.services)) policy = { services: parsed.services };
  } catch {
    // first run
  }
  const rule = {
    id: "vault-status",
    label: "Vault status read",
    hosts: ["127.0.0.1"],
    ports: [vaultPort],
    methods: ["GET"],
    pathPrefixes: ["/api/alive"],
    protocol: "https",
  };
  const index = policy.services.findIndex((service) => service.id === "vault-status");
  if (index >= 0) policy.services[index] = rule;
  else policy.services.push(rule);
  writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`, { mode: 0o600 });
}

function waitFor(check: () => Promise<boolean>, timeoutMs = 20_000): Promise<void> {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const attempt = async () => {
      try {
        if (await check()) return resolve();
      } catch {
        // keep waiting
      }
      if (Date.now() - started > timeoutMs) return reject(new Error("the local service did not start in time"));
      setTimeout(() => void attempt(), 150);
    };
    void attempt();
  });
}

function vaultAlive(port: number, caPem: string): Promise<boolean> {
  return new Promise((resolve) => {
    const request = httpsGet(
      { host: "127.0.0.1", port, path: "/api/alive", ca: caPem, timeout: 800 },
      (response) => {
        response.resume();
        resolve(response.statusCode === 200);
      },
    );
    request.on("error", () => resolve(false));
    request.on("timeout", () => {
      request.destroy();
      resolve(false);
    });
  });
}

function brokerAlive(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const request = httpGet({ host: "127.0.0.1", port, path: "/health", timeout: 800 }, (response) => {
      response.resume();
      resolve(response.statusCode === 200);
    });
    request.on("error", () => resolve(false));
    request.on("timeout", () => {
      request.destroy();
      resolve(false);
    });
  });
}

interface MicrovmRuntime {
  getInfo(idOrName: string): Promise<unknown | null>;
  remove(idOrName: string, force?: boolean): Promise<void>;
  create(options: Record<string, unknown>, name?: string): Promise<{ id: string; start(): Promise<void>; stop(): Promise<void> }>;
  shutdown(timeout?: number): Promise<void>;
  close?: () => void;
}

interface MicrovmHandle {
  readonly runtime: MicrovmRuntime;
  readonly box: { stop(): Promise<void> };
}

const MICROVM_BOX_NAME = "acrylmicrovmts";
const MICROVM_VAULT_PORT = 18443;
const MICROVM_BROKER_PORT = 14322;

export class LocalServices {
  private runtime: MicrovmRuntime | undefined;
  private microvm: MicrovmHandle | undefined;
  private vault: ChildProcess | undefined;
  private broker: ChildProcess | undefined;
  private stopping = false;
  private generation = 0;
  private logFds: number[] = [];
  private token = "";
  private tls!: LocalTls;
  private readonly options: ServicesOptions;

  constructor(options: ServicesOptions) {
    this.options = options;
  }

  private log(line: string): void {
    this.options.log?.(`services: ${line}`);
  }

  private openLog(name: string): number {
    mkdirSync(logsDir(this.options.dataRoot), { recursive: true, mode: 0o700 });
    const day = new Date().toISOString().slice(0, 10);
    const fd = openSync(join(logsDir(this.options.dataRoot), `${name}-${day}.log`), "a", 0o600);
    this.logFds.push(fd);
    return fd;
  }

  async start(): Promise<RunningServices> {
    this.stopping = false;
    this.generation += 1;
    this.vault = undefined;
    this.broker = undefined;
    const dataRoot = this.options.dataRoot;
    mkdirSync(dataRoot, { recursive: true, mode: 0o700 });
    const home = homeDir(dataRoot);
    const vaultDir = join(home, "vault");
    const brokerDir = join(home, "broker");
    mkdirSync(home, { recursive: true, mode: 0o700 });
    mkdirSync(vaultDir, { recursive: true, mode: 0o700 });
    mkdirSync(brokerDir, { recursive: true, mode: 0o700 });
    rmSync(connectionFile(dataRoot), { force: true });

    this.tls = ensureLocalTls(tlsDir(dataRoot));
    this.token = ensurePairingToken(dataRoot);
    const config = readAppConfig(dataRoot);
    const agentAccess = config.agentAccess === true;
    const taken = new Set<number>();
    const vaultPort = await choosePort(config.vaultPort, taken);
    taken.add(vaultPort);
    const brokerPort = await choosePort(config.brokerPort, taken);
    writeAppConfig(dataRoot, { ...config, vaultPort, brokerPort, agentAccess });

    if (!existsSync(join(brokerDir, "keys.json"))) initBrokerState(brokerDir, {});
    const cli = cliPath();
    const vaultUrl = `https://127.0.0.1:${vaultPort}`;
    const brokerUrl = `http://127.0.0.1:${brokerPort}`;
    const mcpCommand = this.options.mcpCommand.replaceAll("{{brokerUrl}}", brokerUrl);

    let isolation = this.preferredIsolation();
    if (isolation.mode === "microvm") {
      try {
        await this.startMicrovm({ home, vaultPort, brokerPort, mcpCommand, agentAccess });
        isolation = { mode: "microvm" };
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        this.log(`microvm did not start, using local processes: ${message}`);
        await this.stopMicrovm();
        isolation = { mode: "process", reason: microvmFallbackReason(message) };
      }
    }
    if (isolation.mode === "process") {
      if (agentAccess) writePolicy(brokerDir, vaultPort);
      await this.startProcesses({ cli, home, vaultDir, brokerDir, vaultPort, brokerPort, mcpCommand, isolation, agentAccess });
    }

    mkdirSync(dataRoot, { recursive: true, mode: 0o700 });
    writeFileSync(
      connectionFile(dataRoot),
      `${JSON.stringify({ vaultUrl, brokerUrl, pairingToken: this.token, agentAccess }, null, 2)}\n`,
      { mode: 0o600 },
    );
    return {
      vaultUrl,
      brokerUrl,
      pairingToken: this.token,
      tls: this.tls,
      isolation,
      agentAccess,
      connectionFile: connectionFile(dataRoot),
    };
  }

  private preferredIsolation(): IsolationStatus {
    const rootfs = this.options.microvmRootfs;
    if (process.platform === "win32") {
      return { mode: "process", reason: "MicroVM isolation is off on Windows because ACRYL microVMs need Linux KVM or macOS Hypervisor.framework. Your vault works the same way as local services." };
    }
    if (process.platform === "darwin" && process.arch !== "arm64") {
      return { mode: "process", reason: "MicroVM isolation is off on Intel Macs because ACRYL microVMs support Apple Silicon only. Your vault works the same way as local services." };
    }
    if (process.platform !== "darwin" && process.platform !== "linux") {
      return { mode: "process", reason: "MicroVM isolation is off because ACRYL microVMs run on macOS Apple Silicon and Linux KVM only. Your vault works the same way as local services." };
    }
    if (process.platform === "linux") {
      try {
        accessSync("/dev/kvm", fsConstants.R_OK | fsConstants.W_OK);
      } catch {
        return {
          mode: "process",
          reason: "MicroVM isolation is off because /dev/kvm is not accessible to your user. Add your user to the kvm group, then sign out and back in. Your vault works the same way as local services.",
        };
      }
    }
    if (rootfs === undefined || !existsSync(join(rootfs, "index.json"))) {
      return {
        mode: "process",
        reason: "MicroVM isolation is off because this build does not include the microVM image. Your vault and broker run as local services on 127.0.0.1 and work the same way.",
      };
    }
    return { mode: "microvm" };
  }

  private async startMicrovm(input: { home: string; vaultPort: number; brokerPort: number; mcpCommand: string; agentAccess: boolean }): Promise<void> {
    const rootfs = this.options.microvmRootfs!;
    const dataRoot = this.options.dataRoot;
    const microvmHome = join(dataRoot, "microvm");
    mkdirSync(microvmHome, { recursive: true, mode: 0o700 });
    if (input.agentAccess) writePolicy(join(input.home, "broker"), MICROVM_VAULT_PORT);
    // Runtime environment reaches the guest through the kernel cmdline, where
    // spaces and quotes split arguments; pass the host values in the mounted home instead.
    writeFileSync(
      join(input.home, "microvm.json"),
      `${JSON.stringify({ hostBrokerUrl: `http://127.0.0.1:${input.brokerPort}`, mcpCommand: input.mcpCommand, agentAccess: input.agentAccess }, null, 2)}\n`,
      { mode: 0o600 },
    );
    const sdk = await import("acrylmicrovm");
    // The native runtime holds a per-directory lock for the life of the object;
    // keep one runtime for the app and reuse it when the agent switch restarts the box.
    const runtime = this.runtime ?? (new sdk.JsAcrylMicrovm({ homeDir: microvmHome }) as unknown as MicrovmRuntime);
    this.runtime = runtime;
    try {
      if (await runtime.getInfo(MICROVM_BOX_NAME).catch(() => null)) {
        await runtime.remove(MICROVM_BOX_NAME, true);
      }
    } catch {
      // stale box state is replaced below
    }
    const box = await runtime.create(
      {
        rootfsPath: rootfs,
        cpus: 1,
        memoryMib: 512,
        volumes: [{ hostPath: input.home, guestPath: "/data" }],
        ports: [
          { hostIp: "127.0.0.1", hostPort: input.vaultPort, guestPort: MICROVM_VAULT_PORT },
          ...(input.agentAccess ? [{ hostIp: "127.0.0.1", hostPort: input.brokerPort, guestPort: MICROVM_BROKER_PORT }] : []),
        ],
        network: { outbound: { mode: "enabled" }, inbound: { mode: "disabled" } },
        entrypoint: ["/usr/local/bin/node", "/opt/acrylmicrovmts/guest-run.mjs"],
        autoDelete: 0,
      },
      MICROVM_BOX_NAME,
    );
    const handle: MicrovmHandle = { runtime, box };
    this.microvm = handle;
    try {
      await box.start();
      this.log(`microvm ${box.id} started on loopback ${String(input.vaultPort)}${input.agentAccess ? ` and ${String(input.brokerPort)}` : " (agent access off)"}`);
      await waitFor(() => vaultAlive(input.vaultPort, this.tls.caPem));
      if (input.agentAccess) await waitFor(() => brokerAlive(input.brokerPort));
    } catch (error) {
      await this.stopMicrovm();
      throw error;
    }
  }

  private async stopMicrovm(options: { shutdownRuntime?: boolean } = {}): Promise<void> {
    const handle = this.microvm;
    this.microvm = undefined;
    if (handle !== undefined) {
      try {
        await handle.box.stop();
      } catch {
        // box may already be stopped
      }
      try {
        await handle.runtime.remove(MICROVM_BOX_NAME, true);
      } catch {
        // box may already be removed
      }
    }
    if (options.shutdownRuntime === true && this.runtime !== undefined) {
      const runtime = this.runtime;
      this.runtime = undefined;
      try {
        await runtime.shutdown(3000);
      } catch {
        // runtime may already be shutting down
      }
      try {
        runtime.close?.();
      } catch {
        // runtime may already be closed
      }
    }
  }

  private async startProcesses(input: { cli: string; home: string; vaultDir: string; brokerDir: string; vaultPort: number; brokerPort: number; mcpCommand: string; isolation: IsolationStatus; agentAccess: boolean }): Promise<void> {
    const generation = this.generation;
    const dataRoot = this.options.dataRoot;
    const cli = input.cli;
    const brokerUrl = `http://127.0.0.1:${input.brokerPort}`;
    const home = input.home;
    const vaultDir = input.vaultDir;
    const brokerDir = input.brokerDir;
    const vaultPort = input.vaultPort;
    const brokerPort = input.brokerPort;
    const mcpCommand = input.mcpCommand;
    const nodeEnv = { ...process.env, ELECTRON_RUN_AS_NODE: "1" };

    const vaultArgs = [
      cli,
      "serve",
      "--host",
      "127.0.0.1",
      "--port",
      String(vaultPort),
      "--home",
      home,
      "--no-registration",
      "--local-first-run",
      "--tls-cert",
      this.tls.certFile,
      "--tls-key",
      this.tls.keyFile,
      "--pairing-token-file",
      pairingTokenFile(dataRoot),
      "--isolation",
      input.isolation.mode,
      ...(input.isolation.reason ? ["--isolation-reason", input.isolation.reason] : []),
      "--mcp-command",
      mcpCommand,
      "--broker-url",
      brokerUrl,
      "--agent-access",
      input.agentAccess ? "on" : "off",
      "--quiet",
    ];
    const brokerArgs = [
      cli,
      "broker",
      "serve",
      "--state",
      brokerDir,
      "--vault-data",
      vaultDir,
      "--host",
      "127.0.0.1",
      "--port",
      String(brokerPort),
    ];

    const startVault = (): void => {
      const logFd = this.openLog("vault");
      const child = spawn(process.execPath, vaultArgs, { env: nodeEnv, stdio: ["ignore", logFd, logFd] });
      this.vault = child;
      child.once("exit", (code, signal) => {
        this.log(`vault exited (${code ?? signal ?? "?"})`);
        if (this.stopping || generation !== this.generation) return;
        setTimeout(() => {
          if (!this.stopping && generation === this.generation) startVault();
        }, 2500).unref();
      });
    };
    const startBroker = (): void => {
      const logFd = this.openLog("broker");
      const child = spawn(process.execPath, brokerArgs, {
        env: { ...nodeEnv, NODE_EXTRA_CA_CERTS: this.tls.caFile },
        stdio: ["ignore", logFd, logFd],
      });
      this.broker = child;
      child.once("exit", (code, signal) => {
        this.log(`broker exited (${code ?? signal ?? "?"})`);
        if (this.stopping || generation !== this.generation) return;
        setTimeout(() => {
          if (!this.stopping && generation === this.generation) startBroker();
        }, 2500).unref();
      });
    };

    startVault();
    await waitFor(() => vaultAlive(vaultPort, this.tls.caPem));
    if (input.agentAccess) {
      startBroker();
      await waitFor(() => brokerAlive(brokerPort));
    }
  }

  async stop(options: { shutdownRuntime?: boolean } = {}): Promise<void> {
    this.stopping = true;
    this.generation += 1;
    rmSync(connectionFile(this.options.dataRoot), { force: true });
    await this.stopMicrovm(options);
    const children = [this.vault, this.broker].filter((child): child is ChildProcess => child !== undefined);
    for (const child of children) {
      try {
        child.kill("SIGTERM");
      } catch {
        // already gone
      }
    }
    await Promise.race([
      Promise.all(
        children.map(
          (child) =>
            new Promise<void>((resolve) => {
              if (child.exitCode !== null || child.signalCode !== null) return resolve();
              child.once("exit", () => resolve());
            }),
        ),
      ),
      new Promise<void>((resolve) => setTimeout(resolve, 5000)),
    ]);
    for (const child of children) {
      if (child.exitCode === null && child.signalCode === null) {
        try {
          child.kill("SIGKILL");
        } catch {
          // gone
        }
      }
    }
    for (const fd of this.logFds.splice(0)) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function microvmFallbackReason(error: string): string {
  if (/\/dev\/kvm|kvm/i.test(error)) {
    return "MicroVM isolation is off because this computer does not allow access to KVM. Add your user to the kvm group, then sign out and back in. Your vault works the same way as local services.";
  }
  if (/namespace|userns/i.test(error)) {
    return "MicroVM isolation is off because this computer blocks unprivileged user namespaces, which ACRYL microVMs need. Your vault works the same way as local services.";
  }
  const plain = error.replace(/\s+/g, " ").trim().slice(0, 180);
  return `MicroVM isolation could not start on this computer (${plain}). Your vault and broker run as local services on 127.0.0.1 instead and still work the same way.`;
}
