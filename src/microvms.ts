/**
 * Secure microVM environments in TypeScript, a few lines at a time:
 *
 *   import { createEnvironment } from "acrylmicrovmts/microvms";
 *   const env = await createEnvironment({ image: "alpine:latest" });
 *   await env.start();
 *   const result = await env.run("uname", ["-r"]);
 *   await env.destroy();
 *
 * The runtime underneath is acrylmicrovm (KVM on Linux, Hypervisor.framework
 * on Apple Silicon). The crypto primitives live in this package's root; the
 * vault and broker built on them live in acrylvault.
 */

import { JsAcrylMicrovm } from "acrylmicrovm";

export interface MicrovmPort {
  hostPort?: number;
  guestPort: number;
  protocol?: string;
  hostIp?: string;
}

export type MicrovmVolume =
  | { hostPath: string; guestPath: string; readOnly?: boolean }
  | { managedVolume: string; guestPath: string; readOnly?: false };

export interface MicrovmNetwork {
  outbound?: { mode: "enabled" | "disabled"; allowNet?: string[] };
  inbound?: { mode: "enabled" | "disabled"; allowNet?: string[] };
  mode?: "enabled" | "disabled";
  allowNet?: string[];
}

export interface SecureEnvironmentOptions {
  name?: string;
  homeDir?: string;
  image?: string;
  rootfsPath?: string;
  cpus?: number;
  memoryMib?: number;
  diskSizeGb?: number;
  workingDir?: string;
  env?: Record<string, string>;
  volumes?: MicrovmVolume[];
  network?: MicrovmNetwork;
  ports?: MicrovmPort[];
  entrypoint?: string[];
  cmd?: string[];
  autoDelete?: number;
  autoStop?: number;
  detach?: boolean;
}

export interface RunOptions {
  env?: Record<string, string>;
  cwd?: string;
  timeoutSecs?: number;
}

export interface RunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface SnapshotInfo {
  id: string;
  boxId: string;
  name: string;
  createdAt: number;
  containerDiskBytes: number;
  sizeBytes: number;
}

interface ExecutionStream {
  next(): Promise<string | null>;
}

interface ExecutionStdin {
  write(data: Buffer): Promise<void>;
  close(): Promise<void>;
}

interface Execution {
  stdin(): Promise<ExecutionStdin>;
  stdout(): Promise<ExecutionStream>;
  stderr(): Promise<ExecutionStream>;
  wait(): Promise<{ exitCode: number }>;
}

interface Box {
  readonly id: string;
  readonly snapshot: {
    create(name: string): Promise<SnapshotInfo>;
    restore(name: string): Promise<void>;
    list(): Promise<SnapshotInfo[]>;
  };
  start(): Promise<void>;
  stop(): Promise<void>;
  exec(
    command: string,
    args?: string[] | null,
    env?: Array<[string, string]> | null,
    tty?: boolean | null,
    user?: string | null,
    timeoutSecs?: number | null,
    workingDir?: string | null,
  ): Promise<Execution>;
}

interface Runtime {
  create(options: Record<string, unknown>, name?: string | null): Promise<Box>;
  get(idOrName: string): Promise<Box | null>;
  getInfo(idOrName: string): Promise<unknown | null>;
  remove(idOrName: string, force?: boolean | null): Promise<void>;
  listInfo(): Promise<unknown[]>;
  shutdown(timeout?: number | null): Promise<void>;
  close(): void;
}

async function readStream(stream: ExecutionStream): Promise<string> {
  let text = "";
  for (;;) {
    const chunk = await stream.next();
    if (chunk === null) return text;
    text += chunk;
  }
}

function boxOptions(options: SecureEnvironmentOptions): Record<string, unknown> {
  const { name: _name, homeDir: _homeDir, env, ...rest } = options;
  return {
    ...rest,
    ...(env === undefined ? {} : { env: Object.entries(env).map(([key, value]) => ({ key, value })) }),
  };
}

/** One running or stopped secure environment (a microVM box). */
export class SecureEnvironment {
  readonly id: string;
  readonly name: string | undefined;
  private readonly runtime: Runtime;
  private readonly box: Box;
  private ownsRuntime: boolean;
  private destroyed = false;

  constructor(runtime: Runtime, box: Box, name: string | undefined, ownsRuntime: boolean) {
    this.runtime = runtime;
    this.box = box;
    this.id = box.id;
    this.name = name;
    this.ownsRuntime = ownsRuntime;
  }

  /** Boot the environment. */
  start(): Promise<void> {
    return this.box.start();
  }

  /** Run one command inside the environment and return its output and exit code. */
  async run(command: string, args: string[] = [], options: RunOptions = {}): Promise<RunResult> {
    const execution = await this.box.exec(
      command,
      args,
      options.env === undefined ? null : Object.entries(options.env),
      false,
      null,
      options.timeoutSecs ?? null,
      options.cwd ?? null,
    );
    const [stdoutStream, stderrStream] = await Promise.all([execution.stdout(), execution.stderr()]);
    const [stdout, stderr, result] = await Promise.all([readStream(stdoutStream), readStream(stderrStream), execution.wait()]);
    return { exitCode: result.exitCode, stdout, stderr };
  }

  /** Run an interactive terminal command (default /bin/sh) attached to this process's stdin/stdout. */
  async interactive(command = "/bin/sh", args: string[] = []): Promise<number> {
    const execution = await this.box.exec(command, args, null, true, null, null, null);
    const [stdin, stdoutStream, stderrStream] = await Promise.all([
      execution.stdin(),
      execution.stdout(),
      execution.stderr(),
    ]);
    const pump = async (stream: ExecutionStream, write: (text: string) => void): Promise<void> => {
      for (;;) {
        const chunk = await stream.next();
        if (chunk === null) return;
        write(chunk);
      }
    };
    const isTty = Boolean((process.stdin as { isTTY?: boolean }).isTTY);
    const onData = (chunk: Buffer): void => {
      void stdin.write(chunk).catch(() => undefined);
    };
    process.stdin.on("data", onData);
    process.stdin.resume();
    if (isTty) (process.stdin as { setRawMode?: (on: boolean) => void }).setRawMode?.(true);
    try {
      const [result] = await Promise.all([
        execution.wait(),
        pump(stdoutStream, (text) => process.stdout.write(text)),
        pump(stderrStream, (text) => process.stderr.write(text)),
      ]);
      return result.exitCode;
    } finally {
      process.stdin.off("data", onData);
      if (isTty) (process.stdin as { setRawMode?: (on: boolean) => void }).setRawMode?.(false);
      process.stdin.pause();
      await stdin.close().catch(() => undefined);
    }
  }

  /** Take a named snapshot of the environment's disk. */
  snapshot(name: string): Promise<SnapshotInfo> {
    return this.box.snapshot.create(name);
  }

  /** Restore a named snapshot. */
  restoreSnapshot(name: string): Promise<void> {
    return this.box.snapshot.restore(name);
  }

  /** Stop the environment, keeping its disk. */
  stop(): Promise<void> {
    return this.box.stop();
  }

  /** Stop and remove the environment. When created with createEnvironment, also closes its runtime. */
  async destroy(): Promise<void> {
    if (this.destroyed) return;
    this.destroyed = true;
    try {
      await this.box.stop();
    } catch {
      // already stopped
    }
    try {
      await this.runtime.remove(this.box.id, true);
    } catch {
      // already removed
    }
    if (this.ownsRuntime) {
      this.ownsRuntime = false;
      await this.runtime.shutdown(3000).catch(() => undefined);
      try {
        this.runtime.close();
      } catch {
        // already closed
      }
    }
  }
}

/** A native microVM runtime bound to one home folder; create environments from it and reuse it across boxes. */
export class MicrovmRuntime {
  private readonly runtime: Runtime;

  constructor(options: { homeDir?: string } = {}) {
    this.runtime = new JsAcrylMicrovm(options.homeDir === undefined ? {} : { homeDir: options.homeDir }) as unknown as Runtime;
  }

  async create(options: SecureEnvironmentOptions = {}, ownsRuntime = false): Promise<SecureEnvironment> {
    if (options.name !== undefined) {
      const existing = await this.runtime.getInfo(options.name).catch(() => null);
      if (existing !== null) await this.runtime.remove(options.name, true);
    }
    const box = await this.runtime.create(boxOptions(options), options.name ?? null);
    return new SecureEnvironment(this.runtime, box, options.name, ownsRuntime);
  }

  async get(name: string): Promise<SecureEnvironment | undefined> {
    const box = await this.runtime.get(name);
    return box === null ? undefined : new SecureEnvironment(this.runtime, box, name, false);
  }

  list(): Promise<unknown[]> {
    return this.runtime.listInfo();
  }

  async shutdown(timeout = 3000): Promise<void> {
    await this.runtime.shutdown(timeout).catch(() => undefined);
    try {
      this.runtime.close();
    } catch {
      // already closed
    }
  }
}

/** Create one secure environment; calling destroy() also closes its runtime. */
export async function createEnvironment(options: SecureEnvironmentOptions = {}): Promise<SecureEnvironment> {
  const runtime = new MicrovmRuntime(options.homeDir === undefined ? {} : { homeDir: options.homeDir });
  return runtime.create(options, true);
}
