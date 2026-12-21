#!/usr/bin/env node
/**
 * acrylmicrovmts command line: run a command in a secure microVM, open an
 * interactive shell, or check whether this computer can run microVMs.
 */

import { accessSync, constants as fsConstants, readFileSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";

import type { SecureEnvironment } from "./microvms.js";

export interface Io {
  out(line: string): void;
  err(line: string): void;
}

export interface CliEnvironment {
  start(): Promise<void>;
  run(command: string, args?: string[]): Promise<{ exitCode: number; stdout: string; stderr: string }>;
  interactive?(command?: string, args?: string[]): Promise<number>;
  destroy(): Promise<void>;
}

export interface CliDeps {
  createEnvironment(options: { image?: string; rootfsPath?: string; memoryMib?: number; cpus?: number; homeDir?: string }): Promise<CliEnvironment>;
}

function version(): string {
  try {
    return String((JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version?: string }).version ?? "0.0.0");
  } catch {
    return "0.0.0";
  }
}

export const usage = `acrylmicrovmts ${version()} - secure microVMs in TypeScript

usage:
  acrylmicrovmts run <image> [-- command...]   start a microVM, run the command, destroy it
  acrylmicrovmts shell <image> [-- shell...]   open an interactive shell inside a microVM
  acrylmicrovmts doctor                        check whether this computer can run microVMs
  acrylmicrovmts help | --help | -h            show this help
  acrylmicrovmts version | --version | -v      print the version

examples:
  npx acrylmicrovmts run alpine -- uname -r
  npx acrylmicrovmts shell alpine
  npx acrylmicrovmts doctor

The runtime is acrylmicrovm: macOS Apple Silicon (Hypervisor.framework), Linux
with KVM (x86_64 or arm64), or Windows through WSL2 with KVM. See
https://github.com/acryldev/acrylmicrovmts for the library API.`;

const defaultIo: Io = {
  out: (line) => process.stdout.write(`${line}\n`),
  err: (line) => process.stderr.write(`${line}\n`),
};

export interface DoctorInfo {
  platform: NodeJS.Platform | string;
  arch: string;
  kvmAccessible?: boolean;
  wsl2?: boolean;
}

export function detectDoctorInfo(): DoctorInfo {
  let kvmAccessible = false;
  if (process.platform === "linux") {
    try {
      accessSync("/dev/kvm", fsConstants.R_OK | fsConstants.W_OK);
      kvmAccessible = true;
    } catch {
      kvmAccessible = false;
    }
  }
  let wsl2 = false;
  try {
    const procVersion = readFileSync("/proc/version", "utf8").toLowerCase();
    wsl2 = procVersion.includes("microsoft") || procVersion.includes("wsl");
  } catch {
    wsl2 = false;
  }
  return { platform: process.platform, arch: process.arch, kvmAccessible, wsl2 };
}

export function doctorReport(info: DoctorInfo = detectDoctorInfo()): { ok: boolean; lines: string[] } {
  if (info.platform === "darwin") {
    if (info.arch === "arm64") {
      return {
        ok: true,
        lines: ["OK: this Mac has Apple Silicon. microVMs run with Hypervisor.framework; no admin rights are needed."],
      };
    }
    return {
      ok: false,
      lines: [
        "No: this is an Intel Mac, and microVMs need Apple Silicon (M1 or later) or Linux with KVM.",
        "What to do: use an Apple Silicon Mac, a Linux machine with /dev/kvm, or WSL2 on Windows.",
      ],
    };
  }
  if (info.platform === "linux") {
    const where = info.wsl2 ? "WSL2" : "Linux";
    if (info.kvmAccessible) {
      return { ok: true, lines: [`OK: KVM is available at /dev/kvm. microVMs can run here (${where}).`] };
    }
    return {
      ok: false,
      lines: [
        `No: /dev/kvm is missing or not accessible to your user (${where}).`,
        "What to do: on Linux add your user to the kvm group: sudo usermod -aG kvm $USER, then sign out and back in. In WSL2, also run wsl --shutdown from Windows and reopen. In a virtual machine, enable nested virtualization / KVM.",
      ],
    };
  }
  if (info.platform === "win32") {
    return {
      ok: false,
      lines: [
        "No: native Windows cannot run microVMs directly. They need Linux KVM or macOS Hypervisor.framework.",
        "What to do: use WSL2: run `wsl --install -d Ubuntu`, open Ubuntu, add your user to the kvm group (`sudo usermod -aG kvm $USER`), sign out and back in, then run acrylmicrovmts inside WSL2.",
      ],
    };
  }
  return {
    ok: false,
    lines: [
      `No: microVMs are not supported on ${String(info.platform)} ${info.arch}.`,
      "What to do: use macOS Apple Silicon, Linux with KVM, or Windows through WSL2 with KVM.",
    ],
  };
}

function splitCommand(args: string[]): string[] {
  const separator = args.indexOf("--");
  return separator >= 0 ? args.slice(separator + 1) : args;
}

function parseTarget(args: string[], commandName: string): { image: string; args: string[] } | { error: string } {
  const first = args[0];
  if (first === undefined || first.startsWith("-")) {
    return { error: `usage: acrylmicrovmts ${commandName} <image> [-- ${commandName === "run" ? "command" : "shell"}...]` };
  }
  return { image: first, args: splitCommand(args.slice(1)) };
}

async function defaultCreate(options: Parameters<CliDeps["createEnvironment"]>[0]): Promise<CliEnvironment> {
  const { createEnvironment } = await import("./microvms.js");
  return createEnvironment(options) as Promise<SecureEnvironment>;
}

export async function main(argv: string[] = process.argv.slice(2), io: Io = defaultIo, deps: Partial<CliDeps> = {}): Promise<number> {
  if (argv.length === 0 || ["help", "--help", "-h"].includes(argv[0]!)) {
    const code = argv.length === 0 ? 2 : 0;
    (code === 0 ? io.out : io.err)(usage);
    return code;
  }
  if (["version", "--version", "-v"].includes(argv[0]!)) {
    io.out(version());
    return 0;
  }
  const [command, ...rest] = argv;
  if (command === "doctor") {
    const report = doctorReport();
    for (const line of report.lines) io.out(line);
    return 0;
  }
  if (command === "run" || command === "shell") {
    const target = parseTarget(rest, command);
    if ("error" in target) {
      io.err(target.error);
      return 2;
    }
    const create = deps.createEnvironment ?? defaultCreate;
    let env: CliEnvironment;
    try {
      env = await create({ image: target.image });
    } catch (error) {
      io.err(`could not create the microVM: ${error instanceof Error ? error.message : String(error)}`);
      return 1;
    }
    try {
      await env.start();
      if (command === "run") {
        const parts = target.args.length > 0 ? target.args : ["/bin/sh"];
        const result = await env.run(parts[0]!, parts.slice(1));
        if (result.stdout !== "") io.out(result.stdout.replace(/\n$/, ""));
        if (result.stderr !== "") io.err(result.stderr.replace(/\n$/, ""));
        return result.exitCode;
      }
      const parts = target.args.length > 0 ? target.args : ["/bin/sh"];
      if (env.interactive === undefined) {
        io.err("this runtime does not support an interactive shell");
        return 1;
      }
      return await env.interactive(parts[0]!, parts.slice(1));
    } catch (error) {
      io.err(`microVM failed: ${error instanceof Error ? error.message : String(error)}`);
      return 1;
    } finally {
      await env.destroy().catch(() => undefined);
    }
  }
  io.err(`unknown command: ${String(command)}`);
  io.err(usage);
  return 2;
}

// Direct `node dist/cli.js` runs work; npm/npx runs the dedicated bin/acrylmicrovmts.js.
const isEntry =
  process.argv[1] !== undefined &&
  (import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href ||
    (() => {
      try {
        return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
      } catch {
        return false;
      }
    })());
if (isEntry) {
  main().then(
    (code) => {
      if (code !== 0) process.exitCode = code;
    },
    (error) => {
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    },
  );
}

