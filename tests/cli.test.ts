import { describe, expect, it } from "vitest";

import { doctorReport, main, usage } from "../src/cli.js";

function collect() {
  const out: string[] = [];
  const err: string[] = [];
  return { out, err, io: { out: (line: string) => out.push(line), err: (line: string) => err.push(line) } };
}

function fakeEnv(options: { exitCode?: number; stdout?: string; stderr?: string; interactiveCode?: number; runError?: Error } = {}) {
  const calls: string[] = [];
  const runs: Array<{ command: string; args: string[] }> = [];
  const shell: Array<{ command?: string; args?: string[] }> = [];
  return {
    calls,
    runs,
    shell,
    createEnvironment: async (opts: { image?: string }) => {
      calls.push(`create:${opts.image ?? ""}`);
      return {
        start: async () => {
          calls.push("start");
        },
        run: async (command: string, args: string[] = []) => {
          calls.push(`run:${command} ${args.join(" ")}`);
          runs.push({ command, args });
          if (options.runError !== undefined) throw options.runError;
          return { exitCode: options.exitCode ?? 0, stdout: options.stdout ?? "", stderr: options.stderr ?? "" };
        },
        interactive: async (command?: string, args?: string[]) => {
          calls.push(`interactive:${command ?? ""} ${(args ?? []).join(" ")}`);
          shell.push({ ...(command === undefined ? {} : { command }), ...(args === undefined ? {} : { args }) });
          return options.interactiveCode ?? 0;
        },
        destroy: async () => {
          calls.push("destroy");
        },
      };
    },
  };
}

describe("the acrylmicrovmts CLI", () => {
  it("prints usage on help and returns 2 on no command", async () => {
    const help = collect();
    expect(await main(["help"], help.io)).toBe(0);
    expect(help.out.join("\n")).toBe(usage);
    const none = collect();
    expect(await main([], none.io)).toBe(2);
    expect(none.err.join("\n")).toBe(usage);
  });

  it("prints the package version", async () => {
    const { version } = (await import("../package.json", { with: { type: "json" } })).default as { version: string };
    const result = collect();
    expect(await main(["--version"], result.io)).toBe(0);
    expect(result.out).toEqual([version]);
    expect(usage).toContain(`acrylmicrovmts ${version}`);
  });

  it("run creates, starts, runs the command, prints its output and destroys the environment", async () => {
    const fake = fakeEnv({ stdout: "6.12.87\n" });
    const result = collect();
    const code = await main(["run", "alpine", "--", "uname", "-r"], result.io, fake);
    expect(code).toBe(0);
    expect(result.out).toEqual(["6.12.87"]);
    expect(fake.calls).toEqual(["create:alpine", "start", "run:uname -r", "destroy"]);
    expect(fake.runs).toEqual([{ command: "uname", args: ["-r"] }]);
  });

  it("run returns the command exit code and destroys even when the command fails", async () => {
    const failed = fakeEnv({ exitCode: 7, stderr: "boom\n" });
    const result = collect();
    expect(await main(["run", "alpine", "--", "false"], result.io, failed)).toBe(7);
    expect(result.err).toEqual(["boom"]);
    expect(failed.calls.at(-1)).toBe("destroy");
    const thrown = fakeEnv({ runError: new Error("no such command") });
    const thrownResult = collect();
    expect(await main(["run", "alpine", "--", "nope"], thrownResult.io, thrown)).toBe(1);
    expect(thrownResult.err.join("\n")).toContain("no such command");
    expect(thrown.calls.at(-1)).toBe("destroy");
  });

  it("shell starts an interactive shell and destroys the environment", async () => {
    const fake = fakeEnv({ interactiveCode: 3 });
    const result = collect();
    expect(await main(["shell", "alpine"], result.io, fake)).toBe(3);
    expect(fake.calls).toEqual(["create:alpine", "start", "interactive:/bin/sh ", "destroy"]);
    const custom = fakeEnv();
    await main(["shell", "alpine", "--", "/bin/ash", "-l"], collect().io, custom);
    expect(custom.shell).toEqual([{ command: "/bin/ash", args: ["-l"] }]);
  });

  it("refuses run and shell without an image", async () => {
    for (const command of ["run", "shell"]) {
      const result = collect();
      expect(await main([command], result.io, fakeEnv())).toBe(2);
      expect(result.err.join("\n")).toContain(`usage: acrylmicrovmts ${command}`);
    }
  });

  it("doctor explains macOS Apple Silicon, Intel Mac, Linux KVM, WSL2 and native Windows in plain words", () => {
    expect(doctorReport({ platform: "darwin", arch: "arm64" })).toMatchObject({ ok: true });
    expect(doctorReport({ platform: "darwin", arch: "x64" }).lines.join(" ")).toContain("Intel Mac");
    const linuxOk = doctorReport({ platform: "linux", arch: "x64", kvmAccessible: true });
    expect(linuxOk.ok).toBe(true);
    expect(linuxOk.lines.join(" ")).toContain("/dev/kvm");
    const linuxNo = doctorReport({ platform: "linux", arch: "x64", kvmAccessible: false });
    expect(linuxNo.ok).toBe(false);
    expect(linuxNo.lines.join(" ")).toContain("usermod -aG kvm");
    const wsl = doctorReport({ platform: "linux", arch: "x64", kvmAccessible: false, wsl2: true });
    expect(wsl.lines.join(" ")).toContain("WSL2");
    const win = doctorReport({ platform: "win32", arch: "x64" });
    expect(win.ok).toBe(false);
    expect(win.lines.join(" ")).toContain("WSL2");
  });

  it("doctor command prints the report and exits 0", async () => {
    const result = collect();
    const code = await main(["doctor"], result.io);
    expect(result.out.length).toBeGreaterThan(0);
    expect(result.out[0]).toMatch(/^(OK|No):/);
    expect(code).toBe(0);
  });
});
