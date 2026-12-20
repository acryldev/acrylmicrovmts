/**
 * Builds the OCI guest image for the desktop microVM at pack time (predesktop):
 * a pinned Node Debian slim image plus one layer with acrylmicrovmts and the
 * guest runner under /opt/acrylmicrovmts. Runs on macOS arm64 and Linux only;
 * Windows x64 and Intel macOS use the documented process fallback.
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REGISTRY = "https://registry-1.docker.io";
const REPOSITORY = "library/node";
const TAG = "22-bookworm-slim";
// Pinned platform manifests for node:22-bookworm-slim (resolved 2026-12-21).
const IMAGES = {
  "linux/amd64": "sha256:3f85f6ebae3420802287ac84c5d8f12390b5b594d1348c23940151ea59a2e3e6",
  "linux/arm64": "sha256:7711aab0bb9feb387d3485569ee37afd3be7f3570d4d861566dded8a5a75b574",
};

function guestPlatform() {
  if (process.env.ACRYL_VAULT_GUEST_PLATFORM) return process.env.ACRYL_VAULT_GUEST_PLATFORM;
  if (process.platform === "darwin" && process.arch === "arm64") return "linux/arm64";
  if (process.platform === "linux" && process.arch === "x64") return "linux/amd64";
  if (process.platform === "linux" && process.arch === "arm64") return "linux/arm64";
  return undefined;
}

const platform = guestPlatform();
if (platform === undefined || IMAGES[platform] === undefined) {
  console.log(`microvm guest: skipped on ${process.platform} ${process.arch} (process fallback)`);
  process.exit(0);
}

const out = join(root, "vendor", "microvm", "rootfs");
const metaFile = join(root, "vendor", "microvm", "rootfs.json");
const engineVersion = JSON.parse(readFileSync(join(root, "node_modules", "acrylmicrovmts", "package.json"), "utf8")).version;
const engineTarball = join(root, "vendor", `acrylmicrovmts-${engineVersion}.tgz`);
const engineHash = existsSync(engineTarball) ? createHash("sha256").update(readFileSync(engineTarball)).digest("hex").slice(0, 16) : engineVersion;
const runnerHash = createHash("sha256").update(readFileSync(join(root, "scripts", "microvm-guest-run.mjs"))).digest("hex").slice(0, 16);
const meta = { platform, image: `${REPOSITORY}:${TAG}@${IMAGES[platform]}`, engineVersion, engineHash, runnerHash };
if (
  existsSync(metaFile) &&
  existsSync(join(out, "index.json")) &&
  JSON.stringify(JSON.parse(readFileSync(metaFile, "utf8"))) === JSON.stringify(meta)
) {
  console.log(`microvm guest: up to date (${platform}, acrylmicrovmts ${engineVersion})`);
  process.exit(0);
}

const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const cache = join(tmpdir(), "acrylmicrovmts-oci-cache", IMAGES[platform].replace(":", "-"));
mkdirSync(cache, { recursive: true });

async function registryToken() {
  const response = await fetch(`https://auth.docker.io/token?service=registry.docker.io&scope=repository:${REPOSITORY}:pull`);
  if (!response.ok) throw new Error(`docker token: HTTP ${response.status}`);
  return (await response.json()).token;
}

async function getBlob(token, digest) {
  const hex = digest.replace(/^sha256:/, "");
  const cached = join(cache, hex);
  if (existsSync(cached)) {
    const data = readFileSync(cached);
    if (sha256(data) === hex) return data;
  }
  const response = await fetch(`${REGISTRY}/v2/${REPOSITORY}/blobs/${digest}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok) throw new Error(`blob ${digest}: HTTP ${response.status}`);
  const data = Buffer.from(await response.arrayBuffer());
  if (sha256(data) !== hex) throw new Error(`blob ${digest}: digest mismatch`);
  writeFileSync(cached, data);
  return data;
}

function packageDir(fromDir, name) {
  let dir = fromDir;
  for (;;) {
    const candidate = join(dir, "node_modules", name);
    if (existsSync(join(candidate, "package.json"))) return candidate;
    const parent = dirname(dir);
    if (parent === dir) throw new Error(`cannot find package ${name} from ${fromDir}`);
    dir = parent;
  }
}

function copyModule(name, fromDir, modulesOut, seen) {
  if (seen.has(name)) return;
  seen.add(name);
  const source = packageDir(fromDir, name);
  if (!source.startsWith(join(root, "node_modules"))) {
    throw new Error(`package ${name} resolved outside node_modules: ${source}`);
  }
  const target = join(modulesOut, name);
  mkdirSync(dirname(target), { recursive: true });
  cpSync(source, target, {
    recursive: true,
    dereference: true,
    filter: (path) => {
      const rel = relative(source, path);
      return !rel.split(/[\\/]/).some((part) => part === "node_modules" && rel !== "");
    },
  });
  const manifest = JSON.parse(readFileSync(join(source, "package.json"), "utf8"));
  for (const dep of Object.keys(manifest.dependencies ?? {})) copyModule(dep, source, modulesOut, seen);
}

async function main() {
  const token = await registryToken();
  const accept = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
  const manifestResponse = await fetch(`${REGISTRY}/v2/${REPOSITORY}/manifests/${IMAGES[platform]}`, {
    headers: { Authorization: `Bearer ${token}`, Accept: accept },
  });
  if (!manifestResponse.ok) throw new Error(`image manifest: HTTP ${manifestResponse.status}`);
  const manifest = await manifestResponse.json();
  const baseConfig = JSON.parse((await getBlob(token, manifest.config.digest)).toString("utf8"));

  const staging = join(tmpdir(), `acrylmicrovmts-guest-layer-${process.pid}`);
  rmSync(staging, { recursive: true, force: true });
  const opt = join(staging, "opt", "acrylmicrovmts");
  const modules = join(opt, "node_modules");
  mkdirSync(modules, { recursive: true });
  cpSync(join(root, "scripts", "microvm-guest-run.mjs"), join(opt, "guest-run.mjs"));
  writeFileSync(join(opt, "package.json"), `${JSON.stringify({ name: "acrylmicrovmts-guest", private: true, type: "module" }, null, 2)}\n`);
  copyModule("acrylmicrovmts", root, modules, new Set());

  const tarFile = join(staging, "layer.tar");
  const tar = spawnSync("tar", ["-cf", tarFile, "-C", staging, "opt"], { stdio: "inherit" });
  if (tar.status !== 0) throw new Error("tar failed");
  const tarData = readFileSync(tarFile);
  const layer = gzipSync(tarData, { level: 9 });
  const diffId = `sha256:${sha256(tarData)}`;
  const layerDigest = sha256(layer);

  rmSync(out, { recursive: true, force: true });
  const blobs = join(out, "blobs", "sha256");
  mkdirSync(blobs, { recursive: true });
  for (const descriptor of manifest.layers) {
    writeFileSync(join(blobs, descriptor.digest.replace(/^sha256:/, "")), await getBlob(token, descriptor.digest));
  }
  writeFileSync(join(blobs, layerDigest), layer);

  const config = {
    ...baseConfig,
    rootfs: { ...baseConfig.rootfs, diff_ids: [...(baseConfig.rootfs?.diff_ids ?? []), diffId] },
    history: [...(baseConfig.history ?? []), { created_by: "acrylmicrovmts guest layer" }],
  };
  const configBytes = Buffer.from(JSON.stringify(config));
  const configDigest = sha256(configBytes);
  writeFileSync(join(blobs, configDigest), configBytes);

  const fullManifest = {
    schemaVersion: 2,
    mediaType: "application/vnd.oci.image.manifest.v1+json",
    config: { mediaType: "application/vnd.oci.image.config.v1+json", digest: `sha256:${configDigest}`, size: configBytes.length },
    layers: [
      ...manifest.layers.map(({ mediaType, digest, size }) => ({ mediaType, digest, size })),
      { mediaType: "application/vnd.oci.image.layer.v1.tar+gzip", digest: `sha256:${layerDigest}`, size: layer.length },
    ],
  };
  const manifestBytes = Buffer.from(JSON.stringify(fullManifest));
  const manifestDigest = sha256(manifestBytes);
  writeFileSync(join(blobs, manifestDigest), manifestBytes);
  writeFileSync(
    join(out, "index.json"),
    `${JSON.stringify(
      {
        schemaVersion: 2,
        manifests: [
          {
            mediaType: "application/vnd.oci.image.manifest.v1+json",
            digest: `sha256:${manifestDigest}`,
            size: manifestBytes.length,
            platform: { architecture: platform.split("/")[1], os: "linux" },
          },
        ],
      },
      null,
      2,
    )}\n`,
  );
  writeFileSync(join(out, "oci-layout"), '{"imageLayoutVersion":"1.0.0"}\n');
  writeFileSync(metaFile, `${JSON.stringify(meta, null, 2)}\n`);
  rmSync(staging, { recursive: true, force: true });
  console.log(`microvm guest: built ${platform} rootfs (${baseConfig.rootfs?.diff_ids?.length ?? 0} base layers + engine, ${(layer.length / 1e6).toFixed(1)} MB engine layer)`);
}

await main();
