import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    // Argon2id at the default preset costs ~1s per finish call; keep the suite
    // serial so the timing-sensitive assertions stay meaningful.
    pool: "forks",
    fileParallelism: false,
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
