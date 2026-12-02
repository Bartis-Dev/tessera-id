import { readFileSync } from "node:fs";
import { defineConfig } from "vitest/config";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-pool-workers";

// test/test-key.json is throwaway, test-only key material. It never leaves the test run.
const testSigningKey = readFileSync("./test/test-key.json", "utf8");
const migrations = await readD1Migrations("./migrations");
// Effectively unlimited, so rate limits never flake tests; limit tests build their own stub.
const unlimited = (id: string) => ({ namespace_id: id, simple: { limit: 1_000_000, period: 60 } });

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        // The pool bundles an older workerd (max 2026-08-22) than wrangler.jsonc's date.
        compatibilityDate: "2026-08-01",
        bindings: {
          ISSUER: "https://id.test",
          ORIGIN: "https://id.test",
          RP_ID: "id.test",
          RP_NAME: "idp test",
          SIGNING_KEY: testSigningKey,
          TEST_MIGRATIONS: migrations,
        },
        ratelimits: { AUTH_LIMIT: unlimited("7401"), API_LIMIT: unlimited("7402") },
      },
    }),
  ],
  test: { setupFiles: ["./test/apply-migrations.ts"] },
});
