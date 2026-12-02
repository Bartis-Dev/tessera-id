// npm run e2e: local wrangler dev + seeded D1, then the Go (go-oidc) and browser (passkey) tests.
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const wrangler = `${root}node_modules/wrangler/bin/wrangler.js`;
const PORT = 8787;
const BASE = `http://localhost:${PORT}`;
const state = ".wrangler/e2e-state"; // separate from the default `wrangler dev` state, so that DB is untouched
const run = (cmd, args, opts = {}) => execFileSync(cmd, args, { cwd: root, stdio: "inherit", ...opts });
const wr = (...a) => run(process.execPath, [wrangler, ...a]);

const token = () => randomBytes(32).toString("base64url");
const sha = (s) => createHash("sha256").update(s).digest("base64url");
const t = Math.floor(Date.now() / 1000);

rmSync(`${root}${state}`, { recursive: true, force: true });
// SIGNING_KEY is the single-line JSON of the throwaway test key.
writeFileSync(`${root}.dev.vars`, `SIGNING_KEY=${JSON.stringify(JSON.parse(readFileSync(`${root}test/test-key.json`, "utf8")))}\n`);

const ids = { alice: randomUUID(), carol: randomUUID(), labextend: randomUUID(), filer2: randomUUID() };
const sessionToken = token();
const loginToken = token();
const apiKey = token();
const client = { id: "e2e-labextend", secret: token() };
const browserClient = { id: "e2e-browser", secret: token() };
const sql = `
INSERT INTO users (id, username, email, first_name, last_name, is_admin, created_at, updated_at) VALUES
 ('${ids.alice}', 'alice', 'alice@example.test', 'Alice', 'Example', 1, ${t}, ${t}),
 ('${ids.carol}', 'carol', 'carol@example.test', 'Carol', 'Browser', 0, ${t}, ${t});
INSERT INTO groups (id, name, created_at) VALUES ('${ids.labextend}', 'labextend', ${t}), ('${ids.filer2}', 'filer2', ${t});
INSERT INTO group_members (group_id, user_id) VALUES ('${ids.labextend}', '${ids.alice}');
INSERT INTO clients (id, name, secret_hash, redirect_uris, created_at) VALUES
 ('${client.id}', 'e2e labextend', '${sha(client.secret)}', '["http://localhost:8080/auth/callback"]', ${t}),
 ('${browserClient.id}', 'e2e browser', '${sha(browserClient.secret)}', '["http://localhost:9/cb"]', ${t});
INSERT INTO client_groups (client_id, group_id) VALUES ('${client.id}', '${ids.labextend}');
INSERT INTO sessions (id_hash, user_id, created_at, expires_at, passkey_at) VALUES ('${sha(sessionToken)}', '${ids.alice}', ${t}, ${t + 3600}, ${t});
INSERT INTO login_links (token_hash, user_id, expires_at) VALUES ('${sha(loginToken)}', '${ids.carol}', ${t + 3600});
INSERT INTO api_keys (key_hash, name, created_at) VALUES ('${sha(apiKey)}', 'e2e', ${t});
`;
mkdirSync(`${root}.wrangler`, { recursive: true });
writeFileSync(`${root}.wrangler/e2e-seed.sql`, sql);

let dev;
const stop = () => {
  if (!dev?.pid) return;
  try {
    if (process.platform === "win32") execFileSync("taskkill", ["/pid", String(dev.pid), "/T", "/F"], { stdio: "ignore" });
    else dev.kill("SIGTERM");
  } catch {}
};
try {
  wr("d1", "migrations", "apply", "tessera", "--local", "--persist-to", state);
  wr("d1", "execute", "tessera", "--local", "--persist-to", state, "--file", ".wrangler/e2e-seed.sql");

  dev = spawn(process.execPath, [wrangler, "dev", "--local", "--port", String(PORT), "--local-upstream", `localhost:${PORT}`, "--persist-to", state,
    "--var", `ISSUER:${BASE}`, "--var", `ORIGIN:${BASE}`, "--var", "RP_ID:localhost"], { cwd: root, stdio: "inherit" });
  for (let i = 0; ; i++) {
    try {
      if ((await fetch(`${BASE}/.well-known/openid-configuration`)).ok) break;
    } catch {}
    if (i > 120) throw new Error("wrangler dev did not become ready");
    await new Promise((r) => setTimeout(r, 500));
  }

  const env = {
    ...process.env, TESSERA_URL: BASE, E2E_SESSION: sessionToken, E2E_CLIENT_ID: client.id, E2E_CLIENT_SECRET: client.secret,
    E2E_API_KEY: apiKey, E2E_FILER2_GROUP_ID: ids.filer2, E2E_LOGIN_LINK: `${BASE}/lc/${loginToken}`,
    E2E_BROWSER_CLIENT_ID: browserClient.id,
  };
  run("go", ["test", "-tags", "e2e", "-count=1", "-v", "./..."], { cwd: `${root}e2e`, env });
  run(process.execPath, ["e2e/browser.mjs"], { env });
  console.log("e2e: all green");
} catch (e) {
  console.error(`e2e FAILED: ${e.message}`);
  process.exitCode = 1;
} finally {
  stop();
  rmSync(`${root}.dev.vars`, { force: true });
}
