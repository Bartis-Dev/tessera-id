// Self-check screenshots: node .impeccable/review/shoot.mjs (local wrangler dev on 8788, own state dir).
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { chromium } from "playwright-core";

const root = new URL("../../", import.meta.url).pathname.slice(1);
const out = `${root}.impeccable/review/`;
const wrangler = `${root}node_modules/wrangler/bin/wrangler.js`;
const PORT = 8788;
const BASE = `http://localhost:${PORT}`;
const state = ".wrangler/shot-state";
const run = (args) => execFileSync(process.execPath, [wrangler, ...args], { cwd: root, stdio: "inherit" });
const token = () => randomBytes(32).toString("base64url");
const sha = (s) => createHash("sha256").update(s).digest("base64url");
const t = Math.floor(Date.now() / 1000);
rmSync(`${root}${state}`, { recursive: true, force: true });
const hadVars = (() => { try { readFileSync(`${root}.dev.vars`); return true; } catch { return false; } })();
writeFileSync(`${root}.dev.vars`, `SIGNING_KEY=${JSON.stringify(JSON.parse(readFileSync(`${root}test/test-key.json`, "utf8")))}\n`);
const alice = randomUUID(), g = randomUUID();
const sess = token(), link = token();
const sql = `
INSERT INTO users (id, username, email, first_name, last_name, is_admin, created_at, updated_at) VALUES ('${alice}', 'alice', 'alice@example.test', 'Alice', 'Example', 1, ${t}, ${t});
INSERT INTO users (id, username, email, first_name, last_name, is_admin, created_at, updated_at) VALUES ('${randomUUID()}', 'dave', 'dave@example.test', 'Dave', 'Collab', 0, ${t}, ${t});
INSERT INTO groups (id, name, created_at) VALUES ('${g}', 'labextend', ${t});
INSERT INTO clients (id, name, secret_hash, redirect_uris, created_at) VALUES ('labextend', 'LabExtend', 'x', '["https://labextend.bartis.dev/auth/callback","https://labextend.bartis.dev/auth/silent"]', ${t});
INSERT INTO client_groups (client_id, group_id) VALUES ('labextend', '${g}');
INSERT INTO credentials (id, user_id, public_key, name, created_at, last_used_at) VALUES ('cred1', '${alice}', x'00', 'MacBook Touch ID', ${t - 86400 * 30}, ${t - 3600});
INSERT INTO credentials (id, user_id, public_key, name, created_at) VALUES ('cred2', '${alice}', x'00', 'YubiKey 5C', ${t - 86400 * 3});
INSERT INTO sessions (id_hash, user_id, created_at, expires_at, passkey_at) VALUES ('${sha(sess)}', '${alice}', ${t}, ${t + 3600}, ${t});
INSERT INTO login_links (token_hash, user_id, expires_at) VALUES ('${sha(link)}', '${alice}', ${t + 3600});
`;
mkdirSync(`${root}.wrangler`, { recursive: true });
writeFileSync(`${root}.wrangler/shot-seed.sql`, sql);
let dev;
const stop = () => { try { execFileSync("taskkill", ["/pid", String(dev.pid), "/T", "/F"], { stdio: "ignore" }); } catch {} };
try {
  run(["d1", "migrations", "apply", "tessera", "--local", "--persist-to", state]);
  run(["d1", "execute", "tessera", "--local", "--persist-to", state, "--file", ".wrangler/shot-seed.sql"]);
  dev = spawn(process.execPath, [wrangler, "dev", "--local", "--port", String(PORT), "--local-upstream", `localhost:${PORT}`, "--persist-to", state,
    "--var", "ISSUER:https://id.bartis.dev", "--var", `ORIGIN:${BASE}`, "--var", "RP_ID:localhost"], { cwd: root, stdio: "ignore" });
  for (let i = 0; ; i++) {
    try { if ((await fetch(`${BASE}/.well-known/openid-configuration`)).ok) break; } catch {}
    if (i > 120) throw new Error("not ready");
    await new Promise((r) => setTimeout(r, 500));
  }
  const authorize = "/authorize?client_id=labextend&response_type=code&scope=openid+profile+email+groups&redirect_uri=" + encodeURIComponent("https://labextend.bartis.dev/auth/callback");
  const pages = {
    signin: `/signin?return=${encodeURIComponent(authorize)}`,
    "signin-plain": "/signin",
    account: "/account?ok=renamed",
    "admin-users": "/admin/users?ok=created",
    "admin-client-edit": "/admin/clients/labextend/edit",
    "admin-clients": "/admin/clients",
    "login-link": `/lc/${link}`,
    error: "/nope",
  };
  const browser = await chromium.launch({ channel: "chrome" });
  const problems = [];
  for (const [vp, size] of [["desktop", { width: 1440, height: 900 }], ["mobile", { width: 390, height: 844 }]]) {
    const ctx = await browser.newContext({ viewport: size, deviceScaleFactor: 1, extraHTTPHeaders: { cookie: `__Host-tessera_session=${sess}` } });
    const page = await ctx.newPage();
    page.on("console", (m) => m.type() === "error" && problems.push(`${vp} console: ${m.text()}`));
    for (const [name, path] of Object.entries(pages)) {
      // The login link and sign-in pages must be seen signed out.
      const anon = name.startsWith("signin") || name === "login-link" || name === "error";
      await ctx.setExtraHTTPHeaders(anon ? {} : { cookie: `__Host-tessera_session=${sess}` });
      await page.goto(BASE + path);
      await page.evaluate(() => document.fonts.ready);
      const sw = await page.evaluate(() => document.documentElement.scrollWidth);
      if (sw > size.width) problems.push(`${vp} ${name}: horizontal scroll ${sw} > ${size.width}`);
      await page.screenshot({ path: `${out}${name}-${vp}.png`, fullPage: true });
    }
    await ctx.close();
  }
  // 360px overflow check on the denser pages
  const ctx = await browser.newContext({ viewport: { width: 360, height: 780 }, extraHTTPHeaders: { cookie: `__Host-tessera_session=${sess}` } });
  const page = await ctx.newPage();
  for (const name of ["account", "admin-users", "admin-client-edit", "admin-clients"]) {
    await page.goto(BASE + pages[name]);
    const sw = await page.evaluate(() => document.documentElement.scrollWidth);
    if (sw > 360) problems.push(`360 ${name}: horizontal scroll ${sw}`);
  }
  const jctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  const jp = await jctx.newPage();
  await jp.goto(BASE + pages.signin);
  await jp.evaluate(() => document.fonts.ready);
  await jp.evaluate(() => document.querySelector(".brand svg").classList.add("joined"));
  await jp.waitForTimeout(700);
  await jp.screenshot({ path: `${out}signin-joined-desktop.png`, fullPage: true });
  await browser.close();
  console.log(problems.length ? problems.join("\n") : "shots ok, no problems");
} finally {
  stop();
  if (!hadVars) try { rmSync(`${root}.dev.vars`); } catch {}
}
