// Usage: node scripts/login-link.mjs <username> [--remote] [--env staging] [--base <url>]
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";

const USERNAME_RE = /^[A-Za-z0-9_.@-]{1,64}$/;
const TTL = 3600;
const usage = () => {
  console.error("usage: login-link.mjs <username> [--remote] [--env staging] [--base <url>]  (username: [A-Za-z0-9_.@-], 1-64 chars)");
  process.exit(2);
};

const args = process.argv.slice(2);
const remote = args.includes("--remote");
let base;
let env = "";
const rest = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--env") env = args[++i] ?? usage();
  else if (args[i] === "--base") base = args[++i] ?? usage();
  else if (args[i] !== "--remote") rest.push(args[i]);
}
const [username] = rest;
if (env !== "" && env !== "staging") usage();
const staging = env === "staging";
base ??= staging ? "https://id-test.bartis.dev" : "https://id.bartis.dev";
if (rest.length !== 1 || !USERNAME_RE.test(username)) usage();

const token = randomBytes(32).toString("base64url");
const hash = createHash("sha256").update(token).digest("base64url");
// username and hash only contain characters that need no SQL escaping.
const sql = `INSERT INTO login_links (token_hash, user_id, expires_at) SELECT '${hash}', id, unixepoch() + ${TTL} FROM users WHERE lower(username) = lower('${username}'); SELECT count(*) AS n FROM login_links WHERE token_hash = '${hash}'`;

const wrangler = fileURLToPath(new URL("../node_modules/wrangler/bin/wrangler.js", import.meta.url));
let out;
try {
  out = execFileSync(process.execPath, [wrangler, "d1", "execute", staging ? "tessera-staging" : "tessera", "-e", env, remote ? "--remote" : "--local", "--json", "--command", sql], { encoding: "utf8" });
} catch (e) {
  console.error(`wrangler failed: ${String(e.stderr || e.message).slice(0, 500)}`);
  process.exit(1);
}
// Skip any banner: JSON output starts at the first line that begins with "[".
let inserted;
try {
  const start = out.search(/^\[/m);
  if (start < 0) throw new Error("no JSON");
  // meta.changes is not reported by local D1, so a trailing SELECT proves the row exists.
  inserted = JSON.parse(out.slice(start)).at(-1)?.results?.[0]?.n;
} catch {
  console.error("could not parse wrangler JSON output");
  process.exit(1);
}
if (inserted !== 1) {
  console.error(`no such user: ${username}`);
  process.exit(1);
}
console.log(`${base.replace(/\/$/, "")}/lc/${token}`);
