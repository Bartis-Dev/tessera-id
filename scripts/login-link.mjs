// Usage: node scripts/login-link.mjs <username> [--remote] [--base <url>]
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";

const USERNAME_RE = /^[A-Za-z0-9_.@-]{1,64}$/;
const TTL = 3600;
const usage = () => {
  console.error("usage: login-link.mjs <username> [--remote] [--base <url>]  (username: [A-Za-z0-9_.@-], 1-64 chars)");
  process.exit(2);
};

const args = process.argv.slice(2);
const remote = args.includes("--remote");
let base = "https://id.bartis.dev";
const rest = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--base") base = args[++i] ?? usage();
  else if (args[i] !== "--remote") rest.push(args[i]);
}
const [username] = rest;
if (rest.length !== 1 || !USERNAME_RE.test(username)) usage();

const token = randomBytes(32).toString("base64url");
const hash = createHash("sha256").update(token).digest("base64url");
// username and hash only contain characters that need no SQL escaping.
const sql = `INSERT INTO login_links (token_hash, user_id, expires_at) SELECT '${hash}', id, unixepoch() + ${TTL} FROM users WHERE lower(username) = lower('${username}')`;

let out;
try {
  // shell only on Windows, where npx is a .cmd; every argument here is validated or generated.
  out = execFileSync("npx", ["wrangler", "d1", "execute", "idp", remote ? "--remote" : "--local", "--json", "--command", sql],
    { encoding: "utf8", shell: process.platform === "win32" });
} catch (e) {
  console.error(`wrangler failed: ${String(e.stderr || e.message).slice(0, 500)}`);
  process.exit(1);
}
let changes;
try {
  changes = JSON.parse(out.slice(out.indexOf("[")))[0]?.meta?.changes;
} catch {
  console.error("could not parse wrangler output");
  process.exit(1);
}
if (!changes) {
  console.error(`no such user: ${username}`);
  process.exit(1);
}
console.log(`${base.replace(/\/$/, "")}/lc/${token}`);
