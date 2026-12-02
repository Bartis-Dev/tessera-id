// Browser half of the e2e: passkey registration and sign-in with a CDP virtual authenticator in local Chrome.
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const base = process.env.TESSERA_URL;
const shots = fileURLToPath(new URL("./screenshots/", import.meta.url));
mkdirSync(shots, { recursive: true });
const problems = [];
const assert = (c, m) => {
  if (!c) throw new Error(m);
};

const browser = await chromium.launch({ channel: "chrome" });
try {
  const ctx = await browser.newContext({ deviceScaleFactor: 1, viewport: { width: 1280, height: 800 } });
  const page = await ctx.newPage();
  page.on("console", (m) => m.type() === "error" && problems.push(`console: ${m.text()}`));
  page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
  page.on("requestfailed", (r) => r.url().startsWith(base) && problems.push(`request failed: ${r.url()}`));
  page.on("response", (r) => r.url().startsWith(base) && r.status() >= 500 && problems.push(`${r.status()} ${r.url()}`));

  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
  });

  await page.goto(process.env.E2E_LOGIN_LINK);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.waitForURL(`${base}/account?new=1`);
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await page.getByText("Passkey added.").waitFor();
  await page.screenshot({ path: `${shots}account.png` });

  await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForURL(`${base}/signin`);
  await page.screenshot({ path: `${shots}signin.png` });
  await page.getByRole("button", { name: "Sign in with passkey" }).click();
  await page.waitForURL(`${base}/account`);
  assert((await page.locator("tbody tr").count()) === 1, "expected exactly one passkey in the list");

  // OIDC authorize in the browser; nothing listens on the redirect target, so only the request is inspected.
  const verifier = randomBytes(32).toString("base64url");
  const q = new URLSearchParams({
    response_type: "code",
    client_id: process.env.E2E_BROWSER_CLIENT_ID,
    redirect_uri: "http://localhost:9/cb",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    scope: "openid",
    state: "st-1",
  });
  let hit;
  page.on("request", (r) => r.url().startsWith("http://localhost:9/") && (hit = r.url()));
  await page.goto(`${base}/authorize?${q}`).catch(() => {});
  assert(hit, "browser was not redirected to the client redirect_uri");
  const u = new URL(hit);
  assert(
    u.origin + u.pathname === "http://localhost:9/cb" && u.searchParams.get("state") === "st-1" && u.searchParams.get("code"),
    `unexpected redirect: ${hit}`,
  );

  assert(problems.length === 0, `browser problems:\n${problems.join("\n")}`);
  console.log("browser e2e: ok");
} finally {
  await browser.close();
}
