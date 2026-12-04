import { env as rawEnv } from "cloudflare:test";
import { beforeEach, expect, it } from "vitest";
import worker from "../src/index";
import type { Env } from "../src/env";
import { createLoginLink } from "../src/links";
import { seedUser } from "./fixtures";

const env = rawEnv as unknown as Env;
const O = "https://id.test";
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const NAME = `Acme <b>"SSO"</b>`;
const ESC = "Acme &lt;b&gt;&quot;SSO&quot;&lt;/b&gt;";
const custom = { ...env, RP_NAME: NAME } as Env;

beforeEach(async () => {
  await env.DB.batch(["login_links", "sessions", "users"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
});

const page = async (path: string, e: Env) => (await worker.fetch(new Request(O + path), e, ctx)).text();

it("shows a custom name in title, header, sign-in band, link page and logout confirm, escaped", async () => {
  const uid = await seedUser({ username: "ann" });
  const link = await createLoginLink(env, uid, 600);
  const signin = await page("/signin", custom);
  expect(signin).toContain(`<title>Sign in · ${ESC}</title>`);
  expect(signin).toContain(`aria-label="${ESC}"`);
  expect(signin).toContain(`Sign in to <b>${ESC}</b>`);
  expect(signin).not.toContain("brand-id");
  expect(signin).not.toContain("<b>\"SSO\"");
  expect(await page(`/lc/${link}`, custom)).toContain(`One-time sign-in link for <b>${ESC}</b>`);
  const { createSession } = await import("../src/session");
  const cookie = (await createSession(env, uid, true)).split(";")[0];
  const res = await worker.fetch(new Request(O + "/end-session", { headers: { cookie } }), custom, ctx);
  expect(await res.text()).toContain(`Sign out of ${ESC}?`);
});

it("keeps the Tessera ID brand markup for the default name and falls back when empty or missing", async () => {
  for (const e of [{ ...env, RP_NAME: "Tessera ID" }, { ...env, RP_NAME: "" }, { ...env, RP_NAME: undefined }] as Env[]) {
    const t = await page("/signin", e);
    expect(t).toContain('Tessera<span class="brand-id">ID</span>');
    expect(t).toContain("Sign in to <b>Tessera ID</b>");
    expect(t).toContain("<title>Sign in · Tessera ID</title>");
  }
});

it("renders a custom name as plain text next to the logo", async () => {
  const t = await page("/signin", { ...env, RP_NAME: "Acme" } as Env);
  expect(t).toContain("<span>Acme</span></a>");
  expect(t).not.toContain("brand-id");
});
