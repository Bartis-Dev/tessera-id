import headersFile from "../public/_headers?raw";
import { SECURITY_HEADERS } from "../src/index";
import { SELF } from "cloudflare:test";
import { expect, it } from "vitest";

it("returns 404 with all security headers on an unknown route", async () => {
  const res = await SELF.fetch("https://id.test/nope");
  expect(res.status).toBe(404);
  expect(await res.text()).toContain("Page not found");
  expect(res.headers.get("Content-Security-Policy")).toBe("default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  expect(res.headers.get("Strict-Transport-Security")).toBe("max-age=63072000; includeSubDomains");
  expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
  expect(res.headers.get("Referrer-Policy")).toBe("same-origin");
});

it("public/_headers carries exactly the same headers as withSecurityHeaders", () => {
  const lines = headersFile.split("\n").map((l) => l.trim()).filter(Boolean);
  expect(lines[0]).toBe("/*");
  const parsed = Object.fromEntries(lines.slice(1).map((l) => [l.slice(0, l.indexOf(":")), l.slice(l.indexOf(":") + 1).trim()]));
  expect(parsed).toEqual(SECURITY_HEADERS);
});

it("an uncaught error becomes a 500 error page with security headers", async () => {
  const { env } = await import("cloudflare:test");
  await env.DB.prepare("INSERT OR REPLACE INTO clients (id, name, secret_hash, redirect_uris, created_at) VALUES ('broken', 'b', 'x', 'not json', 1)").run();
  const res = await SELF.fetch("https://id.test/authorize?client_id=broken&redirect_uri=http://x/cb&response_type=code");
  expect(res.status).toBe(500);
  expect(await res.text()).toContain("Something went wrong. Please try again.");
  expect(res.headers.get("Strict-Transport-Security")).toBe("max-age=63072000; includeSubDomains");
  await env.DB.prepare("DELETE FROM clients WHERE id = 'broken'").run();
});
