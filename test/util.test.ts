import { expect, it } from "vitest";
import { esc, randomToken, safeEqual, sha256 } from "../src/util";

it("randomToken is 43 chars and unique", () => {
  const a = randomToken();
  expect(a).toHaveLength(43);
  expect(a).not.toBe(randomToken());
});

it("sha256 is base64url", async () => {
  expect(await sha256("abc")).toBe("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
});

it("safeEqual", () => {
  expect(safeEqual("a", "a")).toBe(true);
  expect(safeEqual("a", "b")).toBe(false);
  expect(safeEqual("a", "aa")).toBe(false);
});

it("esc escapes HTML", () => {
  expect(esc(`<"&'>`)).toBe("&lt;&quot;&amp;&#39;&gt;");
});
