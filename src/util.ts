export const b64url = (b: ArrayBuffer | Uint8Array): string => {
  const bytes = b instanceof Uint8Array ? b : new Uint8Array(b);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
};

export const randomToken = (): string => b64url(crypto.getRandomValues(new Uint8Array(32)));

export const sha256 = async (s: string): Promise<string> =>
  b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));

// Compares SHA-256-sized inputs in constant time; a length mismatch returns early (lengths are not secret here).
export function safeEqual(a: string, b: string): boolean {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  if (x.length !== y.length) return false;
  return crypto.subtle.timingSafeEqual(x, y);
}

export const json = (body: unknown, status = 200, headers?: HeadersInit): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...Object.fromEntries(new Headers(headers)) } });

export const html = (body: string, status = 200): Response =>
  new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8" } });

export const noStore = (res: Response): Response => {
  res.headers.set("cache-control", "no-store");
  return res;
};

export const redirect = (location: string, status: 302 | 303 = 302): Response =>
  new Response(null, { status, headers: { location } });

// Throws a ready-made 413 Response when the body exceeds maxBytes.
export async function readForm(req: Request, maxBytes = 16 * 1024): Promise<URLSearchParams> {
  const tooLarge = () => new Response("Request too large", { status: 413 });
  if (Number(req.headers.get("content-length") ?? 0) > maxBytes) throw tooLarge();
  // arrayBuffer() avoids workerd's warning about .text() on a form content type.
  const buf = await req.arrayBuffer();
  if (buf.byteLength > maxBytes) throw tooLarge();
  return new URLSearchParams(new TextDecoder().decode(buf));
}

export const esc = (s: string): string =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export const now = (): number => Math.floor(Date.now() / 1000);

export const newId = (): string => crypto.randomUUID();

export const fromB64url = (s: string): Uint8Array<ArrayBuffer> => {
  const bin = atob(s.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};

// Throws a ready-made error Response (413 / 400) that callers return as-is.
export async function readJson(req: Request, maxBytes: number): Promise<unknown> {
  const declared = Number(req.headers.get("content-length") ?? 0);
  if (declared > maxBytes) throw json({ error: "Request too large" }, 413);
  // Content-Length can be absent or wrong, so the real length is checked too.
  const text = await req.text();
  if (new TextEncoder().encode(text).length > maxBytes) throw json({ error: "Request too large" }, 413);
  try {
    return JSON.parse(text);
  } catch {
    throw json({ error: "Malformed JSON" }, 400);
  }
}

// True when the caller is over the limit; key is per route and client IP.
export async function limited(limiter: RateLimit, req: Request, route: string): Promise<boolean> {
  return !(await limiter.limit({ key: `${route}:${req.headers.get("cf-connecting-ip") ?? "unknown"}` })).success;
}

export const TOO_MANY = "Too many attempts, try again in a minute.";
