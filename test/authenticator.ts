import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { b64url, fromB64url } from "../src/util";

type Cbor = number | string | Uint8Array | Cbor[] | Map<number | string, Cbor>;

const concat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

function head(major: number, n: number): Uint8Array {
  const m = major << 5;
  if (n < 24) return Uint8Array.of(m | n);
  if (n < 256) return Uint8Array.of(m | 24, n);
  if (n < 65536) return Uint8Array.of(m | 25, n >> 8, n & 255);
  return Uint8Array.of(m | 26, (n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255);
}

export function cbor(v: Cbor): Uint8Array {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") { const b = new TextEncoder().encode(v); return concat(head(3, b.length), b); }
  if (v instanceof Uint8Array) return concat(head(2, v.length), v);
  if (Array.isArray(v)) return concat(head(4, v.length), ...v.map(cbor));
  return concat(head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)]));
}

// WebCrypto returns raw r||s, WebAuthn wants an ASN.1 DER sequence of two integers.
function derSig(raw: Uint8Array): Uint8Array {
  const int = (b: Uint8Array) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    b = b.slice(i);
    if (b[0] & 0x80) b = concat(Uint8Array.of(0), b);
    return concat(Uint8Array.of(2, b.length), b);
  };
  const body = concat(int(raw.slice(0, 32)), int(raw.slice(32)));
  return concat(Uint8Array.of(0x30, body.length), body);
}

const sha = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b as BufferSource));
const be32 = (n: number) => Uint8Array.of((n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255);

export class SoftAuthenticator {
  counter = 0;
  // Added to the counter on every login; set to 0 and assign `counter` to simulate synced or rolled-back counters.
  step = 1;
  be = false;
  bs = false;
  // Echoed from registration; tests overwrite it to forge a handle.
  userHandle = "";
  credentialId = crypto.getRandomValues(new Uint8Array(16));
  private keys?: CryptoKeyPair;

  constructor(public rpId: string, public origin: string) {}

  withRpId(rpId: string): SoftAuthenticator { return Object.assign(Object.create(Object.getPrototypeOf(this)), this, { rpId }); }
  withOrigin(origin: string): SoftAuthenticator { return Object.assign(Object.create(Object.getPrototypeOf(this)), this, { origin }); }

  get id(): string { return b64url(this.credentialId); }

  private flags(base: number): number { return base | (this.be ? 0x08 : 0) | (this.bs ? 0x10 : 0); }

  private clientData(type: string, challenge: string): Uint8Array {
    return new TextEncoder().encode(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }));
  }

  async register(options: PublicKeyCredentialCreationOptionsJSON): Promise<RegistrationResponseJSON> {
    this.keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])) as CryptoKeyPair;
    this.userHandle = options.user.id;
    const jwk = (await crypto.subtle.exportKey("jwk", this.keys.publicKey)) as JsonWebKey;
    const cose = cbor(new Map<number, Cbor>([[1, 2], [3, -7], [-1, 1], [-2, fromB64url(jwk.x!)], [-3, fromB64url(jwk.y!)]]));
    const rpIdHash = await sha(new TextEncoder().encode(this.rpId));
    const authData = concat(rpIdHash, Uint8Array.of(this.flags(0x01 | 0x04 | 0x40)), be32(this.counter),
      new Uint8Array(16), Uint8Array.of(0, this.credentialId.length), this.credentialId, cose);
    const attestationObject = cbor(new Map<string, Cbor>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64url(this.clientData("webauthn.create", options.challenge)),
        attestationObject: b64url(attestationObject),
        transports: ["internal"],
      },
    };
  }

  async login(options: PublicKeyCredentialRequestOptionsJSON): Promise<AuthenticationResponseJSON> {
    this.counter += this.step;
    const rpIdHash = await sha(new TextEncoder().encode(this.rpId));
    const authData = concat(rpIdHash, Uint8Array.of(this.flags(0x01 | 0x04)), be32(this.counter));
    const cd = this.clientData("webauthn.get", options.challenge);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys!.privateKey, concat(authData, await sha(cd)) as BufferSource));
    return {
      id: this.id,
      rawId: this.id,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64url(cd),
        authenticatorData: b64url(authData),
        signature: b64url(derSig(sig)),
        userHandle: this.userHandle,
      },
    };
  }
}
