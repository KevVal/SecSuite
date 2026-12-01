// Moteur TOTP (RFC 6238 / RFC 4226) pour l'app mobile — miroir de secsuite/twofa/totp.py.
// Utilise Web Crypto (crypto.subtle) : aucune dépendance. Mêmes codes que le bureau (vecteurs RFC 6238 vérifiés).

export type Algorithm = "SHA1" | "SHA256" | "SHA512";

export interface Account {
  issuer: string;
  label: string;
  secret: string; // Base32
  digits: number;
  period: number;
  algorithm: Algorithm;
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function normalizeSecret(secret: string): string {
  return (secret || "").replace(/[\s-]/g, "").toUpperCase();
}

export function base32Decode(secret: string): Uint8Array {
  const s = normalizeSecret(secret).replace(/=+$/, "");
  if (!s) throw new Error("Secret vide.");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of s) {
    const idx = B32.indexOf(ch);
    if (idx === -1) throw new Error("Secret Base32 invalide.");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function hashName(algo: Algorithm): string {
  return { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" }[algo] || "SHA-1";
}

export async function hotp(secret: string, counter: number, digits = 6, algo: Algorithm = "SHA1"): Promise<string> {
  const keyBytes = base32Decode(secret);
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: hashName(algo) }, false, ["sign"]);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const offset = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  return (bin % 10 ** digits).toString().padStart(digits, "0");
}

export async function totp(account: Account, now = Date.now() / 1000): Promise<string> {
  const period = Math.max(1, account.period || 30);
  const counter = Math.floor(now / period);
  return hotp(account.secret, counter, account.digits || 6, account.algorithm || "SHA1");
}

export function timeRemaining(period = 30, now = Date.now() / 1000): number {
  const p = Math.max(1, period);
  return p - (now % p);
}

export function parseOtpauth(uri: string): Account {
  const u = new URL(uri.trim());
  if (u.protocol !== "otpauth:") throw new Error("Ce n'est pas une URI otpauth://.");
  if (u.host !== "totp") throw new Error("Seuls les comptes TOTP sont pris en charge.");
  const params = u.searchParams;
  const secret = params.get("secret") || "";
  base32Decode(secret); // valide
  const labelPath = decodeURIComponent(u.pathname.replace(/^\//, ""));
  let issuer = "";
  let label = labelPath;
  if (labelPath.includes(":")) {
    const [iss, lab] = labelPath.split(":", 2);
    issuer = iss.trim();
    label = lab.trim();
  }
  issuer = params.get("issuer") || issuer;
  const digits = parseInt(params.get("digits") || "6", 10) || 6;
  const period = parseInt(params.get("period") || "30", 10) || 30;
  const algo = (params.get("algorithm") || "SHA1").toUpperCase() as Algorithm;
  return {
    issuer,
    label,
    secret: normalizeSecret(secret),
    digits: [6, 7, 8].includes(digits) ? digits : 6,
    period,
    algorithm: ["SHA1", "SHA256", "SHA512"].includes(algo) ? algo : "SHA1",
  };
}

export function accountTitle(a: Account): string {
  if (a.issuer && a.label) return `${a.issuer} (${a.label})`;
  return a.issuer || a.label || "—";
}
