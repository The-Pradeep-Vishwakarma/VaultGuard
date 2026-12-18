// Client-side cryptography (Web Crypto API). The server only ever sees ciphertext.
const enc = new TextEncoder();
const dec = new TextDecoder();
const ITERATIONS = 210000;

const toB64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const toHex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');

// One master password -> two independent keys using different salts:
//  authKey : sent to the server (proves identity; server bcrypt-hashes it)
//  encKey  : NEVER leaves the device (encrypts/decrypts vault passwords)
export async function deriveKeys(email, master) {
  const base = await crypto.subtle.importKey('raw', enc.encode(master), 'PBKDF2', false, ['deriveBits']);
  const derive = label => crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', iterations: ITERATIONS, salt: enc.encode(`vaultguard:${label}:${email}`) },
    base, 256);
  const [authBits, encBits] = await Promise.all([derive('auth'), derive('enc')]);
  return { authKey: toHex(authBits), encKey: toB64(encBits) };
}

export const importKey = encKeyB64 =>
  crypto.subtle.importKey('raw', fromB64(encKeyB64), 'AES-GCM', false, ['encrypt', 'decrypt']);

// AES-256-GCM with a fresh random 12-byte IV per encryption; stored as base64(iv + ciphertext)
export async function encrypt(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintext)));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return toB64(out);
}

export async function decrypt(key, payload) {
  const data = fromB64(payload);
  return dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12) }, key, data.slice(12)));
}

// Cryptographically secure generator (rejection sampling avoids modulo bias)
export function generatePassword(length = 20) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_';
  const limit = Math.floor(0x100000000 / chars.length) * chars.length;
  let out = '';
  while (out.length < length) {
    const [n] = crypto.getRandomValues(new Uint32Array(1));
    if (n < limit) out += chars[n % chars.length];
  }
  return out;
}
