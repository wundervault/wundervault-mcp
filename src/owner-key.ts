/**
 * The owner's signing key, as this device knows it (SPEC-computer-jobs-r2 §0.1, rev 5, owner 2026-12-09).
 *
 * WHY. An order to this device (a computer job, and every later owner order) is sealed TO the
 * device, whose public key the site holds, so the seal proves the recipient and nothing about the
 * author: the site could write a job itself. Every such order is therefore also SIGNED by the owner,
 * with a key the owner's browser derives from the vault's master key whenever the vault is unlocked.
 * The site never holds it. The device keeps only the PUBLIC half, so reading this device's files
 * gives nobody a way to make orders, for this device or any other.
 *
 * HYBRID. Ed25519 AND ML-DSA-65 (FIPS 204): both signatures must verify, so the order stays the
 * owner's even if one of the two is broken later (the same rule as 1.12's hybrid sealing).
 *
 * HOW THE DEVICE LEARNS THE KEY (pinning). The owner's browser seals {public keys, tag} to this
 * device's own pairing key, so the site relays ciphertext it cannot open, and shows the owner an
 * 8-character code. The tag is an HMAC under a key derived from that code. The owner types the code
 * at this device's terminal (root: the pairing step); a site that swapped in its own sealed offer
 * would have to guess the code, once, because a wrong code ends the attempt. Because the tag is
 * inside the seal, the site cannot test guesses against it offline either.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { systemRoot } from './paths.js';

export const PIN_LABEL = 'wv-owner-pin-1';
export const ORDER_LABEL = 'wv-owner-order-1';
export const ED_PUB_BYTES = 32;
export const ED_SIG_BYTES = 64;
export const PQ_PUB_BYTES = 1952;   // ML-DSA-65 public key
export const PQ_SIG_BYTES = 3309;   // ML-DSA-65 signature
/** No 0/O, 1/I/L: what the vault shows is what a person can type back. 31 symbols, 8 of them ≈ 39.6 bits. */
export const CODE_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
export const CODE_LENGTH = 8;
/** How long an offer is good for, by its own issued_at; a little slack for a device clock that is off. */
const OFFER_TTL_MS = 10 * 60_000;
const CLOCK_SLACK_MS = 5 * 60_000;

export interface OwnerKey { ed25519: Uint8Array; mldsa65: Uint8Array }

export function ownerKeyPath(): string {
  return process.env.WUNDERVAULT_OWNER_KEY_PATH || path.join(systemRoot(), 'owner-key.json');
}

function b64Exact(value: unknown, bytes: number): Uint8Array | null {
  if (typeof value !== 'string' || value.length > 8192) return null;
  const buf = Buffer.from(value, 'base64');
  if (buf.length !== bytes || buf.toString('base64') !== value) return null;
  return new Uint8Array(buf);
}

function exactKeys(o: Record<string, unknown>, keys: string[]): boolean {
  const have = Object.keys(o);
  return have.length === keys.length && keys.every(k => Object.hasOwn(o, k));
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

/** A short, stable name for the key, for both screens: "Trusts your vault key 3F9A-11C2-…". */
export function ownerKeyId(k: OwnerKey): string {
  const h = crypto.createHash('sha256').update('wv-owner-key-id-1\n', 'utf8').update(k.ed25519).update(k.mldsa65).digest('hex');
  return h.slice(0, 16).toUpperCase().match(/.{4}/g)!.join('-');
}

/** Upper-case, drop spaces and dashes; null if anything left is not in the alphabet or the length is wrong. */
export function normalizeCode(typed: string): string | null {
  if (typeof typed !== 'string' || typed.length > 64) return null;
  const c = typed.toUpperCase().replace(/[\s-]/g, '');
  if (c.length !== CODE_LENGTH) return null;
  for (const ch of c) if (!CODE_ALPHABET.includes(ch)) return null;
  return c;
}

/** The pin tag. The browser computes the same bytes (tests/owner-key.test.ts holds the vector). */
export function pinTag(code: string, fingerprint: string, k: OwnerKey, issuedAt: string): string {
  const norm = normalizeCode(code);
  if (!norm) throw new Error('bad code');
  const key = Buffer.from(crypto.hkdfSync('sha256', Buffer.from(norm, 'utf8'), Buffer.from(PIN_LABEL, 'utf8'),
    Buffer.from(fingerprint, 'utf8'), 32));
  try {
    return crypto.createHmac('sha256', key).update([
      PIN_LABEL, fingerprint, Buffer.from(k.ed25519).toString('base64'), Buffer.from(k.mldsa65).toString('base64'), issuedAt,
    ].join('\n'), 'utf8').digest('hex');
  } finally { key.fill(0); }
}

export type PinResult = { ok: true; key: OwnerKey; id: string } | { ok: false; reason: string };

/**
 * Check an opened offer against the code the person typed. `opened` is the plaintext of the sealed
 * offer (already opened with this device's key). Nothing is written here.
 */
export function checkPinOffer(opened: Buffer, fingerprint: string, typedCode: string, nowMs: number): PinResult {
  const code = normalizeCode(typedCode);
  if (!code) return { ok: false, reason: 'That is not a code the vault shows: 8 letters and digits, like K7QM-4XRD.' };
  let v: unknown;
  try { v = JSON.parse(opened.toString('utf8')); } catch { return { ok: false, reason: 'malformed' }; }
  if (!isRecord(v) || !exactKeys(v, ['type', 'v', 'fp', 'ed25519', 'mldsa65', 'issued_at', 'tag']) ||
      v.type !== 'owner-pin' || v.v !== 1 || typeof v.issued_at !== 'string' || typeof v.tag !== 'string') {
    return { ok: false, reason: 'malformed' };
  }
  if (v.fp !== fingerprint) return { ok: false, reason: 'This offer was made for another device.' };
  const issued = Date.parse(v.issued_at);
  if (!Number.isFinite(issued) || new Date(issued).toISOString() !== v.issued_at) return { ok: false, reason: 'malformed' };
  if (issued > nowMs + CLOCK_SLACK_MS || nowMs > issued + OFFER_TTL_MS + CLOCK_SLACK_MS) {
    return { ok: false, reason: 'This code has expired. Show a new one in your vault.' };
  }
  const ed = b64Exact(v.ed25519, ED_PUB_BYTES);
  const pq = b64Exact(v.mldsa65, PQ_PUB_BYTES);
  if (!ed || !pq || !/^[0-9a-f]{64}$/.test(v.tag)) return { ok: false, reason: 'malformed' };
  const key: OwnerKey = { ed25519: ed, mldsa65: pq };
  const want = Buffer.from(pinTag(code, fingerprint, key, v.issued_at), 'hex');
  if (!crypto.timingSafeEqual(want, Buffer.from(v.tag, 'hex'))) {
    return { ok: false, reason: 'That code does not match. Nothing was changed. Start again to get a new code.' };
  }
  return { ok: true, key, id: ownerKeyId(key) };
}

/**
 * Keep the owner's public key. Root only (the pairing step), atomically, never through a link.
 * Replacing an existing pin is allowed: the code step is the proof either way.
 */
export function writeOwnerKey(k: OwnerKey, nowMs: number): void {
  const p = ownerKeyPath();
  const tmp = `${p}.${process.pid}.tmp`;
  const body = JSON.stringify({
    v: 1, ed25519: Buffer.from(k.ed25519).toString('base64'), mldsa65: Buffer.from(k.mldsa65).toString('base64'),
    id: ownerKeyId(k), pinned_at: new Date(nowMs).toISOString(),
  }) + '\n';
  fs.writeFileSync(tmp, body, { mode: 0o644, flag: 'wx' });
  // The mode above is masked by root's umask (077 would leave it unreadable to the daemon account):
  // set it explicitly before it takes the real name (review r1 F2).
  try { fs.chmodSync(tmp, 0o644); fs.renameSync(tmp, p); } catch (e) { try { fs.unlinkSync(tmp); } catch { /* gone */ } throw e; }
}

/**
 * The pinned key, or null (not pinned yet, or the file is not what we wrote). Checked like the
 * broker key: a symlink or a file others can write is not trusted.
 */
export function readOwnerKey(): (OwnerKey & { id: string }) | null {
  const p = ownerKeyPath();
  let st: fs.Stats;
  try { st = fs.lstatSync(p); } catch { return null; }
  if (!st.isFile() || (st.mode & 0o022) !== 0 || st.size > 16_384) return null;
  // Written by root (--pair / --trust-vault). A file owned by anyone else, the daemon account included,
  // is not ours (review r2 B2). Tests point the path elsewhere and run unprivileged.
  if (process.platform !== 'win32' && !process.env.WUNDERVAULT_OWNER_KEY_PATH && st.uid !== 0) return null;
  let v: unknown;
  try { v = JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return null; }
  if (!isRecord(v) || v.v !== 1) return null;
  const ed = b64Exact(v.ed25519, ED_PUB_BYTES);
  const pq = b64Exact(v.mldsa65, PQ_PUB_BYTES);
  if (!ed || !pq) return null;
  const key = { ed25519: ed, mldsa65: pq };
  const id = ownerKeyId(key);
  if (v.id !== id) return null;
  return { ...key, id };
}

/** The exact bytes both signatures cover: label, this device, the order kind, the order text. */
export function orderMessage(fingerprint: string, kind: string, orderText: string): Uint8Array {
  return new Uint8Array(Buffer.from(`${ORDER_LABEL}\n${fingerprint}\n${kind}\n${orderText}`, 'utf8'));
}

export type SignedOpen = { ok: true; value: unknown } | { ok: false; reason: string };

/**
 * Open the signed wrapper the owner's browser puts inside a sealed order:
 *   { v: 1, kind, o: "<the order JSON, as text>", sig: { ed25519, mldsa65 } }
 * Refused unless the device has pinned the owner's key and BOTH signatures verify over this device's
 * fingerprint, the expected kind and the exact text. Only then is the text parsed.
 */
export function openSignedOrder(raw: Buffer, fingerprint: string, kind: string, owner: OwnerKey | null): SignedOpen {
  if (!owner) return { ok: false, reason: 'this device does not trust your vault yet' };
  let w: unknown;
  try { w = JSON.parse(raw.toString('utf8')); } catch { return { ok: false, reason: 'malformed' }; }
  if (!isRecord(w) || !exactKeys(w, ['v', 'kind', 'o', 'sig']) || w.v !== 1 || typeof w.o !== 'string' ||
      !isRecord(w.sig) || !exactKeys(w.sig, ['ed25519', 'mldsa65'])) {
    return { ok: false, reason: 'not signed by you' };
  }
  if (w.kind !== kind) return { ok: false, reason: 'not signed by you' };
  const edSig = b64Exact(w.sig.ed25519, ED_SIG_BYTES);
  const pqSig = b64Exact(w.sig.mldsa65, PQ_SIG_BYTES);
  if (!edSig || !pqSig) return { ok: false, reason: 'not signed by you' };
  const msg = orderMessage(fingerprint, kind, w.o);
  let good = false;
  try {
    good = ed25519.verify(edSig, msg, owner.ed25519) && ml_dsa65.verify(pqSig, msg, owner.mldsa65);
  } catch { good = false; }
  if (!good) return { ok: false, reason: 'not signed by you' };
  let value: unknown;
  try { value = JSON.parse(w.o); } catch { return { ok: false, reason: 'malformed' }; }
  return { ok: true, value };
}

/**
 * TESTS AND THE CROSS-CHECK ONLY: the owner's side, from a master key, exactly as the browser does
 * it (vault owner-sign.js). Nothing in the helper app signs orders.
 */
export function _ownerKeysFromMasterForTests(master: Uint8Array): { pub: OwnerKey; edSeed: Uint8Array; pqSecret: Uint8Array } {
  const zero = Buffer.alloc(32);
  const edSeed = new Uint8Array(crypto.hkdfSync('sha256', master, zero, Buffer.from('wv-owner-sign-ed25519-1'), 32));
  const pqSeed = new Uint8Array(crypto.hkdfSync('sha256', master, zero, Buffer.from('wv-owner-sign-mldsa65-1'), 32));
  const pq = ml_dsa65.keygen(pqSeed);
  return { pub: { ed25519: ed25519.getPublicKey(edSeed), mldsa65: pq.publicKey }, edSeed, pqSecret: pq.secretKey };
}
export function _signForTests(keys: { edSeed: Uint8Array; pqSecret: Uint8Array }, fingerprint: string, kind: string, orderText: string) {
  const msg = orderMessage(fingerprint, kind, orderText);
  return {
    v: 1, kind, o: orderText,
    sig: { ed25519: Buffer.from(ed25519.sign(msg, keys.edSeed)).toString('base64'),
      mldsa65: Buffer.from(ml_dsa65.sign(msg, keys.pqSecret)).toString('base64') },
  };
}
