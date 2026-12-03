/**
 * The broker's identity, and the blob only it can open.
 *
 * The browser-shaped sealer uses WebCrypto for ECDH, HKDF and AES-GCM, and noble for
 * ML-KEM, as the page does. A second, independent v2 sealer uses node:crypto and noble.
 * These are protocol cross-checks, not a substitute for running the page in Chromium.
 * The old WebCrypto v1 sealer remains here to check that old blobs can still be read.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import nodeCrypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import {
  loadOrCreateIdentity, loadOrCreateKem, kemBinding, openBrokerBlob, fingerprintOf,
  brokerKeyPath, brokerKemSeedPath, hasIdentity,
} from '../src/broker-key.js';

const webcrypto = nodeCrypto.webcrypto as unknown as Crypto;

let dir: string;
let savedEnv: Array<[string, string | undefined]>;

beforeEach(() => {
  savedEnv = ['WUNDERVAULT_SYSTEM_ROOT', 'WUNDERVAULT_BROKER_KEY', 'WUNDERVAULT_BROKER_KEM_SEED']
    .map((name) => [name, process.env[name]]);
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-bkey-'));
  process.env.WUNDERVAULT_SYSTEM_ROOT = dir;
  delete process.env.WUNDERVAULT_BROKER_KEY;
  delete process.env.WUNDERVAULT_BROKER_KEM_SEED;
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
  for (const [name, value] of savedEnv) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

/**
 * Seal exactly the way the browser does.
 *
 * Kept here in full rather than imported, because it IS the other implementation: if the
 * page's version drifts, this test must keep describing what a browser actually sends.
 * Omitting the KEM public key selects the legacy v1 format for compatibility tests only.
 */
async function sealLikeTheBrowser(brokerPubB64: string, payload: unknown, kemPub?: Uint8Array): Promise<string> {
  const brokerSpki = Buffer.from(brokerPubB64, 'base64');
  const brokerPub = await webcrypto.subtle.importKey(
    'spki', brokerSpki,
    { name: 'ECDH', namedCurve: 'P-256' }, false, [],
  );
  const eph = await webcrypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'],
  ) as CryptoKeyPair;
  const shared = new Uint8Array(await webcrypto.subtle.deriveBits(
    { name: 'ECDH', public: brokerPub }, eph.privateKey, 256,
  ));
  const ephSpki = new Uint8Array(await webcrypto.subtle.exportKey('spki', eph.publicKey));
  const kem = kemPub ? ml_kem768.encapsulate(kemPub) : undefined;
  const info = new TextEncoder().encode(kem ? 'wundervault-broker-blob-v2' : 'wundervault-broker-blob-v1');
  let hkdfInfo: Uint8Array = info;
  let ikm: Uint8Array = shared;
  if (kem && kemPub) {
    const transcript = Buffer.concat([kem.cipherText, ephSpki, kemPub, brokerSpki]);
    const th = new Uint8Array(await webcrypto.subtle.digest('SHA-256', transcript));
    hkdfInfo = Buffer.concat([info, th]);
    ikm = Buffer.concat([kem.sharedSecret, shared]);
  }
  const hkdfKey = await webcrypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  const aesKey = await webcrypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: hkdfInfo },
    hkdfKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt'],
  );
  const nonce = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await webcrypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, ...(kem ? { additionalData: info } : {}) }, aesKey,
    new TextEncoder().encode(JSON.stringify(payload)),
  ));
  if (kem) {
    const header = Buffer.alloc(6);
    header.write('WVB2', 0, 'ascii');
    header.writeUInt16BE(ephSpki.length, 4);
    return Buffer.concat([header, ephSpki, kem.cipherText, nonce, ct]).toString('base64');
  }
  return Buffer.concat([ephSpki, nonce, ct]).toString('base64');
}

/** An independent v2 sender: no production sealing or derivation helpers. */
function sealWithNode(brokerPubB64: string, kemPub: Uint8Array, payload: unknown): string {
  const recipientSpki = Buffer.from(brokerPubB64, 'base64');
  const recipient = nodeCrypto.createPublicKey({ key: recipientSpki, format: 'der', type: 'spki' });
  const eph = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const ephSpki = eph.publicKey.export({ type: 'spki', format: 'der' });
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(kemPub);
  const ssEc = nodeCrypto.diffieHellman({ privateKey: eph.privateKey, publicKey: recipient });
  const th = nodeCrypto.createHash('sha256')
    .update(cipherText).update(ephSpki).update(kemPub).update(recipientSpki).digest();
  const info = Buffer.from('wundervault-broker-blob-v2', 'utf8');
  const key = Buffer.from(nodeCrypto.hkdfSync('sha256', Buffer.concat([sharedSecret, ssEc]),
    Buffer.alloc(0), Buffer.concat([info, th]), 32));
  const nonce = nodeCrypto.randomBytes(12);
  const c = nodeCrypto.createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(info);
  const body = Buffer.concat([c.update(JSON.stringify(payload), 'utf8'), c.final(), c.getAuthTag()]);
  const header = Buffer.alloc(6);
  header.write('WVB2', 0, 'ascii');
  header.writeUInt16BE(ephSpki.length, 4);
  return Buffer.concat([header, ephSpki, cipherText, nonce, body]).toString('base64');
}

describe('the broker identity', () => {
  it('creates a private key only its own account can read', () => {
    expect(hasIdentity()).toBe(false);
    const id = loadOrCreateIdentity();
    expect(hasIdentity()).toBe(true);
    if (process.platform !== 'win32') {
      const mode = fs.statSync(brokerKeyPath()).mode & 0o777;
      expect(mode).toBe(0o600);
    }
    expect(id.privateKeyPem).toContain('BEGIN PRIVATE KEY');
    expect(id.publicKeyB64.length).toBeGreaterThan(80);
  });

  it('is stable across reloads', () => {
    const a = loadOrCreateIdentity();
    const b = loadOrCreateIdentity();
    expect(b.publicKeyB64).toBe(a.publicKeyB64);
    expect(b.fingerprint).toBe(a.fingerprint);
  });

  it('derives the fingerprint from the key bytes, not from a stored field', () => {
    const id = loadOrCreateIdentity();
    // The browser computes this from the public key it fetched. If it were carried as a
    // field, whoever could change the field could make any key look like the right one —
    // and the fingerprint is the ONLY thing the owner checks.
    expect(fingerprintOf(id.publicKeyB64)).toBe(id.fingerprint);
    expect(id.fingerprint).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4})+$/);
  });

  it('agrees with the server and the page on the same key bytes', () => {
    // Vectors computed by the SERVER's Python implementation (app/routes/ui.py
    // broker_fingerprint) and asserted again by the page's JS (tests/js/broker-seal.test.js).
    // Three implementations of the one string the owner actually compares is three chances
    // to disagree — and a disagreement reads to the owner as "the fingerprint does not
    // match", which is the alarm, not a bug report.
    expect(fingerprintOf('AAAA')).toBe('E2F8-1J44-GYH4-27GY');
    expect(fingerprintOf('//8=')).toBe('S8QX-03X0-04CG-EH61');
  });

  it('gives different keys different fingerprints', () => {
    const a = loadOrCreateIdentity();
    fs.rmSync(brokerKeyPath());
    const b = loadOrCreateIdentity();
    expect(b.fingerprint).not.toBe(a.fingerprint);
  });
});

describe('the broker KEM seed (check 6)', () => {
  it('stores only a stable 64-byte seed and derives the public half', () => {
    const a = loadOrCreateKem();
    const seedPath = brokerKemSeedPath();
    expect(seedPath).toBe(path.join(path.dirname(brokerKeyPath()), 'broker-kem.seed'));
    if (process.platform !== 'win32') expect(fs.statSync(seedPath).mode & 0o777).toBe(0o600);
    const text = fs.readFileSync(seedPath, 'utf8');
    expect(Buffer.from(text, 'base64').length).toBe(64);
    expect(Buffer.from(text, 'base64').toString('base64')).toBe(text);
    expect(a.publicKey.length).toBe(1184);
    const derived = ml_kem768.keygen(a.seed);
    expect(a.publicKey).toEqual(derived.publicKey);
    derived.secretKey.fill(0);
    const b = loadOrCreateKem();
    expect(b.seed).toEqual(a.seed);
    expect(b.publicKey).toEqual(a.publicKey);
    expect(fs.readdirSync(path.dirname(seedPath))).toEqual(['broker-kem.seed']);
  });

  it('follows the PEM directory and supports a seed path override', () => {
    const keys = path.join(dir, 'keys');
    fs.mkdirSync(keys);
    process.env.WUNDERVAULT_BROKER_KEY = path.join(keys, 'identity.pem');
    expect(brokerKemSeedPath()).toBe(path.join(keys, 'broker-kem.seed'));
    process.env.WUNDERVAULT_BROKER_KEM_SEED = path.join(dir, 'override.seed');
    loadOrCreateKem();
    expect(fs.existsSync(process.env.WUNDERVAULT_BROKER_KEM_SEED)).toBe(true);
    expect(fs.existsSync(path.join(keys, 'broker-kem.seed'))).toBe(false);
  });

  it('refuses a non-regular file and names it', () => {
    const p = brokerKemSeedPath();
    fs.mkdirSync(p, { recursive: true });
    expect(() => loadOrCreateKem()).toThrow(p);
    expect(() => loadOrCreateKem()).toThrow(/not a regular file/);
  });

  it.skipIf(process.platform === 'win32')('refuses both live and dangling symlinks and names them', () => {
    const p = brokerKemSeedPath();
    fs.mkdirSync(path.dirname(p), { recursive: true });
    const target = path.join(dir, 'target.seed');
    fs.writeFileSync(target, nodeCrypto.randomBytes(64).toString('base64'), { mode: 0o600 });
    fs.symlinkSync(target, p);
    expect(() => loadOrCreateKem()).toThrow(p);
    expect(() => loadOrCreateKem()).toThrow(/symlink/);
    fs.rmSync(target);
    expect(() => loadOrCreateKem()).toThrow(p);
    expect(() => loadOrCreateKem()).toThrow(/symlink/);
  });

  it.skipIf(process.platform === 'win32').each([0o640, 0o604])('refuses mode %s and names the seed file', (mode) => {
    loadOrCreateKem();
    const p = brokerKemSeedPath();
    fs.chmodSync(p, mode);
    expect(() => loadOrCreateKem()).toThrow(p);
    expect(() => loadOrCreateKem()).toThrow(/readable beyond its owner/);
  });

  it('refuses malformed or wrong-length seed contents and names the file', () => {
    loadOrCreateKem();
    const p = brokerKemSeedPath();
    for (const text of ['not base64', nodeCrypto.randomBytes(63).toString('base64'), nodeCrypto.randomBytes(65).toString('base64')]) {
      fs.writeFileSync(p, text);
      expect(() => loadOrCreateKem()).toThrow(p);
      expect(() => loadOrCreateKem()).toThrow(/exactly 64 seed bytes/);
    }
  });

  it('binds the public half to the paired P-256 key with a P1363 signature', async () => {
    const id = loadOrCreateIdentity();
    const binding = kemBinding();
    const pub = Buffer.from(binding.kem_public_key, 'base64');
    const sig = Buffer.from(binding.kem_sig, 'base64');
    expect(pub).toEqual(Buffer.from(loadOrCreateKem().publicKey));
    expect(sig.length).toBe(64);
    const key = await webcrypto.subtle.importKey('spki', Buffer.from(id.publicKeyB64, 'base64'),
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const message = Buffer.concat([Buffer.from('wundervault-broker-kem-v1\0', 'utf8'), pub]);
    expect(await webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, message)).toBe(true);
    message[message.length - 1] ^= 1;
    expect(await webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, message)).toBe(false);
  });
});

describe('the hybrid v2 sealed blob', () => {
  const PAYLOAD = { api_key: 'wv_agent_A|k', api_key_hmac: 'h', encryption_key: 'e' };

  it('round-trips from a WebCrypto and noble seal to the broker', async () => {
    const id = loadOrCreateIdentity();
    const kem = loadOrCreateKem();
    const blob = await sealLikeTheBrowser(id.publicKeyB64, PAYLOAD, kem.publicKey);
    const raw = Buffer.from(blob, 'base64');
    expect(raw.subarray(0, 4).toString('ascii')).toBe('WVB2');
    const spkiLen = raw.readUInt16BE(4);
    expect(spkiLen).toBe(91);
    expect(raw.length).toBe(6 + spkiLen + 1088 + 12 + Buffer.byteLength(JSON.stringify(PAYLOAD)) + 16);
    expect(JSON.parse(openBrokerBlob(id.privateKeyPem, blob, kem.seed).toString('utf8'))).toEqual(PAYLOAD);
    // Normal callers load the seed from disk rather than supplying it.
    expect(JSON.parse(openBrokerBlob(id.privateKeyPem, blob).toString('utf8'))).toEqual(PAYLOAD);
  });

  it('opens a v2 blob built by an independent node:crypto and noble sealer', () => {
    const id = loadOrCreateIdentity();
    const kem = loadOrCreateKem();
    const blob = sealWithNode(id.publicKeyB64, kem.publicKey, PAYLOAD);
    expect(JSON.parse(openBrokerBlob(id.privateKeyPem, blob, kem.seed).toString('utf8'))).toEqual(PAYLOAD);
  });

  it('refuses a change at every byte position, including the header (check 2)', () => {
    const id = loadOrCreateIdentity();
    const kem = loadOrCreateKem();
    const raw = Buffer.from(sealWithNode(id.publicKeyB64, kem.publicKey, PAYLOAD), 'base64');
    for (let i = 0; i < raw.length; i++) {
      const changed = Buffer.from(raw);
      changed[i] ^= 1;
      expect(() => openBrokerBlob(id.privateKeyPem, changed.toString('base64'), kem.seed)).toThrow();
    }
  }, 60_000);

  it('needs the correct ML-KEM seed even with the correct P-256 key (check 3)', () => {
    const id = loadOrCreateIdentity();
    const kem = loadOrCreateKem();
    const blob = sealWithNode(id.publicKeyB64, kem.publicKey, PAYLOAD);
    expect(() => openBrokerBlob(id.privateKeyPem, blob, nodeCrypto.randomBytes(64))).toThrow();
    expect(() => openBrokerBlob(id.privateKeyPem, blob, kem.seed)).not.toThrow();
  });

  it('does not make a new seed when opening a blob and the seed file is gone (review r1 B1)', () => {
    const id = loadOrCreateIdentity();
    const kem = loadOrCreateKem();
    const blob = sealWithNode(id.publicKeyB64, kem.publicKey, PAYLOAD);
    fs.unlinkSync(brokerKemSeedPath());
    expect(() => openBrokerBlob(id.privateKeyPem, blob)).toThrow(/missing/);
    expect(fs.existsSync(brokerKemSeedPath())).toBe(false);
  });

  it('needs the correct P-256 key even with the correct ML-KEM seed (check 3)', () => {
    const mine = loadOrCreateIdentity();
    const kem = loadOrCreateKem();
    const blob = sealWithNode(mine.publicKeyB64, kem.publicKey, PAYLOAD);
    fs.rmSync(brokerKeyPath());
    const theirs = loadOrCreateIdentity();
    expect(() => openBrokerBlob(theirs.privateKeyPem, blob, kem.seed)).toThrow();
    expect(() => openBrokerBlob(mine.privateKeyPem, blob, kem.seed)).not.toThrow();
  });

  it('refuses truncations throughout the v2 layout', () => {
    const id = loadOrCreateIdentity();
    const kem = loadOrCreateKem();
    const raw = Buffer.from(sealWithNode(id.publicKeyB64, kem.publicKey, PAYLOAD), 'base64');
    const endSpki = 6 + raw.readUInt16BE(4);
    for (const cut of [0, 1, 4, 5, 6, endSpki - 1, endSpki, endSpki + 1087, endSpki + 1088,
      endSpki + 1088 + 11, raw.length - 16, raw.length - 1]) {
      expect(() => openBrokerBlob(id.privateKeyPem, raw.subarray(0, cut).toString('base64'), kem.seed)).toThrow();
    }
  });
});

describe('legacy v1 sealed blobs remain readable', () => {
  const PAYLOAD = { api_key: 'wv_agent_A|k', api_key_hmac: 'h', encryption_key: 'e' };

  it('round-trips from a WebCrypto seal to the broker without a KEM seed', async () => {
    const id = loadOrCreateIdentity();
    const blob = await sealLikeTheBrowser(id.publicKeyB64, PAYLOAD);
    const opened = JSON.parse(openBrokerBlob(id.privateKeyPem, blob).toString('utf8'));
    expect(opened).toEqual(PAYLOAD);
    expect(fs.existsSync(brokerKemSeedPath())).toBe(false);
  });

  it('cannot be opened by a different broker', async () => {
    const mine = loadOrCreateIdentity();
    fs.rmSync(brokerKeyPath());
    const theirs = loadOrCreateIdentity();
    const blob = await sealLikeTheBrowser(mine.publicKeyB64, PAYLOAD);
    expect(() => openBrokerBlob(theirs.privateKeyPem, blob)).toThrow();
  });

  it('fails the tag rather than returning garbage when tampered', async () => {
    const id = loadOrCreateIdentity();
    const blob = await sealLikeTheBrowser(id.publicKeyB64, PAYLOAD);
    const raw = Buffer.from(blob, 'base64');
    // Flip a bit in the ciphertext, well past the ephemeral key and the nonce.
    raw[raw.length - 20] ^= 0x01;
    expect(() => openBrokerBlob(id.privateKeyPem, raw.toString('base64'))).toThrow();
  });

  it('refuses a truncated blob instead of reading past the end', async () => {
    const id = loadOrCreateIdentity();
    const blob = await sealLikeTheBrowser(id.publicKeyB64, PAYLOAD);
    const raw = Buffer.from(blob, 'base64');
    for (const cut of [1, 4, 40, raw.length - 10]) {
      expect(() => openBrokerBlob(id.privateKeyPem, raw.subarray(0, cut).toString('base64')))
        .toThrow();
    }
  });

  it('refuses a blob that does not begin with a public key', () => {
    const id = loadOrCreateIdentity();
    const junk = Buffer.alloc(200, 0x41);
    expect(() => openBrokerBlob(id.privateKeyPem, junk.toString('base64')))
      .toThrow(/does not start with a public key/);
  });

  it('reads the ephemeral key length from the DER header rather than assuming one', async () => {
    // The check that stops this breaking silently the day an encoder emits a
    // different-but-valid length form. A P-256 SPKI is 91 bytes and short-form, so the
    // assertion is that the parser AGREES with that rather than that it hardcodes it.
    const id = loadOrCreateIdentity();
    const blob = Buffer.from(await sealLikeTheBrowser(id.publicKeyB64, PAYLOAD), 'base64');
    expect(blob[0]).toBe(0x30);
    expect(2 + blob[1]).toBe(91);
    expect(() => openBrokerBlob(id.privateKeyPem, blob.toString('base64'))).not.toThrow();
  });
});
