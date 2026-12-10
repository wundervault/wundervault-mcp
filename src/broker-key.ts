/**
 * The broker's own identity, so a credential can travel through an agent safely.
 *
 * THE PROBLEM THIS SOLVES
 *
 * A setup link is a bearer credential: whoever reads it within fifteen minutes can redeem
 * it and obtain `encryption_key`, which unwraps `vault_key_for_agent`, which decrypts
 * every entry in that agent's vault. So the link has to travel from the owner's browser
 * to the broker without passing through anything an agent can read — and on a machine
 * where the agents run as the owner, "anything the owner can read" and "anything an agent
 * can read" are the same set. The owner driving the terminal themselves narrows it to one
 * process rather than closing it.
 *
 * `PLAN-local-shape-and-uid-split.md` named the fix in its sequencing — "re-wrap to a
 * device key" — and phase 5 built the other two thirds of that line (a fresh key
 * hierarchy, and rotating exposed upstream credentials) without it. This is that piece.
 *
 * THE SHAPE
 *
 * The broker generates a P-256 keypair at install. The public half is bound to the
 * account once, in a pairing step the owner performs. After that, a repair encrypts the
 * new credentials TO THAT PUBLIC KEY, and what the owner carries from the browser to the
 * terminal is a claim code — which names a blob and decrypts nothing. An agent reading
 * the whole screen and the whole command line learns a public key and a claim code.
 * Hybrid v2 adds an ML-KEM-768 key, bound to that P-256 identity by its signature.
 *
 * WHY P-256 AND NOT X25519
 *
 * WebCrypto implements P-256 ECDH everywhere; X25519 is newer and not universal in
 * browsers. The alternative was vendoring a curve into the page that also handles vault
 * passphrases, which is precisely what `app/static/js/vendor/PROVENANCE.md` exists to
 * make auditable — one vendored primitive there is a considered decision, a second one
 * added for convenience is how that becomes a habit.
 *
 * WHAT PAIRING TRUSTS, STATED PLAINLY
 *
 * The fingerprint is read off a terminal by a person and typed into a browser by that
 * same person. An agent driving that terminal could print a fingerprint for a key it
 * controls. Pairing is therefore the owner's job, in a session no agent is driving, once
 * per machine — the same trust the `sudo` install already assumes, and it replaces an
 * exposure on every repair with one on every machine.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { systemRoot, ensureSystemRoot } from './paths.js';

const CURVE = 'prime256v1';

export function brokerKeyPath(): string {
  return process.env.WUNDERVAULT_BROKER_KEY || path.join(systemRoot(), 'broker-key.pem');
}

export function brokerKemSeedPath(): string {
  return process.env.WUNDERVAULT_BROKER_KEM_SEED || path.join(path.dirname(brokerKeyPath()), 'broker-kem.seed');
}

export interface BrokerIdentity {
  /** PEM, private. Never leaves this process. */
  privateKeyPem: string;
  /** base64 SPKI, the half that is published. */
  publicKeyB64: string;
  /** What a human compares. */
  fingerprint: string;
}

/**
 * Crockford base32, five groups of four.
 *
 * Chosen over hex because a fingerprint is read aloud or copied by eye, and Crockford
 * drops the characters that are misread (I, L, O, U). Ten bytes is 80 bits, which is far
 * more than a person will compare carefully and still short enough that they will.
 */
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export function fingerprintOf(publicKeyB64: string): string {
  const digest = crypto.createHash('sha256').update(Buffer.from(publicKeyB64, 'base64')).digest();
  const bytes = digest.subarray(0, 10);
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += CROCKFORD[(value << (5 - bits)) & 31];
  return (out.match(/.{1,4}/g) ?? []).join('-');
}

/** Read the identity, or make one. Called by the installer and by `--pair`. */
export function loadOrCreateIdentity(): BrokerIdentity {
  ensureSystemRoot();
  const p = brokerKeyPath();
  let privateKeyPem: string;
  if (fs.existsSync(p)) {
    // CHECK WHAT IS BEING READ BEFORE TRUSTING IT.
    //
    // A restore onto the wrong ownership, a packaging mistake, or an administrator
    // editing the file can leave this key world-readable or redirected through a symlink
    // to somewhere an agent can write. Reading it anyway would keep every claim in the
    // system working while the property the claims depend on had quietly gone.
    //
    // lstat, not stat: stat follows the symlink and reports the target's mode, which is
    // exactly the substitution being checked for.
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink()) {
      throw new Error(
        `${p} is a symlink. The broker's private key must be a real file in a directory `
        + `only the broker can open; a link can be repointed by whoever can write the link.`);
    }
    if (!st.isFile()) {
      throw new Error(`${p} is not a regular file.`);
    }
    // A MODE CHECK, ON THE PLATFORMS THAT HAVE MODES.
    //
    // Windows does not. chmod there is a no-op and stat reports 666 for every file on the
    // volume, so this check fired on every Windows machine -- correctly installed or not --
    // and refused to start with advice to run `sudo chmod 600`, on an operating system with
    // neither command. Observed on Windows 10, running as the service account, inside a
    // directory whose ACL was exactly right.
    //
    // What guards this file on Windows is the state directory's ACL, which boundaryIsReal()
    // checks and verify-windows.ps1 proves from a second account.
    if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
      throw new Error(
        `${p} is mode ${(st.mode & 0o777).toString(8)}, which is readable beyond its owner. `
        + `That key is what every sealed credential on this machine depends on. `
        + `Fix it with: chmod 600 ${p}`);
    }
    privateKeyPem = fs.readFileSync(p, 'utf8');
  } else {
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: CURVE });
    privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    // Written with the mode in the call AND chmod'd after: writeFileSync's mode applies
    // only when it creates the file and is masked by umask either way, so a key written
    // under a permissive umask would land readable and nothing would say so.
    fs.writeFileSync(p, privateKeyPem, { mode: 0o600 });
    fs.chmodSync(p, 0o600);
  }
  const priv = crypto.createPrivateKey(privateKeyPem);
  const pub = crypto.createPublicKey(priv);
  const publicKeyB64 = pub.export({ type: 'spki', format: 'der' }).toString('base64');
  return { privateKeyPem, publicKeyB64, fingerprint: fingerprintOf(publicKeyB64) };
}

/** Read the ML-KEM seed, or make one. Only the seed is stored; the public half is derived. */
export function loadOrCreateKem(opts: { create?: boolean } = {}): { seed: Uint8Array; publicKey: Uint8Array } {
  const create = opts.create ?? true;
  ensureSystemRoot();
  const p = brokerKemSeedPath();
  let st: fs.Stats;
  try {
    // lstat also finds dangling links: they must not be mistaken for a missing seed.
    st = fs.lstatSync(p);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    // Opening a blob never makes a new seed (review r1 B1): a fresh seed cannot open what was
    // sealed to the old one, and would quietly differ from the key the vault holds.
    if (!create) {
      throw new Error(`${p} is missing, so this computer cannot open keys sealed to it. `
        + `Restart the helper app (it makes and publishes a new key), then repair the agent.`);
    }
    const seed = crypto.randomBytes(64);
    // Written whole to a private temp name, then hard-linked into place (review r2 F1): another
    // process can never see the seed file half-written, and link() fails EEXIST if someone else
    // got there first, in which case theirs is used.
    const tmp = `${p}.tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
    try {
      fs.writeFileSync(tmp, seed.toString('base64'), { mode: 0o600, flag: 'wx' });
      fs.chmodSync(tmp, 0o600);
      fs.linkSync(tmp, p);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
    } finally {
      seed.fill(0);
      try { fs.unlinkSync(tmp); } catch { /* not created, or already gone */ }
    }
    return loadOrCreateKem(opts);
  }
  if (st.isSymbolicLink()) {
    throw new Error(
      `${p} is a symlink. The broker's private KEM seed must be a real file in a directory `
      + `only the broker can open; a link can be repointed by whoever can write the link.`);
  }
  if (!st.isFile()) {
    throw new Error(`${p} is not a regular file.`);
  }
  // As with the PEM, Windows relies on the state directory's ACL rather than POSIX modes.
  if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
    throw new Error(
      `${p} is mode ${(st.mode & 0o777).toString(8)}, which is readable beyond its owner. `
      + `That seed is what every hybrid sealed credential on this machine depends on. `
      + `Fix it with: chmod 600 ${p}`);
  }
  const text = fs.readFileSync(p, 'utf8').trim();
  const seed = Buffer.from(text, 'base64');
  if (seed.length !== 64 || seed.toString('base64') !== text) {
    seed.fill(0);
    throw new Error(`${p} must contain base64 of exactly 64 seed bytes.`);
  }
  const { publicKey, secretKey } = ml_kem768.keygen(seed);
  secretKey.fill(0);
  return { seed, publicKey };
}

/**
 * Sign a secret request's one-time keys with this device's paired identity (owner 12-09,
 * SPEC-checked-devices-only B). The owner's page checks this against the device record it sealed
 * when the owner checked this device, so a site that swaps in its own keys gets nothing typed to it.
 * Null when this machine has no identity (never paired): the page then refuses to answer.
 */
export const SECRET_REQUEST_LABEL = 'wundervault-secret-request-v1';
// The label and reason the owner reads are signed too (review r1 B1): a site that kept a real request could
// otherwise show it as a request for a different secret.
// So is how long the helper keeps the file (review r2 B2): the card promises it. And the name of the agent
// asking, as this helper knows it (owner 12-10): the site can't show the request as another agent's.
export function secretRequestMessage(id: string, publicKey: string, kemPublicKey: string, label: string, why: string,
    deleteAfterMinutes: number, agentName: string): Buffer {
  return Buffer.from([SECRET_REQUEST_LABEL, id, publicKey, kemPublicKey, label, why, String(deleteAfterMinutes), agentName].join('\0'), 'utf8');
}
export function secretRequestBinding(id: string, publicKey: string, kemPublicKey: string, label: string, why: string,
    deleteAfterMinutes: number, agentName: string):
    { device_fp: string; device_sig: string } | null {
  if (!hasIdentity()) return null;
  const identity = loadOrCreateIdentity();
  const sig = crypto.sign('sha256', secretRequestMessage(id, publicKey, kemPublicKey, label, why, deleteAfterMinutes, agentName), {
    key: identity.privateKeyPem,
    dsaEncoding: 'ieee-p1363',
  });
  return { device_fp: identity.fingerprint, device_sig: sig.toString('base64') };
}

/** Bind the ML-KEM public half to the P-256 identity the owner paired. */
export function kemBinding(): { kem_public_key: string; kem_sig: string } {
  const identity = loadOrCreateIdentity();
  const { seed, publicKey } = loadOrCreateKem();
  try {
    const message = Buffer.concat([Buffer.from('wundervault-broker-kem-v1\0', 'utf8'), Buffer.from(publicKey)]);
    const sig = crypto.sign('sha256', message, {
      key: identity.privateKeyPem,
      dsaEncoding: 'ieee-p1363',
    });
    return { kem_public_key: Buffer.from(publicKey).toString('base64'), kem_sig: sig.toString('base64') };
  } finally {
    seed.fill(0);
  }
}

/** True when this machine has an identity. Does not create one. */
export function hasIdentity(): boolean {
  try { return fs.existsSync(brokerKeyPath()); } catch { return false; }
}

/**
 * Open a blob the browser sealed to this broker's public key.
 *
 * Layout, fixed and checked rather than inferred from lengths at use time:
 *
 *   v2: WVB2 || u16be SPKI length || ephemeral SPKI || kem_ct (1088) ||
 *       nonce (12) || ciphertext || GCM tag (16)
 *   v1: ephemeral SPKI (91 bytes, DER) || nonce (12) || ciphertext || GCM tag (16)
 *
 * The v1 SPKI length is not hardcoded — it is read from the DER header — because a
 * hardcoded 91 would break silently the day a browser emits a different-but-valid
 * encoding, and "silently" here means an enrolment that cannot complete with no useful
 * error.
 */
export function openBrokerBlob(privateKeyPem: string, blobB64: string, kemSeed?: Uint8Array): Buffer {
  const blob = Buffer.from(blobB64, 'base64');
  if (blob.length < 4) throw new Error('The broker blob is truncated.');
  if (blob.subarray(0, 4).equals(Buffer.from('WVB2', 'ascii'))) {
    if (blob.length < 6) throw new Error('The broker blob is truncated.');
    const spkiLen = blob.readUInt16BE(4);
    if (spkiLen === 0 || blob.length < 6 + spkiLen + 1088 + 12 + 16) {
      throw new Error('The broker blob is truncated.');
    }
    const ephemeralSpki = blob.subarray(6, 6 + spkiLen);
    const kemCt = blob.subarray(6 + spkiLen, 6 + spkiLen + 1088);
    const nonce = blob.subarray(6 + spkiLen + 1088, 6 + spkiLen + 1088 + 12);
    const body = blob.subarray(6 + spkiLen + 1088 + 12);
    const ephemeral = crypto.createPublicKey({ key: ephemeralSpki, format: 'der', type: 'spki' });
    const privateKey = crypto.createPrivateKey(privateKeyPem);
    if (ephemeral.asymmetricKeyType !== 'ec' || ephemeral.asymmetricKeyDetails?.namedCurve !== CURVE
        || privateKey.asymmetricKeyType !== 'ec' || privateKey.asymmetricKeyDetails?.namedCurve !== CURVE
        || !ephemeral.export({ type: 'spki', format: 'der' }).equals(ephemeralSpki)) {
      throw new Error('The broker blob has an invalid P-256 public key.');
    }
    const brokerSpki = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
    const seed = kemSeed ?? loadOrCreateKem({ create: false }).seed;
    let secretKey: Uint8Array | undefined;
    let ssKem: Uint8Array | undefined;
    let ssEc: Buffer | undefined;
    let ikm: Buffer | undefined;
    let key: Buffer | undefined;
    try {
      if (seed.length !== 64) throw new Error('The broker KEM seed must be exactly 64 bytes.');
      const kem = ml_kem768.keygen(seed);
      secretKey = kem.secretKey;
      ssKem = ml_kem768.decapsulate(kemCt, secretKey);
      ssEc = crypto.diffieHellman({ privateKey, publicKey: ephemeral });
      const th = crypto.createHash('sha256')
        .update(kemCt).update(ephemeralSpki).update(kem.publicKey).update(brokerSpki).digest();
      const info = Buffer.from('wundervault-broker-blob-v2', 'utf8');
      ikm = Buffer.concat([Buffer.from(ssKem), ssEc]);
      key = Buffer.from(crypto.hkdfSync('sha256', ikm, Buffer.alloc(0), Buffer.concat([info, th]), 32));
      const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
      d.setAAD(info);
      d.setAuthTag(body.subarray(body.length - 16));
      return Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]);
    } finally {
      secretKey?.fill(0);
      ssKem?.fill(0);
      ssEc?.fill(0);
      ikm?.fill(0);
      key?.fill(0);
      if (kemSeed === undefined) seed.fill(0);
    }
  }
  // DER SEQUENCE: 0x30, then a length that is either short-form or 0x81/0x82 + N bytes.
  if (blob[0] !== 0x30) throw new Error('The broker blob does not start with a public key.');
  let spkiLen: number;
  if (blob[1] < 0x80) spkiLen = 2 + blob[1];
  else if (blob[1] === 0x81) spkiLen = 3 + blob[2];
  else if (blob[1] === 0x82) spkiLen = 4 + ((blob[2] << 8) | blob[3]);
  else throw new Error('The broker blob has an unsupported public key encoding.');

  if (blob.length < spkiLen + 12 + 16) throw new Error('The broker blob is truncated.');
  const ephemeralSpki = blob.subarray(0, spkiLen);
  const nonce = blob.subarray(spkiLen, spkiLen + 12);
  const body = blob.subarray(spkiLen + 12);
  const tag = body.subarray(body.length - 16);
  const ciphertext = body.subarray(0, body.length - 16);

  const ephemeral = crypto.createPublicKey({ key: ephemeralSpki, format: 'der', type: 'spki' });
  const shared = crypto.diffieHellman({
    privateKey: crypto.createPrivateKey(privateKeyPem),
    publicKey: ephemeral,
  });

  // HKDF with a fixed info string. The info is what stops a shared secret derived for one
  // purpose being usable for another if this ever grows a second kind of blob.
  const key = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.alloc(0),
    Buffer.from('wundervault-broker-blob-v1'), 32));

  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ciphertext), d.final()]);
}

/**
 * The activity log's signer (activity-log.ts), from this machine's broker key, or null when
 * there is none yet or it cannot be used. Lives here, not in the log module, so that only
 * the broker's own files touch the key (test/broker-sign.test.ts).
 *
 * An unusable key does not stop a line being written: a vault call is not refused over
 * bookkeeping. The line goes in unsigned and the viewer says so. The request path is where
 * a broken key fails loudly (broker-sign.ts).
 */
export function logSignerFromIdentity(): { sign(message: Buffer): string; keyId: string } | null {
  if (!hasIdentity()) return null;
  try {
    const identity = loadOrCreateIdentity();
    const key = crypto.createPrivateKey(identity.privateKeyPem);
    return { sign: (m: Buffer) => crypto.sign('sha256', m, key).toString('base64'), keyId: identity.fingerprint };
  } catch (e) {
    console.error(`[wundervault-agent] The activity log is being written UNSIGNED: ${(e as Error).message}`);
    return null;
  }
}

/** This broker's public key, for checking the activity log's signatures. Null when there is none. */
export function brokerPublicKeyObject(): crypto.KeyObject | null {
  if (!hasIdentity()) return null;
  try { return crypto.createPublicKey(crypto.createPrivateKey(loadOrCreateIdentity().privateKeyPem)); } catch { return null; }
}
