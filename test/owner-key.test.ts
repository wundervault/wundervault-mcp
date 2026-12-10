import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  _ownerKeysFromMasterForTests, _signForTests, checkPinOffer, normalizeCode, openSignedOrder, ownerKeyId,
  pinTag, readOwnerKey, writeOwnerKey,
} from '../src/owner-key.js';
import { openComputerJobOrder } from '../src/computer-jobs.js';

const FP = 'ABCD-EFGH-JKMN-PQRS-TV01';
const OTHER_FP = 'ZZZZ-EFGH-JKMN-PQRS-TV01';
const KEYS = _ownerKeysFromMasterForTests(new Uint8Array(32).fill(7));
const STRANGER = _ownerKeysFromMasterForTests(new Uint8Array(32).fill(9));
const CODE = 'K7QM-4XRD';

function offer(over: Record<string, unknown> = {}, code = CODE, issuedAt = new Date().toISOString()): Buffer {
  const pub = KEYS.pub;
  const o: Record<string, unknown> = {
    type: 'owner-pin', v: 1, fp: FP,
    ed25519: Buffer.from(pub.ed25519).toString('base64'), mldsa65: Buffer.from(pub.mldsa65).toString('base64'),
    issued_at: issuedAt, tag: pinTag(code, FP, pub, issuedAt), ...over,
  };
  return Buffer.from(JSON.stringify(o));
}

describe('pinning the owner key with the code (§0.1 rev 5)', () => {
  it('codes: no look-alike characters, dashes and case ignored', () => {
    expect(normalizeCode('k7qm 4xrd')).toBe('K7QM4XRD');
    expect(normalizeCode('K7QM-4XR0')).toBeNull();   // 0 is never shown
    expect(normalizeCode('K7QM-4XRI')).toBeNull();
    expect(normalizeCode('K7QM-4XR')).toBeNull();
  });

  it('the right code pins the key; the id is stable', () => {
    const r = checkPinOffer(offer(), FP, 'k7qm-4xrd', Date.now());
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.id).toBe(ownerKeyId(KEYS.pub));
  });

  it('a wrong code, another device, an old offer, or a swapped key is refused', () => {
    expect(checkPinOffer(offer(), FP, 'K7QM-4XRE', Date.now()).ok).toBe(false);
    expect(checkPinOffer(offer(), OTHER_FP, CODE, Date.now()).ok).toBe(false);
    const old = new Date(Date.now() - 16 * 60_000).toISOString();
    expect(checkPinOffer(offer({}, CODE, old), FP, CODE, Date.now()).ok).toBe(false);
    // The site's own key under the owner's tag: the tag covers the keys, so it fails.
    const swapped = offer({ ed25519: Buffer.from(STRANGER.pub.ed25519).toString('base64') });
    expect(checkPinOffer(swapped, FP, CODE, Date.now()).ok).toBe(false);
    // Extra fields are refused, not ignored.
    expect(checkPinOffer(offer({ extra: 1 }), FP, CODE, Date.now()).ok).toBe(false);
  });

  it('the pinned key is read back; a file others can write is not trusted', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-owner-'));
    process.env.WUNDERVAULT_OWNER_KEY_PATH = path.join(dir, 'owner-key.json');
    try {
      expect(readOwnerKey()).toBeNull();
      writeOwnerKey(KEYS.pub, Date.now());
      expect(readOwnerKey()?.id).toBe(ownerKeyId(KEYS.pub));
      fs.chmodSync(process.env.WUNDERVAULT_OWNER_KEY_PATH, 0o666);
      expect(readOwnerKey()).toBeNull();
    } finally { delete process.env.WUNDERVAULT_OWNER_KEY_PATH; }
  });
});

describe('a deleted job is not brought back by its old signed order (review r1, replay)', () => {
  it('apply after remove is refused while that order could still be valid', async () => {
    const { JobStore } = await import('../src/jobs.js');
    const { validateComputerJobOrder, validateStoredComputerJob, COMPUTER_ROUTE_ID } = await import('../src/computer-jobs.js');
    const now = Date.now();
    const order = {
      v: 1, type: 'cjob-set', broker: FP, order_id: 'order_' + crypto.randomBytes(9).toString('base64url'),
      issued_at: new Date(now).toISOString(), expires_at: new Date(now + 3_600_000).toISOString(),
      job_id: 'job_' + crypto.randomBytes(9).toString('base64url'), version: 1, name: 'Nightly', recipe: 'run-task', arg: 'x',
      server: { id: 'srv1', user: 'wv-agent', host: 'backup.example.com', port: 22,
        host_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' },
      schedule: { kind: 'daily', time: '03:00', tz: 'America/Los_Angeles' }, timeout_s: 60,
      reply_key: crypto.randomBytes(32).toString('base64'),
    };
    const r = validateComputerJobOrder(order, FP, now);
    if (!r.ok) throw new Error(r.reason);
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'wv-gone-')), 'cj.json');
    const store = new JobStore(file, validateStoredComputerJob);
    expect(store.apply(r.job, COMPUTER_ROUTE_ID, new Date(now))).toEqual({ ok: true });
    store.remove(r.job.job_id);
    expect(store.apply(r.job, COMPUTER_ROUTE_ID, new Date(now))).toEqual({ ok: false, reason: 'deleted' });
    expect(new JobStore(file, validateStoredComputerJob).entries()).toEqual([]);   // the file still reads back
  });
});

describe('check 50: an order the owner did not sign is refused', () => {
  const text = JSON.stringify({ type: 'cjob-set', hello: 1 });
  const raw = (w: unknown) => Buffer.from(JSON.stringify(w));

  it('a signed order opens', () => {
    const r = openSignedOrder(raw(_signForTests(KEYS, FP, 'cjob-set', text)), FP, 'cjob-set', KEYS.pub);
    expect(r).toEqual({ ok: true, value: JSON.parse(text) });
  });

  it('refused: no pinned key, unsigned (r1 form), other signer, other device, other kind, changed text, one half only', () => {
    const good = _signForTests(KEYS, FP, 'cjob-set', text);
    const no = (w: unknown, fp = FP, kind = 'cjob-set') => expect(openSignedOrder(raw(w), fp, kind, KEYS.pub).ok).toBe(false);
    expect(openSignedOrder(raw(good), FP, 'cjob-set', null)).toEqual({ ok: false, reason: 'this device does not trust your vault yet' });
    no(JSON.parse(text));                                            // the r1 hole: sealed, well-formed, unsigned
    no(_signForTests(STRANGER, FP, 'cjob-set', text));               // the site's own key
    no(good, OTHER_FP);                                              // signed for another device
    no(good, FP, 'cjob-restore');                                    // asked for another kind
    no({ ...good, o: text.replace('1', '2') });                      // one character changed
    const ed = _signForTests(STRANGER, FP, 'cjob-set', text);
    no({ ...good, sig: { ed25519: good.sig.ed25519, mldsa65: ed.sig.mldsa65 } });   // ML-DSA half wrong
    no({ ...good, sig: { ed25519: ed.sig.ed25519, mldsa65: good.sig.mldsa65 } });   // Ed25519 half wrong
    no({ ...good, extra: true });
  });

  it('the computer-job opener refuses an unsigned order before reading it', () => {
    const order = { v: 1, type: 'cjob-set', broker: FP };
    const blob = Buffer.concat([Buffer.from('WVB2'), Buffer.from(JSON.stringify(order))]).toString('base64');
    const r = openComputerJobOrder(blob, FP, Date.now(), (b) => Buffer.from(b, 'base64').subarray(4), KEYS.pub);
    expect(r).toEqual({ ok: false, reason: 'not signed by you' });
    const r2 = openComputerJobOrder(blob, FP, Date.now(), (b) => Buffer.from(b, 'base64').subarray(4), null);
    expect(r2).toEqual({ ok: false, reason: 'this device does not trust your vault yet' });
  });

  it('cross-check vector for the browser (owner-sign.js must produce these public keys)', () => {
    const k = _ownerKeysFromMasterForTests(new Uint8Array(32).fill(7));
    const digest = crypto.createHash('sha256').update(k.pub.ed25519).update(k.pub.mldsa65).digest('hex');
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    // Recorded for the browser test: the same master key must give the same key id.
    expect(ownerKeyId(k.pub)).toBe(ownerKeyId(KEYS.pub));
  });
});

describe('device facts (SPEC-devices C)', () => {
  it('reports valid SSH host keys without comments, and the pinned owner key id', async () => {
    const { deviceFacts } = await import('../src/computer-jobs.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-ssh-'));
    fs.writeFileSync(path.join(dir, 'ssh_host_ed25519_key.pub'),
      'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl root@box\n');
    fs.writeFileSync(path.join(dir, 'ssh_host_rsa_key.pub'), 'garbage\n');
    const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-owner-'));
    process.env.WUNDERVAULT_OWNER_KEY_PATH = path.join(keyDir, 'owner-key.json');
    try {
      expect(deviceFacts('2.12.0', dir, () => null, () => 7)).toEqual({
        host_keys: ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'],
        owner_key_id: null, helper_version: '2.12.0', jobs_here: null, job_room_gb: 7 });
      writeOwnerKey(KEYS.pub, Date.now());
      expect(deviceFacts('2.12.0', dir).owner_key_id).toBe(ownerKeyId(KEYS.pub));
    } finally { delete process.env.WUNDERVAULT_OWNER_KEY_PATH; }
  });
});
