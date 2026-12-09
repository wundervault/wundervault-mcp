/**
 * The vault page signs and makes the pin offer (site app/static/js/owner-sign.js + vendor/ownersig.min.js);
 * this helper verifies. Run with WV_SITE_DIR pointing at a site checkout (BB80 test runs do); skipped otherwise.
 */
import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { _ownerKeysFromMasterForTests, checkPinOffer, openSignedOrder, ownerKeyId } from '../src/owner-key.js';

const SITE = process.env.WV_SITE_DIR;
const FP = 'ABCD-EFGH-JKMN-PQRS-TV01';
const MASTER = new Uint8Array(32).fill(7);

function page() {
  const store: Record<string, string> = { vault_escrow_key: Buffer.from(MASTER).toString('base64') };
  let sealed: unknown = null;
  const g: Record<string, unknown> = {
    // Only host objects the page would get from the browser: passing Object/Array in would mix realms
    // and the library's plain-object checks refuse the sandbox's own literals.
    crypto: crypto.webcrypto,
    btoa: (s: string) => Buffer.from(s, 'binary').toString('base64'),
    atob: (s: string) => Buffer.from(s, 'base64').toString('binary'),
    sessionStorage: { getItem: (k: string) => store[k] ?? null },
  };
  g.window = g;
  g.WVPqSeal = {
    verifyBrokerKem: async () => true,
    sealToBrokerV2: async (_p: string, _k: string, payload: unknown) => { sealed = payload; return 'WVB2'; },
  };
  g.WundervaultCrypto = { brokerFingerprint: async () => FP };
  vm.createContext(g);
  // A TextEncoder made in the sandbox, so its bytes are the sandbox's own Uint8Array (as in a browser).
  vm.runInContext(`globalThis.TextEncoder = class { encode(s) { const b = unescape(encodeURIComponent(s));
    const out = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i); return out; } };`, g);
  vm.runInContext(fs.readFileSync(path.join(SITE!, 'app/static/js/vendor/ownersig.min.js'), 'utf8'), g);
  vm.runInContext(fs.readFileSync(path.join(SITE!, 'app/static/js/owner-sign.js'), 'utf8'), g);
  return { api: (g as any).WVOwnerSign, sealed: () => sealed, g };
}

describe.skipIf(!SITE)('page signs, helper verifies (§0.1 rev 5 cross-check)', () => {
  it('same keys from the same vault key; an order signed by the page opens here', async () => {
    const p = page();
    const order = { v: 1, type: 'cjob-set', broker: FP, name: 'Nightly — “quotes” ü' };
    const wrapped = await p.api.signOrder(FP, 'cjob-set', order);
    const raw = Buffer.from(JSON.stringify(wrapped));
    const helperKeys = _ownerKeysFromMasterForTests(MASTER).pub;
    expect(openSignedOrder(raw, FP, 'cjob-set', helperKeys)).toEqual({ ok: true, value: order });
    expect(await p.api.ownKeyId()).toBe(ownerKeyId(helperKeys));
  });

  it('the page\'s offer pins with the code it shows, and not with another', async () => {
    const p = page();
    const offer = await p.api.makeOffer({ public_key: 'x', kem_public_key: 'y', kem_sig: 'z' });
    expect(offer.code).toMatch(/^[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}$/);
    const opened = Buffer.from(JSON.stringify(p.sealed()));
    const good = checkPinOffer(opened, FP, offer.code.toLowerCase(), Date.now());
    expect(good.ok).toBe(true);
    if (good.ok) expect(good.id).toBe(offer.keyId);
    const wrongCode = offer.code.startsWith('A') ? 'B' + offer.code.slice(1) : 'A' + offer.code.slice(1);
    expect(checkPinOffer(opened, FP, wrongCode, Date.now()).ok).toBe(false);
  });

  it('codes are spread over the whole alphabet (no bias toward the first symbols)', async () => {
    const p = page();
    const counts = new Map<string, number>();
    for (let i = 0; i < 4000; i++) for (const ch of p.api._newCode()) counts.set(ch, (counts.get(ch) ?? 0) + 1);
    expect(counts.size).toBe(31);
    const vals = [...counts.values()];
    expect(Math.min(...vals) / Math.max(...vals)).toBeGreaterThan(0.75);
  });
  // SPEC-devices round 1 F1: nothing is sealed or sent for a device whose keys the owner hasn't checked.
  it('trustDevice seals and sends nothing unless the device record matches', async () => {
    const p = page();
    const calls: string[] = [];
    let ok = false;
    class NotChecked extends Error { constructor() { super('check first'); this.name = 'NotChecked'; } }
    p.g.fetch = async (u: string) => { calls.push(String(u)); return { ok: true, status: 200, json: async () => ({}) }; };
    p.g.WVDeviceRecord = { verified: async () => { if (!ok) throw new NotChecked(); return {}; } };
    const device = { id: 'dev1', public_key: 'cGs=', kem_public_key: 'a2Vt', kem_sig: 'c2ln' };
    await expect(p.api.trustDevice(device, {})).rejects.toMatchObject({ name: 'NotChecked' });
    expect(calls).toEqual([]);
    expect(p.sealed()).toBeNull();
    ok = true;
    const r = await p.api.trustDevice(device, {});
    expect(calls).toEqual(['/dashboard/brokers/dev1/owner-pin']);
    expect(r.code).toMatch(/^[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}$/);
  });
});
