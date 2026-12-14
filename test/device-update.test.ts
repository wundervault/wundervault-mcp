/**
 * 1.20 A2: Update now for a device on its own route (owner 12-13: BB80 had no Update button; it has no agent).
 * An owner-signed order sealed to THIS device, for a newer version, is handed to the root updater exactly
 * as an agent-route update; anything else is refused and nothing is handed over.
 */
import { describe, expect, it } from 'vitest';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { handleComputerOrders, openDeviceUpdateOrder, validateStoredComputerJob, type ComputerClient } from '../src/computer-jobs.js';
import { JobStore } from '../src/jobs.js';
import { _ownerKeysFromMasterForTests, _signForTests } from '../src/owner-key.js';

const FP = 'ABCD-EFGH-JKMN-PQRS';
const OWNER = _ownerKeysFromMasterForTests(new Uint8Array(32).fill(7));
const OTHER = _ownerKeysFromMasterForTests(new Uint8Array(32).fill(8));
const ID = 'order_upd_1234567';
function order(over: Record<string, unknown> = {}) {
  const t = Date.now();
  return { v: 1, type: 'device-update', broker: FP, order_id: ID, version: '2.14.0', issued_at: new Date(t).toISOString(),
    expires_at: new Date(t + 86_400_000).toISOString(), ...over };
}
const seal = (o: Record<string, unknown>, keys = OWNER, kind = 'device-update', fp = FP) =>
  Buffer.concat([Buffer.from('WVB2'), Buffer.from(JSON.stringify(_signForTests(keys, fp, kind, JSON.stringify(o))))]).toString('base64');
const opener = (b64: string) => Buffer.from(b64, 'base64').subarray(4);
const open = (c: string, own = '2.13.2') => openDeviceUpdateOrder(c, FP, Date.now(), opener, OWNER.pub, own);

describe('openDeviceUpdateOrder', () => {
  it('opens a good order', () => expect(open(seal(order()))).toEqual({ ok: true, order_id: ID, version: '2.14.0' }));
  it('refuses another signer', () => expect(open(seal(order(), OTHER)).ok).toBe(false));
  it('refuses an order signed as another kind', () => expect(open(seal(order(), OWNER, 'cjob-wipe')).ok).toBe(false));
  it('refuses another device', () => expect(open(seal(order({ broker: 'ZZZZ-EFGH-JKMN-PQRS' }))).ok).toBe(false));
  it('refuses an extra field', () => expect(open(seal(order({ argv: ['x'] }))).ok).toBe(false));
  it('refuses an older version', () => expect(open(seal(order({ version: '2.13.0' })))).toEqual({ ok: false, reason: 'not newer' }));
  it('says when the version is already running', () =>
    expect(open(seal(order()), '2.14.0')).toEqual({ ok: false, reason: 'already on this version' }));
  it('refuses an expired order', () => {
    const t = Date.now() - 2 * 86_400_000;
    expect(open(seal(order({ issued_at: new Date(t).toISOString(), expires_at: new Date(t + 86_400_000).toISOString() }))).ok).toBe(false);
  });
  it('refuses a long-lived order', () =>
    expect(open(seal(order({ expires_at: new Date(Date.now() + 3 * 86_400_000).toISOString() }))).ok).toBe(false));
  it('refuses a version that is not a plain version', () => expect(open(seal(order({ version: '2.14.0; rm -rf' }))).ok).toBe(false));
  it('refuses a blob that is not post-quantum sealed', () =>
    expect(open(Buffer.from('JUNKxxxx').toString('base64')).ok).toBe(false));
});

// The helper remembers handed-over orders for its lifetime, so each case uses its own order id.
function world(ciphertext: string, status: { order_id: string; state: string; detail: string } | null = null, own = '2.13.2', id = ID) {
  const states: [string, string, string][] = [];
  const handed: { version: string; order_id: string }[] = [];
  const c = { getOrders: async () => ({ orders: [{ id, kind: 'device-update', ciphertext }] }),
    postState: async (id: string, s: string, t: string) => { states.push([id, s, t]); }, postResult: async () => {} } as unknown as ComputerClient;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-devupd-'));
  const store = new JobStore(path.join(root, 'cj.json'), validateStoredComputerJob);
  const handled = new Set<string>();
  const go = () => handleComputerOrders({ client: c, store, fingerprint: FP, open: opener, now: () => new Date(), handled, log: () => {},
    ownerKey: () => OWNER.pub, update: { version: own, handOver: async (o) => { handed.push(o); }, status: async () => status } });
  return { states, handed, go, handled };
}

describe('handleComputerOrders: device-update', () => {
  it('hands a good order to the updater once and says received', async () => {
    const w = world(seal(order()));
    await w.go(); await w.go();
    expect(w.handed).toEqual([{ version: '2.14.0', order_id: ID }]);
    expect(w.states).toEqual([[ID, 'received', '']]);
  });
  it('refuses a bad one and hands nothing over', async () => {
    const w = world(seal(order({ order_id: 'order_upd_bad00001' }), OTHER), null, '2.13.2', 'order_upd_bad00001');
    await w.go();
    expect(w.handed).toEqual([]);
    expect(w.states[0]![1]).toBe('refused');
  });
  it('after a restart, relays the updater\'s status instead of handing over again', async () => {
    const w = world(seal(order()), { order_id: ID, state: 'installed', detail: '' }, '2.14.0');
    await w.go();
    expect(w.handed).toEqual([]);
    expect(w.states).toEqual([[ID, 'installed', '']]);
    expect(w.handled.has(ID)).toBe(true);
  });
  it('after a restart with no status yet, a done update is reported installed, not refused', async () => {
    const id = 'order_upd_done0001';
    const w = world(seal(order({ order_id: id })), null, '2.14.0', id);
    await w.go();
    expect(w.handed).toEqual([]);
    expect(w.states).toEqual([[id, 'installed', 'already on this version']]);
  });
  it('a helper without the updater leaves the order alone', async () => {
    const states: unknown[] = [];
    const c = { getOrders: async () => ({ orders: [{ id: ID, kind: 'device-update', ciphertext: seal(order()) }] }),
      postState: async (...a: unknown[]) => { states.push(a); } } as unknown as ComputerClient;
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-devupd-'));
    await handleComputerOrders({ client: c, store: new JobStore(path.join(root, 'cj.json'), validateStoredComputerJob), fingerprint: FP,
      open: opener, now: () => new Date(), handled: new Set(), log: () => {}, ownerKey: () => OWNER.pub });
    expect(states).toEqual([]);
  });
});
