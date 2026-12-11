/**
 * SPEC-s8a §2 check 3: "Remove everything from this computer" on the helper. An owner-signed order
 * for THIS computer deletes every computer job, the computer-job output folder and the jobs key, and
 * says what it deleted. Agent jobs and the pairing key are untouched; a bad order deletes nothing.
 */
import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { handleComputerOrders, jobsCaPath, loadOrCreateJobsCa, openWipeOrder, validateComputerJobOrder,
  validateStoredComputerJob, COMPUTER_ROUTE_ID, type ComputerClient } from '../src/computer-jobs.js';
import { JobStore } from '../src/jobs.js';
import { _ownerKeysFromMasterForTests, _signForTests } from '../src/owner-key.js';

const temporary: string[] = [];
afterEach(() => { for (const d of temporary.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });
const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-wipe-')); temporary.push(d); return d; };

const FP = 'ABCD-EFGH-JKMN-PQRS-TV01';
const HOST_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';
const OWNER_KEYS = _ownerKeysFromMasterForTests(new Uint8Array(32).fill(7));
const OTHER = _ownerKeysFromMasterForTests(new Uint8Array(32).fill(8));
const now = () => new Date();

function wipe(over: Record<string, unknown> = {}) {
  const t = Date.now();
  return { v: 1, type: 'cjob-wipe', broker: FP, order_id: 'order_wipe_123456', issued_at: new Date(t).toISOString(),
    expires_at: new Date(t + 90 * 86_400_000).toISOString(), ...over };
}
const seal = (o: Record<string, unknown>, keys = OWNER_KEYS, kind = 'cjob-wipe') =>
  Buffer.concat([Buffer.from('WVB2'), Buffer.from(JSON.stringify(_signForTests(keys, FP, kind, JSON.stringify(o))))]).toString('base64');
const opener = (b64: string) => Buffer.from(b64, 'base64').subarray(4);

function job(id: string) {
  const t = Date.now();
  const r = validateComputerJobOrder({ v: 1, type: 'cjob-set', broker: FP, order_id: `order_${id}`, issued_at: new Date(t).toISOString(),
    expires_at: new Date(t + 3_600_000).toISOString(), job_id: id, version: 1, name: 'Nightly', recipe: 'run-task', arg: 'nightly',
    server: { id: 'srv1', user: 'deploy', host: 'example.com', port: 22, host_key: HOST_KEY },
    schedule: { kind: 'daily', time: '03:00', tz: 'UTC' }, timeout_s: 600, reply_key: randomBytes(32).toString('base64') }, FP, t);
  if (!r.ok) throw new Error(r.reason);
  return r.job;
}

function world() {
  const root = tmp();
  const store = new JobStore(path.join(root, 'computer-jobs.json'), validateStoredComputerJob);
  for (const id of ['job_aaaaaaaa', 'job_bbbbbbbb']) expect(store.apply(job(id), COMPUTER_ROUTE_ID, now()).ok).toBe(true);
  const out = path.join(root, 'computer-job-output');
  fs.mkdirSync(path.join(out, 'job_aaaaaaaa'), { recursive: true });
  for (const n of ['a.age', 'b.age', 'r.json']) fs.writeFileSync(path.join(out, 'job_aaaaaaaa', n), 'x');
  loadOrCreateJobsCa(root);
  const agentJobs = path.join(root, 'jobs.json'); fs.writeFileSync(agentJobs, '{"jobs":{}}');
  const pairing = path.join(root, 'broker-key.pem'); fs.writeFileSync(pairing, 'pairing');
  return { root, store, out, agentJobs, pairing };
}

function client(orders: { id: string; kind: string; ciphertext: string }[]) {
  const states: [string, string, string][] = [];
  const c = { getOrders: async () => ({ orders }), postState: async (id: string, s: string, t: string) => { states.push([id, s, t]); },
    postResult: async () => {} } as unknown as ComputerClient;
  return { c, states };
}

async function run(w: ReturnType<typeof world>, ciphertext: string) {
  const f = client([{ id: 'order_wipe_123456', kind: 'cjob-wipe', ciphertext }]);
  await handleComputerOrders({ client: f.c, store: w.store, fingerprint: FP, open: opener, now, handled: new Set(), log: () => {},
    ownerKey: () => OWNER_KEYS.pub, outputDir: w.out, running: new Set(), root: w.root });
  for (let i = 0; i < 100 && !f.states.some(([, s]) => s === 'done' || s === 'failed' || s === 'refused'); i++) await new Promise((r) => setTimeout(r, 20));
  return f.states;
}

describe('Remove everything from this computer (SPEC-s8a check 3)', () => {
  it('deletes computer jobs, saved copies and the jobs key; says what; leaves agent jobs and pairing key', async () => {
    const w = world();
    const states = await run(w, seal(wipe()));
    expect(states.at(-1)).toEqual(['order_wipe_123456', 'done', 'Wiped: 2 jobs, 2 saved copies, the jobs key']);
    expect(w.store.entries()).toEqual([]);
    expect(fs.existsSync(w.out)).toBe(false);
    expect(fs.existsSync(jobsCaPath(w.root))).toBe(false);
    expect(fs.readFileSync(w.agentJobs, 'utf8')).toBe('{"jobs":{}}');
    expect(fs.readFileSync(w.pairing, 'utf8')).toBe('pairing');
  });

  it.each([
    ['another owner signed it', () => seal(wipe(), OTHER)],
    ['signed as a different kind', () => seal(wipe(), OWNER_KEYS, 'cjob-set')],
    ['for another computer', () => seal(wipe({ broker: 'ZZZZ-EFGH-JKMN-PQRS-TV01' }))],
    ['expired', () => seal(wipe({ issued_at: new Date(Date.now() - 3 * 86_400_000).toISOString(), expires_at: new Date(Date.now() - 1000).toISOString() }))],
    ['longer than 91 days', () => seal(wipe({ expires_at: new Date(Date.now() + 92 * 86_400_000).toISOString() }))],
    ['an extra field', () => seal(wipe({ extra: 1 }))],
    ['another order id', () => seal(wipe({ order_id: 'order_wipe_999999' }))],
    ['not post-quantum sealed', () => Buffer.from('WVB1xxxx').toString('base64')],
  ])('refuses an order %s and deletes nothing', async (_, make) => {
    const w = world();
    const states = await run(w, make());
    expect(states.at(-1)?.[1]).toBe('refused');
    expect(w.store.entries()).toHaveLength(2);
    expect(fs.existsSync(path.join(w.out, 'job_aaaaaaaa', 'a.age'))).toBe(true);
    expect(fs.existsSync(jobsCaPath(w.root))).toBe(true);
  });

  it('openWipeOrder takes the exact shape only', () => {
    expect(openWipeOrder(seal(wipe()), FP, Date.now(), opener, OWNER_KEYS.pub)).toEqual({ ok: true, order_id: 'order_wipe_123456' });
    expect(openWipeOrder(seal(wipe()), FP, Date.now(), opener, null).ok).toBe(false);
  });
});

describe('a wipe never deletes under a running job (review s8a r1 F2)', () => {
  it('waits, stays open, then wipes and counts the jobs from both tries', async () => {
    const w = world();
    const running = new Set<string>(['job:job_aaaaaaaa']);
    const f = client([{ id: 'order_wipe_123456', kind: 'cjob-wipe', ciphertext: seal(wipe()) }]);
    const handled = new Set<string>();
    const go = async () => {
      await handleComputerOrders({ client: f.c, store: w.store, fingerprint: FP, open: opener, now, handled, log: () => {},
        ownerKey: () => OWNER_KEYS.pub, outputDir: w.out, running, root: w.root, wipeWaitMs: 50 });
      for (let i = 0; i < 100 && running.has('wipe-order:order_wipe_123456'); i++) await new Promise((r) => setTimeout(r, 20));
      await new Promise((r) => setTimeout(r, 20));
    };
    await go();
    expect(f.states.at(-1)).toEqual(['order_wipe_123456', 'working', 'waiting for a running job to stop']);
    expect(handled.has('order_wipe_123456')).toBe(false);
    expect(fs.existsSync(path.join(w.out, 'job_aaaaaaaa', 'a.age'))).toBe(true);
    expect(fs.existsSync(jobsCaPath(w.root))).toBe(true);
    // Offered again while that job STILL runs: it must keep waiting, not delete (review s8a r2 F1).
    await go();
    expect(f.states.at(-1)?.[1]).toBe('working');
    expect(fs.existsSync(path.join(w.out, 'job_aaaaaaaa', 'a.age'))).toBe(true);
    expect(fs.existsSync(jobsCaPath(w.root))).toBe(true);
    running.delete('job:job_aaaaaaaa');
    await go();
    expect(f.states.at(-1)).toEqual(['order_wipe_123456', 'done', 'Wiped: 2 jobs, 2 saved copies, the jobs key']);
    expect(fs.existsSync(w.out)).toBe(false);
  });

  it('a second try on an already-wiped computer says so instead of "0 jobs"', async () => {
    const w = world();
    await run(w, seal(wipe()));
    const states = await run(w, seal(wipe()));
    expect(states.at(-1)).toEqual(['order_wipe_123456', 'done', 'Wiped: nothing was left on this computer']);
  });
});
