/**
 * SPEC-batch2b-helper-2026-12-08: the quiet heartbeat (A3), the helper log's gaps (H), and one line
 * per admin window (I). Checks C1-C7, C9, C10, C12 (C8 is in broker-update.test.ts).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { JSDOM } from 'jsdom';

const sends: string[] = [];
let kindsReply: Record<string, unknown> = { kinds: ['BROKER_HTTP'], vault_locked: false };
vi.mock('../src/broker-client.js', async (orig) => {
  const real = await orig<typeof import('../src/broker-client.js')>();
  const { TOOL_DEFAULTS } = await import('../src/tool-switches.js');
  const reply = async (op: string) => {
    sends.push(op);
    if (op === 'tools_state') return { tools: Object.fromEntries(Object.keys(TOOL_DEFAULTS).map((k) => [k, true])) };
    if (op === 'entry_kinds') return kindsReply;
    if (op === 'list_entries') return { entries: [] };
    return {};
  };
  const fake = { send: reply, sendOrThrow: reply };
  return { ...real, brokerClient: () => fake };
});

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createServer, HEARTBEAT_MS } from '../src/server.js';
import { AgentVaultAPI } from '../src/api-client.js';
import { BrokerOps, changeFields } from '../src/broker-ops.js';
import { pairingChange } from '../src/pairing-watch.js';
import { renderViewer, type ActivityView } from '../src/log-viewer.js';
import type { ActivityRecord } from '../src/activity-log.js';
import { ActivityLog } from '../src/activity-log.js';

const ENC_KEY_B64 = Buffer.alloc(32, 7).toString('base64');

async function connect() {
  const server = createServer();
  const [s, c] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 't', version: '0' });
  await Promise.all([server.connect(s), client.connect(c)]);
  return client;
}

// ── A3 ─────────────────────────────────────────────────────────────────────────────────────
describe('A3: the background check is a quiet heartbeat', () => {
  beforeEach(() => {
    sends.length = 0;
    kindsReply = { kinds: ['BROKER_HTTP'], vault_locked: false };
    delete process.env.WUNDERVAULT_MOCK;
  });
  afterEach(() => { vi.useRealTimers(); });

  it('C1: asks for kinds, never the listing, every 5 minutes (not every minute)', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const client = await connect();
    await client.listTools();
    expect(sends).toEqual(['tools_state', 'entry_kinds']);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(sends.filter((o) => o === 'entry_kinds')).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(HEARTBEAT_MS - 60_000);
    await vi.advanceTimersByTimeAsync(HEARTBEAT_MS);
    expect(HEARTBEAT_MS).toBe(300_000);
    expect(sends.filter((o) => o === 'entry_kinds')).toHaveLength(3);
    expect(sends).not.toContain('list_entries');
    await client.close();
  });

  it('C3: a locked vault does not hide tools by kind; an unlocked one does', async () => {
    let client = await connect();
    let names = (await client.listTools()).tools.map((t) => t.name);
    expect(names).not.toContain('vault_pay');            // HTTP key only
    expect(names).toContain('vault_call');
    await client.close();
    kindsReply = { kinds: [], vault_locked: true };
    client = await connect();
    names = (await client.listTools()).tools.map((t) => t.name);
    expect(names).toContain('vault_pay');
    expect(names).toContain('vault_ssh_exec');
    await client.close();
  });

  it('C4: the agent asking for its list still calls the listing', async () => {
    const client = await connect();
    await client.listTools();
    sends.length = 0;
    await client.callTool({ name: 'vault_entries_list', arguments: {} });
    await client.callTool({ name: 'vault_entries_list', arguments: {} });
    expect(sends.filter((o) => o === 'list_entries')).toHaveLength(2);
    await client.close();
  });
});

describe('A3 C2: the kinds question against old and failing sites', () => {
  afterEach(() => { vi.unstubAllGlobals(); });
  const api = () => new AgentVaultAPI('wv_test_key', new Uint8Array(32).fill(7), 'https://wundervault.test');
  const stub = (kinds: number) => {
    const seen: string[] = [];
    vi.stubGlobal('fetch', async (url: string) => {
      const p = new URL(String(url)).pathname;
      seen.push(p);
      const json = (code: number, body: unknown) => new Response(JSON.stringify(body), { status: code, headers: { 'content-type': 'application/json' } });
      if (p === '/agent/vault/kinds') return kinds === 200 ? json(200, { kinds: ['BROKER_SSH_AGENT'], vault_locked: false }) : json(kinds, { detail: 'x' });
      if (p === '/agent/vault/secrets') return json(200, { entries: [{ id: 'a', entry_mode: 'BROKER_HTTP' }, { id: 'b', entry_mode: 'BROKER_HTTP' }, { id: 'c', entry_mode: 'BROKER_WALLET' }] });
      return json(404, {});
    });
    return seen;
  };
  it('new site: kinds only', async () => {
    const seen = stub(200);
    expect(await api().entryKinds()).toEqual({ kinds: ['BROKER_SSH_AGENT'], vault_locked: false });
    expect(seen).toEqual(['/agent/vault/kinds']);
  });
  it('old site (404): the listing answers, same modes as 2.10.0', async () => {
    const seen = stub(404);
    expect(await api().entryKinds()).toEqual({ kinds: ['BROKER_HTTP', 'BROKER_WALLET'], vault_locked: false });
    expect(seen).toEqual(['/agent/vault/kinds', '/agent/vault/secrets']);
  });
  it('a 500 is a failure, never the logged listing', async () => {
    const seen = stub(500);
    await expect(api().entryKinds()).rejects.toThrow(/500/);
    expect(seen).toEqual(['/agent/vault/kinds']);
  });
});

// ── H ──────────────────────────────────────────────────────────────────────────────────────
function opsWith(api: Record<string, unknown>) {
  const ops = new BrokerOps('Tester', 'k', ENC_KEY_B64, 'http://127.0.0.1:1', null);
  (ops as unknown as { api: unknown }).api = api;
  const lines: ActivityRecord[] = [];
  ops.activity = { record: (r) => { lines.push(r); } };
  return { ops, lines };
}

const REPORT = ['NEW\tkey\topc\tab12cd34ef56ab78\tlaptop', 'NEW\tuser\tbackdoor', 'GONE\tsudo\tdeploy'];

describe('H: change check, Accept, Remove, done', () => {
  it('C5: a check with 2 new + 1 gone writes one changed line naming them', () => {
    const { ops, lines } = opsWith({});
    ops.recordChangeCheck({ entryId: 'adm', destination: 'opc@pi:22', lines: REPORT });
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ kind: 'server', outcome: 'changed', reason: 'change check', address: 'ssh://opc@pi:22',
      extra: { new: 2, gone: 1, c1: 'NEW · key · opc · ab12cd34ef56ab78 · laptop', c2: 'NEW · user · backdoor', c3: 'GONE · sudo · deploy' } });
    ops.recordChangeCheck({ entryId: 'adm', destination: 'opc@pi', lines: [] });
    expect(lines[1]).toMatchObject({ outcome: 'unchanged', extra: { new: 0, gone: 0 } });
    ops.recordChangeCheck({ entryId: 'adm', destination: 'opc@pi', failed: 'ssh: connection refused' });
    expect(lines[2]).toMatchObject({ outcome: 'failed', detail: 'ssh: connection refused' });
  });

  it('C5/C12: many changes stay inside the log caps', () => {
    const many = Array.from({ length: 40 }, (_, i) => `NEW\tkey\tu${i}\t${'f'.repeat(16)}\t${'x'.repeat(300)}`);
    const f = changeFields(many);
    expect(Object.keys(f).length).toBeLessThanOrEqual(11);
    expect(f.more).toBe(34);
    for (const v of Object.values(f)) expect(String(v).length).toBeLessThanOrEqual(200);
  });

  it('C6: Accept names the last check; with none it says so; Remove names user + fp; failures', () => {
    const { ops, lines } = opsWith({});
    ops.recordServerOrder({ type: 'accept', entryId: 'adm', destination: 'opc@pi', ok: true,
      lastCheck: { at: '2026-12-08T10:00:00.000Z', lines: REPORT } });
    expect(lines[0]).toMatchObject({ kind: 'server', outcome: 'sent', reason: 'accept',
      extra: { new: 2, gone: 1, c3: 'GONE · sudo · deploy', checked_at: '2026-12-08T10:00:00.000Z' } });
    ops.recordServerOrder({ type: 'accept', entryId: 'adm', destination: 'opc@pi', ok: false, lastCheck: null });
    expect(lines[1]).toMatchObject({ outcome: 'failed', extra: { changes: 'not known (the helper restarted since the check)' } });
    ops.recordServerOrder({ type: 'accept', entryId: 'adm', destination: 'opc@pi', ok: true,
      lastCheck: { at: 'x', lines: [], acceptedAt: '2026-12-08T11:00:00.000Z' } });
    expect(lines.pop()).toMatchObject({ extra: { changes: 'no check since the last Accept', accepted_at: '2026-12-08T11:00:00.000Z' } });
    ops.recordServerOrder({ type: 'remove-key', entryId: 'adm', destination: 'opc@pi', ok: true, user: 'opc', fp: 'ab12cd34ef56ab78' });
    expect(lines[2]).toMatchObject({ reason: 'remove key', outcome: 'sent', extra: { user: 'opc', fp: 'ab12cd34ef56ab78' } });
  });

  it('C7: done writes one line with what it ended; a vault error says so', async () => {
    let fail = false; let setting: 'end' | 'keep' = 'end';
    const { ops, lines } = opsWith({ agentDone: async () => { if (fail) throw new Error('down'); return { ended: 2, setting }; } });
    await ops.done();
    expect(lines).toEqual([expect.objectContaining({ kind: 'done', outcome: 'sent', extra: { ended: 2, setting: 'end', ssh_closed: 0 } })]);
    setting = 'keep';
    await ops.done();
    expect(lines[1]).toMatchObject({ kind: 'done', extra: { ended: 2, setting: 'keep', ssh_closed: 0 } });
    fail = true;
    const r = await ops.done();
    expect('error' in r).toBe(true);
    expect(lines[2]).toMatchObject({ kind: 'done', outcome: 'error' });
  });
});

describe('H C9: pairing seen by the daemon', () => {
  let dir: string;
  beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-pairwatch-')); });
  afterEach(() => { fs.rmSync(dir, { recursive: true, force: true }); });
  const rec = (at: string) => ({ fingerprint: 'SHA256:abc', paired_at: at, account_label: 'z@example.test' });

  it('first look only remembers; a new pairing, a re-pair and an unpair each write one line', () => {
    const seen = path.join(dir, 'pairing-seen.json');
    expect(pairingChange(seen, null)).toBeNull();
    expect(pairingChange(seen, null)).toBeNull();
    expect(pairingChange(seen, rec('t1'))).toMatchObject({ kind: 'pairing', outcome: 'sent', reason: 'paired',
      extra: { fingerprint: 'SHA256:abc', account: 'z@example.test' } });
    expect(pairingChange(seen, rec('t1'))).toBeNull();
    expect(pairingChange(seen, rec('t2'))).toMatchObject({ reason: 'paired' });
    expect(pairingChange(seen, null)).toMatchObject({ kind: 'pairing', outcome: 'removed', reason: 'unpaired', extra: { fingerprint: 'SHA256:abc' } });
    expect(pairingChange(seen, null)).toBeNull();
  });

  it('a computer already paired before this version is not news', () => {
    expect(pairingChange(path.join(dir, 's.json'), rec('t1'))).toBeNull();
  });

  it('cannot remember (unwritable folder): says nothing rather than repeat every minute', () => {
    const seen = path.join(dir, 'file-not-dir', 'x.json');
    fs.writeFileSync(path.join(dir, 'file-not-dir'), '');
    expect(pairingChange(seen, null)).toBeNull();
    expect(pairingChange(seen, rec('t1'))).toBeNull();
  });
});

// ── I ──────────────────────────────────────────────────────────────────────────────────────
describe('I C10: one admin_window line per window', () => {
  const W = { id: 'win-1', opened_at: '2026-12-08T10:00:00Z', ended_at: new Date(Date.now() + 1000).toISOString(),
    allowed_minutes: 15, used_minutes: 5, ended_how: 'agent', words: 'Admin access for Tester · allowed 15 min · used 5 min · ended by the agent' };
  beforeEach(() => { BrokerOps.WINDOW_ASK_MS = [0, 0, 0]; });
  const after = (ops: BrokerOps, endedBy?: string, openedAt = Date.now() - 60_000) =>
    (ops as unknown as { afterAdminSession: (r: unknown, e?: string) => void }).afterAdminSession(
      { entryId: 'adm', key: 'Pi admin', host: 'opc@pi', openedAt }, endedBy);
  const settle = () => new Promise((r) => setTimeout(r, 20));

  it('ended by the agent: one line with allowed / used / how; a second session adds nothing', async () => {
    const { ops, lines } = opsWith({ adminAccessStatus: async () => ({ admin: true, open: false, until: null, last_window: W }) });
    after(ops, 'done');
    after(ops, 'admin_access_ended');
    await settle();
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ kind: 'admin_window', outcome: 'ended', reason: W.words, address: 'ssh://opc@pi',
      extra: { allowed_min: 15, used_min: 5, ended: 'agent', window: 'win-1' } });
  });

  it('time ran out: the line comes once the site names the window', async () => {
    let n = 0;
    const { ops, lines } = opsWith({ adminAccessStatus: async () => (++n < 2 ? { admin: true, open: false, until: null, last_window: null }
      : { admin: true, open: false, until: null, last_window: { ...W, id: 'win-2', used_minutes: null, ended_how: 'time' } }) });
    after(ops, 'admin_access_ended');
    await settle();
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ extra: { used_min: 'not used', ended: 'time' } });
  });

  it('a window that ended before this session opened is not this one', async () => {
    const { ops, lines } = opsWith({ adminAccessStatus: async () => ({ admin: true, open: false, until: null,
      last_window: { ...W, id: 'old', ended_at: '2026-01-01T00:00:00Z' } }) });
    after(ops, 'admin_access_ended');
    await settle();
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ reason: 'Admin access ended', detail: 'the vault did not name the window in time' });
  });

  it('an older site (or a paused key): one line saying the vault gave no details', async () => {
    const { ops, lines } = opsWith({ adminAccessStatus: async () => ({ admin: true, open: false, until: null }) });
    after(ops, 'admin_access_ended');
    await settle();
    expect(lines).toEqual([expect.objectContaining({ kind: 'admin_window', detail: 'the vault did not say how long was allowed or used' })]);
  });

  it('r1 F4: a paused key is watched, not written as ended', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      let paused = true;
      const { ops, lines } = opsWith({ adminAccessStatus: async () => (paused ? { admin: true, open: false, until: null, paused: true }
        : { admin: true, open: false, until: null, last_window: W }) });
      after(ops, 'admin_access_ended');
      await settle();
      expect(lines).toHaveLength(0);
      paused = false;
      await vi.advanceTimersByTimeAsync(BrokerOps.WINDOW_WATCH_MS);
      await settle();
      expect(lines).toEqual([expect.objectContaining({ kind: 'admin_window', extra: expect.objectContaining({ window: 'win-1' }) })]);
    } finally { vi.useRealTimers(); }
  });

  it('r2 F1: a window that ends while the key stays paused is still written', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      let ended = false;
      const { ops, lines } = opsWith({ adminAccessStatus: async () => ({ admin: true, open: false, until: null, paused: true,
        ...(ended ? { last_window: W } : {}) }) });
      after(ops, 'admin_access_ended');
      await settle();
      expect(lines).toHaveLength(0);
      ended = true;
      await vi.advanceTimersByTimeAsync(BrokerOps.WINDOW_WATCH_MS);
      await settle();
      expect(lines).toEqual([expect.objectContaining({ kind: 'admin_window', extra: expect.objectContaining({ window: 'win-1' }) })]);
      // Still paused: kept watching (another window may be the current one); one line only.
      await vi.advanceTimersByTimeAsync(BrokerOps.WINDOW_WATCH_MS * 2);
      await settle();
      expect(lines).toHaveLength(1);
    } finally { vi.useRealTimers(); }
  });

  it('r3 F1: an earlier window NOT yet written is written, and the current one is still tracked', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      const A = { ...W, id: 'win-A-12345678-1234-1234-1234-123456789abc' };
      const B = { ...W, id: 'win-B' };
      let reply: Record<string, unknown> = { admin: true, open: true, until: 'x', last_window: A };
      const { ops, lines } = opsWith({ adminAccessStatus: async () => reply });
      after(ops, undefined, Date.now());              // B open, its session closes early; A named, unwritten
      await settle();
      expect(lines.map((l) => l.extra?.window)).toEqual([A.id]);   // the full id, not a prefix (r3 F2)
      reply = { admin: true, open: false, until: null, last_window: B };
      await vi.advanceTimersByTimeAsync(BrokerOps.WINDOW_WATCH_MS);
      await settle();
      expect(lines.map((l) => l.extra?.window)).toEqual([A.id, 'win-B']);
      expect((ops as unknown as { windowWatch: Map<string, unknown> }).windowWatch.size).toBe(0);
    } finally { vi.useRealTimers(); }
  });

  it('r2 F2: an earlier window already written does not stop tracking the current one', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      const A = { ...W, id: 'win-A' };
      const B = { ...W, id: 'win-B', words: 'B words' };
      let reply: Record<string, unknown> = { admin: true, open: false, until: null, last_window: A };
      const { ops, lines } = opsWith({ adminAccessStatus: async () => reply });
      after(ops, 'admin_access_ended');               // A ends: written
      await settle();
      expect(lines.map((l) => l.extra?.window)).toEqual(['win-A']);
      reply = { admin: true, open: true, until: 'x', last_window: A };   // B open, its session closes early
      after(ops, undefined, Date.now());
      await settle();
      reply = { admin: true, open: false, until: null, last_window: B };
      await vi.advanceTimersByTimeAsync(BrokerOps.WINDOW_WATCH_MS);
      await settle();
      expect(lines.map((l) => l.extra?.window)).toEqual(['win-A', 'win-B']);
    } finally { vi.useRealTimers(); }
  });

  it('r1: the vault not answering is not an ending (watched, no line)', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      const { ops, lines } = opsWith({ adminAccessStatus: async () => { throw new Error('down'); } });
      after(ops, 'admin_access_unconfirmed');
      await settle();
      await vi.advanceTimersByTimeAsync(BrokerOps.WINDOW_WATCH_MS * 2);
      await settle();
      expect(lines).toHaveLength(0);
    } finally { vi.useRealTimers(); }
  });

  it('r1 B5: a new window already open still lets the previous one be named', async () => {
    const { ops, lines } = opsWith({ adminAccessStatus: async () => ({ admin: true, open: true, until: 'x', last_window: W }) });
    after(ops, 'admin_access_ended');
    await settle();
    expect(lines).toEqual([expect.objectContaining({ kind: 'admin_window', reason: W.words })]);
  });

  it('r1 F6: remembered windows stay bounded', async () => {
    const { ops } = opsWith({ adminAccessStatus: async () => ({ admin: true, open: false, until: null }) });
    for (let i = 0; i < 80; i++) after(ops, 'admin_access_ended', Date.now() - i);
    await settle();
    expect((ops as unknown as { windowLogged: Set<string> }).windowLogged.size).toBeLessThanOrEqual(64);
  });

  it('r1 F1, unconfirmed or closed early: watched until the window ends, then one line', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      let open = true;
      const { ops, lines } = opsWith({ adminAccessStatus: async () => (open ? { admin: true, open: true, until: 'x' }
        : { admin: true, open: false, until: null, last_window: W }) });
      after(ops, 'admin_access_unconfirmed');
      after(ops);                                   // a second early close: still one watch
      await vi.advanceTimersByTimeAsync(BrokerOps.WINDOW_WATCH_MS);
      await settle();
      expect(lines).toHaveLength(0);
      open = false;
      await vi.advanceTimersByTimeAsync(BrokerOps.WINDOW_WATCH_MS);
      await settle();
      expect(lines).toHaveLength(1);
      await vi.advanceTimersByTimeAsync(BrokerOps.WINDOW_WATCH_MS * 3);
      await settle();
      expect(lines).toHaveLength(1);
    } finally { vi.useRealTimers(); }
  });
});

// ── C12: the viewer says it in words, and the chain still verifies ───────────────────────────
describe('C12: viewer words for the new lines', () => {
  it('no raw kind names or c1: dumps; real lines pass the caps and verify', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-b2b-log-'));
    try {
      const log = new ActivityLog(path.join(dir, 'activity.log'), () => null);
      const recs: ActivityRecord[] = [
        { kind: 'server', outcome: 'changed', reason: 'change check', address: 'ssh://opc@pi', extra: changeFields(REPORT) },
        { kind: 'server', outcome: 'sent', reason: 'accept', extra: { ...changeFields(REPORT), checked_at: '2026-12-08T10:00:00.000Z' } },
        { kind: 'server', outcome: 'sent', reason: 'remove key', extra: { user: 'opc', fp: 'ab12cd34ef56ab78' } },
        { kind: 'done', outcome: 'sent', agent: 'Tester', extra: { ended: 1, setting: 'end', ssh_closed: 1 } },
        { kind: 'update', outcome: 'sent', reason: 'update now', extra: { version: '2.11.0', order: 'abc' } },
        { kind: 'pairing', outcome: 'sent', reason: 'paired', extra: { fingerprint: 'SHA256:abc' } },
        { kind: 'pairing', outcome: 'sent', agent: 'Tester', reason: 'agent account added', extra: { how: 'repair' } },
        { kind: 'admin_window', outcome: 'ended', reason: 'Admin access for Tester · allowed 15 min · used 5 min · ended by the agent',
          extra: { allowed_min: 15, used_min: 5, ended: 'agent', window: 'w' } },
      ];
      for (const r of recs) expect(log.append(r)).not.toBeNull();
      const lines = fs.readFileSync(path.join(dir, 'activity.log'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
      const view = { logPath: 'x', lines, total: lines.length, problems: [], problemCount: 0, signed: 0, unsigned: lines.length,
        keyAvailable: false, check: null, lastSeq: lines.length, checkpointsMatch: true } as unknown as ActivityView;
      const doc = new JSDOM(renderViewer({ seen: [] } as never, 'x', view), { runScripts: 'dangerously' }).window.document;
      const text = doc.querySelector('#uses')!.textContent!;
      expect(text).toContain('Change check found 2 new, 1 gone: new: key · opc');
      expect(text).toContain('Accepted the server as it is now');
      expect(text).toContain('Removed key ab12cd34ef56ab78 from opc');
      expect(text).toContain('Ended 1 approval · closed 1 session');
      expect(text).toContain('Handed to the updater · version 2.11.0 · order abc');
      expect(text).toContain('Paired with your account');
      expect(text).toContain('Agent account added by a repair');
      expect(text).toContain('allowed 15 min · used 5 min · ended by the agent · window w');
      expect(text).not.toMatch(/\bc1:|admin_window|\bserver\b(?! as)|pairing/);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});
