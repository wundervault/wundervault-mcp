/**
 * SPEC-agent-asks-release Part D: an admin-key call is HELD until the owner opens admin access,
 * then runs exactly once (acceptance checks 7, 8). Driven like approval-wait.test.ts: a stubbed
 * fetch on a virtual clock, so the full five-minute hold runs in milliseconds with the real
 * deadline and interval.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { AgentVaultAPI, adminHold, ADMIN_ACCESS_REQUIRED } from '../src/api-client.js';

const KEY = 'wv_test_key';
const ENC = new Uint8Array(32).fill(7);
const GATE = JSON.stringify({ detail: { error: ADMIN_ACCESS_REQUIRED, request_id: 'r1',
  message: `${ADMIN_ACCESS_REQUIRED}: this needs admin access. A request was sent; poll /agent/vault/tier2-requests/r1, or ask your owner.` } });

let clockStart = 0;
function virtualClock(): () => number {
  let now = Date.now();
  clockStart = now;
  vi.spyOn(Date, 'now').mockImplementation(() => now);
  vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number) => {
    now += ms ?? 0;
    queueMicrotask(fn);
    return 0 as unknown as NodeJS.Timeout;
  }) as unknown as typeof setTimeout);
  return () => now - clockStart;
}

/**
 * The admin key is refused until `openAfterMs` of virtual time; then the window opens by `how`:
 * the request is approved, or the owner opens admin access from the key's page (the request
 * stays pending). `how = 'never'` keeps it closed; 'declined' denies the request.
 */
function stubAdmin(how: 'request' | 'page' | 'never' | 'declined', openAfterMs: number) {
  const seen: string[] = [];
  let elapsed = () => 0;
  let fetches = 0;
  vi.stubGlobal('fetch', async (url: string, init?: { method?: string }) => {
    const p = new URL(String(url)).pathname;
    seen.push(`${init?.method ?? 'GET'} ${p}`);
    const json = (code: number, body: unknown) => new Response(JSON.stringify(body), { status: code, headers: { 'content-type': 'application/json' } });
    const open = how !== 'never' && how !== 'declined' && elapsed() >= openAfterMs;
    if (p === '/agent/vault/secrets') return json(200, { entries: [{ id: 'e1', secret_name: 'Web admin', access_tier: '1' }] });
    if (p.startsWith('/agent/vault/secrets/')) {
      fetches++;
      return open ? json(200, { name: 'Web admin', entry_mode: 'BROKER_SSH_AGENT', admin_access: true, admin_until: new Date(Date.now() + 600_000).toISOString() })
        : new Response(GATE, { status: 403, headers: { 'content-type': 'application/json' } });
    }
    if (p === '/agent/vault/tier2-requests/r1') {
      if (how === 'declined' && elapsed() >= openAfterMs) return json(200, { status: 'denied' });
      return json(200, { status: how === 'request' && open ? 'approved' : 'pending' });
    }
    if (p === '/agent/vault/admin-access/e1') return json(200, { admin: true, open: how === 'page' && open, until: null });
    if (p.endsWith('/unanswered')) return json(200, { request_id: 'r1', escalated: true, status: 'pending' });
    return json(404, { detail: 'nope' });
  });
  elapsed = virtualClock();
  return { seen, fetches: () => fetches, elapsed: () => elapsed() };
}

const api = () => new AgentVaultAPI(KEY, ENC, 'https://wundervault.test');

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe('Part D: hold, do not fail, on ADMIN_ACCESS_REQUIRED', () => {
  it.each([['request'], ['page']] as const)(
    'the owner opens admin access (by %s) four minutes in: the call goes on, fetching the key exactly twice',
    async (how) => {
      const s = stubAdmin(how, 4 * 60_000);
      const r = await api().getSecret('e1');
      expect(r.admin_access).toBe(true);
      // One refused fetch, one that succeeded: the command after it runs once.
      expect(s.fetches()).toBe(2);
      expect(s.elapsed()).toBeGreaterThanOrEqual(4 * 60_000);
      expect(s.elapsed()).toBeLessThan(adminHold.ms);
      // No new request was made while holding, and the owner was not re-alerted.
      expect(s.seen.filter((x) => x.startsWith('POST')).length).toBe(0);
    });

  it('not opened in five minutes: a clear message naming the waiting request, no retry storm', async () => {
    const s = stubAdmin('never', 0);
    let e: unknown;
    try { await api().getSecret('e1'); } catch (x) { e = x; }
    expect((e as { code?: string }).code).toBe(ADMIN_ACCESS_REQUIRED);
    const m = (e as Error).message;
    expect(m).toContain('waited 5 minutes');
    expect(m).toContain('(r1)');
    expect(m).toContain('does not ask a second time');
    expect(m).toContain('"Web admin"');
    expect(s.fetches()).toBe(1);
    // One status poll and one window check per 5 seconds, no faster.
    const polls = s.seen.filter((x) => x === 'GET /agent/vault/tier2-requests/r1').length;
    expect(polls).toBeLessThanOrEqual(adminHold.ms / adminHold.everyMs + 1);
    expect(polls).toBeGreaterThanOrEqual(adminHold.ms / adminHold.everyMs - 1);
  });

  it('declined: stops holding at once and says so', async () => {
    const s = stubAdmin('declined', 60_000);
    let e: unknown;
    try { await api().getSecret('e1'); } catch (x) { e = x; }
    expect((e as Error).message).toContain('declined admin access');
    expect(s.elapsed()).toBeLessThan(2 * 60_000);
    expect(s.fetches()).toBe(1);
  });
});

describe('Part D review r1: the deadline holds against a slow network', () => {
  it('an answer that arrives after the five minutes does not let the call run', async () => {
    // Each status call costs 29 s of (virtual) time; the window opens at 310 s, while the last check is still on its way.
    const seen: string[] = [];
    let fetches = 0;
    vi.stubGlobal('fetch', async (url: string) => {
      const p = new URL(String(url)).pathname;
      seen.push(p);
      const json = (code: number, body: unknown) => new Response(JSON.stringify(body), { status: code, headers: { 'content-type': 'application/json' } });
      if (p === '/agent/vault/secrets') return json(200, { entries: [] });
      if (p.startsWith('/agent/vault/secrets/')) { fetches++; return new Response(GATE, { status: 403 }); }
      await new Promise((r) => setTimeout(r, 29_000));
      if (p === '/agent/vault/tier2-requests/r1') return json(200, { status: 'pending' });
      if (p === '/agent/vault/admin-access/e1') return json(200, { open: elapsedNow() >= 310_000 });
      return json(200, {});
    });
    const elapsedNow = virtualClock();
    let e: unknown;
    try { await api().getSecret('e1'); } catch (x) { e = x; }
    expect((e as { code?: string }).code).toBe(ADMIN_ACCESS_REQUIRED);
    expect(fetches).toBe(1);
  });
});

describe('Part D review r2: an expired request with admin access opened from the key page', () => {
  it('still goes on', async () => {
    let fetches = 0;
    vi.stubGlobal('fetch', async (url: string) => {
      const p = new URL(String(url)).pathname;
      const json = (code: number, body: unknown) => new Response(JSON.stringify(body), { status: code, headers: { 'content-type': 'application/json' } });
      if (p === '/agent/vault/secrets') return json(200, { entries: [] });
      if (p.startsWith('/agent/vault/secrets/')) {
        fetches++;
        return fetches === 1 ? new Response(GATE, { status: 403 })
          : json(200, { name: 'Web admin', entry_mode: 'BROKER_SSH_AGENT', admin_access: true, admin_until: new Date(Date.now() + 600_000).toISOString() });
      }
      if (p === '/agent/vault/tier2-requests/r1') return json(200, { status: 'expired' });
      if (p === '/agent/vault/admin-access/e1') return json(200, { open: true });
      return json(200, {});
    });
    virtualClock();
    const r = await api().getSecret('e1');
    expect(r.admin_access).toBe(true);
    expect(fetches).toBe(2);
  });
});
