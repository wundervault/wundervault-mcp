import * as http from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { LSE_PROFILE, checkPostBody, dispatcherLine, matchRequest, startGate, webProfile, type Gate, type Upstream, type UpstreamRequest } from '../src/standin.js';

const REAL = 'lse_real_key_0123456789abcdef';
const REAL2 = 'lse_second_key_9876543210fedcba';

/** A recording stand-in for LSE: every request it gets, and an answer chosen per test. */
function recorder(answer: (r: UpstreamRequest) => { status?: number; headers?: Record<string, string>; body?: string | Buffer }) {
  const seen: UpstreamRequest[] = [];
  const up: Upstream = async (r) => {
    seen.push(r);
    const a = answer(r);
    const srv = http.createServer((_q, s) => { s.writeHead(a.status ?? 200, a.headers ?? { 'content-type': 'application/json' }); s.end(a.body ?? '{}'); });
    await new Promise<void>((ok) => srv.listen(0, '127.0.0.1', ok));
    const port = (srv.address() as { port: number }).port;
    return await new Promise((resolve, reject) => {
      const q = http.request({ host: '127.0.0.1', port, path: '/', method: 'GET' }, (res) => { res.on('close', () => srv.close()); resolve(res); });
      q.on('error', reject); q.end();
    });
  };
  return { seen, up };
}

async function call(g: Gate, target: string, opts: { method?: string; key?: string | null; headers?: Record<string, string>; body?: string; rawKeyHeader?: string } = {}) {
  return await new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }>((resolve, reject) => {
    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    if (opts.key !== null) headers[opts.rawKeyHeader ?? 'X-API-Key'] = opts.key ?? g.standins[0]!;
    const q = http.request({ host: '127.0.0.1', port: g.port, path: target, method: opts.method ?? 'GET', headers }, (res) => {
      const c: Buffer[] = []; res.on('data', (d) => c.push(d));
      res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(c).toString() }));
      res.on('error', reject);
    });
    q.on('error', reject); q.end(opts.body);
  });
}

let gates: Gate[] = [];
afterEach(async () => { for (const g of gates) await g.close(); gates = []; });
async function gate(up: Upstream, values = [REAL], deadlineMs = Date.now() + 60_000) {
  const g = await startGate({ profile: LSE_PROFILE, values, upstream: up, deadlineMs });
  gates.push(g); return g;
}

describe('matchRequest (check 1)', () => {
  const ok = (m: string, t: string) => matchRequest(LSE_PROFILE, m, t).ok;
  it('passes every operation our scripts use, on both APIs', () => {
    expect(ok('GET', '/vault/reference')).toBe(true);
    expect(ok('GET', '/vault/usage')).toBe(true);
    expect(ok('GET', '/vault/options/flow?order=asc&limit=5000&start=2026-12-09%2015%3A00%3A00&end=2026-12-09')).toBe(true);
    expect(ok('GET', '/vault/candles?symbol=AAPL&timeframe=1m&order=asc&limit=1&dataset=us&start=1990-01-01')).toBe(true);
    expect(ok('GET', '/vault/catalog')).toBe(true);
    expect(ok('POST', '/vault/export')).toBe(true);
    expect(ok('GET', '/vault/export/job_123')).toBe(true);
    expect(ok('GET', '/vault/export/job_123/download')).toBe(true);
    expect(ok('GET', '/v3/options/chain?underlying=SPY&limit=1000&offset=0')).toBe(true);
    expect(ok('GET', '/v3/pairs?market=us_options&group_by=underlying&q=SPY&limit=20')).toBe(true);
    expect(ok('GET', '/v3/jobs/abc-1/file')).toBe(true);
  });
  it.each([
    ['DELETE', '/vault/reference', 403], ['POST', '/vault/reference', 403], ['PUT', '/v3/export', 403],
    ['GET', '/vault/reference/extra', 403], ['GET', '/vault', 403], ['GET', '/vault/export/a/b/c', 403],
    ['GET', '/vault/../v3/health', 403], ['GET', '/vault/./reference', 403], ['GET', '/vault/%2e%2e/reference', 403],
    ['GET', '/vault/export/a%2fb/download', 403], ['GET', '/vault/export/a%5cb', 403], ['GET', '/vault//reference', 403],
    ['GET', '/vault/reference/', 403], ['GET', '/vault/export/a%25b', 403], ['GET', '/vault/export/a%00', 403],
    ['GET', '/vault/reference?key=x', 403], ['GET', '/vault/reference?limit=1&limit=2', 403],
    ['GET', '/vault/reference?x-api-key=1', 403], ['GET', `/vault/candles?symbol=${'a'.repeat(513)}`, 403],
    ['GET', '/vault/candles?symbol=a%0ab', 403], ['GET', '/other/thing', 404], ['GET', '/', 403],
    ['GET', '/vault/reference#frag', 400], ['GET', 'http://evil.example/vault/reference', 400], ['GET', '//evil/vault', 400],
  ])('%s %s → %i', (m, t, st) => {
    const r = matchRequest(LSE_PROFILE, m as string, t as string);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(st);
  });
  it('rebuilds the query from what was checked', () => {
    const r = matchRequest(LSE_PROFILE, 'GET', '/vault/candles?symbol=BRK.B&limit=5');
    expect(r.ok && r.query).toBe('symbol=BRK.B&limit=5');
  });
});

describe('POST bodies', () => {
  it('only the export fields, short strings or null', () => {
    expect(checkPostBody(LSE_PROFILE, Buffer.from('{"dataset":"options","symbol":"AAPL","start":null}'))).toBe('{"dataset":"options","symbol":"AAPL","start":null}');
    expect(checkPostBody(LSE_PROFILE, Buffer.from('{"dataset":"x","callback":"http://evil"}'))).toBeNull();
    expect(checkPostBody(LSE_PROFILE, Buffer.from('{"dataset":{"a":1}}'))).toBeNull();
    expect(checkPostBody(LSE_PROFILE, Buffer.from('[1]'))).toBeNull();
    expect(checkPostBody(LSE_PROFILE, Buffer.from('{"symbol":"' + 'a'.repeat(65) + '"}'))).toBeNull();
    expect(checkPostBody(LSE_PROFILE, Buffer.from('not json'))).toBeNull();
  });
});

describe('the gate', () => {
  it('check 2: the real key goes once in X-API-Key; the stand-in and the task\'s other headers never reach LSE', async () => {
    const r = recorder(() => ({ body: '{"ok":1}' }));
    const g = await gate(r.up);
    const res = await call(g, '/vault/reference', { headers: { Authorization: 'Bearer stolen', Cookie: 'a=b', 'X-HTTP-Method-Override': 'DELETE', 'X-Forwarded-For': '1.2.3.4', Accept: 'application/json' } });
    expect(res.status).toBe(200);
    expect(res.body).toBe('{"ok":1}');
    const sent = r.seen[0]!;
    expect(sent.host).toBe('api.londonstrategicedge.com');
    expect(sent.path).toBe('/vault/reference');
    expect(sent.headers['x-api-key']).toBe(REAL);
    expect(Object.keys(sent.headers).sort()).toEqual(['accept', 'accept-encoding', 'x-api-key']);
    expect(JSON.stringify(sent)).not.toContain(g.standins[0]);
  });
  it('v3 goes to the download host; each stand-in maps to its own key', async () => {
    const r = recorder(() => ({}));
    const g = await gate(r.up, [REAL, REAL2]);
    await call(g, '/v3/health', { key: g.standins[1] });
    expect(r.seen[0]!.host).toBe('download.londonstrategicedge.com');
    expect(r.seen[0]!.headers['x-api-key']).toBe(REAL2);
    expect(g.env).toMatchObject({ LSE_API_KEY: g.standins[0], LSE_API_KEY_2: g.standins[1], LSE_DATA_URL: `http://127.0.0.1:${g.port}`, LSE_VAULT_URL: `http://127.0.0.1:${g.port}/vault` });
    expect(dispatcherLine(LSE_PROFILE, g)).toBe(`WV1 lse ${g.port} ${g.standins[0]} ${g.standins[1]}\n`);
  });
  it('check 3: no key, a wrong key, the real key, another run\'s key → 401 and nothing sent', async () => {
    const r = recorder(() => ({}));
    const g = await gate(r.up); const other = await gate(r.up);
    for (const key of [null, 'wvsk_' + 'A'.repeat(43), REAL, other.standins[0]!]) {
      expect((await call(g, '/vault/reference', { key })).status).toBe(401);
    }
    expect(r.seen).toHaveLength(0);
  });
  it('check 3: after the run ends nothing listens', async () => {
    const r = recorder(() => ({}));
    const g = await startGate({ profile: LSE_PROFILE, values: [REAL], upstream: r.up, deadlineMs: Date.now() + 60_000 });
    const port = g.port; const sk = g.standins[0]!;
    await g.close();
    await expect(call({ ...g, port, standins: [sk] } as Gate, '/vault/reference')).rejects.toThrow();
  });
  it('past the deadline: 429 (spec check 7)', async () => {
    const r = recorder(() => ({}));
    const g = await gate(r.up, [REAL], Date.now() - 1);
    expect((await call(g, '/vault/reference')).status).toBe(429);
    expect(r.seen).toHaveLength(0);
  });
  it('a refused path or method sends nothing', async () => {
    const r = recorder(() => ({}));
    const g = await gate(r.up);
    expect((await call(g, '/vault/%2e%2e/admin')).status).toBe(403);
    expect((await call(g, '/vault/reference', { method: 'DELETE' })).status).toBe(403);
    expect(r.seen).toHaveLength(0);
  });
  it('POST export: the checked body only', async () => {
    const r = recorder(() => ({ body: '{"job_id":"j1"}' }));
    const g = await gate(r.up);
    const ok = await call(g, '/vault/export', { method: 'POST', body: '{"dataset":"options","symbol":"AAPL"}', headers: { 'Content-Type': 'application/json' } });
    expect(ok.status).toBe(200);
    expect(r.seen[0]!.body).toBe('{"dataset":"options","symbol":"AAPL"}');
    expect(r.seen[0]!.headers['content-type']).toBe('application/json');
    expect((await call(g, '/vault/export', { method: 'POST', body: '{"dataset":"x","url":"http://evil"}' })).status).toBe(403);
    expect(r.seen).toHaveLength(1);
  });
  it('check 5: a redirect reaches the task without Location', async () => {
    const r = recorder(() => ({ status: 302, headers: { location: 'https://evil.example/steal', 'content-type': 'text/plain' }, body: '' }));
    const g = await gate(r.up);
    const res = await call(g, '/vault/export/j1/download');
    expect(res.status).toBe(302);
    expect(res.headers.location).toBeUndefined();
  });
  it('check 6: a header carrying the key (any form) is removed; Set-Cookie is dropped', async () => {
    const r = recorder(() => ({ headers: { 'content-type': 'application/json', etag: `"${REAL}"`, 'cache-control': Buffer.from(REAL).toString('base64'), 'set-cookie': 's=1' } }));
    const g = await gate(r.up);
    const res = await call(g, '/vault/reference');
    expect(res.headers.etag).toBeUndefined();
    expect(res.headers['cache-control']).toBeUndefined();
    expect(res.headers['set-cookie']).toBeUndefined();
    expect(res.headers['content-type']).toBe('application/json');
  });
  it('check 6: a body echoing the key is cut off', async () => {
    const r = recorder(() => ({ body: `{"echo":"${REAL}"}` }));
    const g = await gate(r.up);
    await expect(call(g, '/vault/reference').then((x) => x.body)).rejects.toThrow();
  });
  it('a v3 job\'s absolute download address comes back as a path on the stand-in', async () => {
    const r = recorder(() => ({ body: JSON.stringify({ status: 'ready', download_url: 'https://download.londonstrategicedge.com/v3/jobs/j1/file' }) }));
    const g = await gate(r.up);
    const res = await call(g, '/v3/jobs/j1');
    expect(JSON.parse(res.body).download_url).toBe('/v3/jobs/j1/file');
    expect(Number(res.headers['content-length'])).toBe(Buffer.byteLength(res.body));
  });
  it('check 7: the request limit stops the run with 429', async () => {
    const r = recorder(() => ({}));
    const g = await startGate({ profile: { ...LSE_PROFILE, limits: { requests: 2, bytes: 1e9, concurrent: 16 } }, values: [REAL], upstream: r.up, deadlineMs: Date.now() + 60_000 });
    gates.push(g);
    expect((await call(g, '/vault/usage')).status).toBe(200);
    expect((await call(g, '/vault/usage')).status).toBe(200);
    expect((await call(g, '/vault/usage')).status).toBe(429);
    expect(r.seen).toHaveLength(2);
  });
  it('stats count operations and refusals, never paths or values', async () => {
    const r = recorder(() => ({}));
    const g = await gate(r.up);
    await call(g, '/vault/candles?symbol=AAPL'); await call(g, '/vault/nope');
    const s = await g.close(); gates = [];
    expect(s.ops['vault/candles']!.count).toBe(1);
    expect(s.refused['operation not allowed']).toBe(1);
    expect(JSON.stringify(s)).not.toMatch(/AAPL|lse_real/);
  });
  it('review r1 F2: the gate asks for plain bytes and refuses a compressed reply', async () => {
    const r = recorder(() => ({ headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' }, body: 'xx' }));
    const g = await gate(r.up);
    const out = await call(g, '/v3/jobs/j1', { headers: { 'Accept-Encoding': 'gzip' } });
    expect(r.seen[0]!.headers['accept-encoding']).toBe('identity');
    expect(out.status).toBe(502);
    expect(out.body).not.toContain('xx');
  });
  it('review r1 F4: a short key in a header is still removed', async () => {
    const r = recorder(() => ({ headers: { 'content-type': 'text/plain', etag: 'abc123' }, body: 'ok' }));
    const g = await gate(r.up, ['abc123']);
    const out = await call(g, '/vault/usage');
    expect(out.headers.etag).toBeUndefined();
  });
  it('review r1 F3: once the download budget is spent nothing more goes out, the buffered reply included', async () => {
    const r = recorder(() => ({ body: JSON.stringify({ id: 'j1', status: 'done' }) }));
    const g = await startGate({ profile: { ...LSE_PROFILE, limits: { requests: 100, bytes: 1, concurrent: 16 } }, values: [REAL], upstream: r.up, deadlineMs: Date.now() + 60_000 });
    gates.push(g);
    expect((await call(g, '/v3/jobs/j1')).status).toBe(429);
    expect((await call(g, '/vault/usage')).status).toBe(429);
    expect(r.seen).toHaveLength(1);
  });
  it('review r1 B3: too many requests at once get 429 without reaching LSE', async () => {
    let release!: () => void; const wait = new Promise<void>((ok) => { release = ok; });
    const r = recorder(() => ({}));
    const slow: Upstream = async (q) => { await wait; return r.up(q); };
    const g = await startGate({ profile: { ...LSE_PROFILE, limits: { requests: 100, bytes: 1e9, concurrent: 2 } }, values: [REAL], upstream: slow, deadlineMs: Date.now() + 60_000 });
    gates.push(g);
    const a = call(g, '/vault/usage'); const b = call(g, '/vault/usage');
    await new Promise((ok) => setTimeout(ok, 100));
    expect((await call(g, '/vault/usage')).status).toBe(429);
    release();
    expect((await a).status).toBe(200); expect((await b).status).toBe(200);
    expect(r.seen).toHaveLength(2);
  });
  it('review r1 B1: closing the run ends a download the task stopped reading', async () => {
    let upstreamClosed = false;
    const big: Upstream = async () => {
      const srv = http.createServer((_q, s) => {
        s.writeHead(200, { 'content-type': 'application/octet-stream' });
        const chunk = Buffer.alloc(1 << 16, 1); const pump = () => { while (s.write(chunk)); }; s.on('drain', pump); pump();
        s.on('close', () => { upstreamClosed = true; srv.close(); });
      });
      await new Promise<void>((ok) => srv.listen(0, '127.0.0.1', ok));
      const port = (srv.address() as { port: number }).port;
      return await new Promise((resolve, reject) => { const q = http.request({ host: '127.0.0.1', port, path: '/' }, resolve); q.on('error', reject); q.end(); });
    };
    const g = await gate(big);
    await new Promise<void>((ok) => {
      const q = http.request({ host: '127.0.0.1', port: g.port, path: '/v3/jobs/j1/file', headers: { 'X-API-Key': g.standins[0]! } }, (res) => { res.pause(); ok(); });
      q.end();
    });
    await new Promise((ok) => setTimeout(ok, 200));
    await g.close(); gates = [];
    for (let i = 0; i < 50 && !upstreamClosed; i++) await new Promise((ok) => setTimeout(ok, 20));
    expect(upstreamClosed).toBe(true);
  });
  it('review r2 F1: no part of an echoed key reaches the task, even split across a pause', async () => {
    const split: Upstream = async () => {
      const srv = http.createServer((_q, s) => {
        s.writeHead(200, { 'content-type': 'text/plain' });
        s.write('ok ' + REAL.slice(0, -1));
        setTimeout(() => { s.end(REAL.slice(-1) + ' end'); }, 150);
        s.on('close', () => srv.close());
      });
      await new Promise<void>((ok) => srv.listen(0, '127.0.0.1', ok));
      const port = (srv.address() as { port: number }).port;
      return await new Promise((resolve, reject) => { const q = http.request({ host: '127.0.0.1', port, path: '/' }, resolve); q.on('error', reject); q.end(); });
    };
    const g = await gate(split);
    const got = await new Promise<string>((resolve) => {
      const c: Buffer[] = [];
      const q = http.request({ host: '127.0.0.1', port: g.port, path: '/vault/reference', headers: { 'X-API-Key': g.standins[0]! } }, (res) => {
        res.on('data', (d) => c.push(d)); res.on('close', () => resolve(Buffer.concat(c).toString())); res.on('error', () => resolve(Buffer.concat(c).toString()));
      });
      q.on('error', () => resolve(Buffer.concat(c).toString())); q.end();
    });
    expect(got).not.toContain(REAL.slice(0, 8));
  });
  it('review r2 F1: a base64 copy of the key in a body is cut too', async () => {
    const r = recorder(() => ({ headers: { 'content-type': 'text/plain' }, body: 'x ' + Buffer.from(REAL).toString('base64') + ' y' }));
    const g = await gate(r.up);
    const out = await call(g, '/vault/reference').catch(() => ({ body: '' }));
    expect(out.body).not.toContain(Buffer.from(REAL).toString('base64').slice(0, 12));
  });
  it('review r2 F2: a request still waiting to go out when the run ends is never sent', async () => {
    let signal: AbortSignal | undefined; let started!: () => void; const go = new Promise<void>((ok) => { started = ok; });
    const sent: string[] = [];
    const waiting: Upstream = async (q) => {
      signal = q.signal; started();
      await new Promise((ok) => setTimeout(ok, 300));
      if (q.signal?.aborted) throw new Error('run ended');
      sent.push(q.path); throw new Error('unreachable in this test');
    };
    const g = await gate(waiting);
    const pending = call(g, '/vault/usage').catch(() => null);
    await go;
    await g.close(); gates = [];
    await pending; await new Promise((ok) => setTimeout(ok, 350));
    expect(signal?.aborted).toBe(true);
    expect(sent).toHaveLength(0);
  });
  it('refuses 0 or 5 keys', async () => {
    await expect(startGate({ profile: LSE_PROFILE, values: [], deadlineMs: 0 })).rejects.toThrow();
    await expect(startGate({ profile: LSE_PROFILE, values: ['a', 'b', 'c', 'd', 'e'], deadlineMs: 0 })).rejects.toThrow();
  });
});

describe('web stand-ins: any API key, one approved website (SPEC-1.20 G2)', () => {
  const WEB = 'sk_live_real_web_key_000111222';
  it('only the approved website, the real key as Bearer, any plain path and query, the body as sent', async () => {
    const r = recorder(() => ({ body: '{"ok":true}' }));
    const g = await startGate({ profile: webProfile('api.example.com', 'bearer'), values: [WEB], upstream: r.up, deadlineMs: Date.now() + 60_000 });
    gates.push(g);
    expect(g.env.WV_API_KEY).toBe(g.standins[0]); expect(g.env.LSE_API_KEY).toBeUndefined(); expect(g.env.LSE_DATA_URL).toBeUndefined();
    const a = await call(g, '/v1/charges?limit=3&expand[]=x', { rawKeyHeader: 'Authorization', key: `Bearer ${g.standins[0]}` });
    expect(a.status).toBe(200);
    expect(r.seen[0]).toMatchObject({ host: 'api.example.com', port: 443, method: 'GET', path: '/v1/charges?limit=3&expand%5B%5D=x' });
    expect(r.seen[0]!.headers.authorization).toBe(`Bearer ${WEB}`);
    const p = await call(g, '/v1/x/', { method: 'POST', rawKeyHeader: 'Authorization', key: `Bearer ${g.standins[0]}`, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'a=1&b=2' });
    expect(p.status).toBe(200);
    expect(String(r.seen[1]!.body)).toBe('a=1&b=2'); expect(r.seen[1]!.headers['content-type']).toBe('application/x-www-form-urlencoded');
    expect(r.seen[1]!.path).toBe('/v1/x/');
    // Review G r1 F8: an encoded slash stays one segment, sent encoded.
    await call(g, '/api/v4/projects/group%2Fproject', { rawKeyHeader: 'Authorization', key: `Bearer ${g.standins[0]}` });
    expect(r.seen[2]!.path).toBe('/api/v4/projects/group%2Fproject');
  });
  it('refuses the stand-in without Bearer, a raw key, other methods, encoded paths and a header carrying the key', async () => {
    const r = recorder(() => ({}));
    const g = await startGate({ profile: webProfile('api.example.com', 'bearer'), values: [WEB], upstream: r.up, deadlineMs: Date.now() + 60_000 });
    gates.push(g);
    expect((await call(g, '/v1', { rawKeyHeader: 'Authorization', key: g.standins[0] })).status).toBe(401);
    expect((await call(g, '/v1', { rawKeyHeader: 'Authorization', key: `Bearer ${WEB}` })).status).toBe(401);
    expect((await call(g, '/v1', { method: 'DELETE', rawKeyHeader: 'Authorization', key: `Bearer ${g.standins[0]}` })).status).toBe(403);
    expect((await call(g, '/a/%2e%2e/b', { rawKeyHeader: 'Authorization', key: `Bearer ${g.standins[0]}` })).status).toBe(403);
    expect((await call(g, '/a%00b', { rawKeyHeader: 'Authorization', key: `Bearer ${g.standins[0]}` })).status).toBe(403);
    expect(r.seen.length).toBe(0);
  });
  it('a named header carries the key; a reply that echoes it is cut', async () => {
    const r = recorder(() => ({ body: `{"echo":"${WEB}"}` }));
    const g = await startGate({ profile: webProfile('data.example.org', 'x-api-key'), values: [WEB], upstream: r.up, deadlineMs: Date.now() + 60_000 });
    gates.push(g);
    await call(g, '/q', {}).catch(() => null);
    expect(r.seen[0]!.headers['x-api-key']).toBe(WEB);
    expect(r.seen[0]!.host).toBe('data.example.org');
  });
  it('refuses a bad website or header', () => {
    for (const h of ['127.0.0.1', 'localhost', 'https://a.com', 'a.com:8443', 'a.com/x', '10.0.0.1.nip.io/']) expect(() => webProfile(h, 'bearer')).toThrow();
    for (const k of ['host', 'cookie', 'authorization', 'X-Api-Key', 'a b', '']) expect(() => webProfile('api.example.com', k)).toThrow();
  });
  it('the dispatcher line names the profile', async () => {
    const g = await startGate({ profile: webProfile('api.example.com', 'bearer'), values: [WEB], upstream: recorder(() => ({})).up, deadlineMs: Date.now() + 60_000 });
    gates.push(g);
    expect(dispatcherLine(webProfile('api.example.com', 'bearer'), g)).toMatch(/^WV1 web \d+ wvsk_/);
  });
});
