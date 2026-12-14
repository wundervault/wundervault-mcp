/**
 * Stand-in keys (site SPEC-stand-in-keys-2026-12-10).
 *
 * A job's task never holds a vault key. For each run the helper makes one stand-in key per approved
 * entry and listens on 127.0.0.1 for that run only. The task sends its requests here with the stand-in
 * where the real key would go; each request is checked against the profile (method, path segments,
 * query fields, headers), the stand-in is swapped for the real key, and the request goes on to the
 * provider over a pinned, certificate-checked connection. The listener closes when the run ends.
 *
 * Profiles are helper code, signed with the release: nothing here comes from the site or the job but
 * the profile's NAME and the key values the owner sealed to this device.
 */
import * as crypto from 'node:crypto';
import * as http from 'node:http';
import * as https from 'node:https';
import type { lookup as dnsLookup } from 'node:dns';
import { pinnedLookup, resolvePinned } from './http-broker.js';

// ── the LSE profile ──────────────────────────────────────────────────────────

type Api = 'vault' | 'v3' | 'web';
interface Operation { id: string; api: Api; method: 'GET' | 'POST'; segs: string[] }

const VAULT_GET = ['meta', 'catalog', 'reference', 'usage', 'candles', 'series', 'ref/:name', 'options/chain',
  'options/flow', 'options/candles', 'export/:id', 'export/:id/download'];
const V3_GET = ['catalogue', 'dataset/export', 'estimate', 'export', 'factors', 'health', 'macro', 'macro/chart/export',
  'macro/estimate', 'macro/export', 'macro/preview', 'macro/series', 'markets', 'options/chain', 'options/flow',
  'overview', 'pairs', 'preview', 'reference', 'reference/estimate', 'reference/export', 'reference/preview',
  'tables', 'usage', 'jobs/:id', 'jobs/:id/file'];

export interface Profile {
  id: string;
  name: string;
  /** First path segment → the provider origin it goes to. */
  hosts: Partial<Record<Api, { host: string; port: number }>>;
  keyHeader: string;
  /** SPEC-1.20 G2: the key goes as `Authorization: Bearer <key>` (the task sends its stand-in the same way). */
  bearer?: boolean;
  /** SPEC-1.20 G2: one website the owner approved; any path, GET or POST, the body passed as sent (1 MB). */
  open?: boolean;
  operations: Operation[];
  query: Set<string>;
  requestHeaders: Set<string>;
  /** POST bodies: a JSON object with only these fields, each a short string or null. */
  postFields: Set<string>;
  limits: { requests: number; bytes: number; concurrent: number };
  /** Env names for the task: one key name per stand-in, in order. */
  keyEnv: string[];
}

export const LSE_PROFILE: Profile = {
  id: 'lse',
  name: 'London Strategic Edge',
  hosts: {
    vault: { host: 'api.londonstrategicedge.com', port: 443 },
    v3: { host: 'download.londonstrategicedge.com', port: 443 },
  },
  keyHeader: 'x-api-key',
  operations: [
    ...VAULT_GET.map((p) => ({ id: `vault/${p}`, api: 'vault' as const, method: 'GET' as const, segs: p.split('/') })),
    { id: 'vault/export:post', api: 'vault', method: 'POST', segs: ['export'] },
    ...V3_GET.map((p) => ({ id: `v3/${p}`, api: 'v3' as const, method: 'GET' as const, segs: p.split('/') })),
  ],
  // Every field LSE's SDKs (0.14 and 3.0.x) send, and nothing else.
  query: new Set(['adjusted', 'code', 'codes', 'companion_features', 'companion_market', 'companion_pair_id',
    'companion_symbol', 'corr_window', 'country', 'cursor', 'data', 'dataset', 'day_of_week', 'end', 'expiry', 'format',
    'from', 'group', 'group_by', 'indicators', 'kind', 'largest', 'limit', 'market', 'max_dte', 'min_dte', 'min_premium',
    'mode', 'offset', 'order', 'pair_id', 'q', 'sort', 'start', 'strike', 'strike_max', 'strike_min', 'symbol', 'ticker',
    'timeframe', 'to', 'type', 'tz', 'underlying']),
  // No accept-encoding (review r1 F2): the gate asks for plain bytes, so it can read and scan every reply.
  requestHeaders: new Set(['accept', 'range', 'if-range', 'if-none-match', 'user-agent']),
  postFields: new Set(['dataset', 'symbol', 'timeframe', 'start', 'end', 'format']),
  limits: { requests: 100_000, bytes: 50 * 2 ** 30, concurrent: 16 },
  keyEnv: ['LSE_API_KEY', 'LSE_API_KEY_2', 'LSE_API_KEY_3', 'LSE_API_KEY_4'],
};

export const PROFILES: Record<string, Profile> = { lse: LSE_PROFILE };
/** Stand-in profiles a request may name: the fixed ones, and web (one website, approved on the card). */
export const STANDIN_PROFILES = ['lse', 'web'] as const;

// SPEC-1.20 G2: any web API key, limited to the one website the owner approved. A DNS name only (no
// address, no port): the gate resolves it once and refuses internal addresses, as for LSE.
export const WEB_HOST = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
// The header the key goes in: bearer, or one plain header name that isn't one the gate itself sets.
export const WEB_HEADER = /^[a-z][a-z0-9_-]{1,40}$/;
const WEB_HEADER_DENY = new Set(['host', 'content-length', 'content-type', 'transfer-encoding', 'connection', 'accept-encoding',
  'cookie', 'te', 'upgrade', 'proxy-authorization', 'authorization']);
export const webHeaderOk = (h: unknown): h is string => h === 'bearer' || (typeof h === 'string' && WEB_HEADER.test(h) && !WEB_HEADER_DENY.has(h));
export function webProfile(host: string, header: string): Profile {
  if (!WEB_HOST.test(host) || !webHeaderOk(header)) throw new Error('a web stand-in needs a website name and a header');
  return {
    id: 'web', name: host, hosts: { web: { host, port: 443 } }, open: true,
    keyHeader: header === 'bearer' ? 'authorization' : header, bearer: header === 'bearer',
    operations: [{ id: 'web/GET', api: 'web', method: 'GET', segs: [] }, { id: 'web/POST', api: 'web', method: 'POST', segs: [] }],
    query: new Set(), requestHeaders: new Set(['accept', 'accept-language', 'range', 'if-none-match', 'if-match', 'if-modified-since',
      'if-unmodified-since', 'idempotency-key', 'user-agent', 'content-type']),
    postFields: new Set(), limits: { requests: 100_000, bytes: 50 * 2 ** 30, concurrent: 16 },
    keyEnv: ['WV_API_KEY', 'WV_API_KEY_2', 'WV_API_KEY_3', 'WV_API_KEY_4'],
  };
}
export const MAX_STANDINS = 4;

// ── matching ────────────────────────────────────────────────────────────────

const SEG = /^[A-Za-z0-9._-]{1,128}$/;
const CTRL = /[\u0000-\u001f\u007f]/;

export type Match =
  | { ok: true; op: Operation; api: Api; path: string; query: string }
  | { ok: false; status: number; reason: string };

/**
 * One request target against the profile. The path is split on '/' BEFORE decoding, so an encoded
 * slash can never make a second segment; each segment is decoded once and must then be plain.
 */
export function matchRequest(profile: Profile, method: string, target: string): Match {
  if (!target.startsWith('/') || target.startsWith('//') || target.includes('#') || target.length > 4096) {
    return { ok: false, status: 400, reason: 'bad target' };
  }
  const q = target.indexOf('?');
  const rawPath = q < 0 ? target : target.slice(0, q);
  const rawQuery = q < 0 ? '' : target.slice(q + 1);
  const raw = rawPath.slice(1).split('/');
  const segs: string[] = [];
  for (const [i, r] of raw.entries()) {
    // Review G r1 F8: on one approved website an encoded slash is a normal identifier (GitLab's group%2Fproject);
    // it is decoded once and sent encoded again, so it never becomes a second segment.
    if (profile.open) {
      if (/%(25|5c|00)/i.test(r) || r.includes('\\') || r.length > 1024) return { ok: false, status: 403, reason: 'encoded path' };
      let w: string;
      try { w = decodeURIComponent(r); } catch { return { ok: false, status: 400, reason: 'bad path' }; }
      if (w === '' && i === raw.length - 1) { segs.push(w); continue; }
      if (!w || CTRL.test(w) || w === '.' || w === '..' || /[\\]/.test(w)) return { ok: false, status: 403, reason: 'bad path' };
      segs.push(w); continue;
    }
    if (/%(2f|2e|25|5c|00)/i.test(r) || r.includes('\\')) return { ok: false, status: 403, reason: 'encoded path' };
    let d: string;
    try { d = decodeURIComponent(r); } catch { return { ok: false, status: 400, reason: 'bad path' }; }
    if (!SEG.test(d) || d === '.' || d === '..') return { ok: false, status: 403, reason: 'bad path' };
    segs.push(d);
  }
  if (profile.open) {
    // G2: any path of plain segments on the one website; any query of printable names and values, rebuilt.
    const op = profile.operations.find((o) => o.method === method);
    if (!op) return { ok: false, status: 403, reason: 'operation not allowed' };
    const out = new URLSearchParams(); let n = 0;
    if (rawQuery) {
      let parsed: URLSearchParams;
      try { parsed = new URLSearchParams(rawQuery); } catch { return { ok: false, status: 400, reason: 'bad query' }; }
      for (const [k, v] of parsed) {
        if (++n > 100 || k.length > 128 || v.length > 2048 || CTRL.test(k) || CTRL.test(v)) return { ok: false, status: 403, reason: 'query not allowed' };
        out.append(k, v);
      }
    }
    return { ok: true, op, api: 'web', path: '/' + segs.map(encodeURIComponent).join('/'), query: out.toString() };
  }
  const api = segs[0];
  if (api !== 'vault' && api !== 'v3') return { ok: false, status: 404, reason: 'unknown host' };
  const rest = segs.slice(1);
  const op = profile.operations.find((o) => o.api === api && o.method === method && o.segs.length === rest.length &&
    o.segs.every((s, i) => s.startsWith(':') || s === rest[i]));
  if (!op) return { ok: false, status: 403, reason: 'operation not allowed' };
  // Query: only listed names, each once, short and printable; rebuilt so the provider gets what was checked.
  const out = new URLSearchParams();
  if (rawQuery) {
    let parsed: URLSearchParams;
    try { parsed = new URLSearchParams(rawQuery); } catch { return { ok: false, status: 400, reason: 'bad query' }; }
    const seen = new Set<string>();
    for (const [k, v] of parsed) {
      if (!profile.query.has(k) || seen.has(k)) return { ok: false, status: 403, reason: 'query not allowed' };
      if (v.length > 512 || CTRL.test(v)) return { ok: false, status: 403, reason: 'query not allowed' };
      seen.add(k);
      out.append(k, v);
    }
  }
  const query = out.toString();
  return { ok: true, op, api, path: '/' + segs.map(encodeURIComponent).join('/'), query };
}

/** A POST body for the profile: a JSON object of listed fields, each a short string or null, re-serialised. */
export function checkPostBody(profile: Profile, body: Buffer): string | null {
  if (body.length > 2048) return null;
  let v: unknown;
  try { v = JSON.parse(body.toString('utf8')); } catch { return null; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const out: Record<string, string | null> = {};
  for (const [k, x] of Object.entries(v)) {
    if (!profile.postFields.has(k)) return null;
    if (x !== null && (typeof x !== 'string' || x.length > 64 || CTRL.test(x))) return null;
    out[k] = x as string | null;
  }
  return JSON.stringify(out);
}

// ── the keys ────────────────────────────────────────────────────────────────

export const STANDIN = /^wvsk_[A-Za-z0-9_-]{43}$/;

export function makeStandin(): string {
  return 'wvsk_' + crypto.randomBytes(32).toString('base64url');
}

/** Every form a key could appear in a header value. */
function keyForms(value: string): string[] {
  // The key itself always counts, however short (review r1 F4); its encodings only when long enough to mean anything.
  return [value, ...[Buffer.from(value).toString('base64'), encodeURIComponent(value)].filter((f) => f.length >= 8)];
}

function sameKey(a: string, b: string): boolean {
  const x = Buffer.from(a); const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

// ── the gate ────────────────────────────────────────────────────────────────

export interface UpstreamRequest {
  host: string; port: number; method: string; path: string; headers: Record<string, string>; body?: string | Buffer;
  /** Aborted when the run ends (review r2 F2): nothing is sent after that. */
  signal?: AbortSignal;
}
/** Sends one request to the provider and returns its response unread. Injectable for tests. */
export type Upstream = (r: UpstreamRequest) => Promise<http.IncomingMessage>;

/** The real connection: DNS once, internal addresses refused, the name's certificate required, no agent reuse. */
export const pinnedUpstream: Upstream = async (r) => {
  const pinned = await resolvePinned(r.host);
  if (r.signal?.aborted) throw new Error('run ended');
  return await new Promise((resolve, reject) => {
    const req = https.request({
      host: r.host, port: r.port, method: r.method, path: r.path, headers: r.headers,
      lookup: pinnedLookup(pinned.address, pinned.family) as unknown as typeof dnsLookup,
      servername: r.host, rejectUnauthorized: true, agent: false, timeout: 60_000,
      ...(r.signal ? { signal: r.signal } : {}),
    }, resolve);
    req.on('timeout', () => req.destroy(new Error('the provider did not answer in time')));
    req.on('error', reject);
    req.end(r.body);
  });
};

const KEEP_RESPONSE = new Set(['content-type', 'content-length', 'content-range', 'accept-ranges', 'etag',
  'last-modified', 'retry-after', 'x-export-job', 'content-encoding', 'content-disposition', 'cache-control']);

export interface GateStats {
  ops: Record<string, { count: number; statuses: Record<string, number>; bytes: number }>;
  refused: Record<string, number>;
}

export interface Gate {
  port: number;
  /** The task's environment: the address and one stand-in per entry, in the profile's names. */
  env: Record<string, string>;
  /** The stand-ins in order (for the dispatcher's first line). */
  standins: string[];
  stats: GateStats;
  close(): Promise<GateStats>;
}

export async function startGate(opts: {
  profile: Profile; values: string[]; upstream?: Upstream; deadlineMs: number; now?: () => number;
}): Promise<Gate> {
  const { profile } = opts;
  if (opts.values.length < 1 || opts.values.length > MAX_STANDINS || opts.values.some((v) => typeof v !== 'string' || !v)) {
    throw new Error('a stand-in needs 1 to 4 keys');
  }
  const upstream = opts.upstream ?? pinnedUpstream;
  const now = opts.now ?? Date.now;
  const keys = opts.values.map((value) => ({ standin: makeStandin(), value }));
  const stats: GateStats = { ops: {}, refused: {} };
  let requests = 0; let bytes = 0; let closed = false; let inFlight = 0;
  // Review r1 B1: everything still open with the provider, so close() can end it.
  const live = new Set<http.IncomingMessage>();
  const ended = new AbortController();
  const refuse = (res: http.ServerResponse, status: number, reason: string) => {
    stats.refused[reason] = (stats.refused[reason] ?? 0) + 1;
    if (!res.headersSent) res.writeHead(status, { 'content-type': 'text/plain', connection: 'close' });
    res.end(`stand-in key: ${reason}\n`);
  };

  const server = http.createServer(async (req, res) => {
    try {
      if (closed) return refuse(res, 401, 'run ended');
      if (now() > opts.deadlineMs) return refuse(res, 429, 'time limit for this run');   // spec check 7 (review r2 F3)
      // Which stand-in, compared in constant time against each. Not a stand-in of this run: 401.
      const raw = req.headers[profile.keyHeader];
      const presented = typeof raw === 'string' && profile.bearer ? (/^Bearer (\S+)$/.exec(raw)?.[1] ?? '') : raw;
      const real = typeof presented === 'string'
        ? keys.find((k) => sameKey(k.standin, presented))?.value : undefined;
      if (!real) return refuse(res, 401, 'unknown stand-in key');
      const m = matchRequest(profile, req.method ?? '', req.url ?? '');
      if (!m.ok) return refuse(res, m.status, m.reason);
      if (++requests > profile.limits.requests) return refuse(res, 429, 'request limit for this run');
      if (bytes >= profile.limits.bytes) return refuse(res, 429, 'download limit for this run');   // review r1 F3
      if (inFlight >= profile.limits.concurrent) return refuse(res, 429, 'too many requests at once'); // review r1 B3
      inFlight++;
      try {
      let body: string | Buffer | undefined;
      if (m.op.method === 'POST' && profile.open) {
        // G2: passed as sent (1 MB at most), with the task's content-type; the key is never in it.
        const chunks: Buffer[] = []; let n = 0;
        for await (const c of req) { n += (c as Buffer).length; if (n > 1 << 20) return refuse(res, 413, 'body too large'); chunks.push(c as Buffer); }
        body = Buffer.concat(chunks);
      } else if (m.op.method === 'POST') {
        const chunks: Buffer[] = []; let n = 0;
        for await (const c of req) { n += (c as Buffer).length; if (n > 2048) return refuse(res, 413, 'body too large'); chunks.push(c as Buffer); }
        const checked = checkPostBody(profile, Buffer.concat(chunks));
        if (checked === null) return refuse(res, 403, 'body not allowed');
        body = checked;
      }
      // Fresh headers: only the listed ones, then the real key. Everything else the task sent is dropped.
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (profile.requestHeaders.has(k) && typeof v === 'string' && v.length <= 512 && !CTRL.test(v)) headers[k] = v;
      }
      headers[profile.keyHeader] = profile.bearer ? `Bearer ${real}` : real;
      headers['accept-encoding'] = 'identity';
      if (body !== undefined) {
        if (!profile.open || !headers['content-type']) headers['content-type'] = 'application/json';
        headers['content-length'] = String(Buffer.byteLength(body));
      }
      const dest = profile.hosts[m.api]!;
      const up = await upstream({ host: dest.host, port: dest.port, method: m.op.method,
        path: m.path + (m.query ? '?' + m.query : ''), headers, ...(body !== undefined ? { body } : {}), signal: ended.signal });
      if (closed) { up.destroy(); return refuse(res, 401, 'run ended'); }
      live.add(up); up.once('close', () => live.delete(up));
      // A reply the gate cannot read (compressed anyway) is not passed on: it could not be checked for the key.
      const enc = String(up.headers['content-encoding'] ?? 'identity').toLowerCase();
      if (enc !== 'identity') { up.destroy(); return refuse(res, 502, 'the provider sent a compressed reply'); }
      const forms = keyForms(real);
      const status = up.statusCode ?? 502;
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(up.headers)) {
        if (!KEEP_RESPONSE.has(k) || typeof v !== 'string') continue;
        if (forms.some((f) => v.includes(f))) continue;           // never hand the key back in a header
        out[k] = v;
      }
      const rec = (stats.ops[m.op.id] ??= { count: 0, statuses: {}, bytes: 0 });
      rec.count++; rec.statuses[String(status)] = (rec.statuses[String(status)] ?? 0) + 1;
      // A v3 job's download address is given as a path on this stand-in, so the SDK stays on its origin.
      if (m.op.id === 'v3/jobs/:id' && /json/i.test(out['content-type'] ?? '')) {
        const chunks: Buffer[] = []; let n = 0;
        for await (const c of up) { n += (c as Buffer).length; if (n > 1 << 20) { up.destroy(); return refuse(res, 502, 'reply too large'); } chunks.push(c as Buffer); }
        let text = Buffer.concat(chunks).toString('utf8');
        if (forms.some((f) => text.includes(f))) return refuse(res, 502, 'the provider echoed the key');
        try {
          const j = JSON.parse(text) as Record<string, unknown>;
          const u = j.download_url;
          const base = `https://${profile.hosts.v3!.host}/`;
          if (typeof u === 'string' && u.startsWith(base)) { j.download_url = '/' + u.slice(base.length); text = JSON.stringify(j); }
        } catch { /* not JSON after all: passed as is */ }
        const b = Buffer.from(text);
        bytes += b.length; rec.bytes += b.length;
        if (bytes > profile.limits.bytes) return refuse(res, 429, 'download limit for this run');   // review r1 F3
        out['content-length'] = String(b.length);
        res.writeHead(status, out);
        return res.end(b);
      }
      res.writeHead(status, out);
      // Streamed. The key is looked for in every form across chunk edges, and the last bytes that could
      // still be the start of it are held back until the next chunk (review r2 F1): if it shows up the
      // connection is cut and no part of it was sent.
      const ks = forms.map((f) => Buffer.from(f));
      const hold = Math.max(...ks.map((x) => x.length)) - 1;
      let held = Buffer.alloc(0);
      const send = async (b: Buffer): Promise<boolean> => {
        if (!b.length || res.write(b)) return true;
        // Review r1 B1: a task that stops reading and goes away must not leave this waiting forever.
        await new Promise<void>((r) => { res.once('drain', r); res.once('close', r); });
        if (res.destroyed || closed) { up.destroy(); return false; }
        return true;
      };
      for await (const c of up) {
        const chunk = c as Buffer;
        const look = Buffer.concat([held, chunk]);
        if (ks.some((x) => look.includes(x))) { stats.refused['the provider echoed the key'] = (stats.refused['the provider echoed the key'] ?? 0) + 1; up.destroy(); res.destroy(); return; }
        bytes += chunk.length; rec.bytes += chunk.length;
        if (bytes > profile.limits.bytes || now() > opts.deadlineMs) { up.destroy(); res.destroy(); return; }
        const cut = Math.max(0, look.length - hold);
        held = look.subarray(cut);
        if (!(await send(look.subarray(0, cut)))) return;
      }
      if (!(await send(held))) return;
      res.end();
      } finally { inFlight--; }
    } catch (e) {
      refuse(res, 502, 'the provider could not be reached');
      void e;
    }
  });
  server.headersTimeout = 30_000;
  server.maxConnections = 64;               // review r2 B1: sockets from anyone on this machine, before any key check
  server.requestTimeout = 60_000;
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const port = (server.address() as { port: number }).port;
  const base = `http://127.0.0.1:${port}`;
  const env: Record<string, string> = profile.open ? { WV_STANDIN_URL: base }
    : { WV_STANDIN_URL: base, LSE_DATA_URL: base, LSE_VAULT_URL: base + '/vault' };
  keys.forEach((k, i) => { env[profile.keyEnv[i]!] = k.standin; });
  return {
    port, env, standins: keys.map((k) => k.standin), stats,
    close: async () => {
      closed = true;
      ended.abort();
      for (const up of live) up.destroy();
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
      for (const k of keys) { k.value = ''; k.standin = ''; }
      return stats;
    },
  };
}

/**
 * The dispatcher's first stdin line: `WV1 <profile> <port> <stand-in>…` (wv-job turns it into the task's
 * environment). Never on a command line: `ps` is world-readable.
 */
export function dispatcherLine(profile: Profile, gate: Gate): string {
  return `WV1 ${profile.id} ${gate.port} ${gate.standins.join(' ')}\n`;
}
