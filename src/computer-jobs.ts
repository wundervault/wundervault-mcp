/**
 * Jobs that belong to the owner and run on THIS computer (site SPEC-computer-jobs, helper 2.11.0).
 *
 * No agent is involved. The computer signs its own requests with the pairing key the owner
 * confirmed by fingerprint (`/computer/*` routes), fetches the owner's sealed job orders (sealed
 * in the browser to this computer's hybrid P-256 + ML-KEM-768 key), and runs each job over SSH
 * with a JOB PASS: a certificate for a fresh per-run key, signed by this computer's own jobs key,
 * good for five minutes, principal "wv-job" only. The server lets that pass run exactly one
 * program, its dispatcher, which allows only the two job types and checks every word itself.
 *
 * What the owner reads back (an order's result, a failed run's last lines) is sealed with the
 * job's reply key, a 32-byte key the owner's page made and sealed inside the order. The site
 * relays bytes it cannot read.
 */
import { openSignedOrder, readOwnerKey, type OwnerKey } from './owner-key.js';
import { newer, versionParts } from './broker-update.js';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { JobStore, type JobDefinition, type JobRoute, type JobRun, type JobStatus, type JobValidator,
  validJobFile, diskReserve, diskSpace, type StoredJob, type StandinRef } from './jobs.js';
import { canonicalDestination, type ServerRunner } from './server-setup.js';
import { systemRoot } from './paths.js';
import { periodMs, validateSchedule } from './schedule.js';
import { runSshWithAgent, startAgent, type LoadedIdentity } from './ssh-agent.js';
import { jobCertificate } from './ssh-cert.js';
import { isSshHostKey, knownHostsLine, normalizeSshTarget } from './ssh-pin.js';
import { JOBS_ACCOUNT, isLoopback, loopbackGuard, ownHostKeys, readJobsHere, type JobsHere } from './jobs-here.js';
import { IDENTITY, testNewestCopy } from './restore.js';
import { MAX_STANDINS, PROFILES, WEB_HOST, dispatcherLine, startGate, webHeaderOk, webProfile, type Gate, type Profile, type Upstream } from './standin.js';
/** The profile a job's stand-ins use: a fixed one, or web for the one website the owner approved (SPEC-1.20 G2). */
function profileFor(standins: StandinRef[]): Profile | null {
  const f = standins[0]!;
  if (f.profile !== 'web') return PROFILES[f.profile] ?? null;
  try { return webProfile(f.host ?? '', f.header ?? ''); } catch { return null; }
}
export { JOBS_ACCOUNT };

export const COMPUTER_ROUTE_ID = 'computer-jobs';
export const RECIPES = ['fetch-file', 'run-task', 'export-file'] as const;
export const JOB_ARG = /^[a-z0-9][a-z0-9_-]{0,47}$/;
export const COMPUTER_JOB_NAME = /^[^\p{C}]{1,80}$/u;
export const JOBS_CA_DOMAIN = 'wundervault-broker-jobs-ca-v1';
const ID = /^[A-Za-z0-9_-]{8,64}$/;
const USER = /^[a-z_][a-z0-9_-]{0,31}$/;
const SERVER_ID = /^[A-Za-z0-9_-]{1,32}$/;
/** A computer may be off for a while (a NAS asleep): an order stays good for a day, like the site's. */
const ORDER_LIFETIME_MS = 25 * 3_600_000;
export const COMPUTER_MAX_TIMEOUT_S = 6 * 3600;
export { validJobFile };

/** Shared with proposals: the same schedules accepted in an owner's order (SPEC-s2: schedule.ts). */
export function validateComputerJobSchedule(schedule: unknown, nowMs: number):
  { ok: true; schedule: JobDefinition['schedule'] } | { ok: false; reason: string } {
  return validateSchedule(schedule, nowMs);
}

export function validComputerJobTimeout(timeout: unknown): timeout is number {
  return Number.isInteger(timeout) && (timeout as number) >= 1 && (timeout as number) <= COMPUTER_MAX_TIMEOUT_S;
}

// ── identities ──────────────────────────────────────────────────────────────

function sshStr(b: Buffer | string): Buffer {
  const v = Buffer.isBuffer(b) ? b : Buffer.from(b, 'utf8');
  const n = Buffer.alloc(4); n.writeUInt32BE(v.length, 0);
  return Buffer.concat([n, v]);
}

/** An in-memory ed25519 identity in the shape the signing agent serves. */
export function ed25519Identity(privateKey: crypto.KeyObject, comment: string): LoadedIdentity {
  const publicKey = crypto.createPublicKey(privateKey);
  const raw = Buffer.from(publicKey.export({ format: 'jwk' }).x as string, 'base64url');
  if (raw.length !== 32) throw new Error('not an ed25519 key');
  const keyBlob = Buffer.concat([sshStr('ssh-ed25519'), sshStr(raw)]);
  const fingerprint = 'SHA256:' + crypto.createHash('sha256').update(keyBlob).digest('base64').replace(/=+$/, '');
  return { keyBlob, publicKey, privateKey, comment, fingerprint };
}

export function jobsCaPath(root: string): string { return path.join(root, 'jobs-ca.pem'); }

/**
 * This computer's jobs key: made once, kept in the helper's own folder (0600), never sent
 * anywhere. Checked like the pairing key before it is trusted: a real file, not a link, not
 * readable by anyone else.
 */
export function loadOrCreateJobsCa(root: string): LoadedIdentity {
  const p = jobsCaPath(root);
  let pem: string;
  try {
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink() || !st.isFile()) throw new Error(`${p} must be a regular file, not a link`);
    if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) throw new Error(`${p} is readable by others; refusing to use it`);
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) throw new Error(`${p} belongs to another account`);
    pem = fs.readFileSync(p, 'utf8');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    pem = privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
    fs.writeFileSync(p, pem, { mode: 0o600, flag: 'wx' });
  }
  const key = crypto.createPrivateKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error(`${p} is not an ed25519 key`);
  return ed25519Identity(key, 'wundervault-jobs-ca');
}

export function jobsCaLine(ca: LoadedIdentity): string {
  return `ssh-ed25519 ${ca.keyBlob.toString('base64')}`;
}

/** The jobs key's public line, signed by the pairing key (P1363), so the owner's page can check it. */
export function jobsCaBinding(ca: LoadedIdentity, brokerPrivateKeyPem: string): { public_key: string; sig: string } {
  const message = Buffer.concat([Buffer.from(`${JOBS_CA_DOMAIN}\0`, 'utf8'), ca.keyBlob]);
  const sig = crypto.sign('sha256', message, { key: brokerPrivateKeyPem, dsaEncoding: 'ieee-p1363' });
  return { public_key: jobsCaLine(ca), sig: sig.toString('base64') };
}

// ── the computer's own requests ─────────────────────────────────────────────

export type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }) =>
  Promise<{ ok: boolean; status: number; text(): Promise<string> }>;

/** The pairing-key signer, passed in by the daemon: this file never imports the
 *  key's reader, so nothing on the MCP server's side can reach it through here. */
export interface RequestSigner { sign(method: string, path: string, query: string, body?: string | Buffer): { [k in "X-Broker-Timestamp" | "X-Broker-Nonce" | "X-Broker-Signature"]: string } }

export class ComputerClient {
  constructor(private origin: string, private signer: RequestSigner, private fingerprint: string,
    private fetchFn: FetchLike = fetch as unknown as FetchLike) {}

  async request<T>(method: string, pathname: string, body?: unknown): Promise<T> {
    const text = body === undefined ? undefined : JSON.stringify(body);
    const headers: Record<string, string> = {
      ...this.signer.sign(method, pathname, '', text),
      'X-Broker-Fingerprint': this.fingerprint,
      'user-agent': 'wundervault-helper',
      ...(text !== undefined ? { 'content-type': 'application/json' } : {}),
    };
    const res = await this.fetchFn(`${this.origin}${pathname}`, {
      method, headers, ...(text !== undefined ? { body: text } : {}), signal: AbortSignal.timeout(30_000),
    });
    const out = (await res.text()).slice(0, 2 * 1024 * 1024);
    if (!res.ok) throw Object.assign(new Error(`HTTP ${res.status} from ${pathname}`), { status: res.status });
    try { return JSON.parse(out) as T; } catch { throw new Error(`${pathname} answered with something that is not JSON`); }
  }

  getJobs(): Promise<{ jobs: JobStatus[] }> { return this.request('GET', '/computer/jobs'); }
  async postJobRun(id: string, run: JobRun): Promise<void> {
    if (!ID.test(id)) throw new Error('invalid job id');
    await this.request('POST', `/computer/jobs/${id}/runs`, run);
  }
  getOrders(): Promise<{ orders: { id: string; kind: string; ciphertext: string }[] }> { return this.request('GET', '/computer/orders'); }
  async postState(id: string, state: string, detail: string): Promise<void> {
    if (!ID.test(id)) throw new Error('invalid order id');
    await this.request('POST', `/computer/orders/${id}/state`, { state, detail });
  }
  async postResult(id: string, sealed: { ciphertext: string; nonce: string }): Promise<void> {
    if (!ID.test(id)) throw new Error('invalid order id');
    await this.request('POST', `/computer/orders/${id}/result`, sealed);
  }
  async putJobsCa(binding: { public_key: string; sig: string }): Promise<void> {
    await this.request('PUT', '/computer/jobs-ca', binding);
  }

  /** SPEC-devices C: what this device says about itself (hints for the owner's page). */
  async putFacts(facts: DeviceFacts): Promise<void> {
    await this.request('PUT', '/computer/facts', facts);
  }
}

export interface DeviceFacts { host_keys: string[]; owner_key_id: string | null; helper_version: string;
  /** SPEC-d18: jobs run on this device itself (the account and SSH port it set up), or null. */
  jobs_here: JobsHere | null;
  /** Whole GB free for collected copies, after the reserve always kept (owner 12-10: the job form checks it). */
  job_room_gb: number | null }

/**
 * This machine's SSH host public keys ("type base64", comment dropped) and the owner key it trusts.
 * The page links a saved server to this device only when one of these equals the host key the owner
 * pinned for that server (and the device is one the owner checked); never by name or address.
 */
export function deviceFacts(version: string, dir = '/etc/ssh', here: () => JobsHere | null = readJobsHere,
  room: () => number | null = () => jobRoomGb(path.join(systemRoot(), 'computer-job-output'))): DeviceFacts {
  const host_keys: string[] = [];
  for (const t of ['ed25519', 'ecdsa', 'rsa']) {
    try {
      const line = fs.readFileSync(path.join(dir, `ssh_host_${t}_key.pub`), 'utf8').trim().split(/\s+/);
      const text = `${line[0]} ${line[1]}`;
      if (line.length >= 2 && isSshHostKey(text)) host_keys.push(text);
    } catch { /* not there */ }
  }
  const owner = readOwnerKey();
  return { host_keys, owner_key_id: owner ? owner.id : null, helper_version: version, jobs_here: here(), job_room_gb: room() };
}

/** Whole GB a collected file may use on this drive: free space less the reserve runs never cross. */
export function jobRoomGb(dir: string, space = diskSpace): number | null {
  try {
    const { free, total } = space(dir);
    return Math.max(0, Math.floor((free - diskReserve(total)) / 1024 ** 3));
  } catch { return null; }
}

// ── the sealed order ────────────────────────────────────────────────────────

function record(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}
function exact(o: Record<string, unknown>, keys: string[]): boolean {
  return Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
}
function isoMs(v: unknown): number {
  return typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/.test(v)
    ? Date.parse(v) : NaN;
}

const STANDIN_KEYS = ['profile', 'entry_id', 'name', 'generation', 'value'];
const STANDIN_NAME = /^[^\u0000-\u001f\u007f]{1,80}$/;

/** 1-4 stand-ins, distinct entries, a known profile, a printable value; null when anything is off. */
export function validStandins(v: unknown): StandinRef[] | null {
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_STANDINS) return null;
  const out: StandinRef[] = [];
  for (const x of v) {
    const web = record(x) && x.profile === 'web';
    if (!record(x) || !exact(x, web ? [...STANDIN_KEYS, 'host', 'header'] : STANDIN_KEYS) || typeof x.profile !== 'string' ||
        (!web && !Object.hasOwn(PROFILES, x.profile)) || (web && (typeof x.host !== 'string' || !WEB_HOST.test(x.host) || !webHeaderOk(x.header))) ||
        typeof x.entry_id !== 'string' || !ID.test(x.entry_id) || typeof x.name !== 'string' || !STANDIN_NAME.test(x.name) ||
        !Number.isInteger(x.generation) || (x.generation as number) < 1 || (x.generation as number) > 1e9 ||
        typeof x.value !== 'string' || x.value.length < 1 || x.value.length > 4096 || /[\u0000-\u001f\u007f]/.test(x.value)) {
      return null;
    }
    if (out.some((y) => y.entry_id === x.entry_id) || out.some((y) => y.profile !== x.profile || y.host !== x.host || y.header !== x.header)) return null;
    out.push({ profile: x.profile, entry_id: x.entry_id, name: x.name, generation: x.generation as number, value: x.value,
      ...(web ? { host: x.host as string, header: x.header as string } : {}) });
  }
  return out;
}

const SEALED_KEYS = ['v', 'type', 'broker', 'order_id', 'issued_at', 'expires_at', 'job_id', 'version', 'name',
  'recipe', 'arg', 'server', 'schedule', 'timeout_s', 'reply_key'];

/**
 * Check an opened computer-job order: exact keys, every value against its own pattern, for THIS
 * computer, not expired. Returns the stored form: entry_id = job id, argv = the dispatcher's three
 * words, destination = user@host[:port] — so the scheduler and its locks treat it like any job.
 */
export function validateComputerJobOrder(o: unknown, fingerprint: string, nowMs: number):
  { ok: true; job: JobDefinition } | { ok: false; reason: string } {
  if (!record(o)) return { ok: false, reason: 'malformed' };      // review r1 F6: before anything reads it
  const optional = ['file', 'standins'].filter((k) => Object.hasOwn(o, k));
  if ( !exact(o, [...SEALED_KEYS, ...optional]) || o.v !== 1 || o.type !== 'cjob-set') {
    return { ok: false, reason: 'malformed' };
  }
  if (o.broker !== fingerprint) return { ok: false, reason: 'wrong computer' };
  const issued = isoMs(o.issued_at);
  const expires = isoMs(o.expires_at);
  if (!Number.isFinite(nowMs) || !Number.isFinite(issued) || !Number.isFinite(expires) ||
      expires <= issued || expires - issued > ORDER_LIFETIME_MS) return { ok: false, reason: 'malformed' };
  if (issued > nowMs + 2 * 60_000 || expires <= nowMs) return { ok: false, reason: 'expired' };
  if (![o.order_id, o.job_id].every((v) => typeof v === 'string' && ID.test(v)) ||
      !Number.isInteger(o.version) || (o.version as number) < 1 || (o.version as number) > 1e6 ||
      typeof o.name !== 'string' || !COMPUTER_JOB_NAME.test(o.name) || o.name.trim() !== o.name) {
    return { ok: false, reason: 'malformed' };
  }
  if (!(RECIPES as readonly unknown[]).includes(o.recipe)) return { ok: false, reason: 'unknown job type' };
  if (typeof o.arg !== 'string' || !JOB_ARG.test(o.arg)) return { ok: false, reason: 'bad name' };
  const s = o.server;
  if (!record(s) || !exact(s, ['id', 'user', 'host', 'port', 'host_key']) ||
      typeof s.id !== 'string' || !SERVER_ID.test(s.id) || typeof s.user !== 'string' || !USER.test(s.user) || s.user === 'root' ||
      typeof s.host !== 'string' || !Number.isInteger(s.port) || !isSshHostKey(s.host_key)) {
    return { ok: false, reason: 'bad server' };
  }
  const target = normalizeSshTarget(`${s.user}@${s.host}:${s.port}`);
  const dest = target ? canonicalDestination(`${target.user}@${target.host}:${target.port}`) : null;
  if (!target || !dest || target.host !== s.host || target.port !== s.port || dest.user !== s.user) {
    return { ok: false, reason: 'bad server' };
  }
  // §1 (SPEC-s1-jobs-account): a file job (a backup) only ever signs in as the jobs account, which agents
  // can't use; never the everyday account they read.
  if ((o.recipe === 'fetch-file' || o.recipe === 'export-file') && s.user !== JOBS_ACCOUNT) return { ok: false, reason: 'bad server' };
  const schedule = validateComputerJobSchedule(o.schedule, nowMs);
  if (!schedule.ok) return schedule;
  if (!validComputerJobTimeout(o.timeout_s)) {
    return { ok: false, reason: 'bad timeout' };
  }
  // A file comes back only from fetch-file or export-file, and both always keep one. export-file
  // is always a backup: checked and sealed (SPEC-s4).
  const fileRecipe = o.recipe === 'fetch-file' || o.recipe === 'export-file';
  const hasFile = Object.hasOwn(o, 'file');
  if (hasFile !== fileRecipe) return { ok: false, reason: 'bad file' };
  const file = hasFile ? validJobFile(o.file) : undefined;
  if (file === null) return { ok: false, reason: 'bad file' };
  if (o.recipe === 'export-file' && !file?.backup) return { ok: false, reason: 'bad file' };
  // SPEC-s2 check 11: a 15/30-minute job must finish before its next slot.
  if (schedule.schedule.kind === 'minutes' && (o.timeout_s as number) * 1000 >= periodMs(schedule.schedule)) {
    return { ok: false, reason: 'timeout_s must be shorter than the time between runs' };
  }
  const standins = Object.hasOwn(o, 'standins') ? validStandins(o.standins) : undefined;
  if (standins === null) return { ok: false, reason: 'bad stand-in keys' };
  // Stand-ins only for a task on this device itself: the stand-in listens on 127.0.0.1 (spec scope).
  if (standins && (o.recipe !== 'run-task' || !isLoopback(s.host))) {
    return { ok: false, reason: 'stand-in keys are only for a task on this device' };
  }
  let reply: Buffer;
  try { reply = Buffer.from(String(o.reply_key), 'base64'); } catch { return { ok: false, reason: 'malformed' }; }
  if (typeof o.reply_key !== 'string' || reply.length !== 32 || reply.toString('base64') !== o.reply_key) {
    return { ok: false, reason: 'malformed' };
  }
  return {
    ok: true,
    job: {
      v: 1, type: 'cjob-set', broker: fingerprint,
      order_id: o.order_id as string, issued_at: o.issued_at as string, expires_at: o.expires_at as string,
      job_id: o.job_id as string, version: o.version as number, name: o.name,
      entry_id: o.job_id as string, destination: dest.text,
      argv: [standins ? 'run-task-keys' : o.recipe as string, o.arg, String(o.timeout_s)],
      schedule: schedule.schedule, timeout_s: o.timeout_s,
      ...(file ? { file } : {}),
      computer: { recipe: o.recipe as 'fetch-file' | 'run-task' | 'export-file', arg: o.arg, server_id: s.id,
        host_key: s.host_key as string, reply_key: o.reply_key, ...(standins ? { standins } : {}) },
    },
  };
}

/** The stored form back to the sealed one, then checked again: nothing in jobs.json is trusted as is. */
export const validateStoredComputerJob: JobValidator = (def, fingerprint, nowMs) => {
  if (!record(def) || def.type !== 'cjob-set' || !record(def.computer)) return { ok: false, reason: 'malformed' };
  const c = def.computer;
  const dest = canonicalDestination(def.destination);
  if (!dest) return { ok: false, reason: 'malformed' };
  const sealed: Record<string, unknown> = {
    v: def.v, type: 'cjob-set', broker: def.broker, order_id: def.order_id, issued_at: def.issued_at,
    expires_at: def.expires_at, job_id: def.job_id, version: def.version, name: def.name,
    recipe: c.recipe, arg: c.arg, server: { id: c.server_id, user: dest.user, host: dest.host, port: dest.port, host_key: c.host_key },
    schedule: def.schedule, timeout_s: def.timeout_s, reply_key: c.reply_key,
    ...(def.file !== undefined ? { file: def.file } : {}),
    ...(c.standins !== undefined ? { standins: c.standins } : {}),
  };
  const checked = validateComputerJobOrder(sealed, fingerprint, nowMs);
  if (!checked.ok) return checked;
  const j = checked.job;
  if (def.entry_id !== j.entry_id || def.destination !== j.destination ||
      JSON.stringify(def.argv) !== JSON.stringify(j.argv) || Object.keys(def).length !== Object.keys(j).length) {
    return { ok: false, reason: 'malformed' };
  }
  return checked;
};

/**
 * WVB2 only: a computer job is never accepted under the older, non-post-quantum seal. And the seal
 * proves only the recipient, so the owner's signature is checked first (§0.1 rev 5): an order the
 * site wrote itself, or one with any byte changed, is refused before its contents are looked at.
 */
export function openComputerJobOrder(
  ciphertext: string, fingerprint: string, nowMs: number, open: (blobB64: string) => Buffer,
  owner: OwnerKey | null,
): { ok: true; job: JobDefinition } | { ok: false; reason: string } {
  let raw: Buffer;
  try {
    if (typeof ciphertext !== 'string' || ciphertext.length > 40_000) return { ok: false, reason: 'malformed' };
    if (!Buffer.from(ciphertext, 'base64').subarray(0, 4).equals(Buffer.from('WVB2'))) return { ok: false, reason: 'not post-quantum sealed' };
    raw = open(ciphertext);
  } catch { return { ok: false, reason: 'could not open' }; }
  if (raw.length > 32_000) return { ok: false, reason: 'malformed' };
  let signed: ReturnType<typeof openSignedOrder>;
  try { signed = openSignedOrder(raw, fingerprint, 'cjob-set', owner); } finally { raw.fill(0); }
  if (!signed.ok) return signed;
  return validateComputerJobOrder(signed.value, fingerprint, nowMs);
}

// ── Test a copy (SPEC-s6 Layer 2) ──────────────────────────────────────────

const TEST_KEYS = ['v', 'type', 'broker', 'order_id', 'issued_at', 'expires_at', 'job_id', 'backup_key', 'reply_key'];
export const TEST_LIFETIME_MS = 3_600_000;
export interface TestOrder { order_id: string; job_id: string; backup_key: string; reply_key: string }

/** Owner-signed, sealed to this computer, for one job, at most an hour long. Never written to disk. */
export function openTestOrder(ciphertext: string, fingerprint: string, nowMs: number, open: (blobB64: string) => Buffer,
  owner: OwnerKey | null): { ok: true; order: TestOrder } | { ok: false; reason: string } {
  let raw: Buffer;
  try {
    if (typeof ciphertext !== 'string' || ciphertext.length > 40_000) return { ok: false, reason: 'malformed' };
    if (!Buffer.from(ciphertext, 'base64').subarray(0, 4).equals(Buffer.from('WVB2'))) return { ok: false, reason: 'not post-quantum sealed' };
    raw = open(ciphertext);
  } catch { return { ok: false, reason: 'could not open' }; }
  if (raw.length > 32_000) { raw.fill(0); return { ok: false, reason: 'malformed' }; }
  let signed: ReturnType<typeof openSignedOrder>;
  try { signed = openSignedOrder(raw, fingerprint, 'cjob-test', owner); } finally { raw.fill(0); }
  if (!signed.ok) return signed;
  const o = signed.value;
  if (!record(o) || !exact(o, TEST_KEYS) || o.v !== 1 || o.type !== 'cjob-test') return { ok: false, reason: 'malformed' };
  if (o.broker !== fingerprint) return { ok: false, reason: 'wrong computer' };
  const issued = isoMs(o.issued_at); const expires = isoMs(o.expires_at);
  if (!Number.isFinite(nowMs) || !Number.isFinite(issued) || !Number.isFinite(expires) ||
      expires <= issued || expires - issued > TEST_LIFETIME_MS) return { ok: false, reason: 'malformed' };
  if (issued > nowMs + 2 * 60_000 || expires <= nowMs) return { ok: false, reason: 'expired' };
  if (![o.order_id, o.job_id].every((v) => typeof v === 'string' && ID.test(v))) return { ok: false, reason: 'malformed' };
  if (typeof o.backup_key !== 'string' || !IDENTITY.test(o.backup_key)) return { ok: false, reason: 'malformed' };
  if (typeof o.reply_key !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(o.reply_key) ||
      Buffer.from(o.reply_key, 'base64').toString('base64') !== o.reply_key) return { ok: false, reason: 'malformed' };
  return { ok: true, order: { order_id: o.order_id as string, job_id: o.job_id as string, backup_key: o.backup_key, reply_key: o.reply_key } };
}

/**
 * Runs one test in the background (a big copy takes minutes; the minute's job check must go on)
 * and answers when it ends. The job's run lock is held, so no run starts, prunes or cleans meanwhile.
 */
async function answerTestOrder(d: {
  client: ComputerClient; store: JobStore; fingerprint: string; open: (blobB64: string) => Buffer; now: () => Date;
  handled: Set<string>; log: (m: string) => void; ownerKey: () => OwnerKey | null; outputDir: string; running: Set<string>;
  space?: (dir: string) => { free: number; total: number };
}, o: { id: string; ciphertext: string }): Promise<void> {
  const busy = `test-order:${o.id}`;
  if (d.running.has(busy)) return;
  const opened = openTestOrder(o.ciphertext, d.fingerprint, d.now().getTime(), d.open, d.ownerKey());
  if (opened.ok && opened.order.order_id !== o.id) { finishTest(d, o.id, undefined, false, 'id mismatch'); return; }
  if (!opened.ok) { finishTest(d, o.id, undefined, false, opened.reason); return; }
  const t = opened.order;
  const job = d.store.get(t.job_id);
  const b = job?.def.type === 'cjob-set' ? job.def.file?.backup : undefined;
  if (!job || !b) { finishTest(d, o.id, t.reply_key, false, 'this job does not keep sealed copies here'); return; }
  const lock = `job:${t.job_id}`;
  if (d.running.has(lock)) return;            // a run is going: the order is offered again next minute
  d.running.add(lock); d.running.add(busy);
  void (async () => {
    let ok = false; let message = 'the test stopped';
    try {
      const dir = path.join(d.outputDir, t.job_id);
      const space = d.space ?? diskSpace;
      const r = await testNewestCopy({ jobDir: dir, identity: t.backup_key, profile: b.profile,
        room: (n) => { const { free, total } = space(dir); return free - n >= diskReserve(total); } });
      ok = r.ok; message = r.message;
    } catch (e) {
      message = `the test stopped: ${(e as Error).message?.split('\n')[0]?.slice(0, 120)}`;
    } finally {
      d.running.delete(lock);
    }
    d.log(`Job "${job.def.name}" copy test: ${ok ? 'passed' : 'failed'}`);
    await finishTest(d, o.id, t.reply_key, ok, message);
    d.running.delete(busy);
  })();
}

async function finishTest(d: { client: ComputerClient; fingerprint: string; handled: Set<string> },
  id: string, replyKey: string | undefined, ok: boolean, message: string): Promise<void> {
  if (replyKey) {
    const sealed = sealReply(replyKey, orderReplyAad(d.fingerprint, id),
      { v: 1, order_id: id, type: 'cjob-test', ok, lines: [`${ok ? 'PASS' : 'FAIL'} ${message}`] });
    try { await d.client.postResult(id, sealed); } catch (e) {
      if ((e as { status?: number }).status !== 409) return;    // offered again; a test is safe to repeat
    }
  }
  try {
    await d.client.postState(id, ok ? 'done' : 'failed', (ok ? message : `not tested: ${message}`).slice(0, 200));
    d.handled.add(id);
  } catch { /* next check */ }
}

// ── Remove everything from this computer (SPEC-s8a §2) ─────────────────────

const WIPE_KEYS = ['v', 'type', 'broker', 'order_id', 'issued_at', 'expires_at'];
/** The order waits for a lost computer to come back: 90 days, plus a day of slack. */
export const WIPE_LIFETIME_MS = 91 * 86_400_000;

/** Owner-signed, sealed to this computer, not expired. Carries nothing secret. */
export function openWipeOrder(ciphertext: string, fingerprint: string, nowMs: number, open: (blobB64: string) => Buffer,
  owner: OwnerKey | null): { ok: true; order_id: string } | { ok: false; reason: string } {
  let raw: Buffer;
  try {
    if (typeof ciphertext !== 'string' || ciphertext.length > 40_000) return { ok: false, reason: 'malformed' };
    if (!Buffer.from(ciphertext, 'base64').subarray(0, 4).equals(Buffer.from('WVB2'))) return { ok: false, reason: 'not post-quantum sealed' };
    raw = open(ciphertext);
  } catch { return { ok: false, reason: 'could not open' }; }
  if (raw.length > 32_000) return { ok: false, reason: 'malformed' };
  let signed: ReturnType<typeof openSignedOrder>;
  try { signed = openSignedOrder(raw, fingerprint, 'cjob-wipe', owner); } finally { raw.fill(0); }
  if (!signed.ok) return signed;
  const o = signed.value;
  if (!record(o) || !exact(o, WIPE_KEYS) || o.v !== 1 || o.type !== 'cjob-wipe') return { ok: false, reason: 'malformed' };
  if (o.broker !== fingerprint) return { ok: false, reason: 'wrong computer' };
  const issued = isoMs(o.issued_at); const expires = isoMs(o.expires_at);
  if (!Number.isFinite(nowMs) || !Number.isFinite(issued) || !Number.isFinite(expires) ||
      expires <= issued || expires - issued > WIPE_LIFETIME_MS) return { ok: false, reason: 'malformed' };
  if (issued > nowMs + 2 * 60_000 || expires <= nowMs) return { ok: false, reason: 'expired' };
  if (typeof o.order_id !== 'string' || !ID.test(o.order_id)) return { ok: false, reason: 'malformed' };
  return { ok: true, order_id: o.order_id };
}

/** Device-route update orders this process handed to the updater (a restart forgets: the status file then answers). */
const deviceUpdatesHanded = new Set<string>();
const UPDATE_KEYS = ['v', 'type', 'broker', 'order_id', 'version', 'issued_at', 'expires_at'];
const UPDATE_LIFETIME_MS = 24 * 60 * 60_000;

/**
 * 1.20 A2: "Update now" for a device on its own route (it may have no agent). Sealed to this device (WVB2) and
 * signed by the owner key this device trusts, like its job orders; the site only relays it. Same checks as
 * the agent-route update order: this device, a well-formed newer version, inside its 24-hour life. The
 * updater then checks the signed release itself; this order only says "this version, now".
 */
export function openDeviceUpdateOrder(ciphertext: string, fingerprint: string, nowMs: number, open: (blobB64: string) => Buffer,
  owner: OwnerKey | null, ownVersion: string): { ok: true; order_id: string; version: string } | { ok: false; reason: string } {
  let raw: Buffer;
  try {
    if (typeof ciphertext !== 'string' || ciphertext.length > 40_000) return { ok: false, reason: 'malformed' };
    if (!Buffer.from(ciphertext, 'base64').subarray(0, 4).equals(Buffer.from('WVB2'))) return { ok: false, reason: 'not post-quantum sealed' };
    raw = open(ciphertext);
  } catch { return { ok: false, reason: 'could not open' }; }
  if (raw.length > 32_000) return { ok: false, reason: 'malformed' };
  let signed: ReturnType<typeof openSignedOrder>;
  try { signed = openSignedOrder(raw, fingerprint, 'device-update', owner); } finally { raw.fill(0); }
  if (!signed.ok) return signed;
  const o = signed.value;
  if (!record(o) || !exact(o, UPDATE_KEYS) || o.v !== 1 || o.type !== 'device-update') return { ok: false, reason: 'malformed' };
  if (o.broker !== fingerprint) return { ok: false, reason: 'wrong computer' };
  if (typeof o.order_id !== 'string' || !ID.test(o.order_id)) return { ok: false, reason: 'malformed' };
  const version = versionParts(o.version); const own = versionParts(ownVersion);
  const issued = isoMs(o.issued_at); const expires = isoMs(o.expires_at);
  if (!version || !own || !Number.isFinite(nowMs) || !Number.isFinite(issued) || !Number.isFinite(expires) ||
      expires <= issued || expires - issued > UPDATE_LIFETIME_MS) return { ok: false, reason: 'malformed' };
  if (issued > nowMs + 2 * 60_000 || expires <= nowMs - 2 * 60_000) return { ok: false, reason: 'expired' };
  // Already on it: the update this order asked for happened (a restart before the updater's status reached us).
  if (!newer(version, own)) return { ok: false, reason: newer(own, version) ? 'not newer' : 'already on this version' };
  return { ok: true, order_id: o.order_id, version: o.version as string };
}

/** Per open wipe order: jobs already taken off on a try that then waited for a running job. Kept so the
 *  next try still waits for THEM (review s8a r2 F1) and counts them. A restart ends their runs anyway. */
const wipeJobsSoFar = new Map<string, string[]>();

export interface WipeResult { jobs: number; copies: number; jobs_key: boolean; busy?: boolean; nothing?: boolean }

/**
 * Deletes every computer job, the computer-job output folder (sealed copies, run records) and the
 * jobs key. Waits (up to `waitMs`) for runs in progress to end first; agent jobs and the pairing key
 * are not touched.
 */
export async function wipeComputer(d: { store: JobStore; outputDir: string; root: string; running: Set<string>;
  waitMs?: number; sleep?: (ms: number) => Promise<void>; earlier?: string[] }): Promise<WipeResult & { ids: string[] }> {
  const ids = [...new Set([...(d.earlier ?? []), ...d.store.entries().map(([id]) => id)])];
  for (const id of ids) d.store.remove(id);           // nothing new starts from here
  const sleep = d.sleep ?? ((ms: number) => new Promise<void>((r) => { const t = setTimeout(r, ms); t.unref?.(); }));
  const until = Date.now() + (d.waitMs ?? 10 * 60_000);
  while (ids.some((id) => d.running.has(`job:${id}`)) && Date.now() < until) await sleep(1000);
  // Review s8a r1 F2: never delete under a job that is still running; the order stays open and is tried again.
  if (ids.some((id) => d.running.has(`job:${id}`))) return { jobs: ids.length, copies: 0, jobs_key: false, busy: true, ids };
  const hadOutput = fs.existsSync(d.outputDir);
  let copies = 0;
  try {
    for (const job of fs.readdirSync(d.outputDir)) {
      try { copies += fs.readdirSync(path.join(d.outputDir, job)).filter((n) => /\.(age|file)$/.test(n)).length; } catch { /* not a folder */ }
    }
  } catch { /* none */ }
  fs.rmSync(d.outputDir, { recursive: true, force: true });
  const key = jobsCaPath(d.root);
  const hadKey = fs.existsSync(key);
  fs.rmSync(key, { force: true });
  return { jobs: ids.length, copies, jobs_key: hadKey, nothing: !ids.length && !hadOutput && !hadKey, ids };
}

export function wipeWords(r: WipeResult): string {
  if (r.nothing) return 'Wiped: nothing was left on this computer';
  const parts = [`${r.jobs} job${r.jobs === 1 ? '' : 's'}`, `${r.copies} saved cop${r.copies === 1 ? 'y' : 'ies'}`];
  if (r.jobs_key) parts.push('the jobs key');
  return `Wiped: ${parts.join(', ')}`;
}

/** AES-256-GCM under the job's reply key; the owner's page opens it with the same key and AAD. */
export function sealReply(replyKeyB64: string, aad: string, value: unknown): { ciphertext: string; nonce: string } {
  const key = Buffer.from(replyKeyB64, 'base64');
  if (key.length !== 32) throw new Error('bad reply key');
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(Buffer.from(aad, 'utf8'));
  const body = Buffer.concat([c.update(JSON.stringify(value), 'utf8'), c.final(), c.getAuthTag()]);
  key.fill(0);
  return { ciphertext: body.toString('base64'), nonce: nonce.toString('base64') };
}
export const orderReplyAad = (fingerprint: string, orderId: string) => `wv-cjob-result-v1|${fingerprint}|${orderId}`;

// ── running a job with a job pass ───────────────────────────────────────────

export interface PassDeps {
  ca: () => LoadedIdentity;
  /** Where the per-run signing socket goes (the daemon's private folder). */
  tmpRoot?: string;
  now?: () => number;
  run?: typeof runSshWithAgent;
  /** SPEC-d18: what this device set up for its own jobs, and its own host keys (tests inject). */
  local?: () => { here: JobsHere | null; own: string[] };
  /** SPEC-stand-in-keys: where the gate sends requests (tests inject a recording provider). */
  upstream?: Upstream;
}

/**
 * The ServerRunner for computer jobs. It takes nothing from the caller but the job id: the
 * server, account, server identity and the three words all come from the stored, re-checked
 * definition, and must equal what the scheduler passed.
 */
export function passRunner(store: JobStore, deps: PassDeps): ServerRunner {
  return {
    async serverRun(args) {
      const stored = store.get(args.entryId);
      const def = stored?.def;
      if (!def || def.type !== 'cjob-set' || !def.computer) return { error: 'no such computer job' };
      const argv = args.argv('');
      if (args.destination !== def.destination || JSON.stringify(argv) !== JSON.stringify(def.argv)) {
        return { error: 'the job does not match what the owner approved' };
      }
      const dest = canonicalDestination(def.destination)!;
      const local = deps.local ? deps.local() : { here: readJobsHere(), own: ownHostKeys() };
      const refused = loopbackGuard(dest, def.computer.host_key, local.here, local.own);
      if (refused) return { error: refused };
      // Stand-ins: checked again here (the stored job is re-read, never trusted), only on this device.
      const standins = def.computer.standins;
      if (standins && (def.computer.recipe !== 'run-task' || !isLoopback(dest.host) || def.argv[0] !== 'run-task-keys' ||
          standins.length < 1 || standins.length > MAX_STANDINS || !profileFor(standins))) {
        return { error: 'stand-in keys are only for a task on this device' };
      }
      if (!standins && def.argv[0] === 'run-task-keys') return { error: 'the job does not match what the owner approved' };
      let gate: Gate | null = null;
      const runKey = ed25519Identity(crypto.generateKeyPairSync('ed25519').privateKey, 'wundervault-job-run');
      const runId = crypto.randomBytes(16).toString('base64url');
      const certBlob = jobCertificate(runKey, deps.ca(), {
        jobId: def.job_id, version: def.version, runId,
        ...(deps.now ? { now: Math.floor(deps.now() / 1000) } : {}),
      });
      const dir = fs.mkdtempSync(path.join(deps.tmpRoot ?? os.tmpdir(), 'wv-job-'));
      fs.chmodSync(dir, 0o700);
      const handle = startAgent({ ...runKey, certBlob, certOnly: true }, undefined, dest.host,
        { dir, pinnedHostKey: def.computer.host_key, pinnedUser: dest.user });
      try {
        const profile = standins ? profileFor(standins) : null;
        if (standins && profile) {
          gate = await startGate({ profile, values: standins.map((x) => x.value),
            deadlineMs: (deps.now ?? Date.now)() + def.timeout_s * 1000 + 45_000,
            ...(deps.upstream ? { upstream: deps.upstream } : {}) });
        }
        const knownHostsPath = path.join(dir, 'known_hosts');
        const target = normalizeSshTarget(`${dest.user}@${dest.host}:${dest.port}`)!;
        fs.writeFileSync(knownHostsPath, knownHostsLine(target, def.computer.host_key) + '\n', { mode: 0o600, flag: 'wx' });
        const destination = dest.port === 22 ? `${dest.user}@${dest.host}` : `${dest.user}@${dest.host}:${dest.port}`;
        // The server ends the run at its time limit; this side waits a little longer for that.
        const r = await (deps.run ?? runSshWithAgent)({
          op: { kind: 'ssh', destination, remoteArgv: [...def.argv] },
          socketPath: handle.socketPath, publicKeyPath: handle.publicKeyPath, knownHostsPath,
          timeoutMs: def.timeout_s * 1000 + 45_000,
          ...(args.onStdout ? { onStdout: args.onStdout } : {}),
          ...(gate && profile ? { input: dispatcherLine(profile, gate) } : {}),
        });
        if (gate) {
          const s = await gate.close(); gate = null;
          // Review r1 F5: per operation, how many, with what answers, and how much came back.
          const ops = Object.entries(s.ops).map(([k, v]) => `${k} ${v.count} (${Object.entries(v.statuses)
            .map(([c, n]) => `${c}×${n}`).join(' ')}, ${v.bytes} bytes)`).join(', ') || 'none';
          const no = Object.entries(s.refused).map(([k, v]) => `${k} ${v}`).join(', ');
          r.stderr = `${r.stderr}${r.stderr && !r.stderr.endsWith('\n') ? '\n' : ''}stand-in keys: ${ops}${no ? `; refused: ${no}` : ''}\n`;
        }
        return r;
      } catch (e) {
        let msg = (e instanceof Error ? e.message : String(e)).split('\n')[0]!.slice(0, 200);
        // Review r2 B3: what the stand-in did is kept even when the run failed this way.
        if (gate) {
          try {
            const s = await gate.close(); gate = null;
            const n = Object.values(s.ops).reduce((t, v) => t + v.count, 0);
            msg += ` (stand-in keys: ${n} request${n === 1 ? '' : 's'} made)`;
          } catch { /* gone */ }
        }
        return { error: msg };
      } finally {
        if (gate) { try { await gate.close(); } catch { /* gone */ } }
        try { handle.close(); } catch { /* gone */ }
        fs.rmSync(dir, { recursive: true, force: true });
      }
    },
  };
}

export function computerRoute(client: ComputerClient, store: JobStore, deps: PassDeps, outputDir: string,
  log: (m: string) => void = () => {}): JobRoute {
  return {
    agent_id: COMPUTER_ROUTE_ID,
    ops: passRunner(store, deps),
    outputDir,
    // Review r1 B2: the site REFUSING this computer (unpaired, or its key no longer accepted) is an
    // answer, not an outage: every job is held paused here until the site lists them again. Never
    // deleted on a refusal: a clock out of step also gets 401, and must not cost the owner's jobs.
    getJobs: async () => {
      try { return await client.getJobs(); } catch (e) {
        const status = (e as { status?: number }).status;
        if (status === 401 || status === 403) {
          log('The vault refused this computer; its jobs are held until it is accepted again');
          return { jobs: store.entries().map(([id, j]) => ({ id, version: j.def.version, state: 'paused' as const, run_now: false })) };
        }
        throw e;
      }
    },
    postJobRun: (id, body) => client.postJobRun(id, body),
    // Re-read and re-checked here, not trusted from the scheduler's copy.
    authorize: async (def) => {
      const now = store.get(def.job_id);
      if (!now || now.def.type !== 'cjob-set' || JSON.stringify(now.def) !== JSON.stringify(def)) {
        return { ok: false, reason: 'the job changed or is gone' };
      }
      return { ok: true };
    },
    sealForOwner: async (aad, value, job) => {
      if (!job.def.computer) throw new Error('not a computer job');
      return sealReply(job.def.computer.reply_key, aad, value);
    },
    recordRun: async (job, run) => {
      log(`Job "${job.def.name}" ${run.ok ? 'ran' : 'failed'} (${run.trigger}, exit ${run.exit_code}, ${run.bytes} bytes)`);
    },
    recordChange: async (job, change) => { log(`Job "${job.def.name}" ${change}`); },
  };
}

// ── orders ──────────────────────────────────────────────────────────────────

/**
 * Fetch this computer's pending job orders, open each, keep the ones that check out, and answer
 * every one. An order is answered under the id the site filed it under, which must equal the id
 * sealed inside it; nothing about an order that fails to open is kept.
 */
export async function handleComputerOrders(d: {
  client: ComputerClient; store: JobStore; fingerprint: string; open: (blobB64: string) => Buffer;
  now: () => Date; handled: Set<string>; log: (m: string) => void;
  /** Read for each check, so a key pinned with --trust-vault counts without a restart. */
  ownerKey?: () => OwnerKey | null;
  /** SPEC-s6 "Test a copy": where job folders are, and the run locks shared with the scheduler. */
  outputDir?: string; running?: Set<string>;
  /** SPEC-s8a: the helper's state folder (where the jobs key lives), for "Remove everything". */
  root?: string;
  /** Tests: how long a wipe waits for a running job (default 10 minutes). */
  wipeWaitMs?: number;
  space?: (dir: string) => { free: number; total: number };
  /** 1.20 A2: Update now on this route. Absent: such an order is left for a helper that can take it. */
  update?: { version: string; handOver: (order: { version: string; order_id: string }) => Promise<void>;
    status: () => Promise<{ order_id: string; state: string; detail: string } | null> };
}): Promise<void> {
  const { orders } = await d.client.getOrders();
  // Read once per check: the updater's word on an update this route handed over (it may have restarted us).
  const upd = d.update && (orders ?? []).some((o) => o && o.kind === 'device-update') ? await d.update.status() : null;
  for (const o of orders ?? []) {
    if (!o || typeof o.id !== 'string' || !ID.test(o.id) || d.handled.has(o.id)) continue;
    if (o.kind === 'device-update') {
      if (!d.update) continue;
      // Already handed over (this process or the one before the update): pass on what the updater says.
      if (upd && upd.order_id === o.id) {
        try {
          await d.client.postState(o.id, upd.state, upd.detail);
          if (['refused', 'installed', 'rolled back', 'rollback failed', 'failed'].includes(upd.state)) d.handled.add(o.id);
        } catch { /* next check */ }
        continue;
      }
      if (deviceUpdatesHanded.has(o.id)) continue;   // handed over; the updater hasn't written its status yet
      const u = openDeviceUpdateOrder(o.ciphertext, d.fingerprint, d.now().getTime(), d.open, (d.ownerKey ?? readOwnerKey)(), d.update.version);
      if (!u.ok || u.order_id !== o.id) {
        const done = !u.ok && u.reason === 'already on this version';
        try { await d.client.postState(o.id, done ? 'installed' : 'refused', u.ok ? 'id mismatch' : u.reason); d.handled.add(o.id); } catch { /* next check */ }
        continue;
      }
      try {
        await d.update.handOver({ version: u.version, order_id: u.order_id });
      } catch {
        try { await d.client.postState(o.id, 'failed', 'no spool'); d.handled.add(o.id); } catch { /* next check */ }
        continue;
      }
      deviceUpdatesHanded.add(o.id);
      d.log(`update to ${u.version} handed to the updater (order ${o.id})`);
      try { await d.client.postState(o.id, 'received', ''); } catch { /* the updater's status is relayed next check */ }
      continue;
    }
    if (o.kind === 'cjob-wipe') {
      if (!d.outputDir || !d.running || !d.root || d.running.has(`wipe-order:${o.id}`)) continue;
      try { await d.client.postState(o.id, 'working', ''); } catch { continue; }
      const w = openWipeOrder(o.ciphertext, d.fingerprint, d.now().getTime(), d.open, (d.ownerKey ?? readOwnerKey)());
      if (!w.ok || w.order_id !== o.id) {
        try { await d.client.postState(o.id, 'refused', `not wiped: ${w.ok ? 'id mismatch' : w.reason}`); d.handled.add(o.id); } catch { /* next check */ }
        continue;
      }
      const busy = `wipe-order:${o.id}`;
      d.running.add(busy);
      const dd = { ...d, outputDir: d.outputDir, running: d.running, root: d.root };
      void (async () => {
        let ok = false; let words = 'not wiped: the helper app stopped';
        try {
          // Jobs taken off on an earlier try (a job was still running then) are waited for and counted.
          const r = await wipeComputer({ store: dd.store, outputDir: dd.outputDir, root: dd.root, running: dd.running,
            waitMs: dd.wipeWaitMs, earlier: wipeJobsSoFar.get(o.id) });
          if (r.busy) {
            wipeJobsSoFar.set(o.id, r.ids);
            try { await dd.client.postState(o.id, 'working', 'waiting for a running job to stop'); } catch { /* next check */ }
            dd.running.delete(busy);
            return;   // not handled: offered again at the next check
          }
          wipeJobsSoFar.delete(o.id);
          ok = true; words = wipeWords(r);
          dd.log(words);
        } catch (e) {
          // Review s8a r2 B1: a deletion that failed part-way stays open and is tried again (wiping twice is harmless).
          const why = (e as Error).message?.split('\n')[0]?.slice(0, 120);
          dd.log(`wipe not finished: ${why}`);
          try { await dd.client.postState(o.id, 'working', `not wiped yet (${why}); trying again`.slice(0, 200)); } catch { /* next check */ }
          dd.running.delete(busy);
          return;
        }
        try { await dd.client.postState(o.id, ok ? 'done' : 'failed', words.slice(0, 200)); dd.handled.add(o.id); } catch { /* next check: wiping again is harmless */ }
        dd.running.delete(busy);
      })();
      continue;
    }
    if (o.kind === 'cjob-test') {
      if (!d.outputDir || !d.running || d.running.has(`test-order:${o.id}`)) continue;
      try { await d.client.postState(o.id, 'working', ''); } catch { continue; }
      await answerTestOrder({ ...d, ownerKey: d.ownerKey ?? readOwnerKey, outputDir: d.outputDir, running: d.running }, o);
      continue;
    }
    // The site unreachable: leave the order for the next check rather than answer it half.
    try { await d.client.postState(o.id, 'working', ''); } catch { continue; }
    let ok = false; let reason = ''; let reply: string | undefined; let def: JobDefinition | undefined;
    try {
      const opened = o.kind === 'cjob-set'
        ? openComputerJobOrder(o.ciphertext, d.fingerprint, d.now().getTime(), d.open, (d.ownerKey ?? readOwnerKey)())
        : { ok: false as const, reason: 'not supported' };
      if (!opened.ok) reason = opened.reason;
      else if (opened.job.order_id !== o.id) reason = 'id mismatch';
      else {
        def = opened.job;
        reply = def.computer!.reply_key;
        // This very order kept on an earlier check whose answer didn't get through (review r1 F3):
        // it is saved; answer again rather than refuse it as "older version".
        const have = d.store.get(def.job_id);
        const applied = have && have.def.order_id === def.order_id && have.def.version === def.version
          ? { ok: true as const } : d.store.apply(def, COMPUTER_ROUTE_ID, d.now());
        ok = applied.ok;
        if (!applied.ok) reason = applied.reason;
      }
    } catch (e) {
      reason = 'the helper app stopped while saving it';
      d.log(`Computer job order failed: ${(e as Error).message?.split('\n')[0]?.slice(0, 120)}`);
    }
    d.log(ok ? `Job "${def!.name}" saved (version ${def!.version})` : `Job order not saved: ${reason}`);
    if (reply && def) {
      const lines = ok ? [`PASS job "${def.name}" saved (version ${def.version}); it runs on its schedule`]
        : [`FAIL job "${def.name}" not saved: ${reason}`];
      const sealed = sealReply(reply, orderReplyAad(d.fingerprint, o.id),
        { v: 1, order_id: o.id, type: 'cjob-set', job_id: def.job_id, version: def.version, ok, lines });
      // One try per check (review r3 F1): sleeping between retries here would hold up the next
      // job check; an order left unanswered is offered again next minute and answered again.
      let stored = false;
      try { await d.client.postResult(o.id, sealed); stored = true; } catch (e) {
        // 409 = the site already has an answer for it (a retry after a lost reply): fine.
        if ((e as { status?: number }).status === 409) stored = true;
      }
      // Review r2 F2: no final state without the sealed answer, or the owner could never read why.
      // Left as 'working', the site offers the order again next check and it is answered again.
      if (!stored) continue;
    }
    let answered = false;
    try { await d.client.postState(o.id, ok ? 'done' : 'failed', ok ? 'saved' : `not saved: ${reason}`.slice(0, 200)); answered = true; } catch { /* next check */ }
    // Only an order whose answer got through is done with; one that didn't comes back next check.
    if (answered) {
      d.handled.add(o.id);
      if (d.handled.size > 500) d.handled.delete(d.handled.values().next().value as string);
    }
  }
}

/** Review r1 B4: computer jobs run on their own timer, whether or not this computer has agents. */
export function startComputerLoop(tick: () => Promise<void>, intervalMs = 60_000, firstMs = 20_000): { stop(): void } {
  let running = false; let stopped = false;
  const once = async () => {
    if (running || stopped) return;
    running = true;
    try { await tick(); } catch { /* the next tick tries again */ } finally { running = false; }
  };
  const first = setTimeout(() => { void once(); }, firstMs);
  const every = setInterval(() => { void once(); }, intervalMs);
  first.unref?.(); every.unref?.();
  return { stop() { stopped = true; clearTimeout(first); clearInterval(every); } };
}
