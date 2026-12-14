/**
 * Guided server setup and the change check (site SPEC-admin-access §5a, D13, D14, §13).
 *
 * The owner's browser seals an order with an agent's vault key (the Update now channel). This
 * broker opens it, and runs the FIXED script packaging/server/wv-setup.bundled.sh on the server
 * over SSH, through BrokerOps.serverRun — the same path an agent's admin command takes (host
 * pin, admin-access gate, short-lived certificate). Every value that reaches the server is
 * checked here against a strict pattern and checked again by the script; nothing is evaluated.
 *
 * Results go back SEALED with the same agent vault key, so PASS/FAIL lines, account names and
 * key comments never reach our server in the clear; the plain detail is only a count.
 */
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { CODE_LIST_MAX, CODE_RAW_MAX, codePrelude, loadCode } from './code-bundle.js';
import type { CodeFile, CodeInfo } from './code-bundle.js';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { normalizeSshTarget } from './ssh-pin.js';

export const SERVER_ORDER_TYPES = ['setup', 'remove-key', 'accept', 'list-keys', 'allow-jobs', 'stop-jobs', 'swap-jobs', 'add-step', 'remove-step'] as const;
export type ServerOrderType = typeof SERVER_ORDER_TYPES[number];

interface Base { order_id: string; entry_id: string; destination: string }
export type ServerOrder =
  | Base & { type: 'setup'; everyday_user: string; everyday_entry_id: string;
      everyday_pub: string; emergency_pub: string; logs: boolean }
  | Base & { type: 'remove-key'; user: string; fp: string }
  | Base & { type: 'accept' }
  | Base & { type: 'list-keys' }
  // SPEC-computer-jobs §4: let one computer's jobs in on the everyday account, or shut them out.
  | Base & { type: 'allow-jobs'; everyday_user: string; jobs_ca: string; computer: string }
  | Base & { type: 'stop-jobs'; everyday_user: string; computer: string }
  // SPEC-replace-a-computer: `computer`'s line goes in and `replaces`' line comes off, in one run.
  | Base & { type: 'swap-jobs'; everyday_user: string; jobs_ca: string; computer: string; replaces: string }
  // SPEC-1.20 C: the step a job runs, installed (or taken out) by the owner's approval, never by hand.
  // export: a backup root makes on the jobs account's request (profile site-wundervault, or folder + path).
  // task: the owner-approved script; its SHA-256 is signed into the order and checked again on the server.
  | Base & { type: 'add-step'; step: AddStep }
  | Base & { type: 'remove-step'; kind: 'task' | 'export'; name: string };

export type AddStep =
  | { kind: 'export'; name: string; profile: 'site-wundervault' }
  | { kind: 'export'; name: string; profile: 'folder'; folder: string }
  | { kind: 'task'; name: string; sha256: string; script: string; code?: CodeInfo; python?: string[]; writes?: string };
// SPEC-1.20 G: what a task may bring. The same rules wv-setup.sh applies again on the server.
export const PIN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}==[A-Za-z0-9][A-Za-z0-9.+!-]{0,49}$/;
const WRITES = /^\/[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)+$/;
const WRITES_DENY = /^\/(bin|boot|dev|etc|home|lib|lib32|lib64|libx32|proc|root|run|sbin|sys|usr|var|snap)\//;
export function writesOk(f: unknown): f is string {
  return typeof f === 'string' && WRITES.test(f) && !/(^|\/)\.{1,2}(\/|$)/.test(f) && !WRITES_DENY.test(f) && f.length <= 255;
}
const CODE_PART = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$/;
function validCode(v: unknown): CodeInfo | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const c = v as Record<string, unknown>;
  if (Object.keys(c).sort().join(',') !== 'files,sha256' || typeof c.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(c.sha256)) return null;
  if (!Array.isArray(c.files) || c.files.length < 1 || c.files.length > CODE_LIST_MAX) return null;
  const files: CodeFile[] = [];
  for (const f of c.files) {
    if (!f || typeof f !== 'object' || Object.keys(f).sort().join(',') !== 'path,size') return null;
    const { path: p, size } = f as Record<string, unknown>;
    if (typeof p !== 'string' || p.length > 200 || !p.split('/').every((x) => CODE_PART.test(x))) return null;
    if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0 || size > CODE_RAW_MAX) return null;
    files.push({ path: p, size });
  }
  return { sha256: c.sha256, files };
}
// The whole step rides in the sealed order: the same bound the script alone had (r2 F1), so it still fits 16 KB.
export const STEP_JSON_MAX = 11_000;
const STEP_NAME = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const STEP_FOLDER = /^\/[A-Za-z0-9._/-]{1,255}$/;
// The sealed order is capped at 16 KB of base64; 8 KB of script leaves room for escaping and the rest.
export const STEP_SCRIPT_MAX = 8 * 1024;
// Review 1.20 r2 F1: escaping can double a script in the order's JSON; this keeps the sealed order under 16 KB.
export const STEP_SCRIPT_JSON_MAX = 11_000;

/** A step as the order carries it, checked exactly; the same rules wv-setup.sh applies again. */
export function validStep(v: unknown): AddStep | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o).sort().join(',');
  if (typeof o.name !== 'string' || !STEP_NAME.test(o.name)) return null;
  if (o.kind === 'export' && o.profile === 'site-wundervault' && keys === 'kind,name,profile') {
    return { kind: 'export', name: o.name, profile: 'site-wundervault' };
  }
  if (o.kind === 'export' && o.profile === 'folder' && keys === 'folder,kind,name,profile' && typeof o.folder === 'string' &&
      STEP_FOLDER.test(o.folder) && !/(^|\/)\.{1,2}(\/|$)/.test(o.folder) && !o.folder.includes('//') && o.folder !== '/') {
    return { kind: 'export', name: o.name, profile: 'folder', folder: o.folder };
  }
  const extras = ['code', 'python', 'writes'].filter((k) => Object.hasOwn(o, k));
  if (o.kind === 'task' && keys === ['kind', 'name', 'script', 'sha256', ...extras].sort().join(',') && typeof o.script === 'string' && typeof o.sha256 === 'string' &&
      !o.name.startsWith('export-') && Buffer.byteLength(JSON.stringify(o.script), 'utf8') <= STEP_SCRIPT_JSON_MAX &&
      /^[0-9a-f]{64}$/.test(o.sha256) && o.script.startsWith('#!') && Buffer.byteLength(o.script, 'utf8') <= STEP_SCRIPT_MAX &&
      createHash('sha256').update(o.script, 'utf8').digest('hex') === o.sha256) {
    const out: AddStep = { kind: 'task', name: o.name, sha256: o.sha256, script: o.script };
    if (Object.hasOwn(o, 'code')) { const c = validCode(o.code); if (!c) return null; out.code = c; }
    if (Object.hasOwn(o, 'python')) {
      const p = o.python;
      if (!Array.isArray(p) || p.length < 1 || p.length > 20 || !p.every((x) => typeof x === 'string' && PIN.test(x)) || new Set(p).size !== p.length) return null;
      out.python = [...p as string[]];
    }
    if (Object.hasOwn(o, 'writes')) { if (!writesOk(o.writes)) return null; out.writes = o.writes; }
    if (Buffer.byteLength(JSON.stringify(out), 'utf8') > STEP_JSON_MAX) return null;
    return out;
  }
  return null;
}

const ID = /^[A-Za-z0-9_-]{8,64}$/;
const USER = /^[a-z_][a-z0-9_-]{0,31}$/;
const PUB = /^ssh-ed25519 [A-Za-z0-9+/]{68}$/;
const FP = /^[0-9a-f]{16}$/;
const COMPUTER_FP = /^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/;
const SESSION_CHECK = '/usr/local/lib/wundervault/wv-check';

const FIELDS: Record<ServerOrderType, string[]> = {
  setup: ['everyday_user', 'everyday_entry_id', 'everyday_pub', 'emergency_pub', 'logs'],
  'remove-key': ['user', 'fp'],
  accept: [],
  'list-keys': [],
  'allow-jobs': ['everyday_user', 'jobs_ca', 'computer'],
  'stop-jobs': ['everyday_user', 'computer'],
  'swap-jobs': ['everyday_user', 'jobs_ca', 'computer', 'replaces'],
  'add-step': ['step'],
  'remove-step': ['kind', 'name'],
};

function isoMs(v: unknown): number {
  return typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/.test(v)
    ? Date.parse(v) : NaN;
}

/** The canonical `user@host[:port]` of a destination, or null. */
export function canonicalDestination(d: unknown): { user: string; host: string; port: number; text: string } | null {
  if (typeof d !== 'string' || d.length > 300) return null;
  const t = normalizeSshTarget(d);
  if (!t || !USER.test(t.user)) return null;
  const text = `${t.user}@${t.host}${t.port === 22 ? '' : ':' + t.port}`;
  if (d !== text && d !== `${t.user}@${t.host}:${t.port}`) return null;
  return { user: t.user, host: t.host, port: t.port, text };
}

/** Check an opened order. Exact key set per type; anything else is refused, never guessed. */
export function validateServerOrder(
  o: Record<string, unknown>, fingerprint: string, nowMs: number,
): { ok: true; order: ServerOrder } | { ok: false; reason: string } {
  const type = o.type as ServerOrderType;
  if (!SERVER_ORDER_TYPES.includes(type)) return { ok: false, reason: 'malformed' };
  const keys = ['v', 'type', 'broker', 'order_id', 'issued_at', 'expires_at', 'entry_id', 'destination', ...FIELDS[type]];
  if (Object.keys(o).length !== keys.length || !keys.every((k) => Object.hasOwn(o, k)) || o.v !== 1) {
    return { ok: false, reason: 'malformed' };
  }
  if (o.broker !== fingerprint) return { ok: false, reason: 'wrong broker' };
  const issued = isoMs(o.issued_at);
  const expires = isoMs(o.expires_at);
  if (!Number.isFinite(issued) || !Number.isFinite(expires) || expires <= issued || expires - issued > 16 * 60_000) {
    return { ok: false, reason: 'malformed' };
  }
  if (issued > nowMs + 2 * 60_000 || expires <= nowMs) return { ok: false, reason: 'expired' };
  if (typeof o.order_id !== 'string' || !ID.test(o.order_id) ||
      typeof o.entry_id !== 'string' || !ID.test(o.entry_id)) return { ok: false, reason: 'malformed' };
  const dest = canonicalDestination(o.destination);
  if (!dest) return { ok: false, reason: 'bad destination' };
  const base = { order_id: o.order_id, entry_id: o.entry_id, destination: dest.text };
  if (type === 'setup') {
    if (typeof o.everyday_user !== 'string' || !USER.test(o.everyday_user) || o.everyday_user === dest.user ||
        typeof o.everyday_entry_id !== 'string' || !ID.test(o.everyday_entry_id) || o.everyday_entry_id === o.entry_id ||
        typeof o.everyday_pub !== 'string' || !PUB.test(o.everyday_pub) ||
        typeof o.emergency_pub !== 'string' || !PUB.test(o.emergency_pub) || o.emergency_pub === o.everyday_pub ||
        typeof o.logs !== 'boolean') {
      return { ok: false, reason: 'malformed' };
    }
    return { ok: true, order: { ...base, type, everyday_user: o.everyday_user, everyday_entry_id: o.everyday_entry_id,
      everyday_pub: o.everyday_pub, emergency_pub: o.emergency_pub, logs: o.logs } };
  }
  if (type === 'swap-jobs') {
    if (typeof o.everyday_user !== 'string' || !USER.test(o.everyday_user) || o.everyday_user === dest.user ||
        o.everyday_user === 'root' || typeof o.computer !== 'string' || !COMPUTER_FP.test(o.computer) ||
        typeof o.replaces !== 'string' || !COMPUTER_FP.test(o.replaces) || o.replaces === o.computer ||
        typeof o.jobs_ca !== 'string' || !PUB.test(o.jobs_ca)) {
      return { ok: false, reason: 'malformed' };
    }
    return { ok: true, order: { ...base, type, everyday_user: o.everyday_user, jobs_ca: o.jobs_ca, computer: o.computer, replaces: o.replaces } };
  }
  if (type === 'allow-jobs' || type === 'stop-jobs') {
    if (typeof o.everyday_user !== 'string' || !USER.test(o.everyday_user) || o.everyday_user === dest.user ||
        o.everyday_user === 'root' || typeof o.computer !== 'string' || !COMPUTER_FP.test(o.computer)) {
      return { ok: false, reason: 'malformed' };
    }
    if (type === 'stop-jobs') return { ok: true, order: { ...base, type, everyday_user: o.everyday_user, computer: o.computer } };
    if (typeof o.jobs_ca !== 'string' || !PUB.test(o.jobs_ca)) return { ok: false, reason: 'malformed' };
    return { ok: true, order: { ...base, type, everyday_user: o.everyday_user, jobs_ca: o.jobs_ca, computer: o.computer } };
  }
  if (type === 'add-step') {
    const step = validStep(o.step);
    if (!step) return { ok: false, reason: 'malformed' };
    return { ok: true, order: { ...base, type, step } };
  }
  if (type === 'remove-step') {
    if (typeof o.name !== 'string' || !STEP_NAME.test(o.name) || (o.kind !== 'task' && o.kind !== 'export') ||
        (o.kind === 'task' && o.name.startsWith('export-'))) return { ok: false, reason: 'malformed' };
    return { ok: true, order: { ...base, type, kind: o.kind, name: o.name } };
  }
  if (type === 'remove-key') {
    if (typeof o.user !== 'string' || !USER.test(o.user) || typeof o.fp !== 'string' || !FP.test(o.fp)) {
      return { ok: false, reason: 'malformed' };
    }
    return { ok: true, order: { ...base, type, user: o.user, fp: o.fp } };
  }
  return { ok: true, order: { ...base, type } };
}

/** AES-256-GCM with the agent's vault key; the browser opens it with the same key and AAD. */
export function sealForOwner(vaultKey: Uint8Array, aad: string, value: unknown): { ciphertext: string; nonce: string } {
  const nonce = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', vaultKey, nonce);
  c.setAAD(Buffer.from(aad, 'utf8'));
  const body = Buffer.concat([c.update(JSON.stringify(value), 'utf8'), c.final(), c.getAuthTag()]);
  return { ciphertext: body.toString('base64'), nonce: nonce.toString('base64') };
}

export const resultAad = (fingerprint: string, orderId: string) => `wv-broker-result-v1|${fingerprint}|${orderId}`;
export const checkAad = (requestId: string) => `wv-server-check-v1|${requestId}`;

/** What a setup record keeps: enough to run the change check later. No secrets. */
export interface SetupRecord { everyday_entry_id: string; everyday_destination: string; admin_user: string; at: string }

export class SetupRecords {
  constructor(private file: string) {}
  read(): Record<string, SetupRecord> {
    try {
      const v = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      return v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, SetupRecord> : {};
    } catch { return {}; }
  }
  /** Admin entries this computer can check (F5: the server offers only these as due). */
  entries(): string[] { return Object.keys(this.read()).filter((id) => this.get(id) !== undefined); }
  get(adminEntryId: string): SetupRecord | undefined {
    const r = this.read()[adminEntryId];
    return r && typeof r.everyday_entry_id === 'string' && canonicalDestination(r.everyday_destination) ? r : undefined;
  }
  put(adminEntryId: string, rec: SetupRecord): void {
    const all = this.read();
    all[adminEntryId] = rec;
    const tmp = `${this.file}.${randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(all), { mode: 0o600, flag: 'wx' });
    fs.renameSync(tmp, this.file);
  }
}

/** The fixed script, shipped in the package next to dist/. */
export function bundledScript(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return fs.readFileSync(path.join(here, '..', 'packaging', 'server', 'wv-setup.bundled.sh'), 'utf8');
}

type Run = { exitCode: number; stdout: string; stderr: string } | { error: string; code?: string };
export interface ServerRunner {
  serverRun(args: {
    entryId: string; destination: string; purpose: string;
    argv: (publicKey: string) => string[]; input?: string; offer?: 'cert' | 'plain'; timeoutMs?: number; noAsk?: boolean;
    onStdout?: (chunk: Buffer) => string | undefined;
  }): Promise<Run>;
}

/** PASS/FAIL/NOTE lines a script printed, bounded; anything else is dropped. */
function verdictLines(out: string): string[] {
  return out.split('\n').map((l) => l.replace(/[^\x20-\x7e]/g, '').trim())
    .filter((l) => /^(PASS|FAIL|NOTE) /.test(l)).slice(0, 40).map((l) => l.slice(0, 160));
}

function failOf(r: Run, what: string): string {
  if ('error' in r) return `FAIL ${what}: ${r.error.split('\n')[0]!.slice(0, 160)}`;
  const tail = (r.stderr.trim().split('\n').pop() ?? '').replace(/[^\x20-\x7e]/g, '').slice(0, 120);
  return `FAIL ${what} (exit ${r.exitCode}${tail ? ': ' + tail : ''})`;
}

/**
 * Setup, in the order that can never lock the owner out: prepare (adds, removes nothing) ->
 * certificate-only sign-in proven -> finalize (drops the plain admin line) -> status ->
 * plain key refused -> everyday self-test. A failure stops the run where it is.
 */
export async function runSetup(ops: ServerRunner, o: Extract<ServerOrder, { type: 'setup' }>, script: string,
  records?: SetupRecords): Promise<{ ok: boolean; lines: string[] }> {
  const dest = canonicalDestination(o.destination)!;
  const admin = dest.user;
  const sudo = admin === 'root' ? [] : ['sudo', '-n'];
  const lines: string[] = [];
  const purpose = 'Wundervault guided setup';
  let ca = '';
  const step = async (what: string, argv: (pub: string) => string[], extra: { offer?: 'cert' | 'plain'; input?: string; entryId?: string; destination?: string } = {}) => {
    const r = await ops.serverRun({ entryId: extra.entryId ?? o.entry_id, destination: extra.destination ?? o.destination,
      purpose, argv, ...(extra.offer ? { offer: extra.offer } : {}), ...(extra.input !== undefined ? { input: extra.input } : {}) });
    return r;
  };

  const prep = await step('prepare', (pub) => {
    ca = pub;
    if (!PUB.test(pub)) throw new Error('the admin key is not ed25519');
    return [...sudo, 'sh', '-s', '--', 'prepare', admin, o.everyday_user, pub, o.everyday_pub, o.emergency_pub, o.logs ? 'logs' : ''];
  }, { input: script });
  if ('error' in prep || prep.exitCode !== 0) {
    lines.push(...('error' in prep ? [] : verdictLines(prep.stdout)), failOf(prep, 'prepare'));
    return { ok: false, lines };
  }
  lines.push(...verdictLines(prep.stdout));

  const proof = await step('certificate', () => ['echo', 'wv-cert-ok'], { offer: 'cert' });
  if ('error' in proof || proof.exitCode !== 0 || !proof.stdout.includes('wv-cert-ok')) {
    lines.push(failOf(proof, 'admin sign-in with a short-lived certificate'),
      'NOTE nothing was removed: the admin key still signs in as before');
    return { ok: false, lines };
  }
  lines.push('PASS admin signs in with a short-lived certificate');

  const fin = await step('finalize', () => [...sudo, 'sh', '-s', '--', 'finalize', admin, ca], { offer: 'cert', input: script });
  if ('error' in fin || fin.exitCode !== 0) {
    lines.push(...('error' in fin ? [] : verdictLines(fin.stdout)), failOf(fin, 'finalize'));
    return { ok: false, lines };
  }
  lines.push(...verdictLines(fin.stdout));

  const status = await step('status', () => [...sudo, 'sh', '-s', '--', 'status', admin, o.everyday_user], { offer: 'cert', input: script });
  if ('error' in status) lines.push(failOf(status, 'status'));
  else lines.push(...verdictLines(status.stdout));

  const plain = await step('plain', () => ['true'], { offer: 'plain' });
  const refused = !('error' in plain) && plain.exitCode === 255 && /Permission denied \(publickey/.test(plain.stderr);
  lines.push(refused
    ? 'PASS the admin key alone is refused (it works only inside admin access)'
    : !('error' in plain) && plain.exitCode === 0
      ? 'FAIL the admin key still signs in without admin access'
      : failOf(plain, 'could not confirm the admin key alone is refused'));

  const everyday = `${o.everyday_user}@${dest.host}${dest.port === 22 ? '' : ':' + dest.port}`;
  const selftest = [
    'a=$1; h=$(getent passwd "$a" | cut -d: -f6)',
    'echo "PASS everyday key signs in"',
    'if sudo -n true 2>/dev/null; then echo "FAIL the everyday account can use sudo"; else echo "PASS the everyday account cannot use sudo"; fi',
    'if [ -n "$h" ] && ls "$h" >/dev/null 2>&1; then echo "FAIL the everyday account can read the admin home"; else echo "PASS the admin home is closed to the everyday account"; fi',
    `if sudo -n ${SESSION_CHECK} health >/dev/null 2>&1; then echo "PASS health check works"; else echo "FAIL health check"; fi`,
    `if sudo -n ${SESSION_CHECK} report | grep -q '^END$'; then echo "PASS change check works"; else echo "FAIL change check"; fi`,
    `if sudo -n ${SESSION_CHECK} keys | grep -q '^END$'; then echo "PASS key list works"; else echo "FAIL key list"; fi`,
  ].join('\n');
  const day = await step('everyday', () => ['sh', '-c', selftest, 'wv-selftest', admin],
    { entryId: o.everyday_entry_id, destination: everyday });
  if ('error' in day || day.exitCode !== 0) lines.push(...('error' in day ? [] : verdictLines(day.stdout)), failOf(day, 'everyday key'));
  else lines.push(...verdictLines(day.stdout));

  const ok = !lines.some((l) => l.startsWith('FAIL '));
  if (records) {
    try {
      records.put(o.entry_id, { everyday_entry_id: o.everyday_entry_id, everyday_destination: everyday,
        admin_user: admin, at: new Date().toISOString() });
    } catch {
      lines.push('FAIL this computer could not save the setup record, so the change check would not run; run the setup again');
      return { ok: false, lines };
    }
  }
  return { ok, lines };
}

export async function runRemoveOrAccept(ops: ServerRunner, o: Extract<ServerOrder, { type: 'remove-key' | 'accept' }>, script: string):
  Promise<{ ok: boolean; lines: string[] }> {
  const admin = canonicalDestination(o.destination)!.user;
  const sudo = admin === 'root' ? [] : ['sudo', '-n'];
  const argv = o.type === 'remove-key' ? ['remove-key', o.user, o.fp] : ['accept'];
  const r = await ops.serverRun({ entryId: o.entry_id, destination: o.destination,
    purpose: o.type === 'remove-key' ? 'Remove a key the change check found' : 'Accept the server as it is now',
    argv: () => [...sudo, 'sh', '-s', '--', ...argv], input: script });
  if ('error' in r || r.exitCode !== 0) return { ok: false, lines: [...('error' in r ? [] : verdictLines(r.stdout)), failOf(r, o.type)] };
  return { ok: true, lines: verdictLines(r.stdout) };
}

/** Allow or stop one computer's jobs on the everyday account (root, inside admin access). */
export async function runJobsAccess(ops: ServerRunner, o: Extract<ServerOrder, { type: 'allow-jobs' | 'stop-jobs' | 'swap-jobs' }>, script: string):
  Promise<{ ok: boolean; lines: string[] }> {
  const admin = canonicalDestination(o.destination)!.user;
  const sudo = admin === 'root' ? [] : ['sudo', '-n'];
  const argv = o.type === 'allow-jobs' ? ['allow-jobs', o.everyday_user, o.jobs_ca, o.computer]
    : o.type === 'swap-jobs' ? ['swap-jobs', o.everyday_user, o.jobs_ca, o.computer, o.replaces]
      : ['stop-jobs', o.everyday_user, o.computer];
  const r = await ops.serverRun({ entryId: o.entry_id, destination: o.destination,
    purpose: o.type === 'allow-jobs' ? `Allow jobs from computer ${o.computer}`
      : o.type === 'swap-jobs' ? `Move jobs from computer ${o.replaces} to computer ${o.computer}`
        : `Stop jobs from computer ${o.computer}`,
    argv: () => [...sudo, 'sh', '-s', '--', ...argv], input: script });
  if ('error' in r || r.exitCode !== 0) return { ok: false, lines: [...('error' in r ? [] : verdictLines(r.stdout)), failOf(r, o.type)] };
  return { ok: true, lines: verdictLines(r.stdout) };
}

/** SPEC-1.20 C: add or take out a job's step (root, inside admin access). */
export async function runStep(ops: ServerRunner, o: Extract<ServerOrder, { type: 'add-step' | 'remove-step' }>, script: string,
  codeDir?: string): Promise<{ ok: boolean; lines: string[] }> {
  const admin = canonicalDestination(o.destination)!.user;
  const sudo = admin === 'root' ? [] : ['sudo', '-n'];
  let argv: string[];
  if (o.type === 'remove-step') argv = ['remove-step', o.kind, o.name];
  else if (o.step.kind === 'task') {
    argv = ['add-step', 'task', o.step.name, o.step.sha256, Buffer.from(o.step.script, 'utf8').toString('base64'),
      ...(o.step.code ? ['code', o.step.code.sha256] : []), ...(o.step.python ? ['python', ...o.step.python] : []),
      ...(o.step.writes ? ['writes', o.step.writes] : [])];
  }
  else if (o.step.profile === 'folder') argv = ['add-step', 'export', o.step.name, 'folder', o.step.folder];
  else argv = ['add-step', 'export', o.step.name, 'site-wundervault'];
  // G1: the code goes ahead of the script, checked here against the order's fingerprint and file list.
  let input = script;
  if (o.type === 'add-step' && o.step.kind === 'task' && o.step.code) {
    try { input = codePrelude(loadCode(codeDir ?? '', o.step.code)) + script; } catch (e) {
      return { ok: false, lines: [`FAIL add-step: ${(e as Error).message}`] };
    }
  }
  const r = await ops.serverRun({ entryId: o.entry_id, destination: o.destination,
    purpose: o.type === 'remove-step' ? `Take out the job step ${o.name}` : `Add the job step ${o.step.name}`,
    argv: () => [...sudo, 'sh', '-s', '--', ...argv], input,
    // Python packages are downloaded and installed on the server: up to 15 minutes.
    ...(o.type === 'add-step' && o.step.kind === 'task' && o.step.python ? { timeoutMs: 900_000 } : {}) });
  const label = o.type;
  if ('error' in r || r.exitCode !== 0) return { ok: false, lines: [...('error' in r ? [] : verdictLines(r.stdout)), failOf(r, label)] };
  return { ok: true, lines: verdictLines(r.stdout) };
}

/**
 * Keep a sealed answer under the server's 16 KB ciphertext limit: at most `budget` bytes of
 * lines (JSON-escaped), then one line saying how many more there were.
 */
export function fitLines(lines: string[], budget = 9_000): string[] {
  const out: string[] = [];
  let used = 0;
  for (let i = 0; i < lines.length; i++) {
    const n = JSON.stringify(lines[i]).length + 1;
    if (used + n > budget) { out.push(`NOTE and ${lines.length - i} more not shown; the server's own report has them all`); break; }
    out.push(lines[i]!); used += n;
  }
  return out;
}

/** NEW/GONE lines of `wv-check report`, or null when the report did not finish (no END). */
export function parseReport(out: string): string[] | null {
  const lines = out.split('\n').map((l) => l.replace(/[^\x09\x20-\x7e]/g, '').trimEnd());
  if (!lines.includes('END') && !lines.some((l) => l.startsWith('NO-BASELINE'))) return null;
  return fitLines(lines.filter((l) => /^(NEW|GONE)\t/.test(l) || l.startsWith('NO-BASELINE')).map((l) => l.slice(0, 200)));
}

/** Only key summaries, never key bodies; an unfinished list is not a complete inventory. */
export function parseKeys(out: string): string[] | null {
  const lines = out.split('\n').map((l) => l.replace(/[^\x09\x20-\x7e]/g, '').trimEnd());
  if (!lines.includes('END')) return null;
  // Any account name the server has, not only names setup would make (r1 F3): the page offers
  // Remove only for names remove-key accepts. NOTE lines say what the list cannot see (r1 B3).
  return fitLines(lines.filter((l) =>
    /^KEY\t[A-Za-z0-9._][A-Za-z0-9._-]{0,31}\t[0-9a-f]{16}\t[A-Za-z0-9@._:-]{0,60}\t(yes|no)$/.test(l) ||
    /^NOTE\t(skipped-link|unreadable|too-large|other-file|other-command|ca-keys|other-config)(\t[A-Za-z0-9._-]{0,32})?$/.test(l)));
}

/** The caller looks up the record by admin entry; only its everyday key may list keys. */
export async function runListKeys(ops: ServerRunner, rec: SetupRecord | undefined, destination: string):
  Promise<{ ok: boolean; lines: string[] }> {
  if (!rec) return { ok: false, lines: ['FAIL this server is not set up for everyday access yet; run Set up everyday access first'] };
  // The record is kept per key, not per server: list only the server the owner asked about, so a
  // list is never shown under another server's name (r1 F4).
  if (adminDestination(rec) !== destination) {
    return { ok: false, lines: ['FAIL this key was last set up on another server; run Set up everyday access for this one'] };
  }
  const r = await ops.serverRun({ entryId: rec.everyday_entry_id, destination: rec.everyday_destination,
    purpose: 'List the sign-in keys on this server', argv: () => ['sudo', '-n', SESSION_CHECK, 'keys'] });
  if ('error' in r) return { ok: false, lines: [failOf(r, 'list sign-in keys')] };
  const lines = parseKeys(r.stdout);
  if (r.exitCode !== 0 && lines === null) {
    return { ok: false, lines: ['FAIL this server was set up before key listing existed; run Set up everyday access again (it is safe to repeat), then try again'] };
  }
  if (r.exitCode !== 0) return { ok: false, lines: [failOf(r, 'list sign-in keys')] };
  if (lines === null) return { ok: false, lines: [`FAIL the key list did not finish (exit ${r.exitCode})`] };
  // fitLines may have cut the list: say so in the count, never claim the shown part is all (r1 F2).
  const total = (r.stdout.match(/^KEY\t/gm) ?? []).length;
  const shown = lines.filter((l) => l.startsWith('KEY\t')).length;
  return { ok: true, lines: [shown < total ? `PASS listed ${shown} of ${total} sign-in keys (the rest did not fit; remove some and list again)`
    : `PASS listed ${shown} sign-in keys`, ...lines] };
}

/** The admin sign-in of a set-up server ("opc@host[:port]"): the report names its own server (round 2 F2). */
export function adminDestination(rec: SetupRecord): string {
  return rec.admin_user + rec.everyday_destination.slice(rec.everyday_destination.indexOf('@'));
}

/** D14: run the read-only report with the everyday key. */
export async function runChangeCheck(ops: ServerRunner, rec: SetupRecord):
  Promise<{ ok: true; changed: boolean; lines: string[] } | { ok: false; error: string }> {
  const r = await ops.serverRun({ entryId: rec.everyday_entry_id, destination: rec.everyday_destination,
    purpose: 'Wundervault change check after admin access', argv: () => ['sudo', '-n', SESSION_CHECK, 'report'] });
  if ('error' in r) return { ok: false, error: r.error.split('\n')[0]!.slice(0, 160) };
  const lines = r.exitCode === 0 ? parseReport(r.stdout) : null;
  if (!lines) return { ok: false, error: `the report did not finish (exit ${r.exitCode})` };
  return { ok: true, changed: lines.length > 0, lines };
}
