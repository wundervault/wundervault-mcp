/**
 * Owner-approved unattended jobs. Definitions and output belong in the helper's own storage,
 * never in an agent's home. Only sealed owner orders may call JobStore.apply.
 */
import { type CheckSummary, type JobBackup, type LastGood, checkCopy, deliver, sealFile, validJobBackup } from './backup.js';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { openSealed } from './broker-update.js';
import { canonicalDestination, type ServerRunner } from './server-setup.js';

export type JobState = 'active' | 'paused' | 'deleted';
export type JobTrigger = 'schedule' | 'run-now' | 'catch-up';
// SPEC-s2: one schedule format for both job kinds, kept in schedule.ts.
import { dueKind as scheduleDueKind, lastSlot, periodMs, validateSchedule, type JobSchedule } from './schedule.js';
export { lastSlot, periodMs, validateSchedule, type JobSchedule };

export interface JobDefinition {
  v: 1;
  /** job-set = an older job held by an agent's route; cjob-set = a computer job (SPEC-computer-jobs). */
  type: 'job-set' | 'cjob-set';
  broker: string;
  order_id: string;
  issued_at: string;
  expires_at: string;
  job_id: string;
  version: number;
  name: string;
  entry_id: string;
  destination: string;
  argv: string[];
  schedule: JobSchedule;
  timeout_s: number;
  /** The command's output is a FILE the helper keeps (a backup), not text. Absent = text job. */
  file?: JobFile;
  /** Computer jobs only: what the owner approved, kept to rebuild and re-check the order. */
  computer?: ComputerJobFields;
}

/** A computer job's own fields (site SPEC-computer-jobs §6). `reply_key` seals answers for the owner. */
export interface ComputerJobFields {
  recipe: 'fetch-file' | 'run-task' | 'export-file';
  arg: string;
  server_id: string;
  host_key: string;
  reply_key: string;
  /** SPEC-stand-in-keys: keys the task uses through stand-ins. `value` never leaves this device. */
  standins?: StandinRef[];
}

/** One approved key for a task: the profile it may be used with, and the value the owner sealed here. */
export interface StandinRef { profile: string; entry_id: string; name: string; generation: number; value: string;
  /** SPEC-1.20 G2, profile web only: the one website the owner approved, and the header the key goes in. */
  host?: string; header?: string }

/** Checks a definition: the sealed order on apply, the stored copy on every read. */
export type JobValidator = (o: unknown, fingerprint: string, nowMs: number) =>
  { ok: true; job: JobDefinition } | { ok: false; reason: string };

/** A file job: at most max_bytes per copy, the last `keep` copies kept. `backup`: checked, sealed, delivered (SPEC-s4). */
export interface JobFile { max_bytes: number; keep: number; backup?: JobBackup }
/** Ceilings only: the agent asks for what the job needs and the owner approves it (owner 11-24). */
export const FILE_MAX_BYTES = 1024 ** 4;          // 1 TiB
export const JOB_MAX_TIMEOUT_S = 6 * 3600;        // 6 hours
export const FILE_MAX_KEEP = 14;

/** Free space a file job must always leave on the helper's drive: max(1 GiB, 5% of the drive). */
export function diskReserve(totalBytes: number): number {
  return Math.max(1024 * 1024 * 1024, Math.floor(totalBytes * 0.05));
}

/** Free and total bytes of the drive holding `dir` (its nearest existing parent). */
export function diskSpace(dir: string): { free: number; total: number } {
  let d = dir;
  for (;;) {
    try {
      const st = fs.statfsSync(d);
      return { free: st.bavail * st.bsize, total: st.blocks * st.bsize };
    } catch (e) {
      const parent = path.dirname(d);
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT' || parent === d) throw e;
      d = parent;
    }
  }
}

export function validJobFile(v: unknown): JobFile | null {
  if (!record(v) || !(exact(v, ['max_bytes', 'keep']) || exact(v, ['max_bytes', 'keep', 'backup']))) return null;
  if (!Number.isInteger(v.max_bytes) || (v.max_bytes as number) < 1 || (v.max_bytes as number) > FILE_MAX_BYTES) return null;
  if (!Number.isInteger(v.keep) || (v.keep as number) < 1 || (v.keep as number) > FILE_MAX_KEEP) return null;
  if (!Object.hasOwn(v, 'backup')) return { max_bytes: v.max_bytes as number, keep: v.keep as number };
  const backup = validJobBackup(v.backup);
  if (!backup) return null;
  return { max_bytes: v.max_bytes as number, keep: v.keep as number, backup };
}

export interface JobRun {
  /** A failed run's last lines, sealed for the owner (only the vault page opens them). */
  error_ciphertext?: string;
  error_nonce?: string;
  run_id: string;
  started_at: string;
  finished_at: string;
  ok: boolean;
  exit_code: number;
  bytes: number;
  trigger: JobTrigger;
  /** Backup jobs (SPEC-s4): what happened to the copy. No names, no content. */
  backup?: { checked: boolean; sealed: boolean; delivered: boolean };
}

export interface LocalJobRun extends JobRun {
  error?: string;
  /** Only the first 1 MiB of the output was kept (review r2 B3): never read it as complete. */
  output_truncated?: boolean;
  /** A failed run's last 20 lines (stdout + stderr, at most 4 KB): sealed before it leaves. */
  tail?: string;
  /** File jobs: SHA-256 of the kept copy (hex). Stays on this computer. */
  sha256?: string;
  /** Backup jobs: the checks' summary (row counts stay here; the next run compares against them). */
  checks?: CheckSummary;
  delivered_name?: string;
}

export interface StoredJob {
  def: JobDefinition;
  agent_id: string;
  state: JobState;
  applied_at: string;
  last_run_at?: string;
  last_scheduled?: string;
  last_run_now_at?: string;
  /** Summaries not yet delivered to the site, oldest first (at most 50). */
  pending_runs?: JobRun[];
}

export interface JobStatus {
  id: string;
  version: number;
  state: JobState;
  run_now: boolean;
}

export interface JobClient {
  getJobs(): Promise<{ jobs: JobStatus[] }>;
  postJobRun(id: string, body: JobRun): Promise<void>;
}

/**
 * The agent supplies its account-specific route, including an everyday/tier-1 preflight.
 * authorize must re-read the entry and approved destinations, not trust the saved definition.
 */
export interface JobRoute extends JobClient {
  agent_id: string;
  ops: ServerRunner;
  outputDir: string;
  authorize(job: JobDefinition): Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Seal a failed run's last lines for the owner (the account's vault key, or a computer job's
   *  reply key, which is why the job is passed). Optional. */
  sealForOwner?(aad: string, value: unknown, job: StoredJob): Promise<{ ciphertext: string; nonce: string }>;
  recordRun(job: StoredJob, run: LocalJobRun): Promise<void>;
  /** A signed local line when the owner pauses, resumes or deletes a job (optional). */
  recordChange?(job: StoredJob, change: 'paused' | 'resumed' | 'deleted'): Promise<void>;
}

const ID = /^[A-Za-z0-9_-]{8,64}$/;
const STATES: readonly JobState[] = ['active', 'paused', 'deleted'];
const KEYS = [
  'v', 'type', 'broker', 'order_id', 'issued_at', 'expires_at', 'job_id', 'version',
  'name', 'entry_id', 'destination', 'argv', 'schedule', 'timeout_s',
];

function record(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

function exact(o: Record<string, unknown>, keys: string[]): boolean {
  return Object.keys(o).length === keys.length && keys.every(k => Object.hasOwn(o, k));
}

function isoMs(v: unknown): number {
  return typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/.test(v)
    ? Date.parse(v) : NaN;
}

export function validateJobOrder(
  o: unknown, fingerprint: string, nowMs: number,
): { ok: true; job: JobDefinition } | { ok: false; reason: string } {
  if (!record(o) || !(exact(o, KEYS) || exact(o, [...KEYS, 'file'])) || o.v !== 1 || o.type !== 'job-set') {
    return { ok: false, reason: 'malformed' };
  }
  if (o.broker !== fingerprint) return { ok: false, reason: 'wrong broker' };
  const issued = isoMs(o.issued_at);
  const expires = isoMs(o.expires_at);
  if (!Number.isFinite(nowMs) || !Number.isFinite(issued) || !Number.isFinite(expires) ||
      expires <= issued || expires - issued > 16 * 60_000) {
    return { ok: false, reason: 'malformed' };
  }
  if (issued > nowMs + 2 * 60_000 || expires <= nowMs) return { ok: false, reason: 'expired' };
  if (![o.order_id, o.job_id, o.entry_id].every(v => typeof v === 'string' && ID.test(v)) ||
      !Number.isInteger(o.version) || (o.version as number) < 1 || (o.version as number) > 1e9 ||
      typeof o.name !== 'string' || !/^[^\p{C}]{1,80}$/u.test(o.name) || o.name.trim() !== o.name) {
    return { ok: false, reason: 'malformed' };
  }
  const destination = canonicalDestination(o.destination);
  if (!destination) return { ok: false, reason: 'bad destination' };
  if (!Array.isArray(o.argv) || o.argv.length < 1 || o.argv.length > 64 ||
      !o.argv.every(v => typeof v === 'string' && v.length >= 1 && v.length <= 4096 && !v.includes('\0')) ||
      o.argv.reduce((n: number, v: string) => n + Buffer.byteLength(v, 'utf8'), 0) > 16 * 1024) {
    return { ok: false, reason: 'bad argv' };
  }
  const checkedSchedule = validateSchedule(o.schedule, nowMs);
  if (!checkedSchedule.ok) return checkedSchedule;
  const schedule = checkedSchedule.schedule;
  if (!Number.isInteger(o.timeout_s) || (o.timeout_s as number) < 10 || (o.timeout_s as number) > JOB_MAX_TIMEOUT_S) {
    return { ok: false, reason: 'bad timeout' };
  }
  // SPEC-s2 check 11: a 15/30-minute job must finish before its next slot. (Older kinds are not
  // re-checked here: jobs already saved must keep loading.)
  if (schedule.kind === 'minutes' && (o.timeout_s as number) * 1000 >= periodMs(schedule)) {
    return { ok: false, reason: 'timeout_s must be shorter than the time between runs' };
  }
  const file = Object.hasOwn(o, 'file') ? validJobFile(o.file) : undefined;
  // Agent jobs keep their 2.7 file block: checked and sealed backups are computer jobs only (SPEC-s4).
  if (file === null || file?.backup) return { ok: false, reason: 'bad file' };
  return {
    ok: true,
    job: {
      v: 1, type: 'job-set', broker: fingerprint,
      order_id: o.order_id as string, issued_at: o.issued_at as string, expires_at: o.expires_at as string,
      job_id: o.job_id as string, version: o.version as number, name: o.name,
      entry_id: o.entry_id as string, destination: destination.text, argv: [...o.argv] as string[],
      schedule, timeout_s: o.timeout_s as number,
      ...(file ? { file } : {}),
    },
  };
}

export function openJobOrder(
  ciphertext: string, nonce: string, key: Uint8Array, fingerprint: string, nowMs: number,
): { ok: true; job: JobDefinition } | { ok: false; reason: string } {
  // JSON can expand a 16 KiB argv to six times its size before base64 encoding.
  const opened = openSealed(ciphertext, nonce, key, fingerprint, 160_000);
  if (!opened.ok) return opened;
  if (opened.value.type !== 'job-set') return { ok: false, reason: 'kind mismatch' };
  return validateJobOrder(opened.value, fingerprint, nowMs);
}

function atomicJson(file: string, value: unknown): void {
  const temporary = `${file}.${randomBytes(12).toString('hex')}.tmp`;
  let fd: number | undefined;
  try {
    fd = fs.openSync(temporary, 'wx', 0o600);
    fs.writeFileSync(fd, JSON.stringify(value));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temporary, file);
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
    try { fs.unlinkSync(temporary); } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
  }
}

/** Longest order life any validator accepts (computer jobs: 25 h) plus the 2-minute issue-time slack. */
const TOMBSTONE_MS = 25 * 3_600_000 + 2 * 60_000;

export class JobStore {
  constructor(private file: string, private validate: JobValidator = validateJobOrder) {}

  /**
   * `gone`: a removed job's last version, kept until its last order's expiry has passed, so a relay
   * that saved an owner-signed order cannot bring a deleted job back by sending it again (review
   * 2026-12-09, owner-key round 1). Pruned on every write after that time.
   */
  private read(): { jobs: Record<string, StoredJob>; gone?: Record<string, { version: number; until: string }> } {
    let value: unknown;
    try {
      value = JSON.parse(fs.readFileSync(this.file, 'utf8'));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') return { jobs: Object.create(null) };
      throw e;
    }
    if (!record(value) || !record(value.jobs) ||
        !(exact(value, ['jobs']) || exact(value, ['jobs', 'gone']) && record(value.gone))) throw new Error('invalid job store');
    const gone: Record<string, { version: number; until: string }> = Object.create(null);
    for (const [id, g] of Object.entries(record(value.gone) ? value.gone : {})) {
      if (!ID.test(id) || !record(g) || !exact(g, ['version', 'until']) || !Number.isInteger(g.version) ||
          !Number.isFinite(isoMs(g.until))) throw new Error('invalid job store');
      gone[id] = { version: g.version as number, until: g.until as string };
    }
    const jobs: Record<string, StoredJob> = Object.create(null);
    for (const [id, raw] of Object.entries(value.jobs)) {
      if (!ID.test(id) || !record(raw) || !record(raw.def) ||
          typeof raw.agent_id !== 'string' || !ID.test(raw.agent_id) ||
          !STATES.includes(raw.state as JobState) || !Number.isFinite(isoMs(raw.applied_at))) {
        throw new Error('invalid job store');
      }
      const checked = this.validate(raw.def, String(raw.def.broker), isoMs(raw.def.issued_at));
      if (!checked.ok || checked.job.job_id !== id) throw new Error('invalid job store');
      for (const key of ['last_run_at', 'last_scheduled', 'last_run_now_at']) {
        if (raw[key] !== undefined && !Number.isFinite(isoMs(raw[key]))) throw new Error('invalid job store');
      }
      if (raw.pending_runs !== undefined && (!Array.isArray(raw.pending_runs) || raw.pending_runs.length > 50 ||
          !raw.pending_runs.every(validRun))) throw new Error('invalid job store');
      jobs[id] = { ...raw, def: checked.job } as unknown as StoredJob;
    }
    return Object.keys(gone).length ? { jobs, gone } : { jobs };
  }

  entries(): [string, StoredJob][] { return Object.entries(this.read().jobs); }
  get(id: string): StoredJob | undefined { return this.read().jobs[id]; }

  apply(def: JobDefinition, agentId: string, now: Date): { ok: true } | { ok: false; reason: string } {
    if (!ID.test(agentId) || !Number.isFinite(now.getTime())) return { ok: false, reason: 'malformed' };
    const checked = this.validate(def, def.broker, now.getTime());
    if (!checked.ok) return checked;
    const all = this.read();
    const old = all.jobs[def.job_id];
    if (old && old.agent_id !== agentId) return { ok: false, reason: 'wrong agent' };
    if (old && old.def.version >= def.version) return { ok: false, reason: 'older version' };
    const tomb = all.gone?.[def.job_id];
    if (tomb && Date.parse(tomb.until) >= now.getTime() && tomb.version >= def.version) return { ok: false, reason: 'deleted' };
    all.jobs[def.job_id] = {
      def: checked.job, agent_id: agentId, state: old?.state ?? 'active', applied_at: now.toISOString(),
      ...(old?.last_run_at ? { last_run_at: old.last_run_at } : {}),
      ...(old?.last_run_now_at ? { last_run_now_at: old.last_run_now_at } : {}),
      ...(old?.pending_runs?.length ? { pending_runs: old.pending_runs } : {}),
    };
    atomicJson(this.file, all);
    return { ok: true };
  }

  setState(id: string, state: JobState): void {
    if (!STATES.includes(state)) throw new Error('invalid job state');
    const all = this.read();
    const job = all.jobs[id];
    if (!job) return;
    // Resumed: runs that fell while paused are not made up (review s2 r2 B3); count from now.
    if (job.state === 'paused' && state === 'active') job.applied_at = new Date().toISOString();
    job.state = state;
    atomicJson(this.file, all);
  }

  remove(id: string): void {
    const all = this.read();
    const job = all.jobs[id];
    if (!job) return;
    delete all.jobs[id];
    // Any order for this job, of ANY earlier version, expires before now + 2 min (issue-time slack) +
    // the longest order life (computer jobs: 25 h): keep the record past that, not just past the latest
    // version's expiry (review r2 F1: an earlier version may outlive the latest one).
    const until = new Date(Math.max(isoMs(job.def.expires_at), Date.now() + TOMBSTONE_MS) + 3600_000).toISOString();
    const gone = { ...(all.gone ?? {}), [id]: { version: job.def.version, until } };
    for (const [k, g] of Object.entries(gone)) if (Date.parse(g.until) < Date.now()) delete gone[k];
    atomicJson(this.file, { jobs: all.jobs, ...(Object.keys(gone).length ? { gone } : {}) });
  }

  recordStart(id: string, at: string, slot?: string, runNow = false): void {
    const all = this.read();
    const job = all.jobs[id];
    if (!job) throw new Error('unknown job');
    job.last_run_at = at;
    if (slot) job.last_scheduled = slot;
    if (runNow) job.last_run_now_at = at;
    atomicJson(this.file, all);
  }

  pending(id: string, run: JobRun): void {
    const all = this.read();
    const job = all.jobs[id];
    if (!job) throw new Error('unknown job');
    // A queue, not one slot: an undelivered summary must never stop the next run (review r2 F1).
    job.pending_runs = [...(job.pending_runs ?? []), publicRun(run)].slice(-50);
    atomicJson(this.file, all);
  }

  delivered(id: string, runId: string): void {
    const all = this.read();
    const job = all.jobs[id];
    if (!job || !job.pending_runs?.some((r) => r.run_id === runId)) return;
    job.pending_runs = job.pending_runs.filter((r) => r.run_id !== runId);
    if (!job.pending_runs.length) delete job.pending_runs;
    atomicJson(this.file, all);
  }
}

function validRun(v: unknown): v is JobRun {
  return record(v) && typeof v.run_id === 'string' && /^[A-Za-z0-9_-]{22}$/.test(v.run_id) &&
    Number.isFinite(isoMs(v.started_at)) && Number.isFinite(isoMs(v.finished_at)) &&
    typeof v.ok === 'boolean' && Number.isInteger(v.exit_code) &&
    (v.exit_code as number) >= -1 && (v.exit_code as number) <= 255 &&
    Number.isSafeInteger(v.bytes) && (v.bytes as number) >= 0 &&
    ['schedule', 'run-now', 'catch-up'].includes(v.trigger as string) &&
    ((v.error_ciphertext === undefined && v.error_nonce === undefined) ||
      (typeof v.error_ciphertext === 'string' && v.error_ciphertext.length <= 8192 && typeof v.error_nonce === 'string')) &&
    (v.backup === undefined || (record(v.backup) && exact(v.backup, ['checked', 'sealed', 'delivered']) &&
      Object.values(v.backup).every((x) => typeof x === 'boolean')));
}

/** Do not accidentally send the local error (or future local-only fields) to the site. */
function publicRun(run: JobRun): JobRun {
  return {
    run_id: run.run_id, started_at: run.started_at, finished_at: run.finished_at,
    ok: run.ok, exit_code: run.exit_code, bytes: run.bytes, trigger: run.trigger,
    ...(run.error_ciphertext && run.error_nonce ? { error_ciphertext: run.error_ciphertext, error_nonce: run.error_nonce } : {}),
    ...(run.backup ? { backup: { checked: run.backup.checked === true, sealed: run.backup.sealed === true, delivered: run.backup.delivered === true } } : {}),
  };
}

/** The last lines of a failed run for its owner: 20 lines, at most 4 KB, printable text only. */
export function failureTail(stdout: string, stderr: string, error?: string): string {
  const text = [stdout, stderr, error ? `helper: ${error}` : ''].filter(Boolean).join('\n')
    .replace(/[^\x09\x0a\x20-\x7e\u00a0-\uffff]/g, '');
  const lines = text.split('\n').filter((l) => l.trim() !== '').slice(-20).join('\n');
  return Buffer.from(lines, 'utf8').subarray(-4096).toString('utf8');
}

export function dueKind(job: StoredJob, now: Date): 'schedule' | 'catch-up' | null {
  return scheduleDueKind(job, now);
}

function privateDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(dir);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('invalid job output directory');
  // Someone else's folder is refused, never adopted: chmod would not take it back (review r2 F1).
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) throw new Error('job output directory has the wrong owner');
  fs.chmodSync(dir, 0o700);
}

function pruneOutput(dir: string, current: string, ext = 'out', keep = 5): void {
  const files = fs.readdirSync(dir).filter(name => new RegExp(`^[A-Za-z0-9_-]{22}\\.${ext}$`).test(name));
  files.sort((a, b) => {
    if (a === `${current}.${ext}`) return -1;
    if (b === `${current}.${ext}`) return 1;
    return fs.statSync(path.join(dir, b)).mtimeMs - fs.statSync(path.join(dir, a)).mtimeMs ||
      b.localeCompare(a);
  });
  for (const name of files.slice(keep)) {
    fs.unlinkSync(path.join(dir, name));
    const metadata = path.join(dir, name.slice(0, -(ext.length + 1)) + '.json');
    try { fs.unlinkSync(metadata); } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
  }
}

/**
 * serverRun remains the signing/host-approval gate. The route must additionally refuse admin
 * and tier-2 entries even if an unrelated interactive approval is currently open.
 */
export async function runJob(
  ops: ServerRunner, job: StoredJob, trigger: JobTrigger, outputDir: string,
  nowFn: () => Date = () => new Date(),
  space: (dir: string) => { free: number; total: number } = diskSpace,
): Promise<LocalJobRun> {
  const def = job.def;
  if (!ID.test(def.job_id)) throw new Error('invalid job id');
  if (def.file) return runFileJob(ops, job, trigger, outputDir, nowFn, space);
  const runId = randomBytes(16).toString('base64url');
  const started = nowFn().toISOString();
  let stdout = '';
  let stderr = '';
  let exitCode = -1;
  let error: string | undefined;
  try {
    const result = await ops.serverRun({
      entryId: def.entry_id, destination: def.destination, purpose: `job: ${def.name}`,
      argv: () => [...def.argv], timeoutMs: def.timeout_s * 1000,
      // Nobody is there to answer: a server not yet approved for this key refuses at once (r1 B4).
      noAsk: true,
    });
    if ('error' in result) error = result.error;
    else {
      stdout = result.stdout;
      stderr = result.stderr ?? '';
      if (Number.isInteger(result.exitCode) && result.exitCode >= 0 && result.exitCode <= 255) {
        exitCode = result.exitCode;
      } else error = 'invalid exit code';
    }
  } catch (e) {
    error = e instanceof Error ? e.message : String(e);
  }
  const output = Buffer.from(stdout, 'utf8');
  const run: LocalJobRun = {
    run_id: runId, started_at: started, finished_at: nowFn().toISOString(),
    ok: error === undefined && exitCode === 0, exit_code: error === undefined ? exitCode : -1,
    bytes: output.length, trigger,
    ...(error !== undefined ? { error: error.split(/\r?\n/)[0]!.slice(0, 500) } : {}),
    ...(output.length > 1024 * 1024 ? { output_truncated: true } : {}),
  };
  if (!run.ok) run.tail = failureTail(stdout, stderr, run.error);
  // The command HAS run: a full disk while keeping its output must not lose the run from the
  // log and the site (review r1 F4). The run is still returned, saying the output was not kept.
  try {
    privateDir(outputDir);
    const dir = path.join(outputDir, def.job_id);
    privateDir(dir);
    fs.writeFileSync(path.join(dir, `${runId}.out`), output.subarray(0, 1024 * 1024), { mode: 0o600, flag: 'wx' });
    atomicJson(path.join(dir, `${runId}.json`), run);
    pruneOutput(dir, runId);
  } catch (e) {
    run.error = `${run.error ? run.error + '; ' : ''}output not kept: ${(e instanceof Error ? e.message : String(e)).split(/\r?\n/)[0]!.slice(0, 200)}`;
  }
  return run;
}

/**
 * A file job: stdout streams into ONE file this helper names (never a name the server sends),
 * in the job's private folder, never held in memory. It stops at max_bytes or before the drive
 * falls below the reserve; a copy counts only when the command exits 0. Not encrypted while it
 * stays on this computer (owner 11-24): the folder is the helper's own, agents can't read it.
 */
async function runFileJob(
  ops: ServerRunner, job: StoredJob, trigger: JobTrigger, outputDir: string,
  nowFn: () => Date, space: (dir: string) => { free: number; total: number },
): Promise<LocalJobRun> {
  const def = job.def;
  const file = def.file!;
  const runId = randomBytes(16).toString('base64url');
  const started = nowFn().toISOString();
  const dir = path.join(outputDir, def.job_id);
  const part = path.join(dir, `${runId}.part`);
  let fd: number | undefined;
  let bytes = 0;
  let stopped: string | undefined;
  const hash = createHash('sha256');
  let stderr = '';
  let exitCode = -1;
  let error: string | undefined;
  const roomFor = (n: number): boolean => {
    const { free, total } = space(dir);
    return free - n >= diskReserve(total);
  };
  try {
    privateDir(outputDir);
    privateDir(dir);
    // A run cut off by a crash or restart left its partial copy: one run per job at a time, so
    // any .part here now is dead.
    for (const name of fs.readdirSync(dir)) {
      if (/^[A-Za-z0-9_-]{22}\.part$/.test(name)) fs.unlinkSync(path.join(dir, name));
      // Review r1 B1 (SPEC-s4): a crash mid-check or mid-seal left a plain copy or a temporary
      // database; with sealing on, no plain copy may outlive its run.
      // SPEC-s6: a "Test a copy" cut short left its opened file.
      if (file.backup && (/^[A-Za-z0-9_-]{22}\.file$/.test(name) || /^[0-9a-f]{24}\.db\.tmp$/.test(name) || /^[0-9a-f]{24}\.test\.tmp$/.test(name))) {
        fs.unlinkSync(path.join(dir, name));
      }
    }
    if (!roomFor(0)) throw new Error('not enough disk space on the helper’s computer');
    fd = fs.openSync(part, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL |
      (fs.constants.O_NOFOLLOW ?? 0), 0o600);
    const out = fd;
    const result = await ops.serverRun({
      entryId: def.entry_id, destination: def.destination, purpose: `job: ${def.name}`,
      argv: () => [...def.argv], timeoutMs: def.timeout_s * 1000, noAsk: true,
      onStdout: (chunk) => {
        if (bytes + chunk.length > file.max_bytes) {
          return stopped = `stopped: the file is bigger than its limit (${file.max_bytes} bytes)`;
        }
        // Before EVERY write: another program may be filling the same drive (review r1 F3).
        if (!roomFor(chunk.length)) return stopped = 'stopped: not enough disk space on the helper’s computer';
        try {
          let off = 0;
          while (off < chunk.length) off += fs.writeSync(out, chunk, off, chunk.length - off);
        } catch (e) {
          const code = (e as NodeJS.ErrnoException).code;
          return stopped = code === 'ENOSPC' || code === 'EDQUOT'
            ? 'stopped: not enough disk space on the helper’s computer'
            : `stopped: could not write the file (${code ?? 'error'})`;
        }
        hash.update(chunk);
        bytes += chunk.length;
        return undefined;
      },
    });
    if ('error' in result) error = result.error;
    else {
      stderr = result.stderr ?? '';
      if (stopped) error = stopped;
      else if (Number.isInteger(result.exitCode) && result.exitCode >= 0 && result.exitCode <= 255) exitCode = result.exitCode;
      else error = 'invalid exit code';
    }
  } catch (e) {
    error = e instanceof Error ? e.message : String(e);
  }
  const run: LocalJobRun = {
    run_id: runId, started_at: started, finished_at: nowFn().toISOString(),
    ok: error === undefined && exitCode === 0, exit_code: error === undefined ? exitCode : -1,
    bytes, trigger,
    ...(error !== undefined ? { error: error.split(/\r?\n/)[0]!.slice(0, 500) } : {}),
  };
  try {
    if (fd !== undefined) { if (run.ok) fs.fsyncSync(fd); fs.closeSync(fd); fd = undefined; }
    if (run.ok && file.backup) {
      run.sha256 = hash.digest('hex');
      fs.renameSync(part, path.join(dir, `${runId}.file`));
      await keepBackup(run, def, file, dir, stderr, nowFn, roomFor);
    } else if (run.ok) {
      run.sha256 = hash.digest('hex');
      fs.renameSync(part, path.join(dir, `${runId}.file`));
      atomicJson(path.join(dir, `${runId}.json`), run);
      // The new copy is kept: a failure removing OLD copies must never undo it (review r1 F4).
      try { pruneOutput(dir, runId, 'file', file.keep); } catch { /* the next run tries again */ }
    }
  } catch (e) {
    run.ok = false;
    run.exit_code = -1;
    // A backup check that failed is the run's reason, said as it is (SPEC-s4 check 4).
    run.error = (e as { check?: boolean }).check ? (e as Error).message
      : `${run.error ? run.error + '; ' : ''}file not kept: ${(e instanceof Error ? e.message : String(e)).split(/\r?\n/)[0]!.slice(0, 200)}`;
    delete run.sha256;
    try { fs.unlinkSync(path.join(dir, `${runId}.file`)); } catch { /* not there */ }
    if (file.backup && !run.backup?.sealed) { try { fs.unlinkSync(path.join(dir, `${runId}.age`)); } catch { /* not there */ } }
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* closed */ } }
    if (!run.ok) { try { fs.unlinkSync(part); } catch { /* never made, or already gone */ } }
  }
  // Stdout is the file: the owner's error details carry only stderr and the reason.
  if (!run.ok) run.tail = failureTail('', stderr, run.error);
  return run;
}

/** The newest copy that passed its checks (sealed, delivered or not), from this job's folder. */
function lastGood(dir: string, except: string): LastGood | undefined {
  let best: LastGood | undefined;
  for (const name of fs.readdirSync(dir)) {
    if (!/^[A-Za-z0-9_-]{22}\.json$/.test(name) || name === `${except}.json`) continue;
    try {
      const r = JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8')) as LocalJobRun;
      if (!r.checks || typeof r.sha256 !== 'string' || !Number.isSafeInteger(r.bytes)) continue;
      if (!best || r.finished_at > best.finished_at) {
        best = { bytes: r.bytes, sha256: r.sha256, finished_at: r.finished_at, ...(r.checks.rows ? { rows: r.checks.rows } : {}) };
      }
    } catch { /* unreadable record: not a baseline */ }
  }
  return best;
}

/**
 * SPEC-s4: the plain copy is checked, then sealed; only the sealed copy is kept. A failed check
 * fails the run and removes the copy (earlier copies untouched). Delivery failing keeps the sealed
 * copy and fails the run "kept, not delivered" (D4).
 */
async function keepBackup(run: LocalJobRun, def: JobDefinition, file: JobFile, dir: string, stderr: string,
  nowFn: () => Date, room: (n: number) => boolean): Promise<void> {
  const b = file.backup!;
  const plain = path.join(dir, `${run.run_id}.file`);
  const sealed = path.join(dir, `${run.run_id}.age`);
  run.backup = { checked: false, sealed: false, delivered: false };
  try {
    const m = def.computer?.recipe === 'fetch-file' ? /^wv-job: file-mtime (\d{9,11})$/m.exec(stderr) : null;
    // Review r1 B3: a collected file's age is required; an old dispatcher that doesn't send it fails the run.
    if (def.computer?.recipe === 'fetch-file' && !m) {
      throw Object.assign(new Error("the server didn't say how old the file is: update Wundervault on the server"), { check: true });
    }
    const ageDays = m ? (nowFn().getTime() / 1000 - Number(m[1])) / 86400 : undefined;
    try {
      run.checks = await checkCopy({ file: plain, bytes: run.bytes, sha256: run.sha256!, profile: b.profile,
        last: lastGood(dir, run.run_id), ...(ageDays !== undefined ? { ageDays } : {}),
        ...(b.stale_days ? { staleDays: b.stale_days } : {}), tmpDir: dir, room });
    } catch (e) {
      throw Object.assign(new Error((e instanceof Error ? e.message : String(e)).split('\n')[0]!.slice(0, 300)), { check: true });
    }
    run.backup.checked = true;
    // Review r1 B2: room for the sealed copy (a little bigger than the plain one) before writing it.
    if (!room(run.bytes + Math.ceil(run.bytes / 65536) * 16 + (1 << 20))) {
      throw Object.assign(new Error('not enough disk space to seal the backup'), { check: true });
    }
    await sealFile(plain, sealed, b.recipient);
    run.backup.sealed = true;
  } finally {
    try { fs.unlinkSync(plain); } catch { /* gone */ }
  }
  if (b.deliver_to) {
    try {
      run.delivered_name = deliver({ sealed, jobDir: dir, folder: b.deliver_to, jobName: def.name, keep: file.keep, now: nowFn(),
        plainSha256: run.sha256!, bytes: run.bytes, profile: b.profile, kitKey: b.kit_key });
      run.backup.delivered = true;
    } catch (e) {
      run.ok = false;
      run.error = `kept, not delivered: ${(e instanceof Error ? e.message : String(e)).split('\n')[0]!.slice(0, 200)}`;
    }
  }
  atomicJson(path.join(dir, `${run.run_id}.json`), run);
  try { pruneOutput(dir, run.run_id, 'age', file.keep); } catch { /* the next run tries again */ }
}

const jobLock = (id: string) => `job:${id}`;
// One run at a time per SERVER, whichever account a job signs in as (review r2 F4).
const destinationLock = (destination: string) => `job-destination:${destination.slice(destination.indexOf('@') + 1)}`;

/**
 * Call once per scheduler tick with a shared running set. A failed state refresh runs jobs as
 * last known (a site outage must not stop backups).
 * Pending summaries are retried before another run; a run is never repeated to retry its post.
 */
export async function runDue(args: {
  store: JobStore; routes: JobRoute[]; now: Date; running: Set<string>;
  nowFn?: () => Date;
}): Promise<void> {
  const { store, routes, now, running } = args;
  const tasks: Promise<void>[] = [];
  for (const route of routes) {
    for (const [id, job] of store.entries()) {
      if (job.agent_id !== route.agent_id || !job.pending_runs?.length || running.has(jobLock(id))) continue;
      for (const pendingRun of job.pending_runs) {
        try {
          await route.postJobRun(id, publicRun(pendingRun));
          store.delivered(id, pendingRun.run_id);
        } catch (e) {
          // The site said no (e.g. a helper clock far off): drop it rather than retry forever
          // (review r2 B2). Anything else (site down): keep it and try again next tick.
          const status = (e as { status?: number }).status;
          if (typeof status === 'number' && status >= 400 && status < 500 && status !== 408 && status !== 429) {
            store.delivered(id, pendingRun.run_id);
          } else break;
        }
      }
    }
    // The site down must not stop a backup (review r1 B1): with no answer, jobs run as last
    // known. A pause or delete made meanwhile applies on the first answer after.
    let statuses: JobStatus[] | null;
    try { statuses = (await route.getJobs()).jobs; } catch { statuses = null; }
    const remote = new Map((statuses ?? []).map(status => [status.id, status]));
    for (const [id, saved] of store.entries()) {
      if (saved.agent_id !== route.agent_id) continue;
      let status = remote.get(id);
      if (statuses === null) {
        status = { id, version: saved.def.version, state: saved.state, run_now: false };
      } else if (!status) {
        // Missing from a list the site DID send: deleted (its record may be past the site's
        // seven days), so it is dropped here too (review r1 F2). Only ever stops a job.
        status = { id, version: saved.def.version, state: 'deleted', run_now: false };
      }
      const before = saved.state;
      if (status.state === 'deleted' && status.version >= saved.def.version) {
        store.setState(id, 'deleted');
      } else if (status.version === saved.def.version && STATES.includes(status.state)) {
        store.setState(id, status.state);
      } else continue;
      const job = store.get(id)!;
      if (job.state !== before && route.recordChange) {
        const change = job.state === 'deleted' ? 'deleted' : job.state === 'paused' ? 'paused' : 'resumed';
        try { await route.recordChange(job, change); } catch { /* the log write must not stop jobs */ }
      }
      if (job.state === 'deleted') {
        if (!running.has(jobLock(id)) && !job.pending_runs?.length) store.remove(id);
        continue;
      }
      if (job.state !== 'active' ||
          running.has(jobLock(id)) || running.has(destinationLock(job.def.destination))) continue;
      const slot = lastSlot(now, job.def.schedule, job.applied_at);
      const scheduled = dueKind(job, now);
      const lastNow = job.last_run_now_at ? Date.parse(job.last_run_now_at) : -Infinity;
      const runNow = status.run_now === true && now.getTime() - lastNow >= 10 * 60_000;
      const trigger: JobTrigger | null = runNow ? 'run-now' : scheduled;
      if (!trigger) continue;
      // Reserve both locks and persist the slot BEFORE yielding or starting SSH.
      running.add(jobLock(id));
      running.add(destinationLock(job.def.destination));
      try {
        store.recordStart(id, now.toISOString(), slot?.toISOString(), runNow);
      } catch (e) {
        running.delete(jobLock(id));
        running.delete(destinationLock(job.def.destination));
        throw e;
      }
      tasks.push((async () => {
        try {
          const allowed = await route.authorize(job.def);
          const ops: ServerRunner = allowed.ok ? route.ops : {
            serverRun: async () => ({ error: allowed.reason }),
          };
          const run = await runJob(ops, job, trigger, route.outputDir, args.nowFn);
          // This is the account's signed activity-log append, including the outcome.
          // The command HAS run. Neither a log append nor a local write that fails (a full disk)
          // may stop the site hearing of it, so the summary goes out FIRST and is kept locally
          // only if it could not be sent (review r2 F2).
          try { await route.recordRun(job, run); } catch { /* the site summary still goes */ }
          // The owner sees why it failed, in the vault only: the site carries bytes it can't read.
          if (!run.ok && run.tail && route.sealForOwner) {
            try {
              const sealed = await route.sealForOwner(`wv-job-error-v1|${id}|${run.run_id}`, { v: 1, job_id: id, run_id: run.run_id, tail: run.tail }, job);
              run.error_ciphertext = sealed.ciphertext; run.error_nonce = sealed.nonce;
            } catch { /* the summary still goes, without details */ }
          }
          try {
            await route.postJobRun(id, publicRun(run));
          } catch (e) {
            const status = (e as { status?: number }).status;
            const refused = typeof status === 'number' && status >= 400 && status < 500 && status !== 408 && status !== 429;
            if (!refused) { try { store.pending(id, run); } catch { /* nowhere left to keep it */ } }
          }
          const current = store.get(id);
          if (current?.state === 'deleted' && !current.pending_runs?.length) store.remove(id);
        } finally {
          running.delete(jobLock(id));
          running.delete(destinationLock(job.def.destination));
        }
      })());
    }
  }
  // Observe every task even if one fails; none may outlive the scheduler's error handling.
  const results = await Promise.allSettled(tasks);
  const failed = results.find((result): result is PromiseRejectedResult => result.status === 'rejected');
  if (failed) throw failed.reason;
}
