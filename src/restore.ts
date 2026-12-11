/**
 * §6 Restore (SPEC-s6-restore): the copies list beside delivered copies, "Test a copy" on the
 * helper, and `--recover` on the owner's own computer with the vault down. The backup key is
 * only ever held in memory for one test or one recover; nothing here writes it anywhere.
 */
import { createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { Readable } from 'node:stream';
import { Decrypter } from 'age-encryption';
import { type BackupProfile, BACKUP_PROFILES, type CheckSummary, checkCopy } from './backup.js';

export const KIT_INFO = 'wundervault-backup-kit-v1';
export const IDENTITY = /^AGE-SECRET-KEY-PQ-1[02-9AC-HJ-NP-Z]{20,4000}$/;

/** The copies list's tag key, derived from the backup key text. It can't be turned back into the key. */
export function kitKey(identity: string): Buffer {
  return Buffer.from(hkdfSync('sha256', Buffer.from(identity, 'utf8'), Buffer.alloc(0), Buffer.from(KIT_INFO), 32));
}

/** One delivered copy. `job` and `profile` are the ones it was tagged under (a job may be renamed later). */
export interface CopyEntry {
  file: string; sealed_sha256: string; plain_sha256: string; bytes: number; made_at: string;
  job: string; profile: BackupProfile; tag: string;
}
/** `job` / `profile` here are the job's current ones, for reading only; each entry carries its own. */
export interface CopiesList { v: 1; job: string; profile: BackupProfile; copies: CopyEntry[] }

/** HMAC-SHA256(kit key, newline-joined fields). The newline can't occur in any field (names are checked). */
export function copyTag(key: Buffer, e: Omit<CopyEntry, 'tag'>): string {
  return createHmac('sha256', key)
    .update(['wv-copy-v1', e.job, e.profile, e.file, e.sealed_sha256, e.plain_sha256, String(e.bytes), e.made_at].join('\n'))
    .digest('hex');
}

/** Review s6 r1 F3: the job id is in the name, so two jobs with similar names never share a list. */
export const copiesListName = (safe: string, jobId: string) => `${safe}.${jobId.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 12)}.copies.json`;

/** Written to a temp name and renamed, so a reader never sees half a list. */
export function writeCopiesList(folder: string, listName: string, list: CopiesList): void {
  const tmp = path.join(folder, `.${listName}.${randomBytes(6).toString('hex')}.tmp`);
  // Review s6 r2 B1: on disk before the rename, and the rename itself on disk, so a power cut keeps it.
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0), 0o640);
  try { fs.writeSync(fd, JSON.stringify(list, null, 1) + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try { fs.renameSync(tmp, path.join(folder, listName)); } catch (e) { fs.rmSync(tmp, { force: true }); throw e; }
  try { const d = fs.openSync(folder, 'r'); try { fs.fsyncSync(d); } finally { fs.closeSync(d); } } catch { /* not every system syncs a folder */ }
}

// ── opening a copy ─────────────────────────────────────────────────────────

const WRONG_KEY = "This backup key doesn't open this copy";

/**
 * Streams the sealed file open into `out` (created new, 0600; never overwritten). Removes `out` on
 * any failure. Returns the opened bytes' SHA-256 and size.
 */
export async function openCopy(sealed: string, identity: string, out: string,
  room: (n: number) => boolean = () => true): Promise<{ sha256: string; bytes: number }> {
  const d = new Decrypter();
  try { d.addIdentity(identity); } catch { throw new Error('That is not a backup key'); }
  const fd = fs.openSync(out, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0), 0o600);
  const hash = createHash('sha256'); let bytes = 0;
  try {
    const input = Readable.toWeb(fs.createReadStream(sealed)) as unknown as ReadableStream<Uint8Array>;
    let plain: ReadableStream<Uint8Array>;
    try { plain = await d.decrypt(input); } catch (e) {
      throw new Error(/no identity matched/.test(String((e as Error)?.message)) ? WRONG_KEY
        : `the copy is damaged or not a backup copy`);
    }
    const reader = plain.getReader();
    for (;;) {
      let chunk: ReadableStreamReadResult<Uint8Array>;
      try { chunk = await reader.read(); } catch { throw new Error('the copy is damaged (it does not open to the end)'); }
      if (chunk.done) break;
      const b = Buffer.from(chunk.value.buffer, chunk.value.byteOffset, chunk.value.byteLength);
      if (!room(b.length)) throw new Error('not enough disk space to open the copy');
      let off = 0; while (off < b.length) off += fs.writeSync(fd, b, off, b.length - off);
      hash.update(b); bytes += b.length;
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
  } catch (e) {
    try { fs.closeSync(fd); } catch { /* closed */ }
    fs.rmSync(out, { force: true });
    throw e;
  }
  return { sha256: hash.digest('hex'), bytes };
}

// ── Test a copy (helper, owner's one-time order) ───────────────────────────

export const TEST_TMP = /^[0-9a-f]{24}\.test\.tmp$/;

export interface TestResult { ok: boolean; message: string; copy_made_at?: string; bytes?: number }

/**
 * Opens the newest kept sealed copy in the job folder, requires it to match its run record, re-runs
 * the profile's content checks, and deletes everything it opened, whatever happens.
 */
export async function testNewestCopy(opts: {
  jobDir: string; identity: string; profile: BackupProfile; room: (n: number) => boolean;
}): Promise<TestResult> {
  const { jobDir } = opts;
  if (!IDENTITY.test(opts.identity)) return { ok: false, message: 'That is not a backup key' };
  // A test cut short (crash, restart) left its opened file: remove it before anything else.
  for (const n of safeList(jobDir)) if (TEST_TMP.test(n)) fs.rmSync(path.join(jobDir, n), { force: true });
  let newest: { run: string; finished_at: string; sha256: string; bytes: number } | undefined;
  for (const n of safeList(jobDir)) {
    const m = /^([A-Za-z0-9_-]{22})\.age$/.exec(n);
    if (!m) continue;
    try {
      const r = JSON.parse(fs.readFileSync(path.join(jobDir, `${m[1]}.json`), 'utf8')) as Record<string, unknown>;
      const b = r.backup as Record<string, unknown> | undefined;
      if (!b || b.sealed !== true || typeof r.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(r.sha256) ||
          !Number.isSafeInteger(r.bytes) || typeof r.finished_at !== 'string') continue;
      if (!newest || r.finished_at > newest.finished_at) {
        newest = { run: m[1]!, finished_at: r.finished_at, sha256: r.sha256, bytes: r.bytes as number };
      }
    } catch { /* no readable record: not a copy we can vouch for */ }
  }
  if (!newest) return { ok: false, message: 'there is no kept copy to test yet' };
  const made = newest.finished_at.slice(0, 10);
  if (!opts.room(newest.bytes + (1 << 20))) return { ok: false, message: 'not enough disk space to open the copy' };
  const tmp = path.join(jobDir, `${randomBytes(12).toString('hex')}.test.tmp`);
  try {
    const got = await openCopy(path.join(jobDir, `${newest.run}.age`), opts.identity, tmp, opts.room);
    if (got.sha256 !== newest.sha256 || got.bytes !== newest.bytes) {
      return { ok: false, message: `the copy from ${made} opened but is not what was saved` };
    }
    await checkCopy({ file: tmp, bytes: got.bytes, sha256: got.sha256, profile: opts.profile, tmpDir: jobDir, room: opts.room });
    return { ok: true, message: `Opened and checked: copy from ${made}, ${sizeWords(got.bytes)}`, copy_made_at: newest.finished_at, bytes: got.bytes };
  } catch (e) {
    return { ok: false, message: `copy from ${made}: ${(e instanceof Error ? e.message : String(e)).split('\n')[0]!.slice(0, 200)}` };
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

/** Review s6 r1 F5: at helper start, a copy test cut short by a crash leaves no opened file behind. */
export function sweepTestLeftovers(outputDir: string): number {
  let n = 0;
  for (const job of safeList(outputDir)) {
    const d = path.join(outputDir, job);
    for (const f of safeList(d)) if (TEST_TMP.test(f)) { fs.rmSync(path.join(d, f), { force: true }); n++; }
  }
  return n;
}

function safeList(dir: string): string[] { try { return fs.readdirSync(dir); } catch { return []; } }

export function sizeWords(n: number): string {
  if (n < 1024 * 1024) return `${Math.max(1, Math.round(n / 1024))} KB`;
  if (n < 1024 ** 3) return `${Math.round(n / 1024 / 1024)} MB`;
  return `${(n / 1024 ** 3).toFixed(1)} GB`;
}

// ── --recover (owner's computer, vault down) ───────────────────────────────

export interface RecoverIO {
  readKey: () => Promise<string>;
  say: (line: string) => void;
  freeBytes: (dir: string) => number;
}

const RESERVE = 2 ** 30;

const NOT_OURS = "This copy isn't one your helper app made, or the copies list was changed.";

/** Does this key open this copy's header? (Says "wrong key" rather than "not ours" when it doesn't.) */
export async function keyOpens(copyPath: string, identity: string): Promise<boolean> {
  const d = new Decrypter();
  try { d.addIdentity(identity); } catch { return false; }
  const input = Readable.toWeb(fs.createReadStream(copyPath)) as unknown as ReadableStream<Uint8Array>;
  try { const out = await d.decrypt(input); await out.cancel(); return true; }
  catch (e) { return !/no identity matched/.test(String((e as Error)?.message)); }
}

function entryOf(raw: unknown, name: string): CopyEntry | undefined {
  const l = raw as Record<string, unknown>;
  if (!l || l.v !== 1 || !Array.isArray(l.copies)) return undefined;
  return (l.copies as unknown[]).find((x) => !!x && typeof x === 'object' && (x as CopyEntry).file === name) as CopyEntry | undefined;
}

function tagVerifies(e: CopyEntry, identity: string): boolean {
  if (typeof e.job !== 'string' || typeof e.profile !== 'string' || !(BACKUP_PROFILES as readonly string[]).includes(e.profile) ||
      !Number.isSafeInteger(e.bytes) || !/^[0-9a-f]{64}$/.test(String(e.plain_sha256)) ||
      !/^[0-9a-f]{64}$/.test(String(e.sealed_sha256)) || typeof e.made_at !== 'string' ||
      typeof e.tag !== 'string' || !/^[0-9a-f]{64}$/.test(e.tag)) return false;
  const want = copyTag(kitKey(identity), { file: e.file, job: e.job, profile: e.profile, sealed_sha256: e.sealed_sha256,
    plain_sha256: e.plain_sha256, bytes: e.bytes, made_at: e.made_at });
  return timingSafeEqual(Buffer.from(e.tag, 'hex'), Buffer.from(want, 'hex'));
}

/**
 * Finds the copy's entry (in `listPath`, or any *.copies.json beside it) whose tag verifies with the
 * key, and requires the copy's SHA-256 to be the listed one. Throws the owner-facing reason.
 */
export async function verifyListed(copyPath: string, identity: string, listPath?: string): Promise<{ entry: CopyEntry; list: string }> {
  const name = path.basename(copyPath);
  const dir = path.dirname(copyPath);
  const lists = listPath ? [listPath]
    : safeList(dir).filter((n) => n.endsWith('.copies.json') && !n.startsWith('.')).map((n) => path.join(dir, n));
  const read = lists.map((p) => { try { return { p, raw: JSON.parse(fs.readFileSync(p, 'utf8')) as unknown }; } catch { return { p, raw: undefined }; } });
  if (!read.some((x) => x.raw !== undefined)) {
    throw new Error(listPath ? `No copies list at ${listPath} (or it can't be read).`
      : `No copies list beside ${name}. Keep the .copies.json file with your copies, or give it with --copies.`);
  }
  const found = read.map((x) => ({ p: x.p, e: entryOf(x.raw, name) })).filter((x) => x.e);
  if (!found.length) throw new Error(`This copy (${name}) is not in the copies list.`);
  const good = found.find((x) => tagVerifies(x.e!, identity));
  if (!good) {
    // Review s6 r1 F6: say "wrong key" when it is the key, not the list.
    if (!(await keyOpens(copyPath, identity))) throw new Error(WRONG_KEY);
    throw new Error(NOT_OURS);
  }
  if (good.e!.sealed_sha256 !== sha256File(copyPath)) throw new Error(NOT_OURS);
  return { entry: good.e!, list: good.p };
}

function sha256File(p: string): string {
  const h = createHash('sha256'); const fd = fs.openSync(p, 'r');
  try { const b = Buffer.alloc(1 << 20); let n: number; while ((n = fs.readSync(fd, b, 0, b.length, null)) > 0) h.update(b.subarray(0, n)); }
  finally { fs.closeSync(fd); }
  return h.digest('hex');
}

/**
 * Never overwrites: a hard link fails if `out` exists. A drive without hard links (exFAT) gets a
 * rename from the work folder beside it (same drive: atomic, no second copy — review s6 r2 F2), after
 * a last check that nothing appeared there.
 */
function publish(tmp: string, out: string): void {
  try { fs.linkSync(tmp, out); return; } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code !== 'EPERM' && code !== 'ENOTSUP' && code !== 'EOPNOTSUPP' && code !== 'ENOSYS') throw e;
  }
  if (fs.existsSync(out)) throw Object.assign(new Error(`${out} appeared meanwhile`), { code: 'EEXIST' });
  fs.renameSync(tmp, out);
}

/** This boot's id where the system has one (Linux), so a process id from before a restart counts as dead. */
function bootId(): string {
  try { return fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim(); } catch { return ''; }
}

/**
 * Review s6 r1 B2: a recover killed mid-way (power cut, kill -9) left opened plaintext in a work
 * folder. Each holds its process id; one whose process is gone is removed before the next recover.
 */
export function sweepRecoverLeftovers(dir: string): void {
  for (const n of safeList(dir)) {
    if (!/^\.wv-recover-[A-Za-z0-9]{6}$/.test(n)) continue;
    const w = path.join(dir, n);
    try {
      if (!fs.lstatSync(w).isDirectory()) continue;
      let pid = 0;
      try {
        const [p, boot] = fs.readFileSync(path.join(w, 'pid'), 'utf8').trim().split(' ');
        // Review s6 r2 B3: after a restart the same number is another process.
        pid = boot && bootId() && boot !== bootId() ? -1 : Number(p);
      } catch {
        // Killed before it was written, or another recover that just started: only once it's a minute old.
        if (Date.now() - fs.lstatSync(w).mtimeMs < 60_000) continue;
      }
      let alive = false;
      if (Number.isSafeInteger(pid) && pid > 0) { try { process.kill(pid, 0); alive = true; } catch (e) { alive = (e as NodeJS.ErrnoException).code === 'EPERM'; } }
      if (!alive) fs.rmSync(w, { recursive: true, force: true });
    } catch { /* gone */ }
  }
}

/** Returns the process exit code. Nothing is written unless every check before opening passes. */
export async function recover(args: { copy: string; copies?: string; out?: string }, io: RecoverIO): Promise<number> {
  const copy = path.resolve(args.copy);
  try {
    if (!fs.statSync(copy).isFile()) throw new Error('not a file');
  } catch { io.say(`Can't read ${copy}.`); return 2; }
  const listPath = args.copies ? path.resolve(args.copies) : undefined;
  const identity = (await io.readKey()).trim();
  if (!IDENTITY.test(identity)) { io.say('That is not a backup key (it starts AGE-SECRET-KEY-PQ-1).'); return 2; }
  let v: Awaited<ReturnType<typeof verifyListed>>;
  try { v = await verifyListed(copy, identity, listPath); } catch (e) { io.say((e as Error).message); return 3; }
  const ext = v.entry.profile === 'opaque' ? '.file' : '.tgz';
  const out = path.resolve(args.out ?? copy.replace(/\.age$/, '') + ext);
  if (fs.existsSync(out)) { io.say(`${out} already exists; nothing was written. Give another place with --out.`); return 2; }
  const outDir = path.dirname(out);
  // Review s6 r2 F3: a killed earlier recover's work is cleared BEFORE counting free space.
  sweepRecoverLeftovers(outDir);
  if (io.freeBytes(outDir) < v.entry.bytes + RESERVE) {
    io.say(`Not enough free space in ${outDir}: the opened copy needs ${sizeWords(v.entry.bytes)} plus 1 GB to spare.`); return 4;
  }
  const work = fs.mkdtempSync(path.join(outDir, '.wv-recover-'));
  fs.writeFileSync(path.join(work, 'pid'), `${process.pid} ${bootId()}`, { mode: 0o600 });
  const tmp = path.join(work, 'copy');
  const room = (n: number) => io.freeBytes(outDir) >= n + RESERVE / 2;
  try {
    io.say(`Opening ${path.basename(copy)} (from ${v.entry.made_at.slice(0, 16).replace('T', ' ')} UTC)…`);
    const got = await openCopy(copy, identity, tmp, room);
    if (got.sha256 !== v.entry.plain_sha256 || got.bytes !== v.entry.bytes) {
      io.say('The copy opened but is not what was saved. Nothing was written.'); return 3;
    }
    let s: CheckSummary;
    try {
      s = await checkCopy({ file: tmp, bytes: got.bytes, sha256: got.sha256, profile: v.entry.profile, tmpDir: work, room });
    } catch (e) { io.say(`The copy opened but failed its checks: ${(e as Error).message}. Nothing was written.`); return 3; }
    publish(tmp, out);
    io.say(`Opened and checked: ${sizeWords(got.bytes)}` +
      (s.members !== undefined ? `, ${s.members} files, ${s.databases} database(s) ok, ${Object.values(s.rows ?? {}).reduce((a, b) => a + b, 0)} rows` : '') + '.');
    io.say(`Written to ${out} (file mode 600: only you can read it, where the drive keeps permissions).`);
    io.say('To put it back on a server, follow your restore steps (for Wundervault itself: RESTORE.md).');
    return 0;
  } catch (e) {
    io.say(`${(e as Error).message}. Nothing was written.`); return 3;
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}
