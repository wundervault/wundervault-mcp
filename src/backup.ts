/**
 * Backups (SPEC-s4-backups): a file job's copy is checked, sealed to the owner's post-quantum age
 * recipient, and optionally delivered to one folder. Built-in checks only: nothing the server, an
 * agent or the owner supplies runs as the helper's account.
 */
import { createHash, randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGunzip } from 'node:zlib';
import { Encrypter } from 'age-encryption';
import { bech32 } from '@scure/base';
import { type CopyEntry, copiesListName, copyTag, writeCopiesList } from './restore.js';

export const BACKUP_PROFILES = ['site-wundervault', 'sqlite-tar', 'opaque'] as const;
export type BackupProfile = typeof BACKUP_PROFILES[number];

export interface JobBackup {
  recipient: string;
  profile: BackupProfile;
  deliver_to?: string;
  stale_days?: number;
  /** SPEC-s6: base64 of HKDF(backup key) — tags the copies list so `--recover` can trust it. */
  kit_key: string;
}

/** The hybrid ML-KEM-768 + X25519 recipient (age v1.3 `age1pq1…`, bech32). Nothing weaker is taken. */
const RECIPIENT = /^age1pq1[02-9ac-hj-np-z]{1000,3000}$/;
export const DELIVER = /^\/(?:[A-Za-z0-9._ -]+\/)*[A-Za-z0-9._ -]+$/;

export function validJobBackup(v: unknown): JobBackup | null {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const allowed = ['recipient', 'profile', 'deliver_to', 'stale_days', 'kit_key'];
  if (Object.keys(o).some((k) => !allowed.includes(k))) return null;
  if (typeof o.recipient !== 'string' || !RECIPIENT.test(o.recipient)) return null;
  // Review r1 F4: the checksum too, so a damaged key is refused with the order, not at 3 AM.
  try {
    const d = bech32.decode(o.recipient as `${string}1${string}`, false);
    // Review r2 F4: an ML-KEM-768 + X25519 recipient is exactly 1,216 bytes.
    if (d.prefix !== 'age1pq' || bech32.fromWords(d.words).length !== 1216) return null;
  } catch { return null; }
  if (typeof o.profile !== 'string' || !(BACKUP_PROFILES as readonly string[]).includes(o.profile)) return null;
  // SPEC-s6: required; 32 bytes, canonical base64.
  if (typeof o.kit_key !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(o.kit_key) ||
      Buffer.from(o.kit_key, 'base64').toString('base64') !== o.kit_key) return null;
  const out: JobBackup = { recipient: o.recipient, profile: o.profile as BackupProfile, kit_key: o.kit_key };
  if (Object.hasOwn(o, 'deliver_to')) {
    const d = o.deliver_to;
    if (typeof d !== 'string' || d.length > 1024 || !DELIVER.test(d) ||
        d.split('/').some((s) => s === '.' || s === '..')) return null;
    out.deliver_to = d;
  }
  if (Object.hasOwn(o, 'stale_days')) {
    if (!Number.isInteger(o.stale_days) || (o.stale_days as number) < 1 || (o.stale_days as number) > 30) return null;
    out.stale_days = o.stale_days as number;
  }
  return out;
}

// ── checks ─────────────────────────────────────────────────────────────────

export interface CheckSummary {
  profile: BackupProfile;
  members?: number;
  databases?: number;
  /** "<member>:<table>" → rows. Kept on this computer, compared by the next run. */
  rows?: Record<string, number>;
}
export interface LastGood { bytes: number; sha256: string; finished_at: string; rows?: Record<string, number> }

const MAX_MEMBERS = 10_000;
const MAX_EXPANDED = 64 * 2 ** 30;
const MAX_SUMS = 1 << 20;

const norm = (n: string) => n.replace(/^(?:\.\/)+/, '').replace(/\/+$/, '');
/** A relative name of plain segments: no absolute path, no `..`/`.` segment, no empty segment, no NUL or backslash. */
function plainName(n: string, dir = false): boolean {
  if (!n || n.length > 1024 || n.includes('\0') || n.includes('\\') || n.startsWith('/')) return false;
  const m = norm(n);
  if (m === '' || m === '.') return dir;          // the archive's own top folder ("./")
  return m.split('/').every((p) => p !== '' && p !== '..' && p !== '.');
}

function field(b: Buffer, off: number, len: number): string {
  const s = b.subarray(off, off + len); const z = s.indexOf(0);
  return (z === -1 ? s : s.subarray(0, z)).toString('utf8');
}
function octal(b: Buffer, off: number, len: number): number {
  if (b[off]! & 0x80) throw new Error('a member is too large to read');
  const t = field(b, off, len).trim();
  if (!/^[0-7]*$/.test(t)) throw new Error('the archive is damaged');
  return t ? parseInt(t, 8) : 0;
}

interface Member { name: string; sha256: string; sqlite?: string }

/**
 * Reads a gzip tar once, streaming: names checked, each regular member hashed, SQLite members copied
 * to temp files in `tmpDir` (for the integrity check), SHA256SUMS kept in memory (≤ 1 MiB).
 */
async function readTar(file: string, tmpDir: string, room: (n: number) => boolean):
  Promise<{ members: Member[]; sums?: string }> {
  type Cur = { name: string; left: number; pad: number; hash: ReturnType<typeof createHash>; head: Buffer;
    fd?: number; tmp?: string; keep?: Buffer[]; kind: 'file' | 'skip' | 'longname' | 'pax' };
  const members: Member[] = []; let sums: string | undefined;
  let buf: Buffer = Buffer.alloc(0); let expanded = 0; let entries = 0;
  let cur = null as Cur | null;
  const now = () => cur as Cur | null;
  let longName: string | undefined; let paxPath: string | undefined; let ended = false;
  const finish = () => {
    if (!cur) return;
    if (cur.kind === 'longname') longName = Buffer.concat(cur.keep!).toString('utf8').replace(/\0+$/, '');
    else if (cur.kind === 'pax') {
      const m = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(Buffer.concat(cur.keep!).toString('utf8'));
      if (m) paxPath = m[1];
    } else if (cur.kind === 'file') {
      if (cur.fd !== undefined) { fs.closeSync(cur.fd); cur.fd = undefined; }
      const name = norm(cur.name);
      if (name === 'SHA256SUMS') sums = Buffer.concat(cur.keep ?? []).toString('utf8');
      members.push({ name, sha256: cur.hash.digest('hex'), ...(cur.tmp ? { sqlite: cur.tmp } : {}) });
    }
    cur = null;
  };
  const header = (h: Buffer) => {
    if (h.every((x) => x === 0)) { ended = true; return; }
    const sum = octal(h, 148, 8);
    let s = 0; for (let i = 0; i < 512; i++) s += (i >= 148 && i < 156) ? 32 : h[i]!;
    if (s !== sum) throw new Error('the archive is damaged');
    const type = String.fromCharCode(h[156]! || 48);
    let name = field(h, 0, 100);
    const prefix = field(h, 345, 155);
    if (field(h, 257, 5) === 'ustar' && prefix) name = prefix + '/' + name;
    if (type !== 'L' && type !== 'x' && type !== 'g') { if (longName) name = longName; if (paxPath) name = paxPath; longName = undefined; paxPath = undefined; }
    const size = octal(h, 124, 12);
    const pad = (512 - (size % 512)) % 512;
    const base = { left: size, pad, hash: createHash('sha256'), head: Buffer.alloc(0), name };
    if (type === 'L' || type === 'x') {
      if (size > 65536) throw new Error('the archive is damaged');
      cur = { ...base, kind: type === 'L' ? 'longname' : 'pax', keep: [] }; return;
    }
    // Review r2 F1: a global header can rename the members after it; ours never make one.
    if (type === 'g') throw new Error('the archive has a global header, which a backup should not need');
    if (!plainName(name, type === '5')) throw new Error('the archive has a member with an unsafe name');
    // Review r1 F3: folders count toward the member limit too.
    if (++entries > MAX_MEMBERS) throw new Error('the archive has too many members');
    if (type === '5') { if (size) throw new Error('the archive is damaged'); return; }
    if (type !== '0' && type !== '7') throw new Error('the archive has a link or a special file');
    expanded += size;
    if (expanded > MAX_EXPANDED) throw new Error('the archive expands too far');
    cur = { ...base, kind: 'file', ...(norm(name) === 'SHA256SUMS' ? { keep: [] } : {}) };
    if (norm(name) === 'SHA256SUMS' && size > MAX_SUMS) throw new Error('SHA256SUMS is too large');
  };
  const body = (chunk: Buffer) => {
    const c = cur!;
    if (c.kind === 'file') {
      c.hash.update(chunk);
      if (c.keep) c.keep.push(chunk);
      if (c.head.length < 16) {
        const before = c.head.length;
        c.head = Buffer.concat([c.head, chunk.subarray(0, 16 - before)]);
        if (c.head.length === 16 && c.head.toString('latin1') === 'SQLite format 3\0') {
          c.tmp = path.join(tmpDir, `${randomBytes(12).toString('hex')}.db.tmp`);
          c.fd = fs.openSync(c.tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0), 0o600);
          // the member's first bytes that came in earlier chunks
          if (before) fs.writeSync(c.fd, c.head.subarray(0, before));
        }
      }
      if (c.fd !== undefined) {
        if (!room(chunk.length)) throw new Error('not enough disk space to check the backup');
        let off = 0; while (off < chunk.length) off += fs.writeSync(c.fd, chunk, off, chunk.length - off);
      }
    } else if (c.keep) c.keep.push(chunk);
  };
  const gz = fs.createReadStream(file).pipe(createGunzip());
  try {
    for await (const piece of gz) {
      if (ended) break;   // review r2 B3: nothing after the end marker is read or expanded
      buf = buf.length ? Buffer.concat([buf, piece as Buffer]) : Buffer.from(piece as Buffer);
      for (;;) {
        if (ended) break;
        const c = now();
        if (!c) { if (buf.length < 512) break; header(buf.subarray(0, 512)); buf = buf.subarray(512); continue; }
        if (c.left > 0) {
          if (!buf.length) break;
          const n = Math.min(c.left, buf.length);
          body(buf.subarray(0, n)); buf = buf.subarray(n); c.left -= n; continue;
        }
        if (buf.length < c.pad) break;
        buf = buf.subarray(c.pad); finish();
      }
    }
  } catch (e) {
    for (const m of members) if (m.sqlite) fs.rmSync(m.sqlite, { force: true });
    const c = cur as { fd?: number; tmp?: string } | null;
    if (c?.fd !== undefined) fs.closeSync(c.fd);
    if (c?.tmp) fs.rmSync(c.tmp, { force: true });
    const msg = e instanceof Error ? e.message : String(e);
    throw new Error(/incorrect header|unexpected end|invalid/i.test(msg) ? 'the file is not a readable gzip tar' : msg);
  }
  if (now() || !ended) {
    for (const m of members) if (m.sqlite) fs.rmSync(m.sqlite, { force: true });
    // Review r1 F1: the member cut off mid-way may have its own temporary copy open.
    const c = now();
    if (c?.fd !== undefined) fs.closeSync(c.fd);
    if (c?.tmp) fs.rmSync(c.tmp, { force: true });
    throw new Error('the archive is cut short');
  }
  return { members, ...(sums !== undefined ? { sums } : {}) };
}

async function sqliteRows(file: string): Promise<{ ok: boolean; rows: Record<string, number> }> {
  // node:sqlite (Node 22.5+); typed loosely because the pinned @types/node predates it.
  const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as { DatabaseSync: new (f: string, o: { readOnly: boolean }) => {
    prepare(q: string): { all(): unknown[]; get(): unknown }; close(): void } };
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    const r = db.prepare('PRAGMA integrity_check').all() as Array<Record<string, unknown>>;
    const ok = r.length === 1 && Object.values(r[0]!)[0] === 'ok';
    const rows: Record<string, number> = Object.create(null) as Record<string, number>;   // review r2 B1: a table named __proto__
    if (ok) {
      const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all() as Array<{ name: string }>;
      for (const t of tables) {
        const c = db.prepare(`SELECT count(*) AS n FROM "${t.name.replace(/"/g, '""')}"`).get() as { n: number };
        rows[t.name] = Number(c.n);
      }
    }
    return { ok, rows };
  } catch {
    return { ok: false, rows: {} };
  } finally {
    db.close();
  }
}

/** Checks one plain copy. Throws an Error whose message is the owner-facing reason. */
export async function checkCopy(opts: {
  file: string; bytes: number; sha256: string; profile: BackupProfile; last?: LastGood;
  ageDays?: number; staleDays?: number; tmpDir: string; room: (n: number) => boolean;
}): Promise<CheckSummary> {
  const { last } = opts;
  if (opts.bytes === 0) throw new Error('the backup is empty');
  if (last && last.sha256 === opts.sha256) {
    throw new Error(`Stale: the backup hasn't changed since ${last.finished_at.slice(0, 10)}`);
  }
  if (opts.ageDays !== undefined && opts.ageDays > (opts.staleDays ?? 2)) {
    throw new Error(`Stale: the file is ${Math.floor(opts.ageDays)} days old`);
  }
  if (last && last.bytes > 0 && opts.bytes < last.bytes * 0.7) {
    throw new Error(`the backup shrank by ${Math.round((1 - opts.bytes / last.bytes) * 100)}%`);
  }
  if (opts.profile === 'opaque') return { profile: 'opaque' };
  const { members, sums } = await readTar(opts.file, opts.tmpDir, opts.room);
  try {
    const byName = new Map(members.map((m) => [m.name, m]));
    if (opts.profile === 'site-wundervault') {
      // 12-14: the site's own backup (wv-backup) names them env and ORACLE_MANIFEST; the first night failed on this.
      if (!byName.has('.env') && !byName.has('env')) throw new Error('the backup has no .env');
      if (!byName.has('MANIFEST') && !byName.has('ORACLE_MANIFEST')) throw new Error('the backup has no MANIFEST');
      if (!members.some((m) => m.sqlite)) throw new Error('the backup has no database');
    }
    if (sums !== undefined) {
      for (const line of sums.split('\n')) {
        if (!line.trim()) continue;
        const m = /^([0-9a-f]{64}) [ *]?(.+)$/i.exec(line.trim());
        if (!m) throw new Error('SHA256SUMS has a line it cannot read');
        const got = byName.get(norm(m[2]!));
        if (!got) throw new Error(`SHA256SUMS lists a file that is not in the backup`);
        if (got.sha256 !== m[1]!.toLowerCase()) throw new Error(`a file does not match SHA256SUMS: ${norm(m[2]!).slice(0, 80)}`);
      }
    }
    const rows: Record<string, number> = {}; let dbs = 0; const names = new Map<string, string>();
    for (const m of members) {
      if (!m.sqlite) continue;
      dbs++;
      const r = await sqliteRows(m.sqlite);
      if (!r.ok) throw new Error(`a database failed its integrity check: ${m.name.slice(0, 80)}`);
      // Review r1 F5: kept records carry no member or table names, only a stable fingerprint of them.
      for (const [t, n] of Object.entries(r.rows)) {
        const k = createHash('sha256').update(`${m.name}\0${t}`).digest('hex').slice(0, 24);
        rows[k] = n; names.set(k, `${m.name}:${t}`);
      }
    }
    if (last?.rows) {
      for (const [k, before] of Object.entries(last.rows)) {
        const now = rows[k];
        // Review r1 F2: a table (or database) that held rows and is gone now fails as a total loss.
        if (now === undefined && before > 0) throw new Error('a table that held rows is missing from the backup');
        // Tables of 1-2 rows churn normally (a session or two); the loss check starts at 3.
        if (before >= 3 && now !== undefined && now < before * (2 / 3)) {
          throw new Error(`table ${(names.get(k) ?? 'a table').slice(0, 120)} lost ${Math.round((1 - now / before) * 100)}% of its rows`);
        }
      }
    }
    return { profile: opts.profile, members: members.length, databases: dbs, rows };
  } finally {
    for (const m of members) if (m.sqlite) fs.rmSync(m.sqlite, { force: true });
  }
}

// ── seal ───────────────────────────────────────────────────────────────────

const AGE_HEAD = 'age-encryption.org/v1\n-> mlkem768x25519 ';

/** Streams `plain` into `out` sealed to the recipient. Memory stays bounded. */
export async function sealFile(plain: string, out: string, recipient: string): Promise<number> {
  const e = new Encrypter();
  e.addRecipient(recipient);
  const input = Readable.toWeb(fs.createReadStream(plain)) as unknown as ReadableStream<Uint8Array>;
  const sealed = await e.encrypt(input);
  const fd = fs.openSync(out, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0), 0o600);
  try {
    await pipeline(Readable.fromWeb(sealed as unknown as import('node:stream/web').ReadableStream<Uint8Array>),
      fs.createWriteStream('', { fd, autoClose: false }));
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  // Verify what can be verified without the private key: the header, and a size no smaller than the plain copy.
  const head = Buffer.alloc(AGE_HEAD.length);
  const rfd = fs.openSync(out, 'r');
  try { fs.readSync(rfd, head, 0, head.length, 0); } finally { fs.closeSync(rfd); }
  const size = fs.statSync(out).size;
  if (head.toString('latin1') !== AGE_HEAD || size < fs.statSync(plain).size) throw new Error('the sealed copy did not check out');
  return size;
}

// ── deliver ────────────────────────────────────────────────────────────────

const DELIVERED = 'delivered.json';

/** Copies the sealed file into the owner's folder, then keeps only the newest `keep` the helper wrote there. */
export function deliver(opts: { sealed: string; jobDir: string; folder: string; jobName: string; keep: number; now: Date;
  /** SPEC-s6 copies list: what the opened copy must be, and the key that tags each entry. */
  plainSha256: string; bytes: number; profile: BackupProfile; kitKey: string }): string {
  let st: fs.Stats;
  try { st = fs.lstatSync(opts.folder); } catch { throw new Error('the delivery folder does not exist'); }
  if (st.isSymbolicLink() || !st.isDirectory()) throw new Error('the delivery folder is not a plain folder');
  const real = fs.realpathSync(opts.folder);
  // A link anywhere on the way is refused; say where it really is (on a Mac, /tmp and /var are links).
  if (real !== opts.folder) throw new Error(`the delivery folder is reached through a link; use its real path, ${real.slice(0, 200)}`);
  try { fs.accessSync(opts.folder, fs.constants.W_OK); } catch { throw new Error('the helper cannot write to the delivery folder'); }
  // Review r1 B2: room in the delivery folder's drive first (the copy plus 1 GiB to spare).
  const size = fs.statSync(opts.sealed).size;
  try {
    const st2 = fs.statfsSync(opts.folder);
    if (st2.bavail * st2.bsize < size + 2 ** 30) throw new Error('not enough room in the delivery folder');
  } catch (e) { if ((e as Error).message === 'not enough room in the delivery folder') throw e; }
  const safe = opts.jobName.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[-.]+/, '').slice(0, 60) || 'backup';
  const stamp = opts.now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  const name = `${safe}-${stamp}-${randomBytes(3).toString('hex')}.age`;
  // Review r2 B2: a delivery cut short left a temporary copy; only this job's own pattern is removed.
  const left = new RegExp(`^\\.${safe.replace(/[.]/g, '\\.')}-\\d{8}T\\d{6}Z-[0-9a-f]{6}\\.age\\.tmp$`);
  for (const n of fs.readdirSync(opts.folder)) {
    if (!left.test(n)) continue;
    try { if (fs.lstatSync(path.join(opts.folder, n)).isFile()) fs.unlinkSync(path.join(opts.folder, n)); } catch { /* gone */ }
  }
  // SPEC-s6: a copies-list write cut short left its temp file; only this job's own pattern.
  const leftList = new RegExp(`^\\.${safe.replace(/[.]/g, '\\.')}\\.[A-Za-z0-9_-]{1,12}\\.copies\\.json\\.[0-9a-f]{12}\\.tmp$`);
  for (const n of fs.readdirSync(opts.folder)) {
    if (!leftList.test(n)) continue;
    try { if (fs.lstatSync(path.join(opts.folder, n)).isFile()) fs.unlinkSync(path.join(opts.folder, n)); } catch { /* gone */ }
  }
  const sealedHash = createHash('sha256');
  const tmp = path.join(opts.folder, `.${name}.tmp`);
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW ?? 0), 0o640);
  try {
    const src = fs.openSync(opts.sealed, 'r');
    try {
      const b = Buffer.alloc(1 << 20); let n: number; let pos = 0;
      while ((n = fs.readSync(src, b, 0, b.length, pos)) > 0) {
        let off = 0; while (off < n) off += fs.writeSync(fd, b, off, n - off); pos += n; sealedHash.update(b.subarray(0, n));
      }
    } finally { fs.closeSync(src); }
    fs.fsyncSync(fd);
  } catch (e) {
    fs.closeSync(fd); fs.rmSync(tmp, { force: true }); throw e;
  }
  fs.closeSync(fd);
  // Review r1 B6: the name is recorded BEFORE the file appears, so a crash in between never leaves
  // a copy retention doesn't know it owns.
  const recFile = path.join(opts.jobDir, DELIVERED);
  let rec: { folder: string; names: string[]; copies: CopyEntry[] } = { folder: opts.folder, names: [], copies: [] };
  try {
    const r = JSON.parse(fs.readFileSync(recFile, 'utf8')) as typeof rec;
    if (r.folder === opts.folder && Array.isArray(r.names)) {
      const names = r.names.filter((x) => typeof x === 'string' && /^[A-Za-z0-9._-]+\.age$/.test(x));
      const copies = Array.isArray(r.copies) ? r.copies.filter((c) => c && typeof c === 'object' && names.includes(c.file)) : [];
      rec = { folder: r.folder, names, copies };
    }
  } catch { /* first delivery, or a new folder */ }
  rec.names.push(name);
  const entry = { file: name, sealed_sha256: sealedHash.digest('hex'), plain_sha256: opts.plainSha256, bytes: opts.bytes,
    made_at: opts.now.toISOString() };
  // Review s6 r1 F4: each entry carries the job name and profile it was tagged under, so a renamed
  // job's older copies still verify.
  const tagged = { ...entry, job: opts.jobName, profile: opts.profile };
  rec.copies.push({ ...tagged, tag: copyTag(Buffer.from(opts.kitKey, 'base64'), tagged) });
  const t0 = `${recFile}.${randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(t0, JSON.stringify(rec), { mode: 0o600, flag: 'wx' });
  fs.renameSync(t0, recFile);
  // SPEC-s6: before the new copy appears the list names it AND every copy still on disk (review s6 r1
  // F2: a crash before pruning must never leave a kept copy unlisted); after pruning, only the kept ones.
  // An entry for a file not there (yet, or any more) is harmless: recover only matches real files.
  const listName = copiesListName(safe, path.basename(opts.jobDir));
  const listOf = (copies: CopyEntry[]) => ({ v: 1 as const, job: opts.jobName, profile: opts.profile, copies: [...copies].reverse() });
  writeCopiesList(opts.folder, listName, listOf(rec.copies));
  fs.renameSync(tmp, path.join(opts.folder, name));
  // Review s6 r2 F1: a copy that couldn't be deleted stays tracked and listed; the next delivery tries again.
  const surplus = rec.names.slice(0, Math.max(0, rec.names.length - opts.keep));
  for (const old of surplus) {
    const p = path.join(opts.folder, old);
    let gone = false;
    try { const s = fs.lstatSync(p); if (s.isFile()) fs.unlinkSync(p); gone = true; }
    catch (e) { gone = (e as NodeJS.ErrnoException).code === 'ENOENT'; }
    if (gone) {
      rec.names = rec.names.filter((n) => n !== old);
      rec.copies = rec.copies.filter((c) => c.file !== old);
    }
  }
  writeCopiesList(opts.folder, listName, listOf(rec.copies));
  const t = `${recFile}.${randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(t, JSON.stringify(rec), { mode: 0o600, flag: 'wx' });
  fs.renameSync(t, recFile);
  return name;
}
