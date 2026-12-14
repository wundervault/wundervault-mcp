/**
 * SPEC-s4-backups: a backup copy is checked, sealed to a post-quantum age recipient, kept sealed only,
 * and delivered to one folder.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import v8 from 'node:v8';
import vm from 'node:vm';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { createHash, randomBytes } from 'node:crypto';
import { Decrypter, generateHybridIdentity, identityToRecipient, generateX25519Identity } from 'age-encryption';
import { checkCopy, deliver, sealFile, validJobBackup } from '../src/backup.js';
import { runJob, validateJobOrder, validJobFile, type JobDefinition, type StoredJob } from '../src/jobs.js';
import type { ServerRunner } from '../src/server-setup.js';

const temporary: string[] = [];
afterEach(() => { vi.restoreAllMocks(); for (const d of temporary.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });
function dir(): string { const d = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'wv-bk-')); temporary.push(d); return d; }
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const room = () => true;

let IDENTITY = ''; let RECIPIENT = ''; const KK = Buffer.alloc(32, 7).toString('base64');
beforeAll(async () => { IDENTITY = await generateHybridIdentity(); RECIPIENT = await identityToRecipient(IDENTITY); });

async function open(file: string): Promise<Buffer> {
  const d = new Decrypter(); d.addIdentity(IDENTITY);
  return Buffer.from(await d.decrypt(new Uint8Array(fs.readFileSync(file))));
}

/** A SQLite database with `n` rows in table t. */
async function sqlite(file: string, n: number) {
  const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as { DatabaseSync: new (f: string) => { exec(q: string): void; close(): void } };
  const db = new DatabaseSync(file);
  db.exec('CREATE TABLE t (x INTEGER)');
  db.exec(`INSERT INTO t (x) SELECT value FROM (WITH RECURSIVE c(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM c WHERE value < ${n}) SELECT value FROM c)`);
  db.close();
}

/** A gzip tar of `src` made by the system tar (members as GNU tar writes them, ./ first). */
function tgz(src: string, out: string) { execFileSync('tar', ['-czf', out, '-C', src, '.']); }

async function siteBackup(root: string, rows = 30, extra?: (d: string) => void): Promise<string> {
  const d = path.join(root, `src-${Math.random().toString(36).slice(2)}`); fs.mkdirSync(d);
  fs.writeFileSync(path.join(d, '.env'), 'SECRET=1\n');
  fs.writeFileSync(path.join(d, 'MANIFEST'), 'source: test\n');
  await sqlite(path.join(d, 'site.db'), rows);
  const sums = ['.env', 'MANIFEST', 'site.db'].map((f) => `${sha(fs.readFileSync(path.join(d, f)))}  ./${f}`).join('\n') + '\n';
  fs.writeFileSync(path.join(d, 'SHA256SUMS'), sums);
  extra?.(d);
  const out = path.join(root, `b-${Math.random().toString(36).slice(2)}.tgz`);
  tgz(d, out);
  return out;
}

async function check(file: string, profile: 'site-wundervault' | 'sqlite-tar' | 'opaque', extra: Record<string, unknown> = {}) {
  const b = fs.readFileSync(file);
  return checkCopy({ file, bytes: b.length, sha256: sha(b), profile, tmpDir: path.dirname(file), room, ...extra });
}

describe('the backup block (check 8)', () => {
  it('accepts only the hybrid post-quantum recipient and the known profiles', async () => {
    expect(validJobBackup({ kit_key: KK, recipient: RECIPIENT, profile: 'opaque' })).toEqual({ kit_key: KK, recipient: RECIPIENT, profile: 'opaque' });
    expect(validJobBackup({ kit_key: KK, recipient: RECIPIENT, profile: 'site-wundervault', deliver_to: '/tank/backups/wundervault', stale_days: 2 })).not.toBeNull();
    const plain = await identityToRecipient(await generateX25519Identity());
    for (const bad of [
      { kit_key: KK, recipient: plain, profile: 'opaque' }, { kit_key: KK, recipient: RECIPIENT, profile: 'zip' },
      { kit_key: KK, recipient: RECIPIENT, profile: 'opaque', deliver_to: 'relative/dir' },
      { kit_key: KK, recipient: RECIPIENT, profile: 'opaque', deliver_to: '/tank/../etc' },
      { kit_key: KK, recipient: RECIPIENT, profile: 'opaque', deliver_to: '/tank/./x' },
      { kit_key: KK, recipient: RECIPIENT, profile: 'opaque', deliver_to: '/tank/$(x)' },
      { kit_key: KK, recipient: RECIPIENT, profile: 'opaque', stale_days: 0 }, { kit_key: KK, recipient: RECIPIENT, profile: 'opaque', extra: 1 },
      null, 'x',
    ]) expect(validJobBackup(bad)).toBeNull();
  });
  it('a file block with a backup is accepted; an agent (job-set) order with one is refused', () => {
    expect(validJobFile({ max_bytes: 10, keep: 2, backup: { kit_key: KK, recipient: RECIPIENT, profile: 'opaque' } })).not.toBeNull();
    const def = { v: 1, type: 'job-set', broker: 'fp', order_id: 'order_123', issued_at: '2026-03-07T00:00:00.000Z',
      expires_at: '2026-03-07T00:10:00.000Z', job_id: 'job_12345', version: 1, name: 'n', entry_id: 'entry_123',
      destination: 'a@b.example', argv: ['x'], schedule: { kind: 'daily', time: '03:00', tz: 'UTC' }, timeout_s: 300,
      file: { max_bytes: 10, keep: 2, backup: { kit_key: KK, recipient: RECIPIENT, profile: 'opaque' } } };
    expect(validateJobOrder(def, 'fp', Date.parse('2026-03-07T00:00:00.000Z'))).toEqual({ ok: false, reason: 'bad file' });
  });
});

describe('checks (check 4, 5)', () => {
  it('a good site backup passes and records row counts', async () => {
    const r = await check(await siteBackup(dir()), 'site-wundervault');
    expect(r.databases).toBe(1);
    expect(Object.values(r.rows!)).toEqual([30]);
    expect(JSON.stringify(r)).not.toMatch(/site\.db|"t"/);           // review r1 F5: no names kept
  });
  it('12-14: the real site backup (wv-backup: env, ORACLE_MANIFEST, plain names) passes', async () => {
    // The first night failed: the check wanted .env and MANIFEST, which only this file's own fixture had.
    const root = dir();
    const d = path.join(root, 'real'); fs.mkdirSync(d);
    fs.writeFileSync(path.join(d, 'env'), 'WUNDERVault_SECRET_KEY=1\n');
    fs.writeFileSync(path.join(d, 'deleted_accounts.txt'), '');
    fs.writeFileSync(path.join(d, 'listmonk.sql'), '-- dump\n');
    fs.writeFileSync(path.join(d, 'ORACLE_MANIFEST'), 'taken=x\nmethod=sqlite3_backup_api\n');
    await sqlite(path.join(d, 'wundervault.db'), 12);
    const names = ['deleted_accounts.txt', 'env', 'listmonk.sql', 'ORACLE_MANIFEST', 'wundervault.db'];
    fs.writeFileSync(path.join(d, 'SHA256SUMS'), names.map((f) => `${sha(fs.readFileSync(path.join(d, f)))}  ${f}`).join('\n') + '\n');
    const out = path.join(root, 'real.tgz');
    // Plain names, as wv-backup writes them (tar -C W -czf - -- $(ls -1)), not ./names.
    execFileSync('tar', ['--numeric-owner', '--owner=0', '--group=0', '-C', d, '-czf', out, '--', ...names, 'SHA256SUMS']);
    const r = await check(out, 'site-wundervault');
    expect(r.databases).toBe(1);
  });
  it('empty', async () => {
    const f = path.join(dir(), 'e'); fs.writeFileSync(f, '');
    await expect(checkCopy({ file: f, bytes: 0, sha256: sha(Buffer.alloc(0)), profile: 'opaque', tmpDir: dir(), room })).rejects.toThrow('the backup is empty');
  });
  it('shrank by half', async () => {
    const f = path.join(dir(), 'f'); fs.writeFileSync(f, Buffer.alloc(500, 1));
    await expect(check(f, 'opaque', { last: { bytes: 1000, sha256: 'x', finished_at: '2026-12-01T00:00:00Z' } })).rejects.toThrow('shrank by 50%');
  });
  it('stale: same bytes as the last good copy', async () => {
    const f = path.join(dir(), 'f'); fs.writeFileSync(f, 'same');
    await expect(check(f, 'opaque', { last: { bytes: 4, sha256: sha(Buffer.from('same')), finished_at: '2026-12-01T03:00:00Z' } }))
      .rejects.toThrow("Stale: the backup hasn't changed since 2026-12-01");
  });
  it('stale: a fetched file older than stale_days', async () => {
    const f = path.join(dir(), 'f'); fs.writeFileSync(f, 'x');
    await expect(check(f, 'opaque', { ageDays: 3.5 })).rejects.toThrow('Stale: the file is 3 days old');
    await expect(check(f, 'opaque', { ageDays: 3.5, staleDays: 5 })).resolves.toBeTruthy();
  });
  it('a symlink member', async () => {
    const r = dir();
    const f = await siteBackup(r, 30, (d) => fs.symlinkSync('/etc/passwd', path.join(d, 'link')));
    await expect(check(f, 'site-wundervault')).rejects.toThrow('a link or a special file');
  });
  it.each([['../x'], ['/abs/x']])('an unsafe member name %s', async (name) => {
    const r = dir(); const d = path.join(r, 's'); fs.mkdirSync(d); fs.writeFileSync(path.join(d, 'x'), 'x');
    const out = path.join(r, 'b.tgz');
    // --transform writes the unsafe name; -P keeps a leading slash
    // GNU tar renames with --transform, the Mac's bsdtar with -s.
    const rename = process.platform === 'darwin' ? ['-s', `|^x$|${name}|`] : [`--transform=s|^x$|${name}|`];
    execFileSync('tar', ['-czPf', out, '-C', d, ...rename, 'x']);
    await expect(check(out, 'sqlite-tar')).rejects.toThrow('unsafe name');
  });
  it('SHA256SUMS mismatch', async () => {
    const f = await siteBackup(dir(), 30, (d) => fs.appendFileSync(path.join(d, 'MANIFEST'), 'changed\n'));
    await expect(check(f, 'site-wundervault')).rejects.toThrow('does not match SHA256SUMS: MANIFEST');
  });
  it('a corrupt database', async () => {
    const f = await siteBackup(dir(), 2000, (d) => {
      const p = path.join(d, 'site.db'); const b = fs.readFileSync(p);
      b.fill(0xff, 4096, 8192); fs.writeFileSync(p, b);
      const sums = ['.env', 'MANIFEST', 'site.db'].map((x) => `${sha(fs.readFileSync(path.join(d, x)))}  ./${x}`).join('\n') + '\n';
      fs.writeFileSync(path.join(d, 'SHA256SUMS'), sums);
    });
    await expect(check(f, 'site-wundervault')).rejects.toThrow('failed its integrity check');
  });
  it('a table losing 40% of its rows, measured against the last good copy', async () => {
    const r = dir();
    const first = await check(await siteBackup(r, 100), 'site-wundervault');
    const f = await siteBackup(r, 60);
    await expect(check(f, 'site-wundervault', { last: { bytes: 1, sha256: 'x', finished_at: 'z', rows: first.rows } }))
      .rejects.toThrow('table site.db:t lost 40% of its rows');
    const ok = await siteBackup(r, 90);
    await expect(check(ok, 'site-wundervault', { last: { bytes: 1, sha256: 'x', finished_at: 'z', rows: first.rows } })).resolves.toBeTruthy();
  });
  it('our site profile needs .env', async () => {
    const f = await siteBackup(dir(), 30, (d) => { fs.rmSync(path.join(d, '.env')); fs.writeFileSync(path.join(d, 'SHA256SUMS'), ''); });
    await expect(check(f, 'site-wundervault')).rejects.toThrow('the backup has no .env');
  });
  it('not a gzip tar', async () => {
    const f = path.join(dir(), 'f'); fs.writeFileSync(f, 'plain text');
    await expect(check(f, 'sqlite-tar')).rejects.toThrow('not a readable gzip tar');
  });
  it('leaves no temporary database behind', async () => {
    const r = dir(); const f = await siteBackup(r);
    await check(f, 'site-wundervault');
    expect(fs.readdirSync(r).filter((n) => n.endsWith('.tmp'))).toEqual([]);
  });
});

describe('review r1', () => {
  it('F1: a database member cut off mid-way leaves no temporary copy', async () => {
    const r = dir(); const d = path.join(r, 's'); fs.mkdirSync(d); await sqlite(path.join(d, 'x.db'), 500);
    const t = path.join(r, 'x.tar'); execFileSync('tar', ['-cf', t, '-C', d, 'x.db']);
    const whole = fs.readFileSync(t);
    const cut = whole.subarray(0, 512 + 4096);                    // header + part of the database
    const { gzipSync } = await import('node:zlib');
    const f = path.join(r, 'cut.tgz'); fs.writeFileSync(f, gzipSync(cut));
    await expect(check(f, 'sqlite-tar')).rejects.toThrow('cut short');
    expect(fs.readdirSync(r).filter((n) => n.endsWith('.tmp'))).toEqual([]);
  });
  it('F2: a table that held rows and is gone fails', async () => {
    const r = dir();
    const first = await check(await siteBackup(r, 100), 'site-wundervault');
    const f = await siteBackup(r, 100, (d) => {
      fs.rmSync(path.join(d, 'site.db'));
      const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as { DatabaseSync: new (f: string) => { exec(q: string): void; close(): void } };
      const db = new DatabaseSync(path.join(d, 'site.db')); db.exec('CREATE TABLE other (x)'); db.close();
      fs.writeFileSync(path.join(d, 'SHA256SUMS'), '');
    });
    await expect(check(f, 'site-wundervault', { last: { bytes: 1, sha256: 'x', finished_at: 'z', rows: first.rows } }))
      .rejects.toThrow('a table that held rows is missing');
  });
  it('F3: folders count toward the member limit', async () => {
    const r = dir(); const d = path.join(r, 's'); fs.mkdirSync(d);
    for (let i = 0; i < 10_001; i++) fs.mkdirSync(path.join(d, `d${i}`));
    const f = path.join(r, 'b.tgz'); tgz(d, f);
    await expect(check(f, 'sqlite-tar')).rejects.toThrow('too many members');
  }, 60_000);
  it('F4: a recipient with a broken checksum is refused with the order', () => {
    const i = RECIPIENT.length - 3;
    const swapped = RECIPIENT.slice(0, i) + (RECIPIENT[i] === 'q' ? 'p' : 'q') + RECIPIENT.slice(i + 1);
    expect(validJobBackup({ kit_key: KK, recipient: swapped, profile: 'opaque' })).toBeNull();
    expect(validJobBackup({ kit_key: KK, recipient: RECIPIENT, profile: 'opaque' })).not.toBeNull();
  });
});

describe('review r2', () => {
  it('F1: a global header is refused', async () => {
    const r = dir(); const f = path.join(r, 'g.tgz');
    execFileSync('python3', ['-I', '-c', `import tarfile,io
t=tarfile.open(${JSON.stringify(f)},'w:gz',format=tarfile.PAX_FORMAT,pax_headers={'path':'../outside'})
i=tarfile.TarInfo('safe.txt'); i.size=2; t.addfile(i, io.BytesIO(b'hi')); t.close()`]);
    await expect(check(f, 'sqlite-tar')).rejects.toThrow('global header');
  });
  it('B1: a table named __proto__ is counted and compared', async () => {
    const r = dir(); const d = path.join(r, 's'); fs.mkdirSync(d);
    const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as { DatabaseSync: new (f: string) => { exec(q: string): void; close(): void } };
    const mk = (n: number) => { fs.rmSync(path.join(d, 'x.db'), { force: true }); const db = new DatabaseSync(path.join(d, 'x.db'));
      db.exec('CREATE TABLE "__proto__" (x)'); for (let i = 0; i < n; i++) db.exec(`INSERT INTO "__proto__" VALUES (${i})`); db.close(); };
    mk(100); const f1 = path.join(r, 'a.tgz'); tgz(d, f1);
    const first = await check(f1, 'sqlite-tar');
    expect(Object.values(first.rows!)).toEqual([100]);
    mk(50); fs.appendFileSync(path.join(d, 'pad'), randomBytes(200_000)); const f2 = path.join(r, 'b.tgz'); tgz(d, f2);
    await expect(check(f2, 'sqlite-tar', { last: { bytes: 1, sha256: 'x', finished_at: 'z', rows: first.rows } })).rejects.toThrow('lost 50%');
  });
  it('B3: nothing after the end marker is expanded', async () => {
    const r = dir(); const d = path.join(r, 's'); fs.mkdirSync(d); fs.writeFileSync(path.join(d, 'a'), 'a');
    const t = path.join(r, 'x.tar'); execFileSync('tar', ['-cf', t, '-C', d, 'a']);
    const { gzipSync } = await import('node:zlib');
    const f = path.join(r, 'x.tgz');
    fs.writeFileSync(f, gzipSync(Buffer.concat([fs.readFileSync(t), Buffer.alloc(2 * 1024 ** 3 - 1)]), { level: 1 }));
    const t0 = Date.now(); await check(f, 'sqlite-tar'); expect(Date.now() - t0).toBeLessThan(5_000);
  }, 120_000);
  it('F4: a recipient of the wrong length is refused', async () => {
    const { bech32 } = await import('@scure/base');
    const short = bech32.encode('age1pq', bech32.toWords(new Uint8Array(625)), false);
    expect(validJobBackup({ kit_key: KK, recipient: short, profile: 'opaque' })).toBeNull();
  });
});

describe('seal (check 1, 6)', () => {
  it('a 50 MB binary file opens to identical bytes', async () => {
    const d = dir(); const p = path.join(d, 'p'); const s = path.join(d, 's.age');
    const data = Buffer.alloc(50 * 1024 * 1024); for (let i = 0; i < data.length; i += 4096) data[i] = i % 251;
    fs.writeFileSync(p, data);
    await sealFile(p, s, RECIPIENT);
    expect(fs.readFileSync(s).subarray(0, 21).toString()).toBe('age-encryption.org/v1');
    expect(sha(await open(s))).toBe(sha(data));
  }, 120_000);
  it('sealing 500 MB keeps memory bounded', async () => {
    const d = dir(); const p = path.join(d, 'p'); const s = path.join(d, 's.age');
    const fd = fs.openSync(p, 'w'); const chunk = Buffer.alloc(8 << 20, 7);
    for (let i = 0; i < 500 / 8; i++) fs.writeSync(fd, chunk); fs.closeSync(fd);
    // Memory still in use after a forced collection (heap + buffers), as in job-file.test.ts: process
    // size (RSS) counts freed buffers the allocator hasn't returned and grew to 98 MB on a busy BB80.
    v8.setFlagsFromString('--expose-gc');
    const gc = vm.runInNewContext('gc') as () => void;
    const live = () => { gc(); const m = process.memoryUsage(); return m.heapUsed + m.arrayBuffers; };
    const before = live(); let peak = before;
    const t = setInterval(() => { peak = Math.max(peak, live()); }, 100);
    try { await sealFile(p, s, RECIPIENT); } finally { clearInterval(t); }
    peak = Math.max(peak, live());
    expect(peak - before).toBeLessThan(64 * 1024 * 1024);
  }, 300_000);
});

describe('deliver (check 7)', () => {
  it('writes the expected name; keep prunes only what the helper wrote', () => {
    const d = dir(); const job = path.join(d, 'job'); const to = path.join(d, 'out'); fs.mkdirSync(job); fs.mkdirSync(to);
    const s = path.join(job, 's.age'); fs.writeFileSync(s, 'sealed');
    fs.writeFileSync(path.join(to, 'foreign.age'), 'not ours');
    const names = [0, 1, 2].map((i) => deliver({ sealed: s, jobDir: job, folder: to, jobName: 'Our site / nightly', keep: 2, now: new Date(Date.UTC(2026, 11, 10, 3, i)), plainSha256: '0'.repeat(64), bytes: 1, profile: 'opaque', kitKey: KK }));
    expect(names[0]).toMatch(/^Our-site-nightly-20261210T030000Z-[0-9a-f]{6}\.age$/);
    expect(fs.readdirSync(to).sort()).toEqual(['Our-site-nightly.job.copies.json', 'foreign.age', names[1], names[2]].sort());
    // SPEC-s6: the copies list names exactly the kept copies, newest first.
    const list = JSON.parse(fs.readFileSync(path.join(to, 'Our-site-nightly.job.copies.json'), 'utf8'));
    expect(list.copies.map((c: { file: string }) => c.file)).toEqual([names[2], names[1]]);
    expect(fs.readFileSync(path.join(to, names[2]!), 'utf8')).toBe('sealed');
  });
  it.each(['missing', 'link', 'readonly'])('a delivery folder that is %s is refused', (kind) => {
    const d = dir(); const job = path.join(d, 'job'); fs.mkdirSync(job);
    const s = path.join(job, 's.age'); fs.writeFileSync(s, 'sealed');
    let to = path.join(d, 'out');
    if (kind === 'link') { fs.mkdirSync(path.join(d, 'real')); fs.symlinkSync(path.join(d, 'real'), to); }
    if (kind === 'readonly') { fs.mkdirSync(to, { mode: 0o500 }); }
    if (kind === 'readonly' && process.getuid?.() === 0) return;     // root writes anywhere
    expect(() => deliver({ sealed: s, jobDir: job, folder: to, jobName: 'x', keep: 2, now: new Date(), plainSha256: '0'.repeat(64), bytes: 1, profile: 'opaque', kitKey: KK })).toThrow();
    if (kind === 'link') expect(fs.readdirSync(path.join(d, 'real'))).toEqual([]);
    to = '';
  });
});

describe('a backup job run (checks 2, 3, 7)', () => {
  const now = new Date('2026-12-10T11:00:00.000Z');
  function def(backup: Record<string, unknown>): JobDefinition {
    return {
      v: 1, type: 'cjob-set', broker: 'fp', order_id: 'order_123', issued_at: now.toISOString(),
      expires_at: '2026-12-11T00:00:00.000Z', job_id: 'job_12345', version: 1, name: 'Our site', entry_id: 'job_12345',
      destination: 'wv-jobs@example.com', argv: ['export-file', 'site', '600'],
      schedule: { kind: 'daily', time: '03:00', tz: 'UTC' }, timeout_s: 600,
      file: { max_bytes: 1 << 30, keep: 2, backup: backup as never },
      computer: { recipe: 'export-file', arg: 'site', server_id: 's1', host_key: 'k', reply_key: 'r' },
    };
  }
  const stored = (d: JobDefinition): StoredJob => ({ def: d, agent_id: 'a', state: 'active', applied_at: now.toISOString() });
  const sends = (b: Buffer, stderr = ''): ServerRunner => ({ serverRun: vi.fn(async (args) => { args.onStdout?.(b); return { exitCode: 0, stdout: '', stderr }; }) });
  const space = () => ({ free: 500 * 1024 ** 3, total: 1000 * 1024 ** 3 });

  it('keeps only a sealed copy, delivers it, and the plain bytes are nowhere', async () => {
    const r = dir(); const out = path.join(r, 'out'); const to = path.join(r, 'deliver'); fs.mkdirSync(to);
    const bytes = fs.readFileSync(await siteBackup(r));
    const run = await runJob(sends(bytes), stored(def({ kit_key: KK, recipient: RECIPIENT, profile: 'site-wundervault', deliver_to: to })), 'schedule', out, () => now, space);
    expect(run.ok).toBe(true);
    expect(run.backup).toEqual({ checked: true, sealed: true, delivered: true });
    const jobDir = path.join(out, 'job_12345');
    const kept = fs.readdirSync(jobDir);
    expect(kept.filter((n) => n.endsWith('.file') || n.endsWith('.part') || n.endsWith('.tmp'))).toEqual([]);
    expect(kept.filter((n) => n.endsWith('.age'))).toHaveLength(1);
    const delivered = fs.readdirSync(to).filter((n) => n.endsWith('.age'));
    expect(delivered).toHaveLength(1);
    expect(sha(await open(path.join(to, delivered[0]!)))).toBe(sha(bytes));
    // the plain backup's content (its .env line) appears in no file the helper kept or delivered
    for (const f of [...kept.map((n) => path.join(jobDir, n)), ...fs.readdirSync(to).map((n) => path.join(to, n))]) {
      expect(fs.readFileSync(f).includes(Buffer.from('SECRET=1'))).toBe(false);
      expect(fs.readFileSync(f).includes(Buffer.from(IDENTITY))).toBe(false);
    }
  });
  it('a failed check fails the run and keeps the earlier copy', async () => {
    const r = dir(); const out = path.join(r, 'out');
    const d = def({ kit_key: KK, recipient: RECIPIENT, profile: 'site-wundervault' });
    const first = await runJob(sends(fs.readFileSync(await siteBackup(r, 100))), stored(d), 'schedule', out, () => now, space);
    expect(first.ok).toBe(true);
    const second = await runJob(sends(fs.readFileSync(await siteBackup(r, 50))), stored(d), 'schedule', out, () => now, space);
    expect(second.ok).toBe(false);
    expect(second.error).toMatch(/lost 50% of its rows/);
    expect(second.backup).toEqual({ checked: false, sealed: false, delivered: false });
    const ages = fs.readdirSync(path.join(out, 'job_12345')).filter((n) => n.endsWith('.age'));
    expect(ages).toEqual([`${first.run_id}.age`]);
    expect(fs.readdirSync(path.join(out, 'job_12345')).filter((n) => n.endsWith('.file'))).toEqual([]);
  });
  it('delivery failing: kept, not delivered', async () => {
    const r = dir(); const out = path.join(r, 'out');
    const run = await runJob(sends(Buffer.from('opaque bytes')), stored(def({ kit_key: KK, recipient: RECIPIENT, profile: 'opaque', deliver_to: path.join(r, 'nowhere') })), 'schedule', out, () => now, space);
    expect(run.ok).toBe(false);
    expect(run.error).toMatch(/^kept, not delivered: the delivery folder does not exist/);
    expect(run.backup).toEqual({ checked: true, sealed: true, delivered: false });
    expect(fs.readdirSync(path.join(out, 'job_12345')).filter((n) => n.endsWith('.age'))).toHaveLength(1);
  });
  it('review r1 B3: a collected file without its age fails (old dispatcher)', async () => {
    const r = dir(); const out = path.join(r, 'out');
    const d = def({ kit_key: KK, recipient: RECIPIENT, profile: 'opaque' });
    d.computer!.recipe = 'fetch-file'; d.argv = ['fetch-file', 'site', '600'];
    const run = await runJob(sends(Buffer.from('x'), 'wv-job: bringing back a\n'), stored(d), 'schedule', out, () => now, space);
    expect(run.ok).toBe(false);
    expect(run.error).toMatch(/update Wundervault on the server/);
  });
  it('review r1 B1: a plain copy or temporary database left by a crash is removed at the next run', async () => {
    const r = dir(); const out = path.join(r, 'out'); const jd = path.join(out, 'job_12345');
    fs.mkdirSync(jd, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(jd, 'AAAAAAAAAAAAAAAAAAAAAA.file'), 'SECRET=1');
    fs.writeFileSync(path.join(jd, 'a'.repeat(24) + '.db.tmp'), 'db');
    await runJob(sends(Buffer.from('opaque')), stored(def({ kit_key: KK, recipient: RECIPIENT, profile: 'opaque' })), 'schedule', out, () => now, space);
    expect(fs.readdirSync(jd).filter((n) => n.endsWith('.file') || n.endsWith('.tmp'))).toEqual([]);
  });
  it('a fetched file that is too old is stale', async () => {
    const r = dir(); const out = path.join(r, 'out');
    const d = def({ kit_key: KK, recipient: RECIPIENT, profile: 'opaque' });
    d.computer!.recipe = 'fetch-file'; d.argv = ['fetch-file', 'site', '600'];
    const old = Math.floor(now.getTime() / 1000) - 4 * 86400;
    const run = await runJob(sends(Buffer.from('x'), `wv-job: bringing back a\nwv-job: file-mtime ${old}\n`), stored(d), 'schedule', out, () => now, space);
    expect(run.error).toBe('Stale: the file is 4 days old');
  });
});
