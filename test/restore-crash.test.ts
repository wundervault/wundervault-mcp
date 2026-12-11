/**
 * Review s6 r1 F2: a delivery cut short after the copies list is written but before the new copy is
 * renamed in must leave every copy still on disk listed (keep 1 is the sharp case).
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';

const crash = { on: false, unlink: false };
vi.mock('node:fs', async (orig) => {
  const real = await orig<typeof import('node:fs')>();
  const renameSync = (from: import('node:fs').PathLike, to: import('node:fs').PathLike) => {
    if (crash.on && String(to).endsWith('.age')) throw new Error('killed');
    return real.renameSync(from, to);
  };
  const unlinkSync = (p: import('node:fs').PathLike) => {
    if (crash.unlink && String(p).endsWith('.age')) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
    return real.unlinkSync(p);
  };
  return { ...real, renameSync, unlinkSync, default: { ...real, renameSync, unlinkSync } };
});

const fs = (await import('node:fs')).default;
const { generateHybridIdentity, identityToRecipient } = await import('age-encryption');
const { deliver, sealFile } = await import('../src/backup.js');
const { kitKey, recover } = await import('../src/restore.js');

const temporary: string[] = [];
afterEach(() => { crash.on = false; crash.unlink = false; for (const d of temporary.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });
let IDENTITY = ''; let RECIPIENT = '';
beforeAll(async () => { IDENTITY = await generateHybridIdentity(); RECIPIENT = await identityToRecipient(IDENTITY); });
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

async function deliverOne(root: string, folder: string, at: Date, body: string) {
  const jobDir = path.join(root, 'job_aaaaaaaa'); fs.mkdirSync(jobDir, { recursive: true });
  const plain = path.join(jobDir, `p-${at.getTime()}`); fs.writeFileSync(plain, body);
  const sealed = path.join(jobDir, `s-${at.getTime()}.age`);
  await sealFile(plain, sealed, RECIPIENT);
  return path.join(folder, deliver({ sealed, jobDir, folder, jobName: 'Site', keep: 1, now: at, plainSha256: sha(body),
    bytes: Buffer.byteLength(body), profile: 'opaque', kitKey: kitKey(IDENTITY).toString('base64') }));
}

describe('delivery cut short (review s6 r1 F2)', () => {
  it('the kept copy is still listed and recovers', async () => {
    const r = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'wv-crash-')); temporary.push(r);
    const to = path.join(r, 'to'); fs.mkdirSync(to);
    const a = await deliverOne(r, to, new Date(Date.UTC(2026, 11, 10, 1)), 'copy A');
    crash.on = true;
    await expect(deliverOne(r, to, new Date(Date.UTC(2026, 11, 10, 2)), 'copy B')).rejects.toThrow('killed');
    crash.on = false;
    expect(fs.existsSync(a)).toBe(true);
    const out = path.join(r, 'a.out');
    const lines: string[] = [];
    expect(await recover({ copy: a, out }, { readKey: async () => IDENTITY, say: (l) => { lines.push(l); }, freeBytes: () => 1e12 }), lines.join('\n')).toBe(0);
    expect(fs.readFileSync(out, 'utf8')).toBe('copy A');
  });
});

describe('a copy that could not be pruned (review s6 r2 F1)', () => {
  it('stays listed and recoverable, and is pruned by the next delivery', async () => {
    const r = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'wv-crash-')); temporary.push(r);
    const to = path.join(r, 'to'); fs.mkdirSync(to);
    const a = await deliverOne(r, to, new Date(Date.UTC(2026, 11, 10, 1)), 'copy A');
    crash.unlink = true;
    await deliverOne(r, to, new Date(Date.UTC(2026, 11, 10, 2)), 'copy B');
    crash.unlink = false;
    expect(fs.existsSync(a)).toBe(true);
    const lines: string[] = [];
    expect(await recover({ copy: a, out: path.join(r, 'a.out') }, { readKey: async () => IDENTITY, say: (l) => { lines.push(l); }, freeBytes: () => 1e12 }), lines.join('\n')).toBe(0);
    await deliverOne(r, to, new Date(Date.UTC(2026, 11, 10, 3)), 'copy C');
    expect(fs.existsSync(a)).toBe(false);
  });
});
