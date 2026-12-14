import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { codePrelude, listCode, loadCode, packCode, storeCode } from '../src/code-bundle.js';
import { runStep, validStep } from '../src/server-setup.js';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'wv-code-'));
// The servers that unpack a bundle run GNU tar, so these checks need GNU tar, not the bsdtar a Mac
// ships as `tar`. Use `gtar` where it exists; with no GNU tar at all, the listing test skips here
// and the Linux CI jobs still run it.
function findGnuTar(): string | null {
  for (const bin of ['gtar', 'tar']) {
    try { if (/GNU tar/.test(execFileSync(bin, ['--version']).toString())) return bin; } catch { /* not installed */ }
  }
  return null;
}
const GNU_TAR = findGnuTar();
const gnuTar = (args: string[]) => execFileSync(GNU_TAR as string, args);
function folder(): string {
  const d = tmp();
  fs.mkdirSync(path.join(d, 'sub'));
  fs.writeFileSync(path.join(d, 'a.py'), 'print(1)\n');
  fs.writeFileSync(path.join(d, 'sub', 'b.txt'), 'b\n');
  fs.writeFileSync(path.join(d, 'run.sh'), '#!/bin/sh\n'); fs.chmodSync(path.join(d, 'run.sh'), 0o755);
  fs.writeFileSync(path.join(d, '.env'), 'SECRET=1\n');
  fs.mkdirSync(path.join(d, '__pycache__')); fs.writeFileSync(path.join(d, '__pycache__', 'x.pyc'), 'x');
  return d;
}

describe('code bundles (SPEC-1.20 G1)', () => {
  it('packs the same folder to the same bytes, leaves out hidden files and __pycache__', () => {
    const d = folder();
    const a = packCode(d); const b = packCode(d);
    expect(a.info.sha256).toBe(b.info.sha256);
    expect(a.info.files.map((f) => f.path)).toEqual(['a.py', 'run.sh', 'sub/b.txt']);
    expect(JSON.stringify(a.info)).not.toMatch(/\.env|pycache/);
  });
  it.skipIf(!GNU_TAR)('GNU tar reads it as plain files and folders, modes 755/644, root-owned', () => {
    const { bundle } = packCode(folder());
    const f = path.join(tmp(), 'b.tgz'); fs.writeFileSync(f, bundle);
    const lines = gnuTar(['-tvzf', f, '--numeric-owner']).toString().trim().split('\n');
    expect(lines.every((l) => /^[-d]/.test(l) && !/ -> | link to /.test(l))).toBe(true);
    expect(lines.find((l) => l.endsWith(' run.sh'))).toMatch(/^-rwxr-xr-x 0\/0 /);
    expect(lines.find((l) => l.endsWith(' a.py'))).toMatch(/^-rw-r--r-- 0\/0 /);
    const out = tmp(); gnuTar(['-xzf', f, '-C', out]);
    expect(fs.readFileSync(path.join(out, 'sub', 'b.txt'), 'utf8')).toBe('b\n');
  });
  it('refuses a link, an odd name, and an empty folder', () => {
    const d = folder(); fs.symlinkSync('/etc/passwd', path.join(d, 'x'));
    expect(() => packCode(d)).toThrow(/link or a special file/);
    const e = folder(); fs.writeFileSync(path.join(e, 'a b.py'), '');
    expect(() => packCode(e)).toThrow(/name the server won't take/);
    expect(() => packCode(tmp())).toThrow(/no files/);
    expect(() => packCode('rel/path')).toThrow(/absolute/);
  });
  it('listCode refuses a tar with a link or a ../ name (made by the system tar)', () => {
    const d = tmp(); fs.writeFileSync(path.join(d, 'f'), 'x'); fs.symlinkSync('f', path.join(d, 'l'));
    const f = path.join(tmp(), 'l.tgz'); execFileSync('tar', ['-czf', f, '-C', d, 'f', 'l']);
    expect(() => listCode(fs.readFileSync(f))).toThrow(/link or a special file/);
    const g = path.join(tmp(), 'u.tgz'); // GNU tar renames with --transform, bsdtar (macOS) with -s.
    const rename = GNU_TAR === 'tar' ? ['--transform', 's,^f,../f,'] : ['-P', '-s', ',^f,../f,'];
    execFileSync('tar', ['-czf', g, '-C', d, ...rename, 'f']);
    expect(() => listCode(fs.readFileSync(g))).toThrow(/plain relative path/);
  });
  it('a stored bundle loads only with its fingerprint and its exact file list', () => {
    const state = tmp(); const { bundle } = packCode(folder());
    const info = storeCode(state, bundle);
    expect(loadCode(state, info).equals(bundle)).toBe(true);
    expect(() => loadCode(state, { ...info, files: info.files.slice(1) })).toThrow(/files you approved/);
    expect(() => loadCode(tmp(), info)).toThrow(/isn’t on this computer/);
    expect(fs.statSync(path.join(state, 'code-bundles')).mode & 0o777).toBe(0o700);
  });
  it('the prelude puts the exact bundle in $WV_CODE', () => {
    const { bundle } = packCode(folder());
    const out = path.join(tmp(), 'got');
    execFileSync('sh', ['-s'], { input: codePrelude(bundle) + `cp "$WV_CODE" '${out}'\n` });
    expect(fs.readFileSync(out).equals(bundle)).toBe(true);
  });
});

describe('task step extras in the order (SPEC-1.20 G)', () => {
  const script = '#!/bin/sh\necho hi\n';
  const sha256 = 'a'.repeat(64);
  const base = (extra: Record<string, unknown>) => {
    return { kind: 'task', name: 'lse', script, sha256: createHash('sha256').update(script).digest('hex'), ...extra };
  };
  it('takes code, exact pins and a writable folder', () => {
    const s = validStep(base({ code: { sha256, files: [{ path: 'a.py', size: 3 }] }, python: ['duckdb==1.5.6'], writes: '/tank/lse' }));
    expect(s).toMatchObject({ code: { sha256 }, python: ['duckdb==1.5.6'], writes: '/tank/lse' });
  });
  it.each([
    ['a loose pin', { python: ['duckdb>=1'] }],
    ['a pin with an option', { python: ['--index-url=x'] }],
    ['a duplicate pin', { python: ['a==1', 'a==1'] }],
    ['21 pins', { python: Array.from({ length: 21 }, (_, i) => `p${i}==1`) }],
    ['a system folder', { writes: '/etc/cron.d' }],
    ['a home', { writes: '/home/zack/x' }],
    ['/var', { writes: '/var/spool/cron' }],
    ['one deep', { writes: '/tank' }],
    ['a .. folder', { writes: '/tank/../etc' }],
    ['code with a ../ path', { code: { sha256, files: [{ path: '../x', size: 1 }] } }],
    ['code with an extra field', { code: { sha256, files: [{ path: 'a', size: 1 }], url: 'x' } }],
    ['an unknown extra', { env: 'x' }],
  ])('refuses %s', (_w, extra) => { expect(validStep(base(extra))).toBeNull(); });
  it('runStep sends code, pins and folder as arguments and the bundle ahead of the script', async () => {
    const state = tmp(); const { bundle } = packCode(folder()); const info = storeCode(state, bundle);
    const step = validStep(base({ code: info, python: ['six==1.16.0'], writes: '/srv/x/y' }))!;
    let got: { argv: string[]; input?: string; timeoutMs?: number } | undefined;
    const ops = { serverRun: async (a: { argv: (k: string) => string[]; input?: string; timeoutMs?: number }) => {
      got = { argv: a.argv(''), input: a.input, timeoutMs: a.timeoutMs }; return { exitCode: 0, stdout: 'PASS ok\n', stderr: '' };
    } };
    const r = await runStep(ops as never, { type: 'add-step', order_id: 'o', entry_id: 'e', destination: 'opc@h', step }, 'SCRIPT\n', state);
    expect(r.ok).toBe(true);
    expect(got!.argv.slice(-6)).toEqual(['code', info.sha256, 'python', 'six==1.16.0', 'writes', '/srv/x/y']);
    expect(got!.input!.startsWith('WV_CODE=')).toBe(true);
    expect(got!.input!.endsWith('SCRIPT\n')).toBe(true);
    expect(got!.timeoutMs).toBe(900_000);
    const r2 = await runStep(ops as never, { type: 'add-step', order_id: 'o', entry_id: 'e', destination: 'opc@h', step }, 'S', tmp());
    expect(r2.ok).toBe(false);
    expect(r2.lines[0]).toMatch(/isn’t on this computer/);
  });
});
