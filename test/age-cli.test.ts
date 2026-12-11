/**
 * SPEC-s6 check 1 + 6, end to end with real programs: a copy the helper delivered opens with the
 * real `age` CLI (v1.3+) and the key text the owner saved, to the exact bytes the server sent; and
 * `wundervault-agent --recover` (the built CLI, as a separate process, key on stdin) does the same
 * with no vault, no network and no helper state.
 *
 * WV_AGE_BIN: colon-separated age binaries to check (set by the BB80 runner). Without it the age
 * part is skipped by name; the --recover part always runs.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { generateHybridIdentity, identityToRecipient } from 'age-encryption';
import { runJob, type JobDefinition, type StoredJob } from '../src/jobs.js';
import { kitKey } from '../src/restore.js';
import type { ServerRunner } from '../src/server-setup.js';

const temporary: string[] = [];
afterEach(() => { vi.restoreAllMocks(); for (const d of temporary.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });
const tmp = () => { const d = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'wv-agecli-')); temporary.push(d); return d; };
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');

let IDENTITY = ''; let RECIPIENT = '';
beforeAll(async () => { IDENTITY = await generateHybridIdentity(); RECIPIENT = await identityToRecipient(IDENTITY); });

const now = new Date('2026-12-10T11:00:00.000Z');
function def(deliverTo: string): JobDefinition {
  return {
    v: 1, type: 'cjob-set', broker: 'fp', order_id: 'order_123', issued_at: now.toISOString(),
    expires_at: '2026-12-11T00:00:00.000Z', job_id: 'job_12345', version: 1, name: 'Our site', entry_id: 'job_12345',
    destination: 'wv-jobs@example.com', argv: ['export-file', 'site', '600'],
    schedule: { kind: 'daily', time: '03:00', tz: 'UTC' }, timeout_s: 600,
    file: { max_bytes: 1 << 30, keep: 2, backup: { recipient: RECIPIENT, profile: 'opaque', deliver_to: deliverTo,
      kit_key: kitKey(IDENTITY).toString('base64') } },
    computer: { recipe: 'export-file', arg: 'site', server_id: 's1', host_key: 'k', reply_key: 'r' },
  };
}
const stored = (d: JobDefinition): StoredJob => ({ def: d, agent_id: 'a', state: 'active', applied_at: now.toISOString() });
const sends = (b: Buffer): ServerRunner => ({ serverRun: vi.fn(async (args) => { args.onStdout?.(b); return { exitCode: 0, stdout: '', stderr: '' }; }) });
const space = () => ({ free: 500 * 1024 ** 3, total: 1000 * 1024 ** 3 });

/** A delivered copy of 20 MB of random-ish binary bytes; returns the folder, the copy and the bytes. */
async function delivered() {
  const r = tmp(); const to = path.join(r, 'deliver'); fs.mkdirSync(to);
  const bytes = Buffer.alloc(20 * 1024 * 1024);
  for (let i = 0; i < bytes.length; i += 32) createHash('sha256').update(String(i)).digest().copy(bytes, i);
  const run = await runJob(sends(bytes), stored(def(to)), 'schedule', path.join(r, 'out'), () => now, space);
  expect(run.ok, run.error).toBe(true);
  const copy = fs.readdirSync(to).find((n) => n.endsWith('.age'))!;
  return { r, to, copy: path.join(to, copy), bytes };
}

const ageBins = (process.env.WV_AGE_BIN ?? '').split(':').filter(Boolean);

describe('real age CLI opens a delivered copy (SPEC-s6 check 1)', () => {
  it.skipIf(ageBins.length === 0)('with the saved key text, to the exact bytes (WV_AGE_BIN)', async () => {
    const { r, copy, bytes } = await delivered();
    // The key exactly as the owner saves it at approval (D22): one line, in a file.
    const key = path.join(r, 'key.txt'); fs.writeFileSync(key, IDENTITY + '\n', { mode: 0o600 });
    for (const bin of ageBins) {
      const version = execFileSync(bin, ['--version'], { encoding: 'utf8' }).trim();
      expect(version, bin).toMatch(/^v1\.(3|4|[5-9])\./);
      const out = path.join(r, `opened-${path.basename(path.dirname(path.dirname(bin)))}.bin`);
      execFileSync(bin, ['-d', '-i', key, '-o', out, copy]);
      expect(sha(fs.readFileSync(out)), version).toBe(sha(bytes));
      // and the wrong key is refused by age itself
      const other = path.join(r, 'other.txt'); fs.writeFileSync(other, (await generateHybridIdentity()) + '\n');
      expect(spawnSync(bin, ['-d', '-i', other, copy]).status, version).not.toBe(0);
    }
  }, 120_000);
});

describe('wundervault-agent --recover as its own process (SPEC-s6 check 6)', () => {
  const cli = path.resolve(__dirname, '../dist/agent.js');
  it('opens with the key on stdin, no vault, no network, no helper state', async () => {
    expect(fs.existsSync(cli), 'run npx tsc first').toBe(true);
    const { r, to, copy, bytes } = await delivered();
    const out = path.join(r, 'restored.file');
    const env = { PATH: process.env.PATH ?? '', HOME: r,
      // Nowhere to reach: a vault call would fail at once rather than quietly succeed.
      HTTPS_PROXY: 'http://127.0.0.1:9', HTTP_PROXY: 'http://127.0.0.1:9', NO_PROXY: '' };
    const p = spawnSync(process.execPath, [cli, '--recover', copy, '--out', out],
      { input: `# Wundervault backup key\n${IDENTITY}\n`, env, encoding: 'utf8', timeout: 60_000 });
    expect(p.status, p.stdout + p.stderr).toBe(0);
    expect(sha(fs.readFileSync(out))).toBe(sha(bytes));
    expect(fs.statSync(out).mode & 0o777).toBe(0o600);
    expect(p.stdout).toMatch(/Opened and checked/);
    expect(p.stdout + p.stderr).not.toContain(IDENTITY);
    expect(fs.readdirSync(to).filter((n) => n.startsWith('.wv-recover-'))).toEqual([]);
    // wrong key: refused, nothing written
    const out2 = path.join(r, 'again.file');
    const q = spawnSync(process.execPath, [cli, '--recover', copy, '--out', out2],
      { input: (await generateHybridIdentity()) + '\n', env, encoding: 'utf8', timeout: 60_000 });
    expect(q.status).not.toBe(0);
    expect(fs.existsSync(out2)).toBe(false);
  }, 120_000);
});
