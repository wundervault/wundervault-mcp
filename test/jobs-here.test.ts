import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ed25519Identity, jobsCaLine, COMPUTER_ROUTE_ID, passRunner, validateComputerJobOrder, validateStoredComputerJob } from '../src/computer-jobs.js';
import { cannotRunHere, loopbackGuard, readJobsHere, turnOffJobsHere, turnOnJobsHere, type ScriptRunner } from '../src/jobs-here.js';
import { JobStore } from '../src/jobs.js';

const HOST_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';
const OTHER_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEfhCNeRnkd9O57++uq0DvSUnN8y+MMXTaYNQX0kiCJ3';
const FP = 'ABCD-EFGH-JKMN-PQRS-TV01';
const ca = () => ed25519Identity(crypto.generateKeyPairSync('ed25519').privateKey, 'wundervault-jobs-ca');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'wv-jh-'));
const HERE = { account: 'wv-agent', port: 22 };

describe('jobs-here record (SPEC-d18 check 8)', () => {
  it('reads only an exact, root-owned, not-group-writable record', () => {
    const d = tmp(); const f = path.join(d, 'jobs-here');
    expect(readJobsHere(f)).toBeNull();
    fs.writeFileSync(f, 'account=wv-agent\nport=2222\n', { mode: 0o644 });
    // Tests run as a normal user: a file they own is NOT root's, so it is refused, which is the point.
    if (process.getuid?.() !== 0) expect(readJobsHere(f)).toBeNull();
    else expect(readJobsHere(f)).toEqual({ account: 'wv-agent', port: 2222 });
  });
});

describe('cannotRunHere (check 3)', () => {
  it('needs Linux and an SSH server', () => {
    expect(cannotRunHere('darwin', () => true)).toMatch(/Linux/);
    expect(cannotRunHere('linux', () => false)).toMatch(/no SSH server/);
    expect(cannotRunHere('linux', (p) => p === '/usr/sbin/sshd')).toBeNull();
  });
});

describe('turnOnJobsHere (checks 1, 4, 6)', () => {
  const okScript: ScriptRunner = async (args) =>
    args[0] === 'jobs-here' ? { code: 0, stdout: 'PASS made the account wv-agent\nPASS this device runs your jobs as wv-agent\n' } : { code: 0, stdout: 'PASS removed\n' };

  it('sends the step with this device\'s jobs key line and fingerprint, then proves it with a pass', async () => {
    const k = ca(); const calls: string[][] = []; let passArgv: string[] = []; const accounts: string[] = [];
    const r = await turnOnJobsHere({ script: 'S', fingerprint: FP, ca: k,
      run: async (a, s) => { calls.push(a); expect(s).toBe('S'); return okScript(a, s); },
      read: () => HERE, hostKeys: () => [HOST_KEY],
      pass: async (o) => { passArgv = o.argv; expect(o.hostKey).toBe(HOST_KEY); accounts.push(o.account);
        return { exitCode: 66, stdout: '', stderr: 'wv-job: no such task\n' }; } });
    expect(r.ok).toBe(true);
    expect(accounts).toEqual(['wv-agent', 'wv-jobs']);   // §1 r1 B1: both accounts proved
    expect(calls).toEqual([['jobs-here', 'wv-agent', jobsCaLine(k), FP]]);
    expect(passArgv[0]).toBe('run-task'); expect(passArgv[1]).toMatch(/^wv-selftest-[0-9a-f]{8}$/); expect(passArgv[2]).toBe('30');
  });

  it('a pass refused on wv-jobs alone undoes the whole grant (§1 r1 B1)', async () => {
    const calls: string[][] = [];
    const r = await turnOnJobsHere({ script: 'S', fingerprint: FP, ca: ca(),
      run: async (a, s) => { calls.push(a); return okScript(a, s); },
      read: () => HERE, hostKeys: () => [HOST_KEY],
      pass: async (o) => o.account === 'wv-jobs' ? { exitCode: 255, stdout: '', stderr: 'Permission denied (publickey)' }
        : { exitCode: 66, stdout: '', stderr: 'wv-job: no such task\n' } });
    expect(r.ok).toBe(false);
    expect(r.lines.at(-1)).toMatch(/as wv-jobs.*so it was undone$/);
    expect(calls.at(-1)).toEqual(['jobs-here-off', 'wv-agent', FP]);
  });

  it('a FAIL from the script stops before any test login, and undoes whatever went in (r2 F1)', async () => {
    let passed = false; const calls: string[][] = [];
    const r = await turnOnJobsHere({ script: 'S', fingerprint: FP, ca: ca(),
      run: async (a) => { calls.push(a); return a[0] === 'jobs-here' ? { code: 2, stdout: 'PASS jobs from computer X allowed\nFAIL could not write /etc/wundervault\n' } : { code: 0, stdout: 'PASS this device no longer runs your jobs\n' }; },
      read: () => HERE, hostKeys: () => [HOST_KEY], pass: async () => { passed = true; return { error: 'x' }; } });
    expect(r.ok).toBe(false); expect(r.lines.join()).toMatch(/could not write/); expect(passed).toBe(false);
    expect(calls.at(-1)).toEqual(['jobs-here-off', 'wv-agent', FP]);
    expect(r.lines.at(-1)).toMatch(/so it was undone$/);
  });

  it('says so when the undo itself fails (r2 F2)', async () => {
    const r = await turnOnJobsHere({ script: 'S', fingerprint: FP, ca: ca(),
      run: async (a) => a[0] === 'jobs-here' ? { code: 0, stdout: 'PASS ok\n' } : { code: 2, stdout: 'FAIL /home/wv-agent/.ssh/authorized_keys is a link; refusing to touch it\n' },
      read: () => HERE, hostKeys: () => [HOST_KEY], pass: async () => ({ exitCode: 255, stdout: '', stderr: 'Permission denied' }) });
    expect(r.ok).toBe(false);
    expect(r.lines.join('\n')).toMatch(/is a link/);
    expect(r.lines.at(-1)).toMatch(/could NOT be fully undone/);
  });

  for (const [what, res] of [
    ['sshd refused the login', { exitCode: 255, stdout: '', stderr: 'wv-agent@127.0.0.1: Permission denied (publickey).' }],
    ['a shell answered instead of the job runner', { exitCode: 0, stdout: 'hello', stderr: '' }],
    ['some other program said exit 66', { exitCode: 66, stdout: '', stderr: 'nope' }],
    ['the login could not start', { error: 'ssh not found' }],
    ['starting the test threw', 'THROW'],
  ] as const) {
    it(`a failed proof removes the record: ${what}`, async () => {
      const calls: string[][] = [];
      const r = await turnOnJobsHere({ script: 'S', fingerprint: FP, ca: ca(),
        run: async (a, s) => { calls.push(a); return okScript(a, s); },
        read: () => HERE, hostKeys: () => [HOST_KEY], pass: async () => { if (res === 'THROW') throw new Error('ENOSPC'); return res as never; } });
      expect(r.ok).toBe(false);
      expect(r.lines.at(-1)).toMatch(/test login failed .*so it was undone/);
      expect(calls.at(-1)).toEqual(['jobs-here-off', 'wv-agent', FP]);
    });
  }

  it('no record after a PASS, or no host key: not on', async () => {
    const a = await turnOnJobsHere({ script: 'S', fingerprint: FP, ca: ca(), run: okScript, read: () => null, hostKeys: () => [HOST_KEY],
      pass: async () => ({ exitCode: 66, stdout: '', stderr: 'wv-job: no such task' }) });
    expect(a.ok).toBe(false);
    const b = await turnOnJobsHere({ script: 'S', fingerprint: FP, ca: ca(), run: okScript, read: () => HERE, hostKeys: () => [],
      pass: async () => ({ exitCode: 66, stdout: '', stderr: 'wv-job: no such task' }) });
    expect(b.ok).toBe(false);
  });

  it('off sends jobs-here-off for the recorded account', async () => {
    const calls: string[][] = [];
    const r = await turnOffJobsHere({ script: 'S', fingerprint: FP, read: () => ({ account: 'jobsy', port: 22 }),
      run: async (a) => { calls.push(a); return { code: 0, stdout: 'PASS this device no longer runs your jobs\n' }; } });
    expect(r.ok).toBe(true); expect(calls).toEqual([['jobs-here-off', 'jobsy', FP]]);
  });
});

describe('loopbackGuard (check 10)', () => {
  it('passes other hosts through untouched', () => {
    expect(loopbackGuard({ user: 'x', host: 'backup.example.com' }, OTHER_KEY, null, [])).toBeNull();
  });
  it('a loopback job needs jobs on here, the recorded account and one of this device\'s own host keys', () => {
    expect(loopbackGuard({ user: 'wv-agent', host: '127.0.0.1' }, HOST_KEY, null, [HOST_KEY])).toMatch(/not turned on/);
    expect(loopbackGuard({ user: 'someone', host: '127.0.0.1' }, HOST_KEY, HERE, [HOST_KEY])).toMatch(/account/);
    expect(loopbackGuard({ user: 'wv-agent', host: 'localhost' }, OTHER_KEY, HERE, [HOST_KEY])).toMatch(/device key/);
    expect(loopbackGuard({ user: 'wv-agent', host: '::1' }, OTHER_KEY, HERE, [HOST_KEY])).toMatch(/device key/);
    expect(loopbackGuard({ user: 'wv-agent', host: '127.0.0.1' }, HOST_KEY + ' comment', HERE, [HOST_KEY])).toBeNull();
    // §1: the jobs account jobs-here made is accepted too; root never.
    expect(loopbackGuard({ user: 'wv-jobs', host: '127.0.0.1' }, HOST_KEY, HERE, [HOST_KEY])).toBeNull();
    expect(loopbackGuard({ user: 'root', host: '127.0.0.1' }, HOST_KEY, HERE, [HOST_KEY])).toMatch(/account/);
    for (const host of ['127.0.0.2', 'LOCALHOST.', 'a.localhost', '::ffff:127.0.0.1', '[::1]', '0.0.0.0']) {
      expect(loopbackGuard({ user: 'wv-agent', host }, OTHER_KEY, HERE, [HOST_KEY]), host).toMatch(/device key/);
    }
  });

  it('the pass runner refuses a loopback job the guard refuses, before any login', async () => {
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const r = validateComputerJobOrder({
      v: 1, type: 'cjob-set', broker: FP, order_id: 'ord_000000001', issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 3_600_000).toISOString(), job_id: 'job_00000001', version: 1, name: 'Here',
      recipe: 'run-task', arg: 'lse', server: { id: 'self', user: 'wv-agent', host: '127.0.0.1', port: 22, host_key: OTHER_KEY },
      schedule: { kind: 'daily', time: '06:20', tz: 'UTC' }, timeout_s: 60, reply_key: crypto.randomBytes(32).toString('base64'),
    }, FP, Date.now());
    if (!r.ok) throw new Error(r.reason);
    store.apply(r.job, COMPUTER_ROUTE_ID, new Date());
    let ran = false;
    const k = ca();
    const runner = (own: string[]) => passRunner(store, { ca: () => k, tmpRoot: tmp(),
      local: () => ({ here: HERE, own }), run: async () => { ran = true; return { exitCode: 0, stdout: '', stderr: '' }; } });
    const no = await runner([HOST_KEY]).serverRun({ entryId: r.job.job_id, destination: r.job.destination, purpose: 'x', argv: () => [...r.job.argv] });
    expect(no).toEqual({ error: "the job's device key is not this device's" });
    expect(ran).toBe(false);
    const yes = await runner([OTHER_KEY]).serverRun({ entryId: r.job.job_id, destination: r.job.destination, purpose: 'x', argv: () => [...r.job.argv] });
    expect(yes).toEqual({ exitCode: 0, stdout: '', stderr: '' });
  });
});
