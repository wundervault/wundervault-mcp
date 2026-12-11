import { beforeAll, describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  COMPUTER_ROUTE_ID, ComputerClient, computerRoute, ed25519Identity, handleComputerOrders, jobsCaBinding, jobsCaLine,
  loadOrCreateJobsCa, openComputerJobOrder, orderReplyAad, passRunner, sealReply, validateComputerJobOrder,
  validateStoredComputerJob, type FetchLike,
  jobRoomGb,
} from '../src/computer-jobs.js';
import { BrokerSigner } from '../src/broker-sign.js';
import { JobStore, runDue, type JobRun } from '../src/jobs.js';
import { jobCertificate } from '../src/ssh-cert.js';
import { _ownerKeysFromMasterForTests, _signForTests } from '../src/owner-key.js';

const OWNER_KEYS = _ownerKeysFromMasterForTests(new Uint8Array(32).fill(7));
const OWNER = OWNER_KEYS.pub;

const FP = 'ABCD-EFGH-JKMN-PQRS-TV01';
const HOST_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';

function tmp(): string { return fs.mkdtempSync(path.join(os.tmpdir(), 'wv-cjobs-')); }

function sealed(over: Record<string, unknown> = {}): Record<string, unknown> {
  const now = Date.now();
  const o: Record<string, unknown> = {
    v: 1, type: 'cjob-set', broker: FP, order_id: 'order_' + crypto.randomBytes(9).toString('base64url'),
    issued_at: new Date(now).toISOString(), expires_at: new Date(now + 3_600_000).toISOString(),
    job_id: 'job_' + crypto.randomBytes(9).toString('base64url'), version: 1, name: 'Nightly backup',
    recipe: 'fetch-file', arg: 'backups',
    server: { id: 'srv1', user: 'wv-jobs', host: 'backup.example.com', port: 22, host_key: HOST_KEY },
    schedule: { kind: 'daily', time: '03:00', tz: 'America/Los_Angeles' }, timeout_s: 3600,
    file: { max_bytes: 1_000_000, keep: 7 }, reply_key: crypto.randomBytes(32).toString('base64'),
    ...over,
  };
  for (const k of Object.keys(o)) if (o[k] === undefined) delete o[k];   // {file: undefined} = no file
  return o;
}

describe('computer job orders (SPEC-computer-jobs §6, checks 8-9)', () => {
  it('accepts a good order and builds exactly the three dispatcher words', () => {
    const r = validateComputerJobOrder(sealed(), FP, Date.now());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.job.argv).toEqual(['fetch-file', 'backups', '3600']);
    expect(r.job.destination).toBe('wv-jobs@backup.example.com');
    expect(r.job.entry_id).toBe(r.job.job_id);
    const port = validateComputerJobOrder(sealed({ server: { id: 'srv1', user: 'wv-jobs', host: '10.0.0.5', port: 2222, host_key: HOST_KEY } }), FP, Date.now());
    expect(port.ok && port.job.destination).toBe('wv-jobs@10.0.0.5:2222');
  });

  const refusals: [string, Record<string, unknown>, string?][] = [
    ['another computer', { broker: 'ZZZZ-EFGH-JKMN-PQRS-TV01' }, 'wrong computer'],
    ['expired', { issued_at: new Date(Date.now() - 7_200_000).toISOString(), expires_at: new Date(Date.now() - 60_000).toISOString() }, 'expired'],
    ['too long-lived', { expires_at: new Date(Date.now() + 26 * 3_600_000).toISOString() }],
    ['an unknown job type', { recipe: 'shell' }],
    ['a name with a slash', { arg: '../etc' }],
    ['a name with a space', { arg: 'a b' }],
    ['a name with a quote', { arg: "a'b" }],
    ['an uppercase name', { arg: 'Backups' }],
    ['a leading dash', { arg: '-x' }],
    ['timeout 0', { timeout_s: 0 }],
    ['timeout over 6 h', { timeout_s: 21601 }],
    ['a run-task with a file', { recipe: 'run-task', arg: 'model-fetch' }],
    ['a fetch-file without a file', { file: undefined }],
    ['an extra key', { argv: ['sh', '-c', 'id'] }],
    ['a bad host key', { server: { id: 'srv1', user: 'wv-jobs', host: 'h', port: 22, host_key: 'ssh-ed25519 AAAA' } }],
    // §1: a file job signs in only as the jobs account, never the everyday one agents read.
    ['a file job for the everyday account', { server: { id: 'srv1', user: 'wv-agent', host: 'backup.example.com', port: 22, host_key: HOST_KEY } }],
    ['root', { server: { id: 'srv1', user: 'Root!', host: 'h', port: 22, host_key: HOST_KEY } }],
    ['a short reply key', { reply_key: crypto.randomBytes(16).toString('base64') }],
    ['a control character in the name', { name: 'a\u0007b' }],
  ];
  for (const [what, over, reason] of refusals) {
    it(`refuses ${what}`, () => {
      const o = sealed(over);
      const r = validateComputerJobOrder(o, FP, Date.now());
      expect(r.ok).toBe(false);
      if (reason && !r.ok) expect(r.reason).toBe(reason);
    });
  }

  it('refuses an order not sealed post-quantum (no WVB2), without trying to open it', () => {
    let opened = false;
    const r = openComputerJobOrder(Buffer.from('WVB1....').toString('base64'), FP, Date.now(), () => { opened = true; return Buffer.from('{}'); }, OWNER);
    expect(r).toEqual({ ok: false, reason: 'not post-quantum sealed' });
    expect(opened).toBe(false);
  });

  it('the store re-checks what it reads back, and refuses a tampered copy', () => {
    const dir = tmp();
    const store = new JobStore(path.join(dir, 'cj.json'), validateStoredComputerJob);
    const r = validateComputerJobOrder(sealed(), FP, Date.now());
    if (!r.ok) throw new Error(r.reason);
    expect(store.apply(r.job, COMPUTER_ROUTE_ID, new Date())).toEqual({ ok: true });
    expect(store.get(r.job.job_id)!.def.argv).toEqual(['fetch-file', 'backups', '3600']);
    const file = path.join(dir, 'cj.json');
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    raw.jobs[r.job.job_id].def.argv = ['run-task', 'evil', '60'];
    fs.writeFileSync(file, JSON.stringify(raw));
    expect(() => store.get(r.job.job_id)).toThrow('invalid job store');
    raw.jobs[r.job.job_id].def.argv = ['fetch-file', 'backups', '3600'];
    // jobs.json is the helper's own (0600, its folder 0700): whoever can write it IS the helper.
    // The server is the boundary for that case; still, a job never names root.
    raw.jobs[r.job.job_id].def.destination = 'root@backup.example.com';
    fs.writeFileSync(file, JSON.stringify(raw));
    expect(() => store.get(r.job.job_id)).toThrow('invalid job store');
    raw.jobs[r.job.job_id].def.destination = 'wv-jobs@backup.example.com';
    raw.jobs[r.job.job_id].def.computer.recipe = 'shell';
    fs.writeFileSync(file, JSON.stringify(raw));
    expect(() => store.get(r.job.job_id)).toThrow('invalid job store');
  });

  it('an older version never replaces a newer one', () => {
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const base = sealed({ version: 3 });
    const r3 = validateComputerJobOrder(base, FP, Date.now());
    const r2 = validateComputerJobOrder({ ...base, version: 2, order_id: 'order_older1' }, FP, Date.now());
    if (!r3.ok || !r2.ok) throw new Error('setup');
    expect(store.apply(r3.job, COMPUTER_ROUTE_ID, new Date()).ok).toBe(true);
    expect(store.apply(r2.job, COMPUTER_ROUTE_ID, new Date())).toEqual({ ok: false, reason: 'older version' });
  });
});

describe('job pass (check 10)', () => {
  it('principal wv-job, five minutes, no extensions, signed by the jobs key', () => {
    const dir = tmp();
    const ca = loadOrCreateJobsCa(dir);
    expect(fs.statSync(path.join(dir, 'jobs-ca.pem')).mode & 0o777).toBe(0o600);
    expect(loadOrCreateJobsCa(dir).keyBlob.equals(ca.keyBlob)).toBe(true);   // made once
    const run = ed25519Identity(crypto.generateKeyPairSync('ed25519').privateKey, 'run');
    const now = Math.floor(Date.now() / 1000);
    const cert = jobCertificate(run, ca, { jobId: 'job_12345678', version: 2, runId: 'run_12345678', now });
    const certFile = path.join(dir, 'c-cert.pub');
    fs.writeFileSync(certFile, `ssh-ed25519-cert-v01@openssh.com ${cert.toString('base64')}\n`);
    const out = execFileSync('ssh-keygen', ['-L', '-f', certFile], { encoding: 'utf8' });
    expect(out).toMatch(/Principals:\s*\n\s*wv-job\s*\n\s*Critical Options: \(none\)\s*\n\s*Extensions: \(none\)/);
    expect(out).toContain('Key ID: "wv-job job_12345678 v2 run_12345678"');
    expect(out).toContain(`Signing CA: ED25519 ${ca.fingerprint}`);
    const valid = /Valid: from (\S+) to (\S+)/.exec(out)!;
    const span = (Date.parse(valid[2]!) - Date.parse(valid[1]!)) / 1000;
    expect(span).toBe(360);
    expect(() => jobCertificate(ca, ca, { jobId: 'job_12345678', version: 1, runId: 'run_12345678' })).toThrow();
  });

  it('a jobs key file that is readable by others or a link is refused', () => {
    const dir = tmp();
    loadOrCreateJobsCa(dir);
    fs.chmodSync(path.join(dir, 'jobs-ca.pem'), 0o644);
    expect(() => loadOrCreateJobsCa(dir)).toThrow(/readable by others/);
    const d2 = tmp();
    fs.symlinkSync(path.join(dir, 'jobs-ca.pem'), path.join(d2, 'jobs-ca.pem'));
    expect(() => loadOrCreateJobsCa(d2)).toThrow(/not a link/);
  });

  it('the jobs key binding verifies against the pairing key, as the site checks it', () => {
    const ca = loadOrCreateJobsCa(tmp());
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const b = jobsCaBinding(ca, privateKey.export({ format: 'pem', type: 'pkcs8' }) as string);
    expect(b.public_key).toBe(jobsCaLine(ca));
    expect(b.public_key).toMatch(/^ssh-ed25519 [A-Za-z0-9+/]{68}$/);
    const msg = Buffer.concat([Buffer.from('wundervault-broker-jobs-ca-v1\0'), Buffer.from(b.public_key.split(' ')[1]!, 'base64')]);
    expect(crypto.verify('sha256', msg, { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(b.sig, 'base64'))).toBe(true);
  });

  it('the pass runner refuses a command or server other than the stored one', async () => {
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const r = validateComputerJobOrder(sealed(), FP, Date.now());
    if (!r.ok) throw new Error(r.reason);
    store.apply(r.job, COMPUTER_ROUTE_ID, new Date());
    let ran = false;
    const runner = passRunner(store, { ca: () => loadOrCreateJobsCa(tmp()), run: async () => { ran = true; return { exitCode: 0, stdout: '', stderr: '' }; } });
    const a = await runner.serverRun({ entryId: r.job.job_id, destination: r.job.destination, purpose: 'x', argv: () => ['run-task', 'x', '60'] });
    const b = await runner.serverRun({ entryId: r.job.job_id, destination: 'wv-jobs@elsewhere.example.com', purpose: 'x', argv: () => [...r.job.argv] });
    const c = await runner.serverRun({ entryId: 'job_unknown1', destination: r.job.destination, purpose: 'x', argv: () => [...r.job.argv] });
    expect([a, b, c].every((x) => 'error' in x)).toBe(true);
    expect(ran).toBe(false);
    const ok = await runner.serverRun({ entryId: r.job.job_id, destination: r.job.destination, purpose: 'x', argv: () => [...r.job.argv] });
    expect(ok).toEqual({ exitCode: 0, stdout: '', stderr: '' });
  });
});

describe('the computer signs its own requests (check 1)', () => {
  it('signs path+body with the pairing key and names its fingerprint; no agent headers', async () => {
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const seen: { url: string; headers: Record<string, string>; body?: string }[] = [];
    const fetchFn: FetchLike = async (url, init) => { seen.push({ url, headers: init.headers, ...(init.body ? { body: init.body } : {}) }); return { ok: true, status: 200, text: async () => '{"jobs":[]}' }; };
    const c = new ComputerClient('https://vault.test', new BrokerSigner(privateKey.export({ format: 'pem', type: 'pkcs8' }) as string), FP, fetchFn);
    await c.getJobs();
    await c.postState('order_12345678', 'done', 'saved');
    expect(seen[0]!.url).toBe('https://vault.test/computer/jobs');
    expect(seen[0]!.headers['X-Broker-Fingerprint']).toBe(FP);
    expect(seen[0]!.headers['Authorization']).toBeUndefined();
    expect(seen[0]!.headers['X-Api-Key-Hmac']).toBeUndefined();
    expect(seen[1]!.body).toBe('{"state":"done","detail":"saved"}');
    const bad: FetchLike = async () => ({ ok: false, status: 404, text: async () => '{}' });
    await expect(new ComputerClient('https://vault.test', new BrokerSigner(privateKey.export({ format: 'pem', type: 'pkcs8' }) as string), FP, bad).getJobs())
      .rejects.toMatchObject({ status: 404 });
  });
});

describe('orders: opened, checked, answered sealed (checks 8, 11)', () => {
  function fakeClient(orders: { id: string; kind: string; ciphertext: string }[]) {
    const states: [string, string, string][] = [];
    const results: [string, { ciphertext: string; nonce: string }][] = [];
    const client = {
      getOrders: async () => ({ orders }),
      postState: async (id: string, s: string, d: string) => { states.push([id, s, d]); },
      postResult: async (id: string, sealedRes: { ciphertext: string; nonce: string }) => { results.push([id, sealedRes]); },
    } as unknown as ComputerClient;
    return { client, states, results };
  }
  // Sealed (faked: WVB2 + text) around the owner-signed wrapper, as the vault sends it (§0.1 rev 5).
  const wvb2 = (o: unknown) => Buffer.concat([Buffer.from('WVB2'), Buffer.from(JSON.stringify(_signForTests(OWNER_KEYS, FP, 'cjob-set', JSON.stringify(o))))]).toString('base64');
  const opener = (b64: string) => Buffer.from(b64, 'base64').subarray(4);

  it('keeps a good order and answers under the reply key', async () => {
    const o = sealed();
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const f = fakeClient([{ id: o.order_id as string, kind: 'cjob-set', ciphertext: wvb2(o) }]);
    await handleComputerOrders({ client: f.client, store, fingerprint: FP, open: opener, now: () => new Date(), handled: new Set(), log: () => {}, ownerKey: () => OWNER });
    expect(store.get(o.job_id as string)).toBeDefined();
    expect(f.states.map((s) => s[1])).toEqual(['working', 'done']);
    const [id, res] = f.results[0]!;
    const key = Buffer.from(o.reply_key as string, 'base64');
    const body = Buffer.from(res.ciphertext, 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(res.nonce, 'base64'));
    d.setAAD(Buffer.from(orderReplyAad(FP, id)));
    d.setAuthTag(body.subarray(body.length - 16));
    const plain = JSON.parse(Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]).toString());
    expect(plain.ok).toBe(true);
    expect(plain.lines[0]).toMatch(/^PASS job "Nightly backup" saved/);
  });

  it('refuses an order filed under another id, for another computer, or of another kind; keeps nothing', async () => {
    const a = sealed(); const b = sealed({ broker: 'ZZZZ-EFGH-JKMN-PQRS-TV01' }); const c = sealed();
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const f = fakeClient([
      { id: 'order_otherid1', kind: 'cjob-set', ciphertext: wvb2(a) },
      { id: b.order_id as string, kind: 'cjob-set', ciphertext: wvb2(b) },
      { id: c.order_id as string, kind: 'setup', ciphertext: wvb2(c) },
    ]);
    await handleComputerOrders({ client: f.client, store, fingerprint: FP, open: opener, now: () => new Date(), handled: new Set(), log: () => {}, ownerKey: () => OWNER });
    expect(store.entries()).toEqual([]);
    expect(f.states.filter((s) => s[1] === 'failed').map((s) => s[2])).toEqual(
      ['not saved: id mismatch', 'not saved: wrong computer', 'not saved: not supported']);
  });

  it('an answer that did not get through is sent again next check, as saved (review r1 F3)', async () => {
    const o = sealed();
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const states: string[] = []; let down = true;
    const client = {
      getOrders: async () => ({ orders: [{ id: o.order_id as string, kind: 'cjob-set', ciphertext: wvb2(o) }] }),
      postState: async (_id: string, s: string, d: string) => { if (s !== 'working' && down) throw new Error('offline'); states.push(`${s}:${d}`); },
      postResult: async () => { if (down) throw new Error('offline'); },
    } as unknown as ComputerClient;
    const handled = new Set<string>();
    const args = { client, store, fingerprint: FP, open: opener, now: () => new Date(), handled, log: () => {}, ownerKey: () => OWNER };
    await handleComputerOrders(args);
    expect(handled.size).toBe(0);
    expect(store.get(o.job_id as string)).toBeDefined();
    down = false;
    await handleComputerOrders(args);
    expect(states).toEqual(['working:', 'working:', 'done:saved']);   // one try per check, no sleeping
    expect(handled.has(o.order_id as string)).toBe(true);
  }, 30_000);

  it('a vault that refuses this computer holds every job paused, never deletes it (review r1 B2)', async () => {
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const r = validateComputerJobOrder(sealed(), FP, Date.now());
    if (!r.ok) throw new Error(r.reason);
    store.apply(r.job, COMPUTER_ROUTE_ID, new Date());
    let ran = false;
    const client = {
      getJobs: async () => { throw Object.assign(new Error('HTTP 401'), { status: 401 }); },
      postJobRun: async () => {},
    } as unknown as ComputerClient;
    const route = computerRoute(client, store, { ca: () => loadOrCreateJobsCa(tmp()), run: async () => { ran = true; return { exitCode: 0, stdout: '', stderr: '' }; } }, path.join(tmp(), 'out'));
    await runDue({ store, routes: [route], now: new Date(Date.now() + 2 * 86_400_000), running: new Set() });
    expect(ran).toBe(false);
    expect(store.get(r.job.job_id)!.state).toBe('paused');
  });

  it('no final state is posted while the sealed answer is not stored (review r2 F2)', async () => {
    const o = sealed();
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const states: string[] = [];
    const client = {
      getOrders: async () => ({ orders: [{ id: o.order_id as string, kind: 'cjob-set', ciphertext: wvb2(o) }] }),
      postState: async (_id: string, s: string) => { states.push(s); },
      postResult: async () => { throw Object.assign(new Error('HTTP 500'), { status: 500 }); },
    } as unknown as ComputerClient;
    const handled = new Set<string>();
    await handleComputerOrders({ client, store, fingerprint: FP, open: opener, now: () => new Date(), handled, log: () => {}, ownerKey: () => OWNER });
    expect(states).toEqual(['working']);
    expect(handled.size).toBe(0);
  }, 30_000);

  it('a long run does not stop the next check from starting another due job, or the same one twice (review r2 F1)', async () => {
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const a = validateComputerJobOrder(sealed({ recipe: 'run-task', arg: 'long', file: undefined, server: { id: 's1', user: 'wv-agent', host: 'a.example.com', port: 22, host_key: HOST_KEY } }), FP, Date.now());
    const b = validateComputerJobOrder(sealed({ recipe: 'run-task', arg: 'short', file: undefined, server: { id: 's2', user: 'wv-agent', host: 'b.example.com', port: 22, host_key: HOST_KEY } }), FP, Date.now());
    if (!a.ok || !b.ok) throw new Error('setup');
    store.apply(a.job, COMPUTER_ROUTE_ID, new Date());
    const started: string[] = [];
    let release!: () => void;
    const hold = new Promise<void>((r) => { release = r; });
    const client = {
      getJobs: async () => ({ jobs: store.entries().map(([id, j]) => ({ id, version: j.def.version, state: 'active', run_now: true })) }),
      postJobRun: async () => {},
    } as unknown as ComputerClient;
    const route = computerRoute(client, store, { ca: () => loadOrCreateJobsCa(tmp()), run: async (o) => {
      const arg = (o.op as { remoteArgv: string[] }).remoteArgv[1]!; started.push(arg);
      if (arg === 'long') await hold;
      return { exitCode: 0, stdout: '', stderr: '' };
    } }, path.join(tmp(), 'out'));
    const running = new Set<string>();
    const first = runDue({ store, routes: [route], now: new Date(), running });
    await new Promise((r) => setTimeout(r, 200));
    store.apply(b.job, COMPUTER_ROUTE_ID, new Date());
    await runDue({ store, routes: [route], now: new Date(Date.now() + 60_000), running });
    expect(started).toEqual(['long', 'short']);
    release();
    await first;
  }, 30_000);

  it('sealReply refuses a key that is not 32 bytes', () => {
    expect(() => sealReply(Buffer.alloc(16).toString('base64'), 'x', {})).toThrow();
  });
});

/**
 * Against a REAL sshd (the test-setup.sh container, left running on 127.0.0.1:2299):
 *   WV_CJOBS_SSHD=127.0.0.1:2299 npx vitest run test/computer-jobs.test.ts
 * Allows this test's jobs key with the real allow-jobs step, then runs both job types through the
 * real scheduler, pass and dispatcher; then a wrong server identity, then stop-jobs.
 */
const target = process.env.WV_CJOBS_SSHD;
const ct = process.env.WV_CJOBS_CONTAINER ?? 'wv-admin-test';
(target ? describe : describe.skip)('end to end against a real sshd (checks 9-12, 17)', () => {
  const pod = (args: string[], input?: string) => execFileSync('podman', args, { encoding: 'utf8', ...(input !== undefined ? { input } : {}) });
  const script = path.join(__dirname, '..', 'packaging', 'server', 'wv-setup.bundled.sh');

  it('fetch-file and run-task run on schedule with a job pass; a wrong host key and stop-jobs refuse', async () => {
    const [host, portS] = target!.split(':');
    const port = Number(portS);
    const dir = tmp();
    const ca = loadOrCreateJobsCa(dir);
    const allow = pod(['exec', '-i', ct, 'sh', '-s', '--', 'allow-jobs', 'wv-agent', jobsCaLine(ca), FP], fs.readFileSync(script, 'utf8'));
    expect(allow).toContain(`PASS jobs from computer ${FP} allowed on wv-agent`);
    // §1: the backup is in the jobs account's ~/wv-export; the agent-readable task in the everyday one's ~/wv-tasks.
    pod(['exec', '-u', 'wv-jobs', ct, 'sh', '-c',
      'mkdir -p ~/wv-export/backups && rm -f ~/wv-export/backups/* && head -c 300000 /dev/urandom > ~/wv-export/backups/db.dump']);
    pod(['exec', '-u', 'wv-agent', ct, 'sh', '-c',
      'mkdir -p ~/wv-tasks && printf "#!/bin/sh\\necho model-fetch ran in \\$(pwd)\\n" > ~/wv-tasks/model-fetch && chmod 700 ~/wv-tasks/model-fetch']);
    const want = crypto.createHash('sha256').update(Buffer.from(pod(['exec', '-u', 'wv-jobs', ct, 'sh', '-c', 'base64 -w0 ~/wv-export/backups/db.dump']), 'base64')).digest('hex');
    const hostKey = pod(['exec', ct, 'cat', '/etc/ssh/ssh_host_ed25519_key.pub']).trim().split(' ').slice(0, 2).join(' ');

    const store = new JobStore(path.join(dir, 'cj.json'), validateStoredComputerJob);
    // The container answers on 127.0.0.1, which the pass runner treats as this device (SPEC-d18): say the
    // container is it, so the loopback guard passes for both accounts as on a real device.
    const pdeps = { ca: () => ca, tmpRoot: dir, local: () => ({ here: { account: 'wv-agent', port }, own: [hostKey] }) };
    const server = { id: 'srv1', user: 'wv-jobs', host, port, host_key: hostKey };
    const everyday = { ...server, user: 'wv-agent' };
    const fetchJob = validateComputerJobOrder(sealed({ server }), FP, Date.now());
    const taskJob = validateComputerJobOrder(sealed({ server: everyday, recipe: 'run-task', arg: 'model-fetch', timeout_s: 60, file: undefined, name: 'Model downloads' }), FP, Date.now());
    if (!fetchJob.ok || !taskJob.ok) throw new Error('setup');
    store.apply(fetchJob.job, COMPUTER_ROUTE_ID, new Date());
    store.apply(taskJob.job, COMPUTER_ROUTE_ID, new Date());

    const posted: [string, JobRun][] = [];
    const client = {
      getJobs: async () => ({ jobs: [fetchJob.job, taskJob.job].map((j) => ({ id: j.job_id, version: j.version, state: 'active', run_now: true })) }),
      postJobRun: async (id: string, run: JobRun) => { posted.push([id, run]); },
    } as unknown as ComputerClient;
    const out = path.join(dir, 'out');
    const route = computerRoute(client, store, pdeps, out);
    const running = new Set<string>();
    await runDue({ store, routes: [route], now: new Date(), running });
    await runDue({ store, routes: [route], now: new Date(Date.now() + 1000), running });   // the second waits on the shared server lock

    const byId = new Map(posted.map(([id, r]) => [id, r]));
    const f = byId.get(fetchJob.job.job_id)!; const t = byId.get(taskJob.job.job_id)!;
    if (!f.ok) {   // say why, plainly (the run's own error is sealed to the owner)
      const why = await passRunner(store, pdeps).serverRun({ entryId: fetchJob.job.job_id,
        destination: fetchJob.job.destination, purpose: 'x', argv: () => [...fetchJob.job.argv] });
      throw new Error('fetch failed: ' + JSON.stringify(why).slice(0, 600));
    }
    expect(f).toMatchObject({ ok: true, bytes: 300000 });
    const kept = fs.readdirSync(path.join(out, fetchJob.job.job_id)).filter((n) => n.endsWith('.file'));
    expect(kept.length).toBe(1);
    expect(crypto.createHash('sha256').update(fs.readFileSync(path.join(out, fetchJob.job.job_id, kept[0]!))).digest('hex')).toBe(want);
    expect(t).toMatchObject({ ok: true });
    const text = fs.readdirSync(path.join(out, taskJob.job.job_id)).filter((n) => n.endsWith('.out'));
    expect(fs.readFileSync(path.join(out, taskJob.job.job_id, text[0]!), 'utf8')).toBe('model-fetch ran in /home/wv-agent/wv-tasks/model-fetch.work\n');
    // Nothing is left behind: no socket folders, no key files.
    expect(fs.readdirSync(dir).filter((n) => n.startsWith('wv-job-'))).toEqual([]);

    // A server that shows another identity is refused (pinned host key).
    const wrong = sealed({ server: { ...everyday, host_key: HOST_KEY }, recipe: 'run-task', arg: 'model-fetch', timeout_s: 60, file: undefined });
    const w = validateComputerJobOrder(wrong, FP, Date.now());
    if (!w.ok) throw new Error(w.reason);
    store.apply(w.job, COMPUTER_ROUTE_ID, new Date());
    const res = await passRunner(store, pdeps).serverRun({ entryId: w.job.job_id, destination: w.job.destination, purpose: 'x', argv: () => [...w.job.argv] });
    expect('error' in res || res.exitCode !== 0).toBe(true);
    expect('error' in res ? '' : res.stdout).not.toContain('model-fetch ran');

    // stop-jobs: a fresh pass is refused.
    const stop = pod(['exec', '-i', ct, 'sh', '-s', '--', 'stop-jobs', 'wv-agent', FP], fs.readFileSync(script, 'utf8'));
    expect(stop).toContain('stopped on wv-agent');
    const after = await passRunner(store, pdeps).serverRun({ entryId: taskJob.job.job_id, destination: taskJob.job.destination, purpose: 'x', argv: () => [...taskJob.job.argv] });
    expect('error' in after || after.exitCode !== 0).toBe(true);
  }, 120_000);
});

describe('room for collected copies (owner 12-10)', () => {
  it('whole GB free after the reserve; never negative; null when the drive can\'t be read', () => {
    const G = 1024 ** 3;
    // 100 GB drive: reserve is max(1 GB, 5 GB) = 5 GB.
    expect(jobRoomGb('/x', () => ({ free: 30.7 * G, total: 100 * G }))).toBe(25);
    expect(jobRoomGb('/x', () => ({ free: 3 * G, total: 100 * G }))).toBe(0);
    expect(jobRoomGb('/x', () => { throw new Error('EACCES'); })).toBeNull();
  });
});

describe('backups: export-file (SPEC-s4 check 8)', () => {
  let RCP = '';
  const backup = { recipient: '', profile: 'site-wundervault', deliver_to: '/tank/backups/wundervault', kit_key: Buffer.alloc(32, 7).toString('base64') };
  beforeAll(async () => {
    const age = await import('age-encryption');
    RCP = await age.identityToRecipient(await age.generateHybridIdentity());
    backup.recipient = RCP;
  });
  it('accepted with a backup block, as the jobs account; the dispatcher word is export-file', () => {
    const r = validateComputerJobOrder(sealed({ recipe: 'export-file', arg: 'site', file: { max_bytes: 1000, keep: 7, backup } }), FP, Date.now());
    expect(r.ok && r.job.argv).toEqual(['export-file', 'site', '3600']);
    expect(r.ok && r.job.file?.backup).toEqual(backup);
  });
  it.each([
    ['export-file without a backup', { recipe: 'export-file', arg: 'site' }],
    ['export-file without a file', { recipe: 'export-file', arg: 'site', file: undefined }],
    ['export-file as the everyday account', { recipe: 'export-file', arg: 'site', file: { max_bytes: 1000, keep: 7, backup },
      server: { id: 'srv1', user: 'wv-agent', host: 'backup.example.com', port: 22, host_key: HOST_KEY } }],
    ['a backup on a run-task', { recipe: 'run-task', file: { max_bytes: 1000, keep: 7, backup } }],
    ['a plain X25519 recipient', { recipe: 'export-file', arg: 'site', file: { max_bytes: 1000, keep: 7, backup: { ...backup, recipient: 'age1' + 'q'.repeat(58) } } }],
  ])('refused: %s', (_n, over) => {
    expect(validateComputerJobOrder(sealed(over as Record<string, unknown>), FP, Date.now()).ok).toBe(false);
  });
  it('fetch-file may carry a backup; without one it is unchanged', () => {
    expect(validateComputerJobOrder(sealed({ file: { max_bytes: 1000, keep: 7, backup: { recipient: RCP, profile: 'opaque', kit_key: Buffer.alloc(32, 7).toString('base64') } } }), FP, Date.now()).ok).toBe(true);
    const plain = validateComputerJobOrder(sealed(), FP, Date.now());
    expect(plain.ok && plain.job.file).toEqual({ max_bytes: 1_000_000, keep: 7 });
  });
});

describe('stand-in keys in a job (SPEC-stand-in-keys)', () => {
  it('review r1 F6: a null or non-object order is malformed, not a crash', () => {
    for (const o of [null, 7, 'x', []]) expect(validateComputerJobOrder(o, 'FP', Date.now())).toEqual({ ok: false, reason: 'malformed' });
  });
  const SELF = { id: 'srv1', user: 'wv-jobs', host: '127.0.0.1', port: 22, host_key: HOST_KEY };
  const SI = (over: Record<string, unknown> = {}) => ({ profile: 'lse', entry_id: 'ent_' + crypto.randomBytes(6).toString('hex'), name: 'LSE key 2', generation: 3, value: 'lse_real_key_0123456789', ...over });
  const order = (standins: unknown, over: Record<string, unknown> = {}) =>
    sealed({ recipe: 'run-task', arg: 'lse-flow', file: undefined, server: SELF, standins, ...over });

  it('a run-task on this device with 1-4 stand-ins: kept, and the dispatcher word is run-task-keys', () => {
    const r = validateComputerJobOrder(order([SI(), SI({ name: 'LSE key 3' })]), FP, Date.now());
    if (!r.ok) throw new Error(r.reason);
    expect(r.job.argv[0]).toBe('run-task-keys');
    expect(r.job.computer!.standins).toHaveLength(2);
    // The store re-checks it on every read.
    expect(validateStoredComputerJob(JSON.parse(JSON.stringify(r.job)), FP, Date.now()).ok).toBe(true);
  });
  it.each([
    ['another server', order([SI()], { server: { ...SELF, host: 'backup.example.com' } })],
    ['a file job', order([SI()], { recipe: 'fetch-file', arg: 'backups', file: { max_bytes: 1000, keep: 1 } })],
    ['no stand-ins', order([])],
    ['five', order([SI(), SI(), SI(), SI(), SI()])],
    ['the same entry twice', (() => { const a = SI(); return order([a, { ...a }]); })()],
    ['an unknown profile', order([SI({ profile: 'stripe' })])],
    ['an extra field', order([{ ...SI(), url: 'https://evil' }])],
    ['a missing value', order([(() => { const x: Record<string, unknown> = SI(); delete x.value; return x; })()])],
    ['a value with a newline', order([SI({ value: 'a\nb' })])],
    ['generation 0', order([SI({ generation: 0 })])],
    ['not a list', order(SI())],
  ])('refuses %s', (_name, o) => {
    expect(validateComputerJobOrder(o, FP, Date.now()).ok).toBe(false);
  });
  it('a stored job with stand-ins removed, or with the word changed, is refused when read back', () => {
    const r = validateComputerJobOrder(order([SI()]), FP, Date.now());
    if (!r.ok) throw new Error(r.reason);
    const noKeys = JSON.parse(JSON.stringify(r.job)); delete noKeys.computer.standins;
    expect(validateStoredComputerJob(noKeys, FP, Date.now()).ok).toBe(false);
    const plain = JSON.parse(JSON.stringify(r.job)); plain.argv[0] = 'run-task';
    expect(validateStoredComputerJob(plain, FP, Date.now()).ok).toBe(false);
  });
  it('each run: the task gets one line with a live stand-in; the gate swaps in the real key; it is gone after', async () => {
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const r = validateComputerJobOrder(order([SI()]), FP, Date.now());
    if (!r.ok) throw new Error(r.reason);
    store.apply(r.job, COMPUTER_ROUTE_ID, new Date());
    const sent: Array<{ host: string; headers: Record<string, string> }> = [];
    const http = await import('node:http');
    const upstream = async (u: { host: string; headers: Record<string, string> }) => {
      sent.push(u);
      const srv = http.createServer((_q, s) => { s.writeHead(200, { 'content-type': 'application/json' }); s.end('[]'); });
      await new Promise<void>((ok) => srv.listen(0, '127.0.0.1', ok));
      return await new Promise<import('node:http').IncomingMessage>((ok) => http.get({ host: '127.0.0.1', port: (srv.address() as { port: number }).port }, (res) => { res.on('close', () => srv.close()); ok(res); }));
    };
    let line = ''; let port = 0; let during = 0;
    const runner = passRunner(store, {
      ca: () => loadOrCreateJobsCa(tmp()), upstream: upstream as never,
      local: () => ({ here: { account: 'wv-agent', port: 22 }, own: [HOST_KEY] }),
      run: async (o) => {
        line = o.input ?? '';
        const m = /^WV1 lse (\d+) (wvsk_[A-Za-z0-9_-]{43})\n$/.exec(line);
        if (!m) return { exitCode: 1, stdout: '', stderr: 'no line' };
        port = Number(m[1]);
        during = await new Promise<number>((ok) => http.get({ host: '127.0.0.1', port, path: '/vault/usage', headers: { 'x-api-key': m[2] } }, (res) => { res.resume(); res.on('end', () => ok(res.statusCode!)); }));
        return { exitCode: 0, stdout: 'done', stderr: '' };
      },
    });
    const res = await runner.serverRun({ entryId: r.job.job_id, destination: r.job.destination, purpose: 'x', argv: () => [...r.job.argv] });
    expect(during).toBe(200);
    expect(sent[0]!.headers['x-api-key']).toBe('lse_real_key_0123456789');
    expect(line).not.toContain('lse_real_key');
    expect('stderr' in res && res.stderr).toContain('stand-in keys: vault/usage 1');
    await expect(new Promise((ok, no) => { const q = http.get({ host: '127.0.0.1', port, path: '/vault/usage' }, ok); q.on('error', no); })).rejects.toThrow();
  });
  it('a stand-in job whose destination is no longer this device is refused before anything starts', async () => {
    const store = new JobStore(path.join(tmp(), 'cj.json'), validateStoredComputerJob);
    const r = validateComputerJobOrder(order([SI()]), FP, Date.now());
    if (!r.ok) throw new Error(r.reason);
    store.apply(r.job, COMPUTER_ROUTE_ID, new Date());
    let ran = false;
    const runner = passRunner(store, { ca: () => loadOrCreateJobsCa(tmp()),
      local: () => ({ here: null, own: [] }), run: async () => { ran = true; return { exitCode: 0, stdout: '', stderr: '' }; } });
    const res = await runner.serverRun({ entryId: r.job.job_id, destination: r.job.destination, purpose: 'x', argv: () => [...r.job.argv] });
    expect('error' in res).toBe(true);
    expect(ran).toBe(false);
  });
});
