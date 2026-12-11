/**
 * "Run jobs on this device" (site SPEC-d18). Run by root, on the device itself: at pairing (after the
 * vault's code is accepted) or later with `--run-jobs` / `--run-jobs off`.
 *
 * It runs the same fixed setup script the admin window sends to a server, with the step `jobs-here`:
 * the everyday account (made if missing, password locked, no admin groups), the job dispatcher, and
 * this device's own jobs key trusted for job passes on that account. Then it PROVES it: a one-run job
 * pass logs in over this device's own SSH server, pinned to this device's own host key, and asks the
 * dispatcher for a task that does not exist. Only the dispatcher's "no such task" answer counts.
 *
 * What it records (/etc/wundervault/jobs-here: account and port, root-written, readable by the
 * helper's account) is what the device reports, so the owner's page offers "This device" as a
 * target. The record is never trusted for safety on its own: every job aimed at this device is also
 * checked at run time (loopbackGuard).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { ed25519Identity, jobsCaLine, jobsCaPath } from './computer-jobs.js';
import { runSshWithAgent, startAgent, type LoadedIdentity } from './ssh-agent.js';
import { jobCertificate } from './ssh-cert.js';
import { knownHostsLine, normalizeSshTarget } from './ssh-pin.js';

export const JOBS_HERE_FILE = '/etc/wundervault/jobs-here';
export const EVERYDAY_USER = 'wv-agent';
const USER = /^[a-z_][a-z0-9_-]{0,31}$/;

/** §1 (SPEC-s1-jobs-account): the account only job passes sign in to (no agent key, root-installed tasks). */
export const JOBS_ACCOUNT = 'wv-jobs';

export interface JobsHere { account: string; port: number }

/** The record, or null when there is none or it does not parse exactly. */
export function readJobsHere(file = JOBS_HERE_FILE): JobsHere | null {
  let text: string;
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile() || st.size > 200) return null;
    if (process.platform !== 'win32' && (st.uid !== 0 || (st.mode & 0o022) !== 0)) return null;
    text = fs.readFileSync(file, 'utf8');
  } catch { return null; }
  const m = /^account=([a-z_][a-z0-9_-]{0,31})\nport=([1-9][0-9]{0,4})\n$/.exec(text);
  if (!m) return null;
  const port = Number(m[2]);
  if (port > 65535 || m[1] === 'root') return null;
  return { account: m[1]!, port };
}

/** Why this device can't run jobs here, or null when it can try. */
export function cannotRunHere(platform = process.platform, exists = fs.existsSync): string | null {
  if (platform !== 'linux') return 'Running jobs on the device itself needs Linux for now.';
  if (!['/usr/sbin/sshd', '/usr/bin/sshd', '/sbin/sshd'].some((p) => exists(p))) {
    return 'This device has no SSH server, which jobs here run through.';
  }
  return null;
}

/**
 * This device's jobs key, for root. The daemon owns its folder (the helper's own account where it has
 * one): the key is checked against that owner, and one root makes here is handed to that owner, so the
 * daemon keeps using it.
 */
export function jobsCaForRoot(root: string): LoadedIdentity {
  const dir = fs.lstatSync(root);
  if (dir.isSymbolicLink() || !dir.isDirectory()) throw new Error(`${root} is not a folder`);
  const p = jobsCaPath(root);
  let pem: string;
  try {
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink() || !st.isFile()) throw new Error(`${p} must be a regular file, not a link`);
    if ((st.mode & 0o077) !== 0) throw new Error(`${p} is readable by others; refusing to use it`);
    if (st.uid !== dir.uid) throw new Error(`${p} does not belong to the helper's account`);
    pem = fs.readFileSync(p, 'utf8');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    pem = privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
    fs.writeFileSync(p, pem, { mode: 0o600, flag: 'wx' });
    fs.chownSync(p, dir.uid, dir.gid);
  }
  const key = crypto.createPrivateKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error(`${p} is not an ed25519 key`);
  return ed25519Identity(key, 'wundervault-jobs-ca');
}

export type ScriptRunner = (args: string[], script: string) => Promise<{ code: number; stdout: string }>;

/** `sh -s -- ARGS < script` as root, here. */
export const runScriptHere: ScriptRunner = (args, script) => new Promise((resolve) => {
  const child = spawn('sh', ['-s', '--', ...args], { stdio: ['pipe', 'pipe', 'pipe'], env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LANG: 'C' } });
  let out = '';
  child.stdout.on('data', (b: Buffer) => { if (out.length < 64_000) out += b.toString('utf8'); });
  child.stderr.on('data', (b: Buffer) => { if (out.length < 64_000) out += b.toString('utf8'); });
  child.on('error', () => resolve({ code: 127, stdout: out }));
  child.on('close', (code) => resolve({ code: code ?? 1, stdout: out }));
  child.stdin.end(script);
});

/** This device's own SSH host keys, "type base64". */
export function ownHostKeys(dir = '/etc/ssh'): string[] {
  const keys: string[] = [];
  for (const t of ['ed25519', 'ecdsa', 'rsa']) {
    try {
      const f = fs.readFileSync(path.join(dir, `ssh_host_${t}_key.pub`), 'utf8').trim().split(/\s+/);
      if (f.length >= 2) keys.push(`${f[0]} ${f[1]}`);
    } catch { /* not there */ }
  }
  return keys;
}

export type PassRun = (o: { ca: LoadedIdentity; account: string; port: number; hostKey: string; argv: string[]; tmpRoot: string }) =>
  Promise<{ exitCode: number; stdout: string; stderr: string } | { error: string }>;

/** One job pass over this device's own SSH server, pinned to its own host key. */
export const runPassHere: PassRun = async (o) => {
  const runKey = ed25519Identity(crypto.generateKeyPairSync('ed25519').privateKey, 'wundervault-job-run');
  const certBlob = jobCertificate(runKey, o.ca, { jobId: 'selftest-' + crypto.randomBytes(6).toString('hex'), version: 1,
    runId: crypto.randomBytes(16).toString('base64url') });
  const dir = fs.mkdtempSync(path.join(o.tmpRoot, 'wv-selftest-'));
  fs.chmodSync(dir, 0o700);
  const handle = startAgent({ ...runKey, certBlob, certOnly: true }, undefined, '127.0.0.1',
    { dir, pinnedHostKey: o.hostKey, pinnedUser: o.account });
  try {
    const target = normalizeSshTarget(`${o.account}@127.0.0.1:${o.port}`)!;
    const knownHostsPath = path.join(dir, 'known_hosts');
    fs.writeFileSync(knownHostsPath, knownHostsLine(target, o.hostKey) + '\n', { mode: 0o600, flag: 'wx' });
    const destination = o.port === 22 ? `${o.account}@127.0.0.1` : `${o.account}@127.0.0.1:${o.port}`;
    return await runSshWithAgent({ op: { kind: 'ssh', destination, remoteArgv: o.argv },
      socketPath: handle.socketPath, publicKeyPath: handle.publicKeyPath, knownHostsPath, timeoutMs: 60_000 });
  } catch (e) {
    return { error: (e instanceof Error ? e.message : String(e)).split('\n')[0]!.slice(0, 200) };
  } finally {
    try { handle.close(); } catch { /* gone */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
};

export interface JobsHereDeps {
  script: string;
  fingerprint: string;
  ca: LoadedIdentity;
  run?: ScriptRunner;
  pass?: PassRun;
  hostKeys?: () => string[];
  read?: () => JobsHere | null;
  tmpRoot?: string;
}

function verdicts(out: string): string[] {
  return out.split('\n').filter((l) => /^(PASS|FAIL|NOTE) /.test(l)).slice(0, 40);
}

/** What the person at the terminal reads: problems and notes, not the setup's internals (review d18 r1 F5). */
export function shownLines(lines: string[]): string[] {
  return lines.filter((l) => !l.startsWith('PASS '));
}

/**
 * Set it up and prove it. Never throws: the result says what happened, in words for the terminal.
 * A failed proof removes the record, so the page never offers a device whose jobs can't get in.
 */
export async function turnOnJobsHere(d: JobsHereDeps): Promise<{ ok: boolean; lines: string[]; account?: string }> {
  const run = d.run ?? runScriptHere;
  const r = await run(['jobs-here', EVERYDAY_USER, jobsCaLine(d.ca), d.fingerprint], d.script);
  const lines = verdicts(r.stdout);
  // Any way this ends without proof takes the whole grant back (review d18 r1 F2, r2 F1): the script
  // may have stopped AFTER the trust line went in. The account stays (it may have been there before).
  // Said honestly when the undo itself fails (r2 F2).
  const undo = async (account: string, why: string) => {
    const off = await run(['jobs-here-off', account, d.fingerprint], d.script);
    const offLines = verdicts(off.stdout);
    const undone = off.code === 0 && !offLines.some((l) => l.startsWith('FAIL '));
    return { ok: false, lines: [...lines, ...(undone ? [] : offLines),
      undone ? `FAIL ${why}, so it was undone` : `FAIL ${why}, and it could NOT be fully undone; run --run-jobs off`] };
  };
  if (r.code !== 0 || lines.some((l) => l.startsWith('FAIL '))) {
    if (!lines.length) lines.push(`FAIL setup stopped (exit ${r.code})`);
    return undo(EVERYDAY_USER, 'setup did not finish');
  }
  const here = (d.read ?? readJobsHere)();
  if (!here || here.account !== EVERYDAY_USER) return undo(EVERYDAY_USER, 'the setup left no record');
  const keys = (d.hostKeys ?? ownHostKeys)();
  const hostKey = keys.find((k) => k.startsWith('ssh-ed25519 ')) ?? keys[0];
  const drop = (why: string) => undo(here.account, `set up, but the test login failed (${why})`);
  if (!hostKey) return drop("this device's SSH server has no host key in /etc/ssh");
  // Both accounts are proved (review s1 r1 B1): new jobs default to the jobs account, so a pass must get
  // in there too.
  for (const account of [here.account, JOBS_ACCOUNT]) {
    const probe = 'wv-selftest-' + crypto.randomBytes(4).toString('hex');
    let t: Awaited<ReturnType<PassRun>>;
    // Anything thrown while starting the test (a full disk, no temp folder) is a failed proof too, never
    // a setup left advertised (review d18 r1 F3).
    try {
      t = await (d.pass ?? runPassHere)({ ca: d.ca, account, port: here.port, hostKey,
        argv: ['run-task', probe, '30'], tmpRoot: d.tmpRoot ?? os.tmpdir() });
    } catch (e) {
      t = { error: (e instanceof Error ? e.message : String(e)).split('\n')[0]!.slice(0, 200) };
    }
    const as = account === here.account ? '' : ` as ${account}`;
    if ('error' in t) return drop(t.error + as);
    // The dispatcher's own refusal is the proof that sshd let the pass in and ran only the dispatcher.
    if (t.exitCode !== 66 || !/^wv-job: no such task$/m.test(t.stderr)) {
      const said = (t.stderr.trim().split('\n').pop() ?? '').slice(0, 160);
      return drop((said ? `${said} (exit ${t.exitCode})` : `exit ${t.exitCode}`) + as);
    }
  }
  return { ok: true, lines: [...lines, 'PASS a test job pass got in, on both accounts, and reached only the job runner'], account: here.account };
}

export async function turnOffJobsHere(d: Pick<JobsHereDeps, 'script' | 'fingerprint' | 'run' | 'read'>): Promise<{ ok: boolean; lines: string[] }> {
  const run = d.run ?? runScriptHere;
  const account = (d.read ?? readJobsHere)()?.account ?? EVERYDAY_USER;
  const r = await run(['jobs-here-off', account, d.fingerprint], d.script);
  const lines = verdicts(r.stdout);
  return { ok: r.code === 0 && !lines.some((l) => l.startsWith('FAIL ')), lines };
}

/** Any spelling of this machine (review d18 r2 B1): all of 127/8, ::1, IPv4-mapped forms, localhost[.]. */
export function isLoopback(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '0:0:0:0:0:0:0:1' || h === '0.0.0.0' || h === '::') return true;
  const v4 = h.replace(/^::ffff:/, '');
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(v4) || /^::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(h);
}

/**
 * A job aimed at this device itself must log in with one of THIS device's host keys, to the account
 * this device set up for jobs. Checked at every run (spec D18 helper guard). Not loopback → null.
 */
export function loopbackGuard(dest: { user: string; host: string }, hostKey: string,
  here: JobsHere | null, own: string[]): string | null {
  if (!isLoopback(dest.host)) return null;
  if (!here) return 'jobs are not turned on for this device';
  // §1: jobs-here also made the jobs account, so a job may sign in as either.
  if ((dest.user !== here.account && dest.user !== JOBS_ACCOUNT) || !USER.test(dest.user)) {
    return 'the job names an account this device did not set up for jobs';
  }
  const k = hostKey.trim().split(/\s+/).slice(0, 2).join(' ');
  if (!own.includes(k)) return "the job's device key is not this device's";
  return null;
}
