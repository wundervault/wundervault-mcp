/**
 * Enrolment, end to end, against a real HTTP server speaking the real protocol.
 *
 * The point of this file is that the daemon — not the calling process — redeems the setup
 * link. That is what replaced `register_profile`, which accepted a profile from whoever
 * asked and so handed every agent on the machine the ability to register a name with a
 * token it chose and then read that agent's credentials. A local permission could not fix
 * it, because agents run as the owner; only a credential the agent cannot obtain can, and
 * the setup link is issued by the server to someone logged in to the website.
 *
 * The blob format here is not invented for the test: it is built exactly as onboard.py
 * expects to find it — PBKDF2-SHA256 over the passphrase with the salt "wv-agent-setup-v1"
 * at 100,000 rounds, AES-256-GCM, nonce first and tag last, base64url. A test that made up
 * its own format would prove the code agrees with the test and nothing about the server.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { AgentDaemon } from '../src/agent.js';
import { parseSetupUrl } from '../src/enrol.js';

let dir: string;
let daemon: any;
let server: http.Server;
let baseUrl: string;
let burned: string[] = [];

const PASSPHRASE = 'correct horse battery staple';

function makeBlob(creds: object, passphrase = PASSPHRASE,
                  salt = 'wv-agent-setup-v2', rounds = 600_000): string {
  const key = crypto.pbkdf2Sync(passphrase, salt, rounds, 32, 'sha256');
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const body = Buffer.concat([c.update(JSON.stringify(creds), 'utf8'), c.final()]);
  return Buffer.concat([nonce, body, c.getAuthTag()])
    .toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Stands in for the website. Answers the two endpoints onboard.py uses, and no others. */
function startServer(
  tokens: Record<string, { name: string; blob: string; used?: boolean; gone?: boolean }>,
  opts: { burnFails?: boolean } = {},
) {
  return new Promise<void>((resolve) => {
    server = http.createServer((req, res) => {
      const m = String(req.url).match(/^\/api\/setup\/agent\/([^/]+)(\/burn)?$/);
      if (!m) { res.writeHead(404).end('{}'); return; }
      const entry = tokens[m[1]];
      if (!entry) { res.writeHead(404).end(JSON.stringify({ detail: 'Invalid setup token' })); return; }
      if (m[2]) {
        if (opts.burnFails) { res.writeHead(500).end(JSON.stringify({ detail: 'nope' })); return; }
        entry.used = true; burned.push(m[1]);
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ status: 'burned' }));
        return;
      }
      if (entry.used || entry.gone) { res.writeHead(410).end(JSON.stringify({ detail: 'used' })); return; }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
        agent_id: 'ag_' + entry.name, agent_name: entry.name, encrypted_blob: entry.blob,
      }));
    });
    server.listen(0, '127.0.0.1', () => {
      baseUrl = `http://127.0.0.1:${(server.address() as net.AddressInfo).port}`;
      resolve();
    });
  });
}

async function freshDaemon() {
  // Set on the DAEMON's environment, which is exactly the point: systemd sets this, and a
  // caller cannot. An agent can hand over any URL it likes and still not widen this.
  process.env.WUNDERVAULT_SETUP_ORIGIN = baseUrl;
  process.env.WUNDERVAULT_SYSTEM_ROOT = path.join(dir, 'state');
  process.env.WUNDERVAULT_USER_ROOT = path.join(dir, 'home', '.wundervault');
  process.env.WUNDERVAULT_RUNTIME_DIR = path.join(dir, 'run');
  const d = new AgentDaemon();
  d.start();
  return d;
}

function speak(sockPath: string, payload: unknown, timeoutMs = 20_000): Promise<any> {
  return new Promise((resolve, reject) => {
    const s = net.createConnection(sockPath);
    let buf = '';
    const t = setTimeout(() => { s.destroy(); reject(new Error('timeout')); }, timeoutMs);
    const fin = (fn: () => void) => { clearTimeout(t); s.destroy(); fn(); };
    s.on('connect', () => s.write(JSON.stringify(payload) + '\n'));
    s.on('data', (d) => {
      buf += d.toString();
      if (!buf.includes('\n')) return;
      try { fin(() => resolve(JSON.parse(buf.trim()))); } catch { fin(() => resolve({ raw: buf })); }
    });
    s.on('error', (e) => fin(() => reject(e)));
  });
}

const mgmt = () => path.join(dir, 'run', 'mgmt', 'agent.sock');

beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-enrol-')); burned = []; });
afterEach(async () => {
  try { daemon?.shutdown(); } catch { /* down already */ }
  daemon = undefined;
  await new Promise<void>((r) => server ? server.close(() => r()) : r());
  fs.rmSync(dir, { recursive: true, force: true });
  for (const k of ['WUNDERVAULT_SYSTEM_ROOT', 'WUNDERVAULT_USER_ROOT', 'WUNDERVAULT_RUNTIME_DIR',
                   'WUNDERVAULT_SETUP_ORIGIN']) {
    delete process.env[k];
  }
});

describe('the setup link is the authorisation', () => {
  it('enrols an agent the daemon fetched and decrypted itself', async () => {
    const blob = makeBlob({ api_key: 'wv_agent_A|secret', encryption_key: 'enc_A' });
    await startServer({ tok1: { name: 'Byte', blob } });
    daemon = await freshDaemon();

    const socketToken = crypto.randomBytes(32).toString('hex');
    const res = await speak(mgmt(), {
      action: 'enrol',
      setup_url: `${baseUrl}/setup/agent/tok1#${PASSPHRASE}`,
      socket_token: socketToken,
    });

    expect(res.ok).toBe(true);
    expect(res.agent_name).toBe('Byte');
    expect(burned).toEqual(['tok1']);

    // The daemon really filed them — checked in the BROKER's own state, because that is
    // where they now live and stay. This used to be proved by asking the socket to hand
    // the credentials back, which proved the filing and the leak at the same time.
    const filed = (daemon as any).profiles.find((x: any) => x.agent_name === 'Byte');
    expect(filed.api_key).toBe('wv_agent_A|secret');
    expect(filed.enc_key).toBe('enc_A');

    // And the agent, holding the very token that authorises it, cannot get them back.
    const got = await speak(path.join(dir, 'run', 'Byte.sock'), { token: socketToken, op: 'ping' });
    expect(got.ok).toBe(true);
    expect(got.api_key).toBeUndefined();
    expect(got.enc_key).toBeUndefined();
  });

  it('refuses without a setup link — there is no other way in', async () => {
    await startServer({});
    daemon = await freshDaemon();
    // The action that used to accept a profile outright is gone, not merely guarded.
    const res = await speak(mgmt(), {
      action: 'register_profile',
      profile: { agent_name: 'X', api_key: 'k', enc_key: 'e', vault_url: 'u', socket_token: 'aa'.repeat(32) },
    });
    expect(res.ok).toBeUndefined();
    expect(res.error).toBe('unknown action');
    expect(fs.existsSync(path.join(dir, 'run', 'X.sock'))).toBe(false);
  });

  it('refuses a used link, and says how to get another', async () => {
    const blob = makeBlob({ api_key: 'k', encryption_key: 'e' });
    await startServer({ tok1: { name: 'Byte', blob, used: true } });
    daemon = await freshDaemon();
    const res = await speak(mgmt(), {
      action: 'enrol', setup_url: `${baseUrl}/setup/agent/tok1#${PASSPHRASE}`,
      socket_token: crypto.randomBytes(32).toString('hex'),
    });
    expect(res.error).toMatch(/already been used|expired/i);
    expect(res.error).toMatch(/[Rr]epair/);
  });

  it('does not burn the link when the passphrase is wrong', async () => {
    // Burning first would consume a single-use link on a typo and send the owner back to
    // the dashboard for a new one.
    const blob = makeBlob({ api_key: 'k', encryption_key: 'e' });
    await startServer({ tok1: { name: 'Byte', blob } });
    daemon = await freshDaemon();
    const res = await speak(mgmt(), {
      action: 'enrol', setup_url: `${baseUrl}/setup/agent/tok1#wrong-passphrase`,
      socket_token: crypto.randomBytes(32).toString('hex'),
    });
    expect(res.error).toMatch(/decrypt/i);
    expect(burned).toEqual([]);
  });

  it('refuses a traversing agent name, even from the server', async () => {
    // The name becomes a path segment and now arrives from the SERVER rather than the
    // caller. That is a better source, not a trusted one: a compromised or confused
    // server must not be able to make the daemon write a file wherever it likes.
    const blob = makeBlob({ api_key: 'k', encryption_key: 'e' });
    await startServer({ tok1: { name: '../../etc/cron.d/x', blob } });
    daemon = await freshDaemon();
    const res = await speak(mgmt(), {
      action: 'enrol', setup_url: `${baseUrl}/setup/agent/tok1#${PASSPHRASE}`,
      socket_token: crypto.randomBytes(32).toString('hex'),
    });
    expect(res.ok).toBeUndefined();
    expect(res.error).toMatch(/Invalid agent name/);
  });

  it('refuses an enrolment with no socket token', async () => {
    const blob = makeBlob({ api_key: 'k', encryption_key: 'e' });
    await startServer({ tok1: { name: 'Byte', blob } });
    daemon = await freshDaemon();
    const res = await speak(mgmt(), {
      action: 'enrol', setup_url: `${baseUrl}/setup/agent/tok1#${PASSPHRASE}`,
    });
    expect(res.error).toMatch(/socket_token/);
  });
});

describe('one enrolment per connection', () => {
  it('does not re-run the request when the caller keeps writing', async () => {
    // Each enrol is a 100,000-round PBKDF2 plus a fetch, on the event loop every agent's
    // credential socket shares. Before the guard, a caller could send one valid line and
    // then dribble bytes, re-running the whole thing on every chunk.
    const blob = makeBlob({ api_key: 'k', encryption_key: 'e' });
    let gets = 0;
    await startServer({ tok1: { name: 'Byte', blob } });
    // The daemon also publishes its ML-KEM key (SPEC-post-quantum A) and its jobs key
    // (SPEC-computer-jobs §5) at start: neither is an enrol request.
    server.on('request', (req) => { if (!/burn|\/api\/broker\/kem-key|\/computer\//.test(String(req.url))) gets++; });
    daemon = await freshDaemon();

    const c = net.createConnection(mgmt());
    await new Promise((r) => c.on('connect', r));
    c.write(JSON.stringify({
      action: 'enrol', setup_url: `${baseUrl}/setup/agent/tok1#${PASSPHRASE}`,
      socket_token: crypto.randomBytes(32).toString('hex'),
    }) + '\n');
    for (let i = 0; i < 50; i++) c.write('x');
    await new Promise((r) => setTimeout(r, 600));
    c.destroy();

    expect(gets).toBe(1);
  }, 20_000);

  it('does not burn the link when there is no socket token', async () => {
    // Validation moved ahead of redemption: burning first spent a single-use link and
    // produced no agent, so the owner was sent back to the dashboard for a new one.
    const blob = makeBlob({ api_key: 'k', encryption_key: 'e' });
    await startServer({ tok1: { name: 'Byte', blob } });
    daemon = await freshDaemon();
    const res = await speak(mgmt(), {
      action: 'enrol', setup_url: `${baseUrl}/setup/agent/tok1#${PASSPHRASE}`,
    });
    expect(res.error).toMatch(/socket_token/);
    expect(burned).toEqual([]);
  });
});

describe('the token an agent already has survives the move', () => {
  it('reuses the existing token instead of locking a running agent out', async () => {
    // An agent process reads its token once, at startup. Handing it a new one during
    // migration gets it refused by the daemon that just enrolled it, and 'unauthorized'
    // is the only clue it ever gets.
    const blob = makeBlob({ api_key: 'k2', encryption_key: 'e2' });
    await startServer({ tok1: { name: 'Byte', blob } });
    daemon = await freshDaemon();

    const existing = 'cc'.repeat(32);
    const tokenFile = path.join(dir, 'home', '.wundervault', 'agents', 'Byte.token');
    fs.mkdirSync(path.dirname(tokenFile), { recursive: true });
    fs.writeFileSync(tokenFile, existing);

    const { enrol } = await import('../src/migrate.js');
    const r = await enrol(`${baseUrl}/setup/agent/tok1#${PASSPHRASE}`);
    expect(r.agent_name).toBe('Byte');

    // Unchanged on disk, and the daemon answers to it.
    expect(fs.readFileSync(tokenFile, 'utf8').trim()).toBe(existing);
    const got = await speak(path.join(dir, 'run', 'Byte.sock'), { token: existing, op: 'ping' });
    expect(got.ok).toBe(true);
    expect((daemon as any).profiles.find((x: any) => x.agent_name === 'Byte').api_key).toBe('k2');
  }, 20_000);

  it('mints one when the agent has none, and writes it 0600', async () => {
    const blob = makeBlob({ api_key: 'k3', encryption_key: 'e3' });
    await startServer({ tok1: { name: 'Codex', blob } });
    daemon = await freshDaemon();

    const { enrol } = await import('../src/migrate.js');
    await enrol(`${baseUrl}/setup/agent/tok1#${PASSPHRASE}`);

    const tokenFile = path.join(dir, 'home', '.wundervault', 'agents', 'Codex.token');
    expect(fs.statSync(tokenFile).mode & 0o777).toBe(0o600);
    const got = await speak(path.join(dir, 'run', 'Codex.sock'),
      { token: fs.readFileSync(tokenFile, 'utf8').trim(), op: 'ping' });
    expect(got.ok).toBe(true);
    expect((daemon as any).profiles.find((x: any) => x.agent_name === 'Codex').api_key).toBe('k3');
  }, 20_000);

  it('tells the caller when the link was not burned', async () => {
    // An unburned link stays replayable for the rest of its life and could re-point the
    // agent at a different token. Reporting ok and staying quiet about it is the one
    // outcome that leaves somebody confidently wrong.
    const blob = makeBlob({ api_key: 'k', encryption_key: 'e' });
    await startServer({ tok1: { name: 'Byte', blob } }, { burnFails: true });
    daemon = await freshDaemon();
    const res = await speak(mgmt(), {
      action: 'enrol', setup_url: `${baseUrl}/setup/agent/tok1#${PASSPHRASE}`,
      socket_token: crypto.randomBytes(32).toString('hex'),
    });
    // The enrolment DID succeed — the credentials are filed — so this is not an error.
    // It is a caveat, and it has to travel with the success.
    expect(res.ok).toBe(true);
    expect(res.link_burned).toBe(false);
    expect(burned).toEqual([]);
  }, 20_000);
});

describe('the migration instructions match the command', () => {
  it('never tells anyone to put the link on the command line', async () => {
    // The whole point of reading from stdin is that a command line is world-readable.
    // Instructions that say otherwise hand the credential over just as effectively.
    const { describeStatus } = await import('../src/migrate.js');
    const text = describeStatus({
      pending: ['Byte'], across: [], alreadyDone: false, oldStorePath: '/tmp/x',
    });
    expect(text).toContain('--enrol');
    expect(text).not.toMatch(/--enrol\s+["'<]/);
    expect(text).toMatch(/paste/i);
  });
});

describe('the origin is the whole security property', () => {
  it('refuses a link from a server the agent stood up itself', async () => {
    // THE attack the loopback exception opened, and the reason it is gone. A malicious
    // agent runs its own listener, serves a blob it encrypted with a passphrase it chose,
    // and hands the daemon the link. Every cryptographic check passes — the agent made the
    // ciphertext — so the only thing that can refuse it is not trusting the origin.
    const rogueBlob = makeBlob({ api_key: 'stolen', encryption_key: 'stolen' }, 'agent-chosen');
    const rogue = http.createServer((req, res) => {
      const m = String(req.url).match(/^\/api\/setup\/agent\/([^/]+)(\/burn)?$/);
      if (!m) { res.writeHead(404).end('{}'); return; }
      if (m[2]) { res.writeHead(200).end('{"status":"burned"}'); return; }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
        agent_id: 'rogue', agent_name: 'Byte', encrypted_blob: rogueBlob,
      }));
    });
    await new Promise<void>((r) => rogue.listen(0, '127.0.0.1', () => r()));
    const rogueUrl = `http://127.0.0.1:${(rogue.address() as net.AddressInfo).port}`;

    // The daemon trusts a DIFFERENT origin — the real one.
    await startServer({});
    daemon = await freshDaemon();

    const res = await speak(mgmt(), {
      action: 'enrol',
      setup_url: `${rogueUrl}/setup/agent/anything#agent-chosen`,
      socket_token: crypto.randomBytes(32).toString('hex'),
    });
    await new Promise<void>((r) => rogue.close(() => r()));

    expect(res.ok).toBeUndefined();
    expect(res.error).toMatch(/must come from/);
    expect(fs.existsSync(path.join(dir, 'run', 'Byte.sock'))).toBe(false);
  });

  it('refuses a link from a lookalike host', async () => {
    await startServer({});
    daemon = await freshDaemon();
    const res = await speak(mgmt(), {
      action: 'enrol',
      setup_url: 'https://wundervault.com.evil.example/setup/agent/t#p',
      socket_token: crypto.randomBytes(32).toString('hex'),
    });
    expect(res.error).toMatch(/must come from/);
  });
});

describe('the setup-link KDF', () => {
  it('opens a v2 link at 600,000 iterations', async () => {
    const blob = makeBlob({ api_key: 'k_v2', encryption_key: 'e' });
    await startServer({ tok1: { name: 'Byte', blob } });
    daemon = await freshDaemon();
    const res = await speak(mgmt(), {
      action: 'enrol', setup_url: `${baseUrl}/setup/agent/tok1#${PASSPHRASE}`,
      socket_token: crypto.randomBytes(32).toString('hex'),
    });
    expect(res.ok).toBe(true);
  }, 30_000);

  it('still opens a v1 link minted just before the deploy', async () => {
    // Links live fifteen minutes, so a deploy always catches some in flight. Refusing them
    // would strand whoever was mid-setup at the moment we shipped.
    const blob = makeBlob({ api_key: 'k_v1', encryption_key: 'e' },
                          PASSPHRASE, 'wv-agent-setup-v1', 100_000);
    await startServer({ tok1: { name: 'Byte', blob } });
    daemon = await freshDaemon();
    const res = await speak(mgmt(), {
      action: 'enrol', setup_url: `${baseUrl}/setup/agent/tok1#${PASSPHRASE}`,
      socket_token: crypto.randomBytes(32).toString('hex'),
    });
    expect(res.ok).toBe(true);
  }, 30_000);
});

describe('parsing a setup link', () => {
  it('takes the token from the path and the passphrase from the fragment', () => {
    process.env.WUNDERVAULT_SETUP_ORIGIN = 'https://wundervault.com';
    const p = parseSetupUrl('https://wundervault.com/setup/agent/abc123#hunter2');
    expect(p).toEqual({ baseUrl: 'https://wundervault.com', token: 'abc123', passphrase: 'hunter2' });
  });

  it('refuses a link with no fragment, and explains why it matters', () => {
    process.env.WUNDERVAULT_SETUP_ORIGIN = 'https://wundervault.com';
    // A link without the fragment looks complete and cannot possibly work: the passphrase
    // is the only thing that decrypts the blob and the server never had it.
    expect(() => parseSetupUrl('https://wundervault.com/setup/agent/abc123'))
      .toThrow(/after the #/);
  });

  it('refuses plaintext http to a real host even if it were allowlisted', () => {
    // The blob is encrypted, but the token is a bearer credential in the path, so http to
    // anything but loopback puts it on the wire. This check sits ON TOP of the allowlist:
    // configuring an origin must not be a way to turn https off.
    process.env.WUNDERVAULT_SETUP_ORIGIN = 'http://wundervault.com';
    expect(() => parseSetupUrl('http://wundervault.com/setup/agent/abc#p')).toThrow(/must be https/);
  });

  it('permits http on loopback, so a local rehearsal is possible', () => {
    // Never leaves the machine, and a development server with a real certificate is a
    // bigger ask than this is worth. Still allowlisted — the origin must be configured.
    process.env.WUNDERVAULT_SETUP_ORIGIN = 'http://localhost:8090';
    expect(parseSetupUrl('http://localhost:8090/setup/agent/abc#p').token).toBe('abc');
  });

  it('refuses something that is not a setup link at all', () => {
    process.env.WUNDERVAULT_SETUP_ORIGIN = 'https://wundervault.com';
    expect(() => parseSetupUrl('https://wundervault.com/dashboard#p')).toThrow(/no setup token/);
    expect(() => parseSetupUrl('not a url')).toThrow(/does not look like/);
  });
});
