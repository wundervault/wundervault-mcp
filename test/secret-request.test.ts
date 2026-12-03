/**
 * SPEC-agent-asks-release-2026-11-30 Part B (B1 instructions, B2 vault_request_secret, B3 pointers).
 * Acceptance checks 1, 2 (helper half), 3, 4, 5; hybrid v2 checks 9 and 10 (helper half).
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, statSync, readFileSync, existsSync, readdirSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { SecretRequests, checkSaveTo, newKeyPair, openAnswer, testHooks, sweepDeletes, startSweeper, stopSweeper, scheduleDelete } from '../src/secret-request.js';
import {
  createServer, SERVER_INSTRUCTIONS, requestSecretTool, RETIRED_VALUE_TOOLS,
} from '../src/server.js';

let home: string;
let outside: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'wv-sr-home-'));
  outside = mkdtempSync(join(tmpdir(), 'wv-sr-out-'));
  testHooks.home = home;
  testHooks.deletesDir = join(home, '.deletes');
});
afterEach(() => {
  testHooks.home = null;
  testHooks.deletesDir = null;
  rmSync(home, { recursive: true, force: true });
  rmSync(outside, { recursive: true, force: true });
});

describe('B1: built-in instructions', () => {
  it('a fresh MCP client receives the exact instructions text', async () => {
    const server = createServer({ secretRequests: new SecretRequests(async () => ({})) });
    const [s, c] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 't', version: '0' });
    await Promise.all([server.connect(s), client.connect(c)]);
    expect(client.getInstructions()).toBe(SERVER_INSTRUCTIONS);
    expect(SERVER_INSTRUCTIONS).toContain('Never ask the owner to type, paste or send a secret in the chat.');
    // Step 1 B3: the one-time secret tool is off by default, so the always-on text never names it.
    expect(SERVER_INSTRUCTIONS).not.toContain('vault_request_secret');
    expect(SERVER_INSTRUCTIONS).toContain('Do not ask the owner to tell you "done"');
    const { tools } = await client.listTools();
    // Step 1: off by default (Settings → Tools), so a fresh client without the switch on does not see it.
    expect(tools.map((t) => t.name)).not.toContain('vault_request_secret');
    expect(tools.map((t) => t.name)).toContain('vault_help');
    await client.close();
  });
});

describe('B2: where the value may go (check 3)', () => {
  it('accepts a new file in an existing folder inside home', () => {
    mkdirSync(join(home, 'keys'));
    // macOS: the temp folder is reached through /var -> /private/var; the check returns the real path.
    expect(checkSaveTo(join(home, 'keys', 'pw.txt'))).toEqual({ ok: true, path: join(realpathSync(join(home, 'keys')), 'pw.txt') });
  });
  it.each([
    ['relative', () => 'pw.txt', /absolute/],
    ['outside home', () => join(outside, 'pw.txt'), /inside your home/],
    ['a folder', () => { mkdirSync(join(home, 'd')); return join(home, 'd'); }, /folder/],
    ['a trailing slash', () => join(home, 'd') + '/', /folder/],
    ['a missing folder', () => join(home, 'nope', 'pw.txt'), /does not exist/],
    ['a link to a file outside', () => { writeFileSync(join(outside, 't'), 'x'); symlinkSync(join(outside, 't'), join(home, 'l')); return join(home, 'l'); }, /link/],
    ['a dangling link', () => { symlinkSync(join(outside, 'nothing'), join(home, 'l2')); return join(home, 'l2'); }, /link/],
    ['a linked folder that leads outside', () => { symlinkSync(outside, join(home, 'out')); return join(home, 'out', 'pw.txt'); }, /inside your home/],
    ['an existing file without replace', () => { writeFileSync(join(home, 'f'), 'old'); return join(home, 'f'); }, /replace: true/],
    ['dot-dot out of home', () => join(home, '..', 'pw.txt'), /inside your home/],
  ])('refuses %s', (_n, make, why) => {
    const r = checkSaveTo((make as () => string)());
    expect(r.ok).toBe(false);
    expect((r as { reason: string }).reason).toMatch(why as RegExp);
  });
  it('a refused path makes no request at all', async () => {
    const sent: string[] = [];
    const asks = new SecretRequests(async (op) => { sent.push(op); return {}; });
    const r = await asks.create({ label: 'pw', why: 'installer', save_to: join(outside, 'pw.txt') });
    expect(r.ok).toBe(false);
    expect(sent).toEqual([]);
  });
});

describe('B2: opening what the owner\'s browser sealed (hybrid v2)', () => {
  it('opens independently sealed v2 values, including Unicode and padding boundaries', async () => {
    const kp = newKeyPair();
    const pub = Buffer.from(kp.kemPublicKey).toString('base64');
    for (const value of ['installer-password', '秘密 🔑 café', 'x'.repeat(1020), 'y'.repeat(1021), 'z'.repeat(16 * 1024)]) {
      const answer = await sealLikeBrowser('v2-request', kp.publicKey, pub, value);
      expect(Buffer.from(answer.kem_ct, 'base64').length).toBe(1088);
      const got = openAnswer(kp, 'v2-request', answer);
      expect(got.toString('utf8')).toBe(value);
      got.fill(0);
    }
  });

  it('refuses another request id and tampering with every answer field', async () => {
    const kp = newKeyPair();
    const answer = await sealLikeBrowser('bound-request', kp.publicKey, Buffer.from(kp.kemPublicKey).toString('base64'), 'value');
    expect(() => openAnswer(kp, 'bound-request-x', answer)).toThrow();
    for (const field of ['ciphertext', 'eph_key', 'nonce', 'kem_ct'] as const) {
      const changed = Buffer.from(answer[field], 'base64');
      changed[changed.length - 1] ^= 1;
      expect(() => openAnswer(kp, 'bound-request', { ...answer, [field]: changed.toString('base64') })).toThrow();
    }
  });

  it('requires the ML-KEM private half even when the P-256 half is correct (check 9)', async () => {
    const kp = newKeyPair();
    const other = newKeyPair();
    const answer = await sealLikeBrowser('kem-required', kp.publicKey, Buffer.from(kp.kemPublicKey).toString('base64'), 'value');
    expect(() => openAnswer({ ...kp, kemSecretKey: other.kemSecretKey }, 'kem-required', answer)).toThrow();
    expect(openAnswer(kp, 'kem-required', answer).toString('utf8')).toBe('value');
  });

  it('requires the P-256 private half even when the ML-KEM half is correct', async () => {
    const kp = newKeyPair();
    const other = newKeyPair();
    const answer = await sealLikeBrowser('ec-required', kp.publicKey, Buffer.from(kp.kemPublicKey).toString('base64'), 'value');
    expect(() => openAnswer({ ...kp, ecdh: other.ecdh, publicKey: other.publicKey }, 'ec-required', answer)).toThrow();
    expect(openAnswer(kp, 'ec-required', answer).toString('utf8')).toBe('value');
  });

  it('refuses missing, short and long ML-KEM ciphertexts rather than falling back to v1', async () => {
    const kp = newKeyPair();
    const answer = await sealLikeBrowser('kem-length', kp.publicKey, Buffer.from(kp.kemPublicKey).toString('base64'), 'value');
    const { kem_ct: _kemCt, ...withoutKem } = answer;
    expect(() => openAnswer(kp, 'kem-length', withoutKem)).toThrow(/ML-KEM ciphertext/);
    for (const n of [0, 1087, 1089]) {
      expect(() => openAnswer(kp, 'kem-length', { ...answer, kem_ct: Buffer.alloc(n).toString('base64') }))
        .toThrow(/ML-KEM ciphertext/);
    }
  });

  it('refuses malformed ephemeral keys, nonces and truncated ciphertexts', async () => {
    const kp = newKeyPair();
    const answer = await sealLikeBrowser('bad-fields', kp.publicKey, Buffer.from(kp.kemPublicKey).toString('base64'), 'value');
    for (const n of [0, 33, 64, 66]) {
      expect(() => openAnswer(kp, 'bad-fields', { ...answer, eph_key: Buffer.alloc(n).toString('base64') })).toThrow();
    }
    for (const n of [0, 11, 13]) {
      expect(() => openAnswer(kp, 'bad-fields', { ...answer, nonce: Buffer.alloc(n).toString('base64') })).toThrow();
    }
    expect(() => openAnswer(kp, 'bad-fields', { ...answer, ciphertext: Buffer.alloc(19).toString('base64') })).toThrow();
  });
});

/** A fake broker+vault: holds one request and returns its sealed answer once. */
function fakeVault() {
  const state: { id?: string; pub?: string; kemPub?: string; st: string; blob?: Record<string, string>; ops: Array<[string, Record<string, unknown>]> } = { st: 'none', ops: [] };
  const send = async (op: string, p: Record<string, unknown> = {}) => {
    state.ops.push([op, p]);
    if (op === 'secret_request_create') {
      state.id = String(p.id); state.pub = String(p.public_key); state.kemPub = String(p.kem_public_key);
      state.st = 'waiting'; return { id: p.id, state: 'waiting', vault_url: 'https://vault.test' };
    }
    if (op === 'secret_request_check') {
      if (state.st === 'answered') { state.st = 'collected'; const b = state.blob!; state.blob = undefined; return { id: p.id, state: 'answered', ...b }; }
      return { id: p.id, state: state.st };
    }
    if (op === 'secret_request_cancel') { state.st = 'cancelled'; return { cancelled: true }; }
    return { error: 'unknown op' };
  };
  return { state, send };
}

/** Seal v2 like the browser does: noble ML-KEM, with everything else in WebCrypto. */
async function sealLikeBrowser(id: string, pubB64: string, kemPubB64: string, value: string) {
  const { webcrypto } = await import('node:crypto');
  const subtle = webcrypto.subtle;
  const enc = new TextEncoder();
  const agentRaw = Buffer.from(pubB64, 'base64');
  const kemPub = Buffer.from(kemPubB64, 'base64');
  const agentPub = await subtle.importKey('raw', agentRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const ephRaw = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const ssEc = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: agentPub }, eph.privateKey, 256));
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(kemPub);
  const th = new Uint8Array(await subtle.digest('SHA-256', Buffer.concat([cipherText, ephRaw, kemPub, agentRaw])));
  const hk = await subtle.importKey('raw', Buffer.concat([sharedSecret, ssEc]), 'HKDF', false, ['deriveKey']);
  const key = await subtle.deriveKey({
    name: 'HKDF', hash: 'SHA-256', salt: enc.encode(id),
    info: Buffer.concat([enc.encode('wundervault secret-request v2'), th]),
  }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const bytes = enc.encode(value);
  const plain = new Uint8Array(Math.ceil((4 + bytes.length) / 1024) * 1024);
  new DataView(plain.buffer).setUint32(0, bytes.length); plain.set(bytes, 4);
  const nonce = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: enc.encode('wv-secret-request:' + id) }, key, plain);
  return {
    ciphertext: Buffer.from(ct).toString('base64'), eph_key: Buffer.from(ephRaw).toString('base64'),
    nonce: Buffer.from(nonce).toString('base64'), kem_ct: Buffer.from(cipherText).toString('base64'),
  };
}

describe('B2: ask, answer, write (checks 2 and 4, hybrid check 9)', () => {
  const VALUE = 'S3cret-installer-pw!';

  it('writes the file with mode 600 and the value appears in no tool result', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    const target = join(home, 'pw.txt');
    const first = await requestSecretTool(asks, { label: 'Synology admin password', why: 'the installer asks', save_to: target });
    expect(first.error).toBeFalsy();
    expect(first.text).toContain(`https://vault.test/dashboard#ask/${v.state.id}`);
    expect(first.text).toContain('not in the chat');
    expect(Buffer.from(v.state.kemPub!, 'base64').length).toBe(1184);
    const privateKem = asks.pending.get(v.state.id!)!.kp!.kemSecretKey;
    v.state.blob = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, VALUE);
    v.state.st = 'answered';
    await asks.poll();
    expect(readFileSync(target, 'utf8')).toBe(VALUE);
    expect(statSync(target).mode & 0o777).toBe(0o600);
    const done = await requestSecretTool(asks, { request_id: v.state.id });
    expect(done.text).toContain('Done');
    // The value is nowhere in what the tool said, nor in what crossed to the broker.
    for (const t of [first.text, done.text, JSON.stringify(v.state.ops)]) expect(t).not.toContain(VALUE);
    // The private keys are gone once the request ended; the ML-KEM buffer is wiped too.
    expect(asks.pending.get(v.state.id!)!.kp).toBeNull();
    expect(privateKem.every((b) => b === 0)).toBe(true);
    // No temp file left behind.
    expect(readdirSync(home).filter((n) => n.startsWith('.wv-secret-'))).toEqual([]);
  });

  it('creates fresh public keys per request and sends no private half', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    await asks.create({ label: 'pw', why: 'x', save_to: join(home, 'one.txt') });
    await asks.create({ label: 'pw', why: 'x', save_to: join(home, 'two.txt') });
    const creates = v.state.ops.filter(([op]) => op === 'secret_request_create').map(([, p]) => p);
    expect(creates).toHaveLength(2);
    expect(creates[0].public_key).not.toBe(creates[1].public_key);
    expect(creates[0].kem_public_key).not.toBe(creates[1].kem_public_key);
    for (const p of creates) {
      expect(Buffer.from(String(p.public_key), 'base64').length).toBe(65);
      expect(Buffer.from(String(p.kem_public_key), 'base64').length).toBe(1184);
      expect(Object.keys(p).sort()).toEqual(['delete_after_minutes', 'id', 'kem_public_key', 'label', 'public_key', 'why']);
    }
    await asks.cancelAll();
  });

  it.each([undefined, 1087, 1089])('a collected answer with kem_ct length %s writes nothing', async (length) => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    const target = join(home, 'bad-kem.txt');
    await asks.create({ label: 'pw', why: 'x', save_to: target });
    const answer: Record<string, string> = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, VALUE);
    if (length === undefined) delete answer.kem_ct;
    else answer.kem_ct = Buffer.alloc(length).toString('base64');
    v.state.blob = answer;
    v.state.st = 'answered';
    await asks.poll();
    const p = asks.pending.get(v.state.id!)!;
    expect(p.state).toBe('failed');
    expect(p.detail).toContain('Nothing was written');
    expect(p.kp).toBeNull();
    expect(existsSync(target)).toBe(false);
  });

  it('a collected answer cannot be opened with the wrong ML-KEM private half', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    const target = join(home, 'wrong-kem.txt');
    await asks.create({ label: 'pw', why: 'x', save_to: target });
    v.state.blob = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, VALUE);
    const p = asks.pending.get(v.state.id!)!;
    p.kp!.kemSecretKey.fill(0);
    p.kp!.kemSecretKey = newKeyPair().kemSecretKey;
    v.state.st = 'answered';
    await asks.poll();
    expect(p.state).toBe('failed');
    expect(p.kp).toBeNull();
    expect(existsSync(target)).toBe(false);
  });

  it.each([
    { error: 'UPDATE_HELPER' },
    { error: 'Conflict', code: 'UPDATE_HELPER' },
  ])('surfaces the server UPDATE_HELPER message without creating a pending request (check 10)', async (error) => {
    const message = 'This helper app is too old to receive a typed value safely. Update it, then ask again.';
    const sent: string[] = [];
    const asks = new SecretRequests(async (op) => {
      sent.push(op);
      return { ...error, message, status: 409 };
    }, 10_000);
    const result = await requestSecretTool(asks, { label: 'pw', why: 'x', save_to: join(home, 'update.txt') });
    expect(result.error).toBe(true);
    expect(result.text).toContain(message);
    expect(asks.pending.size).toBe(0);
    expect(sent).toEqual(['secret_request_create']);
    expect(existsSync(join(home, 'update.txt'))).toBe(false);
  });

  it('a second collect (answer already taken) writes nothing and says so', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    await asks.create({ label: 'pw', why: 'x', save_to: join(home, 'a.txt') });
    v.state.st = 'collected';
    await asks.poll();
    expect(existsSync(join(home, 'a.txt'))).toBe(false);
    expect(asks.pending.get(v.state.id!)!.state).toBe('failed');
  });

  it.each([['declined'], ['expired'], ['cancelled']])('%s leaves no file and tells the agent', async (st) => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    await asks.create({ label: 'pw', why: 'x', save_to: join(home, 'b.txt') });
    v.state.st = st;
    await asks.poll();
    const r = await requestSecretTool(asks, { request_id: v.state.id });
    expect(r.error).toBe(true);
    expect(r.text).toMatch(/Nothing was written/);
    expect(existsSync(join(home, 'b.txt'))).toBe(false);
  });

  it('expires locally after the hour even if the vault cannot be reached', async () => {
    let now = 1_000_000;
    const v = fakeVault();
    const asks = new SecretRequests(async (op, p) => (op === 'secret_request_create' ? v.send(op, p) : { error: 'down', code: 'VAULT_UNREACHABLE' }), 10_000, () => now);
    await asks.create({ label: 'pw', why: 'x', save_to: join(home, 'c.txt') });
    now += 61 * 60 * 1000 + 1;
    await asks.poll();
    expect(asks.pending.get(v.state.id!)!.state).toBe('expired');
  });

  it('a link swapped in at save_to after asking is refused at write time', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    const target = join(home, 'd.txt');
    await asks.create({ label: 'pw', why: 'x', save_to: target });
    writeFileSync(join(outside, 'victim'), 'keep');
    symlinkSync(join(outside, 'victim'), target);
    v.state.blob = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, VALUE);
    v.state.st = 'answered';
    await asks.poll();
    expect(readFileSync(join(outside, 'victim'), 'utf8')).toBe('keep');
    expect(asks.pending.get(v.state.id!)!.state).toBe('failed');
  });

  it('wait returns when the answer lands', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 20);
    await asks.create({ label: 'pw', why: 'x', save_to: join(home, 'e.txt') });
    setTimeout(async () => { v.state.blob = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, VALUE); v.state.st = 'answered'; }, 30);
    const t0 = Date.now();
    const r = await requestSecretTool(asks, { request_id: v.state.id, wait_seconds: 10 });
    expect(r.text).toContain('Done');
    expect(Date.now() - t0).toBeLessThan(5000);
  });

  it('cancel withdraws it at the vault', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    await asks.create({ label: 'pw', why: 'x', save_to: join(home, 'f.txt') });
    const r = await requestSecretTool(asks, { request_id: v.state.id, cancel: true });
    expect(r.text).toMatch(/cancelled/);
    expect(v.state.ops.map((o) => o[0])).toContain('secret_request_cancel');
  });

  it('bad label or reason asks nothing', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    for (const a of [{ label: '', why: 'x' }, { label: 'x'.repeat(81), why: 'x' }, { label: 'a\nb', why: 'x' }, { label: 'ok', why: '' }]) {
      const r = await asks.create({ ...a, save_to: join(home, 'g.txt') });
      expect(r.ok).toBe(false);
    }
    expect(v.state.ops).toEqual([]);
  });
});

describe('step 1 B3: no refusal points at the one-time secret tool', () => {
  it('every retired value tool says it is gone, without sending the agent to ask the owner', async () => {
    const server = createServer({ secretRequests: new SecretRequests(async () => ({})) });
    const [s, c] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 't', version: '0' });
    await Promise.all([server.connect(s), client.connect(c)]);
    for (const name of RETIRED_VALUE_TOOLS) {
      const r = await client.callTool({ name, arguments: {} });
      const text = (r.content as Array<{ text: string }>)[0].text;
      expect(text).toContain('no longer exists');
      expect(text).not.toContain('vault_request_secret');
      expect(r.isError).toBe(true);
    }
    await client.close();
  });
});

describe('review r1 fixes', () => {
  const VALUE = 'r1-fix-value-123';

  it('F4: without replace, a file that appears at save_to before the write is left alone', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    const target = join(home, 'race.txt');
    await asks.create({ label: 'pw', why: 'x', save_to: target });
    v.state.blob = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, VALUE);
    v.state.st = 'answered';
    // Another process creates the file between our last look and putting ours in place.
    const fsMod = await import('node:fs');
    const realLink = fsMod.promises.link;
    fsMod.promises.link = (async (a: string, b: string) => { writeFileSync(target, 'theirs'); return realLink(a, b); }) as typeof realLink;
    try { await asks.poll(); } finally { fsMod.promises.link = realLink; }
    expect(readFileSync(target, 'utf8')).toBe('theirs');
    expect(asks.pending.get(v.state.id!)!.state).toBe('failed');
    expect(readdirSync(home).filter((n) => n.startsWith('.wv-secret-'))).toEqual([]);
  });

  it('F4: with replace, an existing file is replaced', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    const target = join(home, 'old.txt');
    writeFileSync(target, 'old');
    await asks.create({ label: 'pw', why: 'x', save_to: target, replace: true });
    v.state.blob = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, VALUE);
    v.state.st = 'answered';
    await asks.poll();
    expect(readFileSync(target, 'utf8')).toBe(VALUE);
    expect(statSync(target).mode & 0o777).toBe(0o600);
  });

  it('F3: a cancel while the answer is being written does not claim it was cancelled', async () => {
    const v = fakeVault();
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const asks = new SecretRequests(v.send, 10_000);
    const target = join(home, 'f3.txt');
    await asks.create({ label: 'pw', why: 'x', save_to: target });
    v.state.blob = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, VALUE);
    v.state.st = 'answered';
    const fsMod = await import('node:fs');
    const realLink = fsMod.promises.link;
    fsMod.promises.link = (async (a: string, b: string) => { await gate; return realLink(a, b); }) as typeof realLink;
    try {
      const polling = asks.poll();
      await new Promise((r) => setTimeout(r, 50));
      const cancelling = requestSecretTool(asks, { request_id: v.state.id, cancel: true });
      release();
      await polling;
      // The cancel waited for the write and reports what really happened (review r2 F1).
      const c = await cancelling;
      expect(c.text).toContain('Done');
    } finally { fsMod.promises.link = realLink; }
    expect(asks.pending.get(v.state.id!)!.state).toBe('written');
    expect(readFileSync(target, 'utf8')).toBe(VALUE);
  });
});

describe('review r2 fixes', () => {
  it('F1: a cancel that arrives while a check is carrying the answer reports the write, not a cancel', async () => {
    const v = fakeVault();
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const send = async (op: string, p: Record<string, unknown> = {}) => {
      if (op === 'secret_request_check') await gate;   // the check is on its way back with the answer
      return v.send(op, p);
    };
    const asks = new SecretRequests(send, 10_000);
    const target = join(home, 'r2f1.txt');
    await asks.create({ label: 'pw', why: 'x', save_to: target });
    v.state.blob = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, 'r2-value-xyz');
    v.state.st = 'answered';
    const polling = asks.poll();
    const cancelling = requestSecretTool(asks, { request_id: v.state.id, cancel: true });
    release();
    await polling;
    const c = await cancelling;
    expect(readFileSync(target, 'utf8')).toBe('r2-value-xyz');
    expect(c.text).toContain('Done');
    expect(asks.pending.get(v.state.id!)!.state).toBe('written');
    // No cancel was sent for an answer already collected.
    expect(v.state.ops.map((o) => o[0])).not.toContain('secret_request_cancel');
  });

  it('F1: no new check starts while a cancel is on its way', async () => {
    const v = fakeVault();
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const send = async (op: string, p: Record<string, unknown> = {}) => {
      if (op === 'secret_request_cancel') await gate;
      return v.send(op, p);
    };
    const asks = new SecretRequests(send, 10_000);
    await asks.create({ label: 'pw', why: 'x', save_to: join(home, 'r2f1b.txt') });
    const cancelling = asks.cancel(v.state.id!);
    v.state.st = 'answered';
    v.state.blob = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, 'nope-value');
    await asks.poll();
    expect(v.state.ops.map((o) => o[0])).not.toContain('secret_request_check');
    release();
    await cancelling;
    expect(asks.pending.get(v.state.id!)!.state).toBe('cancelled');
    expect(existsSync(join(home, 'r2f1b.txt'))).toBe(false);
  });

});



describe('step 1 B2: the written file deletes itself', () => {
  const VALUE = 'auto-delete-value-42';
  async function answered(deleteAfter?: number, clock = { t: 1_000_000 }) {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000, () => clock.t);
    const target = join(home, 'tok.txt');
    const r = await requestSecretTool(asks, { label: 'Token', why: 'setup', save_to: target,
      ...(deleteAfter !== undefined ? { delete_after_minutes: deleteAfter } : {}) });
    expect(r.error).toBeFalsy();
    v.state.blob = await sealLikeBrowser(v.state.id!, v.state.pub!, v.state.kemPub!, VALUE);
    v.state.st = 'answered';
    await asks.poll();
    return { v, asks, target, clock };
  }

  it('default 60 minutes: kept before, deleted after; the result says when', async () => {
    const { v, asks, target, clock } = await answered();
    const done = await requestSecretTool(asks, { request_id: v.state.id });
    expect(done.text).toContain('deletes it in 60 minutes');
    expect(await sweepDeletes(clock.t + 59 * 60_000)).toBe(0);
    expect(existsSync(target)).toBe(true);
    expect(await sweepDeletes(clock.t + 60 * 60_000 + 1)).toBe(1);
    expect(existsSync(target)).toBe(false);
    expect(readdirSync(testHooks.deletesDir!)).toEqual([]);
  });

  it('survives the session: a later sweep (next helper start) deletes it', async () => {
    const { target, clock } = await answered(5);
    // The reminder is on disk, holding the path and identity, never the value.
    const recs = readdirSync(testHooks.deletesDir!);
    expect(recs.length).toBe(1);
    const rec = readFileSync(join(testHooks.deletesDir!, recs[0]), 'utf8');
    expect(rec).not.toContain(VALUE);
    expect(statSync(join(testHooks.deletesDir!, recs[0])).mode & 0o777).toBe(0o600);
    expect(await sweepDeletes(clock.t + 6 * 60_000)).toBe(1);
    expect(existsSync(target)).toBe(false);
  });

  it('a different file put at that path is left alone', async () => {
    const { target, clock } = await answered(1);
    rmSync(target);
    await new Promise((r) => setTimeout(r, 20));        // a new file has its own birth time
    writeFileSync(target, 'the agent\'s own file');
    expect(await sweepDeletes(clock.t + 2 * 60_000)).toBe(0);
    expect(readFileSync(target, 'utf8')).toBe('the agent\'s own file');
    expect(readdirSync(testHooks.deletesDir!)).toEqual([]);      // reminder dropped
  });

  it('a link put at that path is not followed or deleted through', async () => {
    const { target, clock } = await answered(1);
    const victim = join(outside, 'keep.txt');
    writeFileSync(victim, 'keep');
    rmSync(target);
    symlinkSync(victim, target);
    expect(await sweepDeletes(clock.t + 2 * 60_000)).toBe(0);
    expect(readFileSync(victim, 'utf8')).toBe('keep');
  });

  it('refuses a bad delete_after_minutes before asking', async () => {
    for (const bad of [0, 1441, 2.5, '60']) {
      const v = fakeVault();
      const asks = new SecretRequests(v.send, 10_000);
      const r = await requestSecretTool(asks, { label: 'T', why: 'w', save_to: join(home, 'x.txt'), delete_after_minutes: bad });
      expect(r.error).toBe(true);
      expect(v.state.ops).toEqual([]);
    }
  });

  it('review r1 F7: touching or editing the file in place does not cancel its deletion', async () => {
    const { target, clock } = await answered(1);
    const { utimesSync, appendFileSync } = await import('node:fs');
    utimesSync(target, new Date(), new Date(Date.now() + 5000));
    appendFileSync(target, 'more');
    expect(await sweepDeletes(clock.t + 2 * 60_000)).toBe(1);
    expect(existsSync(target)).toBe(false);
  });

  it('review r1 F1: a reminder not yet due when a session starts is still deleted later in that session', async () => {
    const target = join(home, 'later.txt');
    writeFileSync(target, 'secret');
    const clock = { t: 5_000_000 };
    await scheduleDelete(target, clock.t + 10 * 60_000, () => clock.t);  // as if written by an earlier session
    stopSweeper();
    startSweeper(() => clock.t, 20);                                       // the new session starts: not due yet
    await new Promise((r) => setTimeout(r, 60));
    expect(existsSync(target)).toBe(true);
    clock.t += 11 * 60_000;                                                // later in the same session
    await new Promise((r) => setTimeout(r, 80));
    expect(existsSync(target)).toBe(false);
    stopSweeper();
  });

  it('review r1 B4: the vault is told how long the file lives', async () => {
    const v = fakeVault();
    const asks = new SecretRequests(v.send, 10_000);
    await requestSecretTool(asks, { label: 'T', why: 'w', save_to: join(home, 'y.txt'), delete_after_minutes: 15 });
    expect(v.state.ops[0][1].delete_after_minutes).toBe(15);
  });
});
