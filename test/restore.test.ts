import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { createHash, hkdfSync, randomBytes } from 'node:crypto';
import { generateHybridIdentity, identityToRecipient } from 'age-encryption';
import {
  copyTag,
  kitKey,
  recover,
  sweepRecoverLeftovers,
  sweepTestLeftovers,
  testNewestCopy,
  type CopiesList,
} from '../src/restore.js';
import { deliver, sealFile } from '../src/backup.js';
import {
  COMPUTER_ROUTE_ID,
  handleComputerOrders,
  openTestOrder,
  validateComputerJobOrder,
  validateStoredComputerJob,
  type ComputerClient,
} from '../src/computer-jobs.js';
import {
  JobStore,
  runJob,
  type JobDefinition,
  type StoredJob,
} from '../src/jobs.js';
import {
  _ownerKeysFromMasterForTests,
  _signForTests,
} from '../src/owner-key.js';
import type { ServerRunner } from '../src/server-setup.js';

const VECTOR_IDENTITY = 'AGE-SECRET-KEY-PQ-1' + 'Q'.repeat(60);

// Shared JS test vector, expressed independently of the helper:
// export const KIT_KEY_VECTOR_BASE64 = Buffer.from(hkdfSync('sha256', Buffer.from('AGE-SECRET-KEY-PQ-1' + 'Q'.repeat(60), 'utf8'), Buffer.alloc(0), Buffer.from('wundervault-backup-kit-v1', 'utf8'), 32)).toString('base64');
export const KIT_KEY_VECTOR_BASE64 = Buffer.from(
  hkdfSync(
    'sha256',
    Buffer.from(VECTOR_IDENTITY, 'utf8'),
    Buffer.alloc(0),
    Buffer.from('wundervault-backup-kit-v1', 'utf8'),
    32,
  ),
).toString('base64');

const temporary: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const d of temporary.splice(0)) {
    fs.rmSync(d, { recursive: true, force: true });
  }
});

function dir(): string {
  const d = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'wv-restore-'));
  temporary.push(d);
  return d;
}

const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const room = () => true;
const space = () => ({
  free: 500 * 1024 ** 3,
  total: 1000 * 1024 ** 3,
});

const NOW = new Date('2026-12-10T11:00:00.000Z');
const FP = 'ABCD-EFGH-JKMN-PQRS';
const HOST_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl';
const OWNER_KEYS = _ownerKeysFromMasterForTests(new Uint8Array(32).fill(7));
const OWNER = OWNER_KEYS.pub;
const OTHER_OWNER_KEYS = _ownerKeysFromMasterForTests(new Uint8Array(32).fill(8));

let IDENTITY = '';
let RECIPIENT = '';

beforeAll(async () => {
  IDENTITY = await generateHybridIdentity();
  RECIPIENT = await identityToRecipient(IDENTITY);
}, 30_000);

async function sqlite(file: string, n: number): Promise<void> {
  const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as {
    DatabaseSync: new (file: string) => {
      exec(sql: string): void;
      close(): void;
    };
  };
  const db = new DatabaseSync(file);
  try {
    db.exec('CREATE TABLE t (x INTEGER)');
    db.exec(`INSERT INTO t (x) SELECT value FROM (WITH RECURSIVE c(value) AS (SELECT 1 UNION ALL SELECT value+1 FROM c WHERE value < ${n}) SELECT value FROM c)`);
  } finally {
    db.close();
  }
}

function tgz(src: string, out: string): void {
  execFileSync('tar', ['-czf', out, '-C', src, '.']);
}

async function siteBackup(root: string, rows = 30): Promise<string> {
  const source = fs.mkdtempSync(path.join(root, 'source-'));
  fs.writeFileSync(path.join(source, '.env'), 'SECRET=1\n');
  fs.writeFileSync(path.join(source, 'MANIFEST'), 'source: test\n');
  await sqlite(path.join(source, 'site.db'), rows);
  const sums = ['.env', 'MANIFEST', 'site.db']
    .map((f) => `${sha(fs.readFileSync(path.join(source, f)))}  ./${f}`)
    .join('\n') + '\n';
  fs.writeFileSync(path.join(source, 'SHA256SUMS'), sums);
  const out = path.join(root, `backup-${randomBytes(6).toString('hex')}.tgz`);
  tgz(source, out);
  return out;
}

function def(backup?: Record<string, unknown>): JobDefinition {
  const opened = validateComputerJobOrder({
    v: 1,
    type: 'cjob-set',
    broker: FP,
    order_id: 'order_set_12345',
    issued_at: NOW.toISOString(),
    expires_at: new Date(NOW.getTime() + 3_600_000).toISOString(),
    job_id: 'job_12345',
    version: 1,
    name: 'Our site',
    recipe: backup ? 'export-file' : 'fetch-file',
    arg: 'backups',
    server: {
      id: 'srv1',
      user: 'wv-jobs',
      host: 'backup.example.com',
      port: 22,
      host_key: HOST_KEY,
    },
    schedule: { kind: 'daily', time: '03:00', tz: 'UTC' },
    timeout_s: 600,
    file: {
      max_bytes: 1 << 30,
      keep: 2,
      ...(backup ? { backup } : {}),
    },
    reply_key: randomBytes(32).toString('base64'),
  }, FP, NOW.getTime());
  if (!opened.ok) throw new Error(opened.reason);
  return opened.job;
}

const stored = (d: JobDefinition): StoredJob => ({
  def: d,
  agent_id: COMPUTER_ROUTE_ID,
  state: 'active',
  applied_at: NOW.toISOString(),
});

const sends = (b: Buffer): ServerRunner => ({
  serverRun: vi.fn(async (args) => {
    args.onStdout?.(b);
    return { exitCode: 0, stdout: '', stderr: '' };
  }),
});

function readList(file: string): CopiesList {
  return JSON.parse(fs.readFileSync(file, 'utf8')) as CopiesList;
}

function writeList(file: string, list: CopiesList): void {
  fs.writeFileSync(file, JSON.stringify(list, null, 2) + '\n');
}

function filesUnder(root: string): string[] {
  return fs.readdirSync(root, { withFileTypes: true }).flatMap((entry) => {
    const file = path.join(root, entry.name);
    return entry.isDirectory() ? filesUnder(file) : [file];
  });
}

function expectNoTestTemps(jobDir: string): void {
  expect(filesUnder(jobDir).filter((f) => f.endsWith('.test.tmp'))).toEqual([]);
}

function expectNoRecoverWork(root: string): void {
  function visit(folder: string): void {
    for (const entry of fs.readdirSync(folder, { withFileTypes: true })) {
      expect(entry.name).not.toMatch(/^\.wv-recover-/);
      if (entry.isDirectory()) visit(path.join(folder, entry.name));
    }
  }
  visit(root);
}

async function fixture(options: {
  runs?: number;
  profile?: 'site-wundervault' | 'opaque';
  foreign?: boolean;
} = {}) {
  const root = dir();
  const outputDir = path.join(root, 'output');
  const deliverTo = path.join(root, 'delivered');
  fs.mkdirSync(outputDir);
  fs.mkdirSync(deliverTo);

  if (options.foreign) {
    fs.writeFileSync(path.join(deliverTo, 'foreign.age'), 'not a helper copy');
  }

  const profile = options.profile ?? 'site-wundervault';
  const definition = def({
    recipient: RECIPIENT,
    profile,
    deliver_to: deliverTo,
    kit_key: kitKey(IDENTITY).toString('base64'),
  });
  const job = stored(definition);
  const payloads: Buffer[] = [];

  async function runNext(): Promise<void> {
    const index = payloads.length;
    const bytes = profile === 'opaque'
      ? Buffer.from(`This is an opaque backup, not a tar archive: ${index}\n`)
      : fs.readFileSync(await siteBackup(root, 30 + index));
    const at = new Date(NOW.getTime() + index * 60_000);
    const run = await runJob(sends(bytes), job, 'schedule', outputDir, () => at, space);
    if (!run.ok) throw new Error(`fixture run failed: ${run.error}`);
    payloads.push(bytes);
  }

  for (let i = 0; i < (options.runs ?? 1); i++) await runNext();

  const lists = fs.readdirSync(deliverTo).filter((f) => f.endsWith('.copies.json'));
  expect(lists).toHaveLength(1);
  const listPath = path.join(deliverTo, lists[0]!);
  const list = readList(listPath);
  expect(list.copies.length).toBeGreaterThan(0);

  const jobDir = path.join(outputDir, definition.job_id);
  const copy = path.join(deliverTo, list.copies[0]!.file);

  return {
    root,
    outputDir,
    deliverTo,
    definition,
    jobDir,
    listPath,
    copy,
    payloads,
    runNext,
  };
}

function testOrder(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 1,
    type: 'cjob-test',
    broker: FP,
    order_id: 'order_test_12345',
    issued_at: NOW.toISOString(),
    expires_at: new Date(NOW.getTime() + 3_600_000).toISOString(),
    job_id: 'job_12345',
    backup_key: IDENTITY,
    reply_key: randomBytes(32).toString('base64'),
    ...overrides,
  };
}

function wvb2(o: Record<string, unknown>, keys = OWNER_KEYS): string {
  return Buffer.concat([
    Buffer.from('WVB2'),
    Buffer.from(JSON.stringify(
      _signForTests(keys, FP, 'cjob-test', JSON.stringify(o)),
    )),
  ]).toString('base64');
}

const opener = (b64: string) => Buffer.from(b64, 'base64').subarray(4);

function fakeClient(orders: { id: string; kind: string; ciphertext: string }[]) {
  const states: [string, string, string][] = [];
  const results: [string, { ciphertext: string; nonce: string }][] = [];
  const client = {
    getOrders: async () => ({ orders }),
    postState: async (id: string, state: string, text: string) => {
      states.push([id, state, text]);
    },
    postResult: async (id: string, sealed: { ciphertext: string; nonce: string }) => {
      results.push([id, sealed]);
    },
  } as unknown as ComputerClient;
  return { client, states, results };
}

describe('kit key: shared browser/helper vector (SPEC-s6 check 2)', () => {
  it('derives exactly HKDF-SHA256 with empty salt and the versioned info string', () => {
    const expected = Buffer.from(hkdfSync(
      'sha256',
      Buffer.from('AGE-SECRET-KEY-PQ-1' + 'Q'.repeat(60), 'utf8'),
      Buffer.alloc(0),
      Buffer.from('wundervault-backup-kit-v1', 'utf8'),
      32,
    ));
    expect(kitKey(VECTOR_IDENTITY)).toEqual(expected);
    expect(kitKey(VECTOR_IDENTITY)).toHaveLength(32);
    expect(kitKey(VECTOR_IDENTITY).toString('base64')).toBe(KIT_KEY_VECTOR_BASE64);
    // Pinned literal, the same one the site's tests/js/kit-key.test.js checks the browser against.
    expect(kitKey(VECTOR_IDENTITY).toString('base64')).toBe('McKKgVjQcChdwmhrlLSGXr6ONZix0qOXgLrnjpuwX7k=');
    expect(kitKey(VECTOR_IDENTITY)).toEqual(kitKey(VECTOR_IDENTITY));
  });
});

describe('delivered copies list (SPEC-s6 check 3)', () => {
  it('lists only the two newest kept copies after three real backup runs', async () => {
    const f = await fixture({ runs: 3, foreign: true });
    const text = fs.readFileSync(f.listPath, 'utf8');
    const list = readList(f.listPath);

    expect(list.v).toBe(1);
    expect(list.profile).toBe('site-wundervault');
    expect(list.copies).toHaveLength(2);
    expect(list.copies.map((e) => e.plain_sha256)).toEqual([
      sha(f.payloads[2]!),
      sha(f.payloads[1]!),
    ]);
    expect(list.copies[0]!.made_at >= list.copies[1]!.made_at).toBe(true);
    expect(list.copies.some((e) => e.file === 'foreign.age')).toBe(false);
    expect(fs.existsSync(path.join(f.deliverTo, 'foreign.age'))).toBe(true);

    for (const entry of list.copies) {
      expect(entry.tag).toBe(copyTag(kitKey(IDENTITY), entry));
      expect(sha(fs.readFileSync(path.join(f.deliverTo, entry.file))))
        .toBe(entry.sealed_sha256);
    }

    expect(text).not.toContain(IDENTITY);
    expect(text).not.toContain(kitKey(IDENTITY).toString('base64'));
  }, 60_000);
});

describe('testNewestCopy (SPEC-s6 check 4)', () => {
  it('opens and checks a good kept copy without keeping plaintext or the key', async () => {
    const f = await fixture();
    const result = await testNewestCopy({
      jobDir: f.jobDir,
      identity: IDENTITY,
      profile: 'site-wundervault',
      room,
    });

    expect(result.ok).toBe(true);
    expect(result.message).toMatch(/^Opened and checked: copy from /);
    expect(result.bytes).toBe(f.payloads[0]!.length);
    expect(result.copy_made_at).toBeTruthy();
    expectNoTestTemps(f.jobDir);

    for (const file of filesUnder(f.jobDir)) {
      const bytes = fs.readFileSync(file);
      expect(bytes.includes(Buffer.from(IDENTITY))).toBe(false);
      expect(bytes.includes(Buffer.from(kitKey(IDENTITY).toString('base64')))).toBe(false);
    }
  }, 60_000);

  it('refuses another hybrid identity and removes its temporary opened file', async () => {
    const f = await fixture();
    const result = await testNewestCopy({
      jobDir: f.jobDir,
      identity: await generateHybridIdentity(),
      profile: 'site-wundervault',
      room,
    });
    expect(result.ok).toBe(false);
    expect(result.message).toContain("This backup key doesn't open this copy");
    expectNoTestTemps(f.jobDir);
  }, 60_000);

  it('removes a crash-leftover 24-hex test temp before testing', async () => {
    const f = await fixture();
    const leftover = path.join(f.jobDir, `${'a'.repeat(24)}.test.tmp`);
    fs.writeFileSync(leftover, 'plaintext left by a stopped test');
    const result = await testNewestCopy({
      jobDir: f.jobDir,
      identity: IDENTITY,
      profile: 'site-wundervault',
      room,
    });
    expect(result.ok).toBe(true);
    expect(fs.existsSync(leftover)).toBe(false);
    expectNoTestTemps(f.jobDir);
  }, 60_000);

  it('refuses plaintext whose SHA does not match the saved run record', async () => {
    const f = await fixture();
    const records = fs.readdirSync(f.jobDir)
      .filter((name) => /^[A-Za-z0-9_-]{22}\.json$/.test(name));
    expect(records).toHaveLength(1);
    const recordPath = path.join(f.jobDir, records[0]!);
    const record = JSON.parse(fs.readFileSync(recordPath, 'utf8'));
    record.sha256 = '0'.repeat(64);
    fs.writeFileSync(recordPath, JSON.stringify(record));

    const result = await testNewestCopy({
      jobDir: f.jobDir,
      identity: IDENTITY,
      profile: 'site-wundervault',
      room,
    });
    expect(result.ok).toBe(false);
    expect(result.message).toContain('not what was saved');
    expectNoTestTemps(f.jobDir);
  }, 60_000);

  it('removes plaintext after a profile content-check failure', async () => {
    const f = await fixture({ profile: 'opaque' });
    const result = await testNewestCopy({
      jobDir: f.jobDir,
      identity: IDENTITY,
      profile: 'site-wundervault',
      room,
    });
    expect(result.ok).toBe(false);
    expectNoTestTemps(f.jobDir);
  }, 60_000);

  it('refuses when there is no kept copy and still cleans crash leftovers', async () => {
    const jobDir = dir();
    fs.writeFileSync(path.join(jobDir, `${'b'.repeat(24)}.test.tmp`), 'leftover');
    const result = await testNewestCopy({
      jobDir,
      identity: IDENTITY,
      profile: 'site-wundervault',
      room,
    });
    expect(result.ok).toBe(false);
    expect(result.message).toContain('no kept copy');
    expectNoTestTemps(jobDir);
  });
});

describe('owner-authorized cjob-test orders (SPEC-s6 check 5)', () => {
  it('accepts a valid owner-signed, one-hour test order', () => {
    const order = testOrder();
    expect(openTestOrder(wvb2(order), FP, NOW.getTime(), opener, OWNER)).toEqual({
      ok: true,
      order: {
        order_id: order.order_id,
        job_id: order.job_id,
        backup_key: IDENTITY,
        reply_key: order.reply_key,
      },
    });
  });

  it.each([
    ['expired', {
      issued_at: new Date(NOW.getTime() - 3_600_000).toISOString(),
      expires_at: new Date(NOW.getTime() - 1).toISOString(),
    }, 'expired'],
    ['lifetime over one hour', {
      expires_at: new Date(NOW.getTime() + 3_600_001).toISOString(),
    }, 'malformed'],
    ['wrong broker', { broker: 'ZZZZ-EFGH-JKMN-PQRS' }, 'wrong computer'],
    ['extra key', { extra: true }, 'malformed'],
    ['bad backup_key', { backup_key: 'not-an-age-backup-key' }, 'malformed'],
  ] as const)('refuses %s', (_name, overrides, reason) => {
    expect(openTestOrder(
      wvb2(testOrder(overrides)),
      FP,
      NOW.getTime(),
      opener,
      OWNER,
    )).toEqual({ ok: false, reason });
  });

  it('refuses an unsigned order inside the sealed envelope', () => {
    const ciphertext = Buffer.concat([
      Buffer.from('WVB2'),
      Buffer.from(JSON.stringify(testOrder())),
    ]).toString('base64');
    expect(openTestOrder(ciphertext, FP, NOW.getTime(), opener, OWNER).ok).toBe(false);
  });

  it('refuses a signature made with a different owner master', () => {
    expect(openTestOrder(
      wvb2(testOrder(), OTHER_OWNER_KEYS),
      FP,
      NOW.getTime(),
      opener,
      OWNER,
    ).ok).toBe(false);
  });

  it('posts failed for a real stored job without a backup block', async () => {
    const root = dir();
    const store = new JobStore(path.join(root, 'jobs.json'), validateStoredComputerJob);
    const definition = def();
    store.apply(definition, COMPUTER_ROUTE_ID, NOW);
    const order = testOrder({ job_id: definition.job_id });
    const id = order.order_id as string;
    const f = fakeClient([{ id, kind: 'cjob-test', ciphertext: wvb2(order) }]);

    await handleComputerOrders({
      client: f.client,
      store,
      fingerprint: FP,
      open: opener,
      now: () => NOW,
      handled: new Set(),
      log: () => {},
      ownerKey: () => OWNER,
      outputDir: path.join(root, 'output'),
      running: new Set(),
      space,
    });

    expect(f.states).toContainEqual([
      id,
      'failed',
      'not tested: this job does not keep sealed copies here',
    ]);
    expect(fs.readFileSync(path.join(root, 'jobs.json'), 'utf8')).not.toContain(IDENTITY);
  });

  it('tests a real kept copy in the background and eventually posts done', async () => {
    const f = await fixture();
    const storePath = path.join(f.root, 'jobs.json');
    const store = new JobStore(storePath, validateStoredComputerJob);
    store.apply(f.definition, COMPUTER_ROUTE_ID, NOW);
    const order = testOrder({ job_id: f.definition.job_id });
    const id = order.order_id as string;
    const client = fakeClient([{ id, kind: 'cjob-test', ciphertext: wvb2(order) }]);
    const logs: string[] = [];
    const handled = new Set<string>();
    const running = new Set<string>();

    await handleComputerOrders({
      client: client.client,
      store,
      fingerprint: FP,
      open: opener,
      now: () => NOW,
      handled,
      log: (line) => logs.push(line),
      ownerKey: () => OWNER,
      outputDir: f.outputDir,
      running,
      space,
    });

    const deadline = Date.now() + 20_000;
    while (
      !client.states.some(([orderId, state]) =>
        orderId === id && (state === 'done' || state === 'failed')) &&
      Date.now() < deadline
    ) {
      await new Promise((resolve) => setTimeout(resolve, 25));
    }

    const final = client.states.find(([orderId, state]) =>
      orderId === id && (state === 'done' || state === 'failed'));
    expect(final).toBeDefined();
    expect(final?.[1]).toBe('done');
    expect(final?.[2]).toMatch(/^Opened and checked/);
    expect(client.results).toHaveLength(1);
    expect(handled.has(id)).toBe(true);
    expectNoTestTemps(f.jobDir);
    expect(fs.readFileSync(storePath, 'utf8')).not.toContain(IDENTITY);
    expect(logs.join('\n')).not.toContain(IDENTITY);
    expect(logs.join('\n')).not.toContain(kitKey(IDENTITY).toString('base64'));
  }, 60_000);
});

describe('offline recover (SPEC-s6 check 6)', () => {
  it('opens a delivered copy to the exact server bytes, with mode 0600 and a summary', async () => {
    const f = await fixture();
    const out = path.join(f.root, 'recovered.tgz');
    const lines: string[] = [];
    const code = await recover({ copy: f.copy, out }, {
      readKey: async () => IDENTITY,
      say: (line) => lines.push(line),
      freeBytes: () => 1e12,
    });

    expect(code).toBe(0);
    expect(fs.readFileSync(out)).toEqual(f.payloads[0]);
    expect(fs.statSync(out).mode & 0o777).toBe(0o600);
    expect(lines.join('\n')).toMatch(/Opened and checked:/);
    expect(lines.join('\n')).toMatch(/\d+ files, 1 database\(s\) ok, 30 rows/);
    expect(lines.join('\n')).toContain('To put it back on a server');
    expect(lines.join('\n')).toContain('RESTORE.md');
    expect(lines.join('\n')).not.toContain(IDENTITY);
    expectNoRecoverWork(f.root);
  }, 60_000);
});

describe('offline recover refusals (SPEC-s6 check 7)', () => {
  const cases = [
    ['missing list', /No copies list/],
    ['copy not in list', /not in the copies list/],
    ['edited sealed SHA', /list was changed/],
    ['edited plain SHA', /list was changed/],
    ['edited bytes', /list was changed/],
    ['edited entry name', /not in the copies list/],
    ['edited tag', /list was changed/],
    ['another copy sealed to the same recipient', /list was changed/],
    ['wrong key', /not the right backup key|backup key doesn't open/],
    ['output exists', /already exists/],
    ['no free disk', /Not enough free space/],
    ['authenticated plain SHA mismatch', /not what was saved/],
    ['wrong key with an authenticated list', /This backup key doesn't open this copy/],
  ] as const;

  it.each(cases)('%s: refuses without leaving output or work directories', async (name, message) => {
    const f = await fixture();
    const out = path.join(f.root, 'recovered.tgz');
    let copy = f.copy;
    let identity = IDENTITY;
    let free = 1e12;
    const list = readList(f.listPath);
    const entry = list.copies[0]!;
    const existing = Buffer.from('Existing output must not be overwritten.\n');

    switch (name) {
      case 'missing list':
        fs.rmSync(f.listPath);
        break;
      case 'copy not in list':
        copy = path.join(f.deliverTo, 'renamed-copy.age');
        fs.renameSync(f.copy, copy);
        break;
      case 'edited sealed SHA':
        entry.sealed_sha256 = '0'.repeat(64);
        writeList(f.listPath, list);
        break;
      case 'edited plain SHA':
        entry.plain_sha256 = '0'.repeat(64);
        writeList(f.listPath, list);
        break;
      case 'edited bytes':
        entry.bytes += 1;
        writeList(f.listPath, list);
        break;
      case 'edited entry name':
        entry.file = 'another-name.age';
        writeList(f.listPath, list);
        break;
      case 'edited tag':
        entry.tag = (entry.tag[0] === '0' ? '1' : '0') + entry.tag.slice(1);
        writeList(f.listPath, list);
        break;
      case 'another copy sealed to the same recipient': {
        await f.runNext();
        const next = readList(f.listPath);
        const replacement = next.copies.find((e) => e.file !== entry.file);
        expect(replacement).toBeDefined();
        fs.copyFileSync(path.join(f.deliverTo, replacement!.file), f.copy);
        writeList(f.listPath, list);
        break;
      }
      case 'wrong key':
        identity = await generateHybridIdentity();
        break;
      case 'output exists':
        fs.writeFileSync(out, existing);
        break;
      case 'no free disk':
        free = 0;
        break;
      case 'authenticated plain SHA mismatch':
        entry.plain_sha256 = '0'.repeat(64);
        entry.tag = copyTag(kitKey(IDENTITY), entry);
        writeList(f.listPath, list);
        break;
      case 'wrong key with an authenticated list':
        identity = await generateHybridIdentity();
        entry.tag = copyTag(kitKey(identity), entry);
        writeList(f.listPath, list);
        break;
    }

    const lines: string[] = [];
    const code = await recover({ copy, copies: f.listPath, out }, {
      readKey: async () => identity,
      say: (line) => lines.push(line),
      freeBytes: () => free,
    });

    expect(code).not.toBe(0);
    expect(lines.join('\n')).toMatch(message);
    if (name === 'output exists') {
      expect(fs.readFileSync(out)).toEqual(existing);
    } else {
      expect(fs.existsSync(out)).toBe(false);
    }
    expect(lines.join('\n')).not.toContain(identity);
    expectNoRecoverWork(f.root);
  }, 60_000);
});


// ── review s6 round 1 ─────────────────────────────────────────────────────

const io = (identity: string, lines: string[] = []) => ({
  readKey: async () => identity, say: (l: string) => { lines.push(l); }, freeBytes: () => 1e12,
});

/** A real sealed copy delivered by deliver() for job `jobId` named `name`. */
async function deliverOne(root: string, folder: string, jobId: string, name: string, keep: number, at: Date, body: string) {
  const jobDir = path.join(root, jobId); fs.mkdirSync(jobDir, { recursive: true });
  const plain = path.join(jobDir, `p-${at.getTime()}`); fs.writeFileSync(plain, body);
  const sealed = path.join(jobDir, `s-${at.getTime()}.age`);
  await sealFile(plain, sealed, RECIPIENT);
  const file = deliver({ sealed, jobDir, folder, jobName: name, keep, now: at, plainSha256: sha(Buffer.from(body)),
    bytes: Buffer.byteLength(body), profile: 'opaque', kitKey: kitKey(IDENTITY).toString('base64') });
  return path.join(folder, file);
}

describe('review s6 r1', () => {
  it('F3: two jobs whose names clean to the same text keep separate lists; both recover', async () => {
    const r = dir(); const to = path.join(r, 'to'); fs.mkdirSync(to);
    const a = await deliverOne(r, to, 'job_aaaaaaaa', 'Daily backup', 2, new Date(Date.UTC(2026, 11, 10, 1)), 'job one');
    const b = await deliverOne(r, to, 'job_bbbbbbbb', 'Daily-backup', 2, new Date(Date.UTC(2026, 11, 10, 2)), 'job two');
    expect(fs.readdirSync(to).filter((n) => n.endsWith('.copies.json'))).toHaveLength(2);
    expect(await recover({ copy: a, out: path.join(r, 'a.out') }, io(IDENTITY))).toBe(0);
    expect(await recover({ copy: b, out: path.join(r, 'b.out') }, io(IDENTITY))).toBe(0);
  });

  it('F4: a copy made before the job was renamed still recovers', async () => {
    const r = dir(); const to = path.join(r, 'to'); fs.mkdirSync(to);
    const a = await deliverOne(r, to, 'job_aaaaaaaa', 'Daily backup', 2, new Date(Date.UTC(2026, 11, 10, 1)), 'before');
    await deliverOne(r, to, 'job_aaaaaaaa', 'Nightly site', 2, new Date(Date.UTC(2026, 11, 10, 2)), 'after');
    expect(await recover({ copy: a, out: path.join(r, 'a.out') }, io(IDENTITY))).toBe(0);
  });

  it('F6: a wrong key is called a wrong key, not a changed list', async () => {
    const r = dir(); const to = path.join(r, 'to'); fs.mkdirSync(to);
    const a = await deliverOne(r, to, 'job_aaaaaaaa', 'Site', 2, new Date(Date.UTC(2026, 11, 10, 1)), 'x');
    const lines: string[] = [];
    expect(await recover({ copy: a, out: path.join(r, 'a.out') }, io(await generateHybridIdentity(), lines))).not.toBe(0);
    expect(lines.join('\n')).toMatch(/doesn't open this copy/);
  });

  it('F5: the start-up sweep removes opened copies a crashed test left, nothing else', () => {
    const r = dir(); const job = path.join(r, 'job_aaaaaaaa'); fs.mkdirSync(job);
    fs.writeFileSync(path.join(job, `${'a'.repeat(24)}.test.tmp`), 'plain');
    fs.writeFileSync(path.join(job, 'keep.age'), 'sealed');
    expect(sweepTestLeftovers(r)).toBe(1);
    expect(fs.readdirSync(job)).toEqual(['keep.age']);
  });

  it('B2: a recover work folder whose process is gone is removed; a live one and a brand-new one stay', () => {
    const r = dir();
    const dead = path.join(r, '.wv-recover-AAAAAA'); fs.mkdirSync(dead); fs.writeFileSync(path.join(dead, 'pid'), '999999999');
    fs.writeFileSync(path.join(dead, 'copy'), 'plain');
    const live = path.join(r, '.wv-recover-BBBBBB'); fs.mkdirSync(live); fs.writeFileSync(path.join(live, 'pid'), String(process.pid));
    const fresh = path.join(r, '.wv-recover-CCCCCC'); fs.mkdirSync(fresh);
    sweepRecoverLeftovers(r);
    expect(fs.existsSync(dead)).toBe(false);
    expect(fs.existsSync(live)).toBe(true);
    expect(fs.existsSync(fresh)).toBe(true);
  });
});

describe('review s6 r2', () => {
  it('F3: a dead recover work folder is cleared before free space is counted', async () => {
    const r = dir(); const to = path.join(r, 'to'); fs.mkdirSync(to);
    const a = await deliverOne(r, to, 'job_aaaaaaaa', 'Site', 2, new Date(Date.UTC(2026, 11, 10, 1)), 'small');
    const dead = path.join(to, '.wv-recover-DDDDDD'); fs.mkdirSync(dead); fs.writeFileSync(path.join(dead, 'pid'), '999999999');
    // Free space is short while the dead work folder is there.
    const freeBytes = () => (fs.existsSync(dead) ? 0 : 1e12);
    expect(await recover({ copy: a }, { readKey: async () => IDENTITY, say: () => {}, freeBytes })).toBe(0);
  });
  it.skipIf(!fs.existsSync('/proc/sys/kernel/random/boot_id'))('B3: a work folder from before a restart is cleared even if its pid is alive now', () => {
    const r = dir();
    const old = path.join(r, '.wv-recover-EEEEEE'); fs.mkdirSync(old);
    fs.writeFileSync(path.join(old, 'pid'), `${process.pid} 00000000-0000-0000-0000-000000000000`);
    sweepRecoverLeftovers(r);
    expect(fs.existsSync(old)).toBe(false);
  });
});
