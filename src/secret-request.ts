/**
 * vault_request_secret, the agent's side (SPEC-agent-asks-release-2026-11-30 B2).
 *
 * This runs in the agent's own MCP process, as the agent's user. It makes a one-off P-256 key
 * pair, keeps the private half in memory only, and asks the vault (through the broker, which
 * only relays) for the owner to type a value. The owner's browser seals the value to our public
 * key; we collect the sealed answer once, open it here and write it to `save_to` with mode 600.
 * The value never enters a tool result, the broker, a log line or the activity log.
 *
 * Wire format v1 matches the site's app/static/js/vault-secret-request.js exactly:
 *   key   = HKDF-SHA256(ikm = ECDH, salt = utf8(id), info = utf8(INFO)), 256 bits
 *   plain = u32be length || utf8(value) || zero padding (multiple of 1024)
 *   seal  = AES-GCM(key, 12-byte nonce, aad = utf8("wv-secret-request:" + id))
 */
import { createECDH, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { constants as FS, promises as fsp, lstatSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, sep } from 'node:path';

export const INFO = 'wundervault secret-request v1';
export const LIFETIME_MS = 60 * 60 * 1000;
const MAX_VALUE_BYTES = 16 * 1024;

/** Tests only: the folder that stands for the agent's home. */
export const testHooks: { home: string | null } = { home: null };

function agentHome(): string {
  return testHooks.home ?? homedir();
}

export type PathCheck = { ok: true; path: string } | { ok: false; reason: string };

/**
 * Where the value may go. Absolute; inside the agent's home after resolving every link in the
 * folders; the folder must exist; the last part may not be a link or a folder, and an existing
 * file is replaced only when the agent says so. Checked when asked AND again just before writing.
 */
export function checkSaveTo(saveTo: unknown, replace = false): PathCheck {
  if (typeof saveTo !== 'string' || !saveTo || saveTo.length > 1024 || saveTo.includes('\0')) {
    return { ok: false, reason: 'save_to must be an absolute path to a file.' };
  }
  if (!isAbsolute(saveTo)) return { ok: false, reason: 'save_to must be an absolute path (inside your home folder).' };
  const name = basename(saveTo);
  if (!name || name === '.' || name === '..' || saveTo.endsWith(sep)) {
    return { ok: false, reason: 'save_to must name a file, not a folder.' };
  }
  let home: string, dir: string;
  try { home = realpathSync(agentHome()); } catch { return { ok: false, reason: 'your home folder could not be found.' }; }
  try { dir = realpathSync(dirname(saveTo)); } catch {
    return { ok: false, reason: `the folder ${dirname(saveTo)} does not exist. Make it first.` };
  }
  const rel = relative(home, dir);
  if (rel.startsWith('..') || isAbsolute(rel)) {
    return { ok: false, reason: 'save_to must be inside your home folder.' };
  }
  const path = join(dir, name);
  let st;
  try { st = lstatSync(path); } catch { st = null; }
  if (st) {
    if (st.isSymbolicLink()) return { ok: false, reason: 'save_to is a link. Give the real path of a file.' };
    if (st.isDirectory()) return { ok: false, reason: 'save_to is a folder. Give a file path.' };
    if (!st.isFile()) return { ok: false, reason: 'save_to is not a plain file.' };
    if (!replace) return { ok: false, reason: 'a file is already at save_to. Pass replace: true to replace it.' };
  }
  return { ok: true, path };
}

export interface KeyPair { publicKey: string; ecdh: ReturnType<typeof createECDH> }

export function newKeyPair(): KeyPair {
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  return { publicKey: ecdh.getPublicKey().toString('base64'), ecdh };
}

/** Opens the owner's sealed answer. Returns the value's bytes (the caller wipes them). */
export function openAnswer(kp: KeyPair, id: string, a: { ciphertext: string; eph_key: string; nonce: string }): Buffer {
  const shared = kp.ecdh.computeSecret(Buffer.from(a.eph_key, 'base64'));
  const key = Buffer.from(hkdfSync('sha256', shared, Buffer.from(id, 'utf8'), Buffer.from(INFO, 'utf8'), 32));
  shared.fill(0);
  const raw = Buffer.from(a.ciphertext, 'base64');
  if (raw.length < 16 + 4) throw new Error('sealed answer too short');
  const nonce = Buffer.from(a.nonce, 'base64');
  if (nonce.length !== 12) throw new Error('bad nonce');
  const d = createDecipheriv('aes-256-gcm', key, nonce);
  d.setAAD(Buffer.from(`wv-secret-request:${id}`, 'utf8'));
  d.setAuthTag(raw.subarray(raw.length - 16));
  const plain = Buffer.concat([d.update(raw.subarray(0, raw.length - 16)), d.final()]);
  key.fill(0);
  try {
    const n = plain.readUInt32BE(0);
    if (n < 1 || n > MAX_VALUE_BYTES || 4 + n > plain.length) throw new Error('bad length');
    return Buffer.from(plain.subarray(4, 4 + n));
  } finally {
    plain.fill(0);
  }
}

/**
 * Write the value: a fresh file beside the target (O_EXCL|O_NOFOLLOW, mode 600), flushed, then
 * renamed over it. Rename replaces a name, so it never writes through a link put there since.
 */
export async function writeValue(path: string, value: Buffer, replace: boolean): Promise<PathCheck> {
  const again = checkSaveTo(path, replace);
  if (!again.ok) return again;
  const tmp = join(dirname(again.path), `.wv-secret-${randomBytes(8).toString('hex')}.tmp`);
  const fh = await fsp.open(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | (FS.O_NOFOLLOW ?? 0), 0o600);
  try {
    await fh.writeFile(value);
    await fh.chmod(0o600);
    await fh.sync();
  } catch (e) {
    await fh.close().catch(() => {});
    await fsp.unlink(tmp).catch(() => {});
    throw e;
  }
  await fh.close();
  try {
    // Last look, as late as possible: the target must still not be a link or a folder.
    const last = checkSaveTo(again.path, replace);
    if (!last.ok) return last;
    if (replace) {
      await fsp.rename(tmp, again.path);
    } else {
      // Without replace, link() puts the file in place only if nothing has the name, in one step:
      // a file made there after the last look is never overwritten (review r1 F4).
      try {
        await fsp.link(tmp, again.path);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === 'EEXIST') {
          return { ok: false, reason: 'a file appeared at save_to while the answer was on its way; it was left alone.' };
        }
        throw e;
      }
    }
  } finally {
    await fsp.unlink(tmp).catch(() => {});
  }
  return again;
}

// ── What this process is waiting for ────────────────────────────────────────

export type RequestState = 'waiting' | 'written' | 'declined' | 'expired' | 'cancelled' | 'failed';

export interface Pending {
  id: string;
  label: string;
  saveTo: string;
  replace: boolean;
  kp: KeyPair | null;            // dropped as soon as the request ends
  writing: boolean;              // the answer is open and being written: too late to cancel (review r1 F3)
  busy: Promise<void> | null;    // one check (and any write it leads to) in flight (review r2 F1)
  cancelling: boolean;           // a cancel is on its way: no new check starts
  state: RequestState;
  detail: string;
  bytes: number;
  expiresAt: number;
  waiters: Array<() => void>;
}

type Send = (op: string, payload?: Record<string, unknown>) => Promise<Record<string, unknown>>;

const live = new Set<SecretRequests>();

/** When the session ends: withdraw every open request (bounded), since no answer can be opened after. */
export async function withdrawAll(ms = 1500): Promise<void> {
  await Promise.race([
    Promise.all([...live].map((s) => s.cancelAll().catch(() => {}))),
    new Promise((r) => setTimeout(r, ms).unref?.()),
  ]);
}

export class SecretRequests {
  readonly pending = new Map<string, Pending>();
  private timer: NodeJS.Timeout | null = null;
  private polling = false;

  constructor(private send: Send, private pollMs = 3000, private now: () => number = Date.now) { live.add(this); }

  async create(args: { label: unknown; why: unknown; save_to: unknown; replace?: unknown }):
      Promise<{ ok: true; p: Pending; link: string } | { ok: false; error: string }> {
    const label = typeof args.label === 'string' ? args.label.trim() : '';
    const why = typeof args.why === 'string' ? args.why.trim() : '';
    if (!label || label.length > 80 || /[\u0000-\u001f\u007f]/.test(label)) {
      return { ok: false, error: 'Not asked: label is what the owner should type, 1 to 80 characters on one line.' };
    }
    if (!why || why.length > 300 || /[\u0000-\u001f\u007f]/.test(why)) {
      return { ok: false, error: 'Not asked: why is one line (up to 300 characters) telling the owner what it is for.' };
    }
    const replace = args.replace === true;
    const where = checkSaveTo(args.save_to, replace);
    if (!where.ok) return { ok: false, error: `Not asked: ${where.reason}` };
    const open = [...this.pending.values()].filter((p) => p.state === 'waiting');
    if (open.some((p) => p.saveTo === where.path)) {
      return { ok: false, error: 'Not asked: a request for that same file is already waiting.' };
    }
    const kp = newKeyPair();
    const id = randomBytes(18).toString('base64url');
    const r = await this.send('secret_request_create', { id, label, why, public_key: kp.publicKey });
    if (r.error) return { ok: false, error: String(r.error) };
    const p: Pending = {
      id, label, saveTo: where.path, replace, kp, writing: false, busy: null, cancelling: false, state: 'waiting', detail: '', bytes: 0,
      expiresAt: this.now() + LIFETIME_MS, waiters: [],
    };
    this.pending.set(id, p);
    this.schedule();
    const base = typeof r.vault_url === 'string' ? r.vault_url : 'https://wundervault.com';
    return { ok: true, p, link: `${base}/dashboard#ask/${id}` };
  }

  /** Wait up to `ms` for the request to end; returns its record (or null if unknown). */
  async wait(id: string, ms: number): Promise<Pending | null> {
    const p = this.pending.get(id);
    if (!p) return null;
    if (p.state !== 'waiting' || ms <= 0) return p;
    await new Promise<void>((resolve) => {
      const t = setTimeout(done, ms);
      function done() { clearTimeout(t); resolve(); }
      p.waiters.push(done);
    });
    return p;
  }

  async cancel(id: string): Promise<Pending | null> {
    const p = this.pending.get(id);
    if (!p) return null;
    if (p.state !== 'waiting' || p.cancelling) return p;
    p.cancelling = true;           // no new check starts from here
    try {
      // A check already in flight may be carrying the answer: let it finish (and write) first,
      // then report what really happened (review r2 F1).
      if (p.busy) await p.busy.catch(() => {});
      if (p.state === 'waiting') {
        await this.send('secret_request_cancel', { id }).catch(() => ({}));
        if (p.state === 'waiting') this.end(p, 'cancelled', 'You cancelled it.');
      }
    } finally {
      p.cancelling = false;
    }
    return p;
  }

  /** On exit: nothing can be written once this process is gone, so withdraw what is open. */
  async cancelAll(): Promise<void> {
    await Promise.all([...this.pending.values()].filter((p) => p.state === 'waiting').map((p) => this.cancel(p.id)));
  }

  private end(p: Pending, state: RequestState, detail: string): void {
    p.state = state;
    p.detail = detail;
    p.kp = null;
    const w = p.waiters.splice(0);
    w.forEach((f) => f());
    if (![...this.pending.values()].some((x) => x.state === 'waiting') && this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private schedule(): void {
    if (this.timer) return;
    this.timer = setTimeout(() => { this.timer = null; void this.poll(); }, this.pollMs);
    this.timer.unref?.();
  }

  /** One pass over what is open. Public for tests. */
  async poll(): Promise<void> {
    if (this.polling) return;
    this.polling = true;
    try {
      for (const p of [...this.pending.values()]) {
        if (p.state !== 'waiting' || p.writing || p.cancelling || p.busy) continue;
        const step = this.step(p);
        p.busy = step;
        try { await step; } finally { p.busy = null; }
      }
    } finally {
      this.polling = false;
      if ([...this.pending.values()].some((x) => x.state === 'waiting')) this.schedule();
    }
  }

  /** One check of one request, and the write if the answer is in. */
  private async step(p: Pending): Promise<void> {
      {
        if (this.now() > p.expiresAt + 60_000) {
          this.end(p, 'expired', 'The owner did not answer within the hour.');
          return;
        }
        let r: Record<string, unknown>;
        try { r = await this.send('secret_request_check', { id: p.id }); } catch { return; }
        if (r.error) {
          if (r.code === 'NOT_FOUND') this.end(p, 'failed', 'The vault no longer knows this request.');
          return;            // unreachable: try again next pass
        }
        const st = String(r.state ?? '');
        if (st === 'waiting') return;
        if (st === 'declined') { this.end(p, 'declined', 'The owner declined. Nothing was written.'); return; }
        if (st === 'expired') { this.end(p, 'expired', 'The owner did not answer within the hour. Nothing was written.'); return; }
        if (st === 'cancelled') { this.end(p, 'cancelled', 'The request was cancelled. Nothing was written.'); return; }
        if (st === 'collected') {
          // Collected, but not by this pass (another copy, or an answer lost on the way).
          this.end(p, 'failed', 'The answer was already collected and could not be opened here. Ask again.');
          return;
        }
        if (st !== 'answered' || !p.kp) return;
        p.writing = true;
        let value: Buffer | null = null;
        try {
          value = openAnswer(p.kp, p.id, {
            ciphertext: String(r.ciphertext ?? ''), eph_key: String(r.eph_key ?? ''), nonce: String(r.nonce ?? ''),
          });
        } catch {
          p.writing = false;
          this.end(p, 'failed', 'The answer could not be opened. Nothing was written. Ask again.');
          return;
        }
        try {
          const w = await writeValue(p.saveTo, value, p.replace);
          if (!w.ok) this.end(p, 'failed', `Nothing was written: ${w.reason}`);
          else { p.bytes = value.length; this.end(p, 'written', `Written to ${w.path} (mode 600).`); }
        } catch (e) {
          const code = (e as NodeJS.ErrnoException).code ?? 'error';
          this.end(p, 'failed', `Nothing was written (${code}). Ask again.`);
        } finally {
          value.fill(0);
          p.writing = false;
        }
      }
  }
}
