/**
 * SPEC-1.20 G1: a job's code, packed on the agent's computer and installed on the server by the
 * owner's approval. The bundle never crosses the site: the request carries only its SHA-256 and its
 * file list (what the owner's card shows and the order signs); the bundle waits in the helper's
 * state folder until the add-step order names it.
 *
 * Packed here, deterministically (sorted names, mtime 0, root-owned, modes 755/644), so the same
 * folder gives the same fingerprint. Only plain files and folders; names of letters, digits and
 * . _ -; hidden names (.env, .git) and __pycache__ are left out, never shipped.
 */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';

export const CODE_MAX = 512 * 1024;            // compressed; wv-setup.sh CODE_MAX
export const CODE_RAW_MAX = 16 * 1024 * 1024;  // unpacked; wv-setup.sh
export const CODE_FILES_MAX = 2000;
// The file list rides in the sealed order (16 KB): at most 200 entries of a short path.
export const CODE_LIST_MAX = 200;
// With an 8 KB script the whole step still fits the order (STEP_JSON_MAX 11 000 with the script escaped).
export const CODE_LIST_JSON_MAX = 6000;
const NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$/;
const SKIP = (n: string) => n.startsWith('.') || n === '__pycache__';

export interface CodeFile { path: string; size: number }
export interface CodeInfo { sha256: string; files: CodeFile[] }

function octal(n: number, width: number): string { return n.toString(8).padStart(width - 1, '0') + '\0'; }

function header(name: string, size: number, dir: boolean, exec: boolean): Buffer {
  const h = Buffer.alloc(512);
  if (Buffer.byteLength(name) > 100) throw new Error(`code: the name ${name.slice(0, 60)}… is over 100 characters`);
  h.write(name, 0, 100, 'utf8');
  h.write(octal(dir || exec ? 0o755 : 0o644, 8), 100, 'ascii');
  h.write(octal(0, 8), 108, 'ascii'); h.write(octal(0, 8), 116, 'ascii');
  h.write(octal(size, 12), 124, 'ascii'); h.write(octal(0, 12), 136, 'ascii');
  h.fill(' ', 148, 156);
  h.write(dir ? '5' : '0', 156, 'ascii');
  h.write('ustar\0' + '00', 257, 'ascii');
  let sum = 0; for (const b of h) sum += b;
  h.write(octal(sum, 7) + ' ', 148, 'ascii');
  return h;
}

/** Pack folder `root`. Throws a plain sentence on anything the server would refuse. */
export function packCode(root: string): { bundle: Buffer; info: CodeInfo; skipped: string[] } {
  if (!path.isAbsolute(root)) throw new Error('code: the folder must be an absolute path');
  const st = fs.lstatSync(root);
  if (!st.isDirectory()) throw new Error('code: that is not a folder');
  const parts: Buffer[] = [];
  const files: CodeFile[] = [];
  let raw = 0; let count = 0;
  const skipped: string[] = [];
  const walk = (rel: string) => {
    const abs = rel ? path.join(root, rel) : root;
    for (const n of fs.readdirSync(abs).sort()) {
      if (SKIP(n)) { skipped.push(rel ? `${rel}/${n}` : n); continue; }
      if (!NAME.test(n)) throw new Error(`code: ${path.posix.join(rel, n)} has a name the server won't take (letters, digits, . _ - only)`);
      const r = rel ? `${rel}/${n}` : n;
      const s = fs.lstatSync(path.join(abs, n));
      if (++count > CODE_FILES_MAX) throw new Error(`code: over ${CODE_FILES_MAX} files`);
      if (s.isDirectory()) { parts.push(header(`${r}/`, 0, true, false)); walk(r); continue; }
      if (!s.isFile()) throw new Error(`code: ${r} is a link or a special file; only plain files are sent`);
      const body = fs.readFileSync(path.join(abs, n));
      raw += body.length;
      if (raw > CODE_RAW_MAX) throw new Error('code: the folder is over 16 MB');
      parts.push(header(r, body.length, false, (s.mode & 0o111) !== 0), body, Buffer.alloc((512 - (body.length % 512)) % 512));
      files.push({ path: r, size: body.length });
    }
  };
  walk('');
  if (!files.length) throw new Error('code: the folder has no files');
  if (files.length > CODE_LIST_MAX) throw new Error(`code: over ${CODE_LIST_MAX} files (the owner's card lists each one)`);
  // Review G r2 F7: the list rides in the owner's signed order with the script; refused here, by name, not later.
  if (Buffer.byteLength(JSON.stringify(files), 'utf8') > CODE_LIST_JSON_MAX) {
    throw new Error(`code: the file list is too long for the approval card (${files.length} files); put fewer or shorter-named files in the folder`);
  }
  parts.push(Buffer.alloc(1024));
  // gzip header mtime is 0 by default in zlib; level fixed so the bytes are the same each time.
  const bundle = gzipSync(Buffer.concat(parts), { level: 9 });
  if (bundle.length > CODE_MAX) throw new Error('code: the packed folder is over 512 KB');
  return { bundle, info: { sha256: createHash('sha256').update(bundle).digest('hex'), files }, skipped };
}

/**
 * Read a bundle back: its files (regular ones) and sizes, refusing anything packCode would not make.
 * Used where the bundle is stored and again just before it is sent, so the list the owner signed is
 * the list that is installed.
 */
export function listCode(bundle: Buffer): CodeFile[] {
  if (bundle.length > CODE_MAX) throw new Error('code: over 512 KB');
  let tar: Buffer;
  try { tar = gunzipSync(bundle, { maxOutputLength: CODE_RAW_MAX + CODE_FILES_MAX * 1024 + 2048 }); } catch { throw new Error('code: not a readable bundle'); }
  const files: CodeFile[] = [];
  let off = 0; let count = 0;
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512);
    if (h.every((b) => b === 0)) return files;
    const name = h.subarray(0, 100).toString('utf8').replace(/\0.*$/s, '');
    const size = parseInt(h.subarray(124, 136).toString('ascii').replace(/\0.*$/s, '').trim() || '0', 8);
    const type = String.fromCharCode(h[156]!);
    if (h.subarray(345, 500).some((b) => b !== 0)) throw new Error('code: a long name prefix');
    if (!Number.isSafeInteger(size) || size < 0) throw new Error('code: a bad size');
    if (++count > CODE_FILES_MAX) throw new Error('code: too many files');
    const clean = name.replace(/\/$/, '');
    if (!clean.split('/').every((p) => NAME.test(p) && p !== '.' && p !== '..')) throw new Error('code: a name that is not a plain relative path');
    if (type === '5') { if (size !== 0) throw new Error('code: a folder with data'); off += 512; continue; }
    if (type !== '0' && type !== '\0') throw new Error('code: a link or a special file');
    files.push({ path: clean, size });
    off += 512 + Math.ceil(size / 512) * 512;
    if (off > tar.length) throw new Error('code: cut short');
  }
  throw new Error('code: no end');
}

export const sameFiles = (a: CodeFile[], b: CodeFile[]) =>
  a.length === b.length && a.every((x, i) => x.path === b[i]!.path && x.size === b[i]!.size);

/** Where the helper keeps a bundle between the request and the owner's approval: its state folder. */
export const codePath = (stateDir: string, sha256: string) => path.join(stateDir, 'code-bundles', `${sha256}.tgz`);

export function storeCode(stateDir: string, bundle: Buffer): CodeInfo {
  const files = listCode(bundle);
  const sha256 = createHash('sha256').update(bundle).digest('hex');
  fs.mkdirSync(path.join(stateDir, 'code-bundles'), { recursive: true, mode: 0o700 });
  const p = codePath(stateDir, sha256);
  const tmp = `${p}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, bundle, { mode: 0o600 });
  fs.renameSync(tmp, p);
  return { sha256, files };
}

/** The bundle the order names, checked against its fingerprint and the signed file list. */
export function loadCode(stateDir: string, info: CodeInfo): Buffer {
  let b: Buffer;
  try { b = fs.readFileSync(codePath(stateDir, info.sha256)); } catch {
    throw new Error('the job’s code isn’t on this computer (it was packed on another one); ask the agent to send the request again from here');
  }
  if (createHash('sha256').update(b).digest('hex') !== info.sha256) throw new Error('the job’s code on this computer has changed; ask the agent to send the request again');
  if (!sameFiles(listCode(b), info.files)) throw new Error('the job’s code doesn’t hold the files you approved');
  return b;
}

/** Shell lines put before wv-setup.sh: the bundle lands in a root-only temp file, removed on exit. */
export function codePrelude(bundle: Buffer): string {
  const b64 = bundle.toString('base64').replace(/.{1,76}/g, '$&\n');
  return `WV_CODE=$(mktemp /tmp/.wv-code.XXXXXX) || exit 2\ntrap 'rm -f "$WV_CODE"' EXIT\nbase64 -d > "$WV_CODE" <<'WVCODEB64'\n${b64}WVCODEB64\n`;
}
