/**
 * Plan H (2026-12-08): pairing and unpairing in the helper's own log.
 *
 * `--pair` and `--unpair` run as root, but the log belongs to the daemon's own account: a root
 * process appending to it would leave files the daemon can no longer write. So the daemon writes
 * the line itself when it sees the pairing record change (at start and once a minute), and
 * remembers what it last saw in a file of its own. The first look on a computer only remembers:
 * a pairing made before this version is not news.
 */
import fs from 'node:fs';
import path from 'node:path';
import type { ActivityRecord } from './activity-log.js';

export interface PairedLike { fingerprint: string; paired_at: string; account_label?: string; account_hint?: string }

export function pairingChange(seenPath: string, paired: PairedLike | null): ActivityRecord | null {
  const now = paired ? `${paired.fingerprint}|${paired.paired_at}` : 'none';
  let before: string | null = null;
  try {
    const v = JSON.parse(fs.readFileSync(seenPath, 'utf8')) as { state?: unknown };
    if (typeof v?.state === 'string') before = v.state;
  } catch { /* first look, or unreadable: treated as first look */ }
  if (before === now) return null;
  const tmp = `${seenPath}.${process.pid}.tmp`;
  try {
    fs.mkdirSync(path.dirname(seenPath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(tmp, JSON.stringify({ state: now }), { mode: 0o600 });
    fs.renameSync(tmp, seenPath);
  } catch {
    try { fs.unlinkSync(tmp); } catch { /* none */ }
    return null; // could not remember it: say nothing rather than repeat it every minute
  }
  if (before === null) return null;
  if (paired) {
    const account = paired.account_label || paired.account_hint;
    return { kind: 'pairing', outcome: 'sent', reason: 'paired',
      extra: { fingerprint: paired.fingerprint, ...(account ? { account } : {}) } };
  }
  return { kind: 'pairing', outcome: 'removed', reason: 'unpaired',
    ...(before !== 'none' ? { extra: { fingerprint: before.split('|')[0]! } } : {}) };
}
