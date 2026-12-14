/**
 * SPEC-1.20 C: add-step / remove-step server orders. Checked exactly before anything runs; the script a
 * task step installs must be the one whose SHA-256 the owner signed; the argv sent is fixed words.
 */
import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import { validateServerOrder, runStep, STEP_SCRIPT_MAX, type ServerRunner } from '../src/server-setup.js';

const FP = 'SHA256:broker-a';
const sha = (s: string) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
function order(type: string, extra: Record<string, unknown>) {
  const now = Date.now();
  return { v: 1, type, broker: FP, order_id: 'order-0123456789', issued_at: new Date(now).toISOString(),
    expires_at: new Date(now + 15 * 60_000).toISOString(), entry_id: 'entry-admin-1', destination: 'opc@203.0.113.7', ...extra } as Record<string, unknown>;
}
const SCRIPT = '#!/bin/sh\necho hi\n';
const ok = (o: Record<string, unknown>) => validateServerOrder(o, FP, Date.now()).ok;

describe('add-step orders', () => {
  it('accepts the three step shapes', () => {
    expect(ok(order('add-step', { step: { kind: 'export', name: 'site', profile: 'site-wundervault' } }))).toBe(true);
    expect(ok(order('add-step', { step: { kind: 'export', name: 'bk', profile: 'folder', folder: '/srv/data' } }))).toBe(true);
    expect(ok(order('add-step', { step: { kind: 'task', name: 'lse-flow', sha256: sha(SCRIPT), script: SCRIPT } }))).toBe(true);
    expect(ok(order('remove-step', { kind: 'task', name: 'lse-flow' }))).toBe(true);
    expect(ok(order('remove-step', { name: 'lse-flow' }))).toBe(false);
  });
  it('refuses anything else', () => {
    const bad: unknown[] = [
      { kind: 'task', name: 'x', sha256: sha('#!/bin/sh\nother\n'), script: SCRIPT },          // not the approved script
      { kind: 'task', name: 'x', sha256: sha('echo\n'), script: 'echo\n' },                      // no #!
      { kind: 'task', name: 'x', sha256: sha(SCRIPT), script: SCRIPT, extra: 1 },
      { kind: 'task', name: '../x', sha256: sha(SCRIPT), script: SCRIPT },
      { kind: 'task', name: 'X', sha256: sha(SCRIPT), script: SCRIPT },
      { kind: 'export', name: 'bk', profile: 'folder', folder: 'relative' },
      { kind: 'export', name: 'bk', profile: 'folder', folder: '/srv/../etc' },
      { kind: 'export', name: 'bk', profile: 'folder', folder: '/' },
      { kind: 'export', name: 'bk', profile: 'folder', folder: '/.' },             // r3 F3: the root by another name
      { kind: 'export', name: 'bk', profile: 'folder', folder: '/srv/./data' },
      { kind: 'export', name: 'bk', profile: 'folder', folder: '//' },
      { kind: 'export', name: 'bk', profile: 'folder', folder: "/srv/a'b" },
      { kind: 'export', name: 'bk', profile: 'folder' },
      { kind: 'export', name: 'bk', profile: 'site-wundervault', folder: '/x' },
      { kind: 'export', name: 'bk', profile: 'other' },
      { kind: 'shell', name: 'bk' },
      'task',
    ];
    for (const step of bad) expect(ok(order('add-step', { step })), JSON.stringify(step)).toBe(false);
    // r2 F1: within 8 KB but doubled by escaping; r2 F4: a task named like a backup's task.
    const quotes = '#!/bin/sh\n#' + '"'.repeat(7000) + '\n';
    expect(ok(order('add-step', { step: { kind: 'task', name: 'x', sha256: sha(quotes), script: quotes } }))).toBe(false);
    expect(ok(order('add-step', { step: { kind: 'task', name: 'export-bk', sha256: sha(SCRIPT), script: SCRIPT } }))).toBe(false);
    expect(ok(order('remove-step', { kind: 'task', name: 'export-bk' }))).toBe(false);
    const big = '#!/bin/sh\n' + 'x'.repeat(STEP_SCRIPT_MAX);
    expect(ok(order('add-step', { step: { kind: 'task', name: 'x', sha256: sha(big), script: big } }))).toBe(false);
    expect(ok(order('remove-step', { kind: 'task', name: '../whoami' }))).toBe(false);
    expect(ok(order('remove-step', { kind: 'shell', name: 'x' }))).toBe(false);
    expect(ok(order('remove-step', { kind: 'task', name: 'x', extra: 1 }))).toBe(false);
  });
});

describe('runStep sends fixed words', () => {
  async function argvOf(o: Record<string, unknown>) {
    const v = validateServerOrder(o, FP, Date.now());
    if (!v.ok || (v.order.type !== 'add-step' && v.order.type !== 'remove-step')) throw new Error('bad');
    let seen: string[] = [];
    const ops: ServerRunner = { serverRun: async (a) => { seen = a.argv(); return { exitCode: 0, stdout: 'PASS done\n', stderr: '' }; } } as ServerRunner;
    const r = await runStep(ops, v.order, 'SCRIPT');
    expect(r.ok).toBe(true);
    return seen;
  }
  it('task: the script travels base64 with its fingerprint', async () => {
    expect(await argvOf(order('add-step', { step: { kind: 'task', name: 'lse-flow', sha256: sha(SCRIPT), script: SCRIPT } })))
      .toEqual(['sudo', '-n', 'sh', '-s', '--', 'add-step', 'task', 'lse-flow', sha(SCRIPT), Buffer.from(SCRIPT).toString('base64')]);
  });
  it('export and remove', async () => {
    expect(await argvOf(order('add-step', { step: { kind: 'export', name: 'bk', profile: 'folder', folder: '/srv/data' } })))
      .toEqual(['sudo', '-n', 'sh', '-s', '--', 'add-step', 'export', 'bk', 'folder', '/srv/data']);
    expect(await argvOf(order('add-step', { step: { kind: 'export', name: 'site', profile: 'site-wundervault' } })))
      .toEqual(['sudo', '-n', 'sh', '-s', '--', 'add-step', 'export', 'site', 'site-wundervault']);
    expect(await argvOf(order('remove-step', { kind: 'export', name: 'bk' }))).toEqual(['sudo', '-n', 'sh', '-s', '--', 'remove-step', 'export', 'bk']);
  });
});
