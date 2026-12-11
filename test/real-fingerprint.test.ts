// Rehearsal 12-11: every check of a device's fingerprint must accept the one the helper really makes. The
// server setup step and the order check wanted five groups; real fingerprints have four, so "Run jobs" failed
// on every real device while every test (with made-up five-group values) passed.
import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fingerprintOf } from '../src/broker-key.js';
import { validateServerOrder } from '../src/server-setup.js';

const realFp = () => fingerprintOf(crypto.generateKeyPairSync('ed25519').publicKey
  .export({ type: 'spki', format: 'der' }).toString('base64'));
const CA = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI' + 'C'.repeat(43);

describe('a real device fingerprint is accepted everywhere it is checked', () => {
  it('the jobs orders accept it', () => {
    const fp = realFp();
    const now = Date.now();
    const base = { v: 1, broker: 'SHA256:b', order_id: 'order-0123456789', issued_at: new Date(now).toISOString(),
      expires_at: new Date(now + 60_000).toISOString(), entry_id: 'entry-admin-1', destination: 'opc@203.0.113.7', everyday_user: 'wv-agent' };
    expect(validateServerOrder({ ...base, type: 'allow-jobs', jobs_ca: CA, computer: fp }, 'SHA256:b', now).ok).toBe(true);
    expect(validateServerOrder({ ...base, type: 'stop-jobs', computer: fp }, 'SHA256:b', now).ok).toBe(true);
    expect(validateServerOrder({ ...base, type: 'swap-jobs', jobs_ca: CA, computer: fp, replaces: realFp() }, 'SHA256:b', now).ok).toBe(true);
  });
  for (const script of ['wv-setup.sh', 'wv-setup.bundled.sh']) {
    it(`${script} accepts it, and its jobs key tag matches it`, () => {
      const src = fs.readFileSync(path.join(__dirname, '..', 'packaging', 'server', script), 'utf8');
      const fpOk = /^fp_ok\(\) \{.*\}$/m.exec(src)![0];
      const fp = realFp();
      expect(execFileSync('sh', ['-c', `${fpOk}\nfp_ok "$1" && echo yes || echo no`, 'sh', fp]).toString().trim()).toBe('yes');
      expect(execFileSync('sh', ['-c', `${fpOk}\nfp_ok "$1" && echo yes || echo no`, 'sh', fp + '-ABCD']).toString().trim()).toBe('no');
      const tag = /tag !~ \/\^wundervault-jobs-ca:(.*)\$\//.exec(src)![1]!;
      expect(new RegExp('^' + tag + '$').test(fp)).toBe(true);
    });
  }
});

describe('keys are published soon after pairing', () => {
  it('retries every minute for the first hour, then every 30 minutes', async () => {
    process.env.WUNDERVAULT_AGENT_NO_AUTOSTART = '1';
    const { publishRetryMs } = await import('../src/agent.js');
    expect(publishRetryMs(1)).toBe(60_000);
    expect(publishRetryMs(59)).toBe(60_000);
    expect(publishRetryMs(60)).toBe(30 * 60_000);
  });
});
