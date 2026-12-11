/** 2.12.1 (owner 12-11): --trust-vault shows the device's fingerprint BEFORE it looks for the vault's code. */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadOrCreateIdentity } from '../src/broker-key.js';
import { trustVault } from '../src/pair.js';

let dir = '';
const saved: Record<string, string | undefined> = {};
beforeEach(() => {
  for (const k of ['WUNDERVAULT_SYSTEM_ROOT', 'WUNDERVAULT_BROKER_KEY', 'WUNDERVAULT_PAIRED_MARKER']) saved[k] = process.env[k];
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wv-trust-'));
  process.env.WUNDERVAULT_SYSTEM_ROOT = dir;
  delete process.env.WUNDERVAULT_BROKER_KEY;
  delete process.env.WUNDERVAULT_PAIRED_MARKER;
  const id = loadOrCreateIdentity();
  fs.writeFileSync(path.join(dir, 'paired.json'), JSON.stringify({ fingerprint: id.fingerprint, origin: 'https://vault.example' }));
});
afterEach(() => {
  for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('--trust-vault order', () => {
  it('shows the fingerprint before any fetch, and asks again while no code is waiting', async () => {
    const events: string[] = [];
    let fetches = 0;
    await expect(trustVault({
      ready: async (fp, again) => { events.push(again ? 'again' : `fp:${fp.length > 0}`); return events.filter((e) => e !== 'fetch').length < 3; },
      fetchOffer: async () => { events.push('fetch'); fetches++; return null; },
      askCode: async () => { events.push('code'); return ''; },
    })).rejects.toThrow(/Stopped/);
    expect(events).toEqual(['fp:true', 'fetch', 'again', 'fetch', 'again']);
    expect(fetches).toBe(2);
  });

  it('stops looking after 10 minutes, without another fetch', async () => {
    let t = 0, fetches = 0;
    await expect(trustVault({
      now: () => t,
      ready: async () => { t += 6 * 60_000; return true; },
      fetchOffer: async () => { fetches++; return null; },
      askCode: async () => '',
    })).rejects.toThrow(/no code waiting/);
    expect(fetches).toBe(1);   // minute 6: fetched; minute 12: past 10, no fetch
  });

  it('without a ready step (old callers) fetches once and says no code is waiting', async () => {
    await expect(trustVault({ fetchOffer: async () => null, askCode: async () => '' }))
      .rejects.toThrow(/no code waiting/);
  });
});
