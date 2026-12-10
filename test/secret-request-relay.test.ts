import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import { BrokerOps } from '../src/broker-ops.js';
import { secretRequestMessage } from '../src/broker-key.js';

// Owner 12-09 (SPEC-checked-devices-only B). Two things the relay must do:
// 1. forward the post-quantum key (dropped since 2.10.0: the site refused every request as "too old");
// 2. sign the request's keys with this device's identity, so the owner's page can check them.

const ENC_KEY_B64 = Buffer.alloc(32, 7).toString('base64');
const ID = 'req_' + 'a'.repeat(30);
const PUB = Buffer.alloc(65, 4).toString('base64');
const KEM = Buffer.alloc(1184, 9).toString('base64');

function device() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const binder = (id: string, pk: string, kem: string, label: string, why: string, mins: number, agent: string) => ({
    device_fp: 'ABCD-EFGH-JKMN-PQRS',
    device_sig: crypto.sign('sha256', secretRequestMessage(id, pk, kem, label, why, mins, agent), { key: privateKey, dsaEncoding: 'ieee-p1363' })
      .toString('base64'),
  });
  return { publicKey, binder };
}

function opsWith(binder: ReturnType<typeof device>['binder'] | (() => null)) {
  const sent: Record<string, unknown>[] = [];
  const ops = new BrokerOps('Tester', 'k', ENC_KEY_B64, 'http://127.0.0.1:1', null, undefined, {},
    { requestBinder: binder as never });
  (ops as unknown as { api: unknown }).api = {
    vaultUrl: 'https://vault.test',
    createSecretRequest: async (body: Record<string, unknown>) => { sent.push(body); return { id: body.id, state: 'waiting' }; },
  };
  return { ops, sent };
}

const verifies = (publicKey: crypto.KeyObject, id: string, pk: string, kem: string, sig: string, label = 'Token', why = 'deploy', mins = 60, agent = 'Tester') =>
  crypto.verify('sha256', secretRequestMessage(id, pk, kem, label, why, mins, agent), { key: publicKey, dsaEncoding: 'ieee-p1363' },
    Buffer.from(sig, 'base64'));

describe('secret request relay', () => {
  it('forwards the post-quantum key and a device signature over the exact keys (check 5)', async () => {
    const d = device();
    const { ops, sent } = opsWith(d.binder);
    const r = await ops.secretRequest('create', { id: ID, label: 'Token', why: 'deploy', public_key: PUB, kem_public_key: KEM });
    expect((r as { error?: unknown }).error).toBeUndefined();
    expect(sent).toHaveLength(1);
    const body = sent[0] as Record<string, string>;
    expect(body.kem_public_key).toBe(KEM);
    expect(body.device_fp).toBe('ABCD-EFGH-JKMN-PQRS');
    expect(verifies(d.publicKey, ID, PUB, KEM, body.device_sig)).toBe(true);
    // Any change to what was signed breaks it.
    expect(verifies(d.publicKey, ID.replace('a', 'b'), PUB, KEM, body.device_sig)).toBe(false);
    expect(verifies(d.publicKey, ID, Buffer.alloc(65, 5).toString('base64'), KEM, body.device_sig)).toBe(false);
    expect(verifies(d.publicKey, ID, PUB, Buffer.alloc(1184, 8).toString('base64'), body.device_sig)).toBe(false);
    // Review r1 B1: the words the owner reads are signed too.
    expect(verifies(d.publicKey, ID, PUB, KEM, body.device_sig, 'Bank password')).toBe(false);
    expect(verifies(d.publicKey, ID, PUB, KEM, body.device_sig, 'Token', 'something else')).toBe(false);
    // Review r2 B2: and how long the file is kept; the default is sent so the site stores what was signed.
    expect(body.delete_after_minutes).toBe(60);
    expect(verifies(d.publicKey, ID, PUB, KEM, body.device_sig, 'Token', 'deploy', 1)).toBe(false);
    // Owner 12-10: and the name of the agent asking.
    expect(verifies(d.publicKey, ID, PUB, KEM, body.device_sig, 'Token', 'deploy', 60, 'Trusted helper')).toBe(false);
  });

  it('a field boundary cannot be moved: the parts are separated (check 5)', () => {
    expect(secretRequestMessage('ab', 'c', 'd', 'e', 'f', 60, 'g').equals(secretRequestMessage('a', 'bc', 'd', 'e', 'f', 60, 'g'))).toBe(false);
  });

  it('a machine with no identity sends no signature, and the site decides (old-helper path)', async () => {
    const { ops, sent } = opsWith(() => null);
    await ops.secretRequest('create', { id: ID, label: 'Token', why: 'deploy', public_key: PUB, kem_public_key: KEM });
    expect(sent[0]).not.toHaveProperty('device_sig');
    expect(sent[0]).toHaveProperty('kem_public_key', KEM);
  });
});
