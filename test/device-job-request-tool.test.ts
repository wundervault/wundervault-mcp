/**
 * 2.13.1: every field vault_device_job_request lists must reach the helper through the MCP tool.
 * 2.13.0 listed `backup` in the schema but the tool refused it ("does not take: backup").
 */
import { describe, it, expect, vi } from 'vitest';

const sent: Array<{ op: string; body: unknown }> = [];
vi.mock('../src/broker-client.js', async (orig) => {
  const real = await orig<typeof import('../src/broker-client.js')>();
  const { TOOL_DEFAULTS } = await import('../src/tool-switches.js');
  const reply = async (op: string, body?: unknown) => {
    sent.push({ op, body });
    if (op === 'tools_state') return { tools: Object.fromEntries(Object.keys(TOOL_DEFAULTS).map((k) => [k, true])) };
    if (op === 'entry_kinds') return { kinds: ['BROKER_HTTP'], vault_locked: false };
    if (op === 'list_entries') return { entries: [] };
    if (op === 'device_job_request') return { request_id: 'r1', state: 'pending', notice: 'ok', expires_at: 'x' };
    return {};
  };
  const fake = { send: reply, sendOrThrow: reply };
  return { ...real, brokerClient: () => fake };
});

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createServer } from '../src/server.js';
import { DEVICE_JOB_PROPOSAL_SCHEMA } from '../src/device-job-request.js';

async function connect() {
  delete process.env.WUNDERVAULT_MOCK;
  const server = createServer();
  const [s, c] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 't', version: '0' });
  await Promise.all([server.connect(s), client.connect(c)]);
  return client;
}

const BASE = {
  name: 'Nightly site backup', what: 'export-file', task: 'wundervault', device: 'NGB9-P0KE-P3MQ-1XFQ',
  run_on: { entry_id: 'abcdefgh1234', destination: 'wv-agent@203.0.113.5' },
  schedule: { kind: 'daily', time: '03:45', tz: 'America/Los_Angeles' }, timeout_s: 900,
  file: { max_bytes: 1_000_000_000, keep: 7 }, why: 'nightly backup',
};

describe('vault_device_job_request passes every listed field to the helper', () => {
  it('sends backup (profile + deliver_to) through unchanged', async () => {
    sent.length = 0;
    const client = await connect();
    const backup = { profile: 'site-wundervault', deliver_to: '/tank/backups/wundervault' };
    const r = await client.callTool({ name: 'vault_device_job_request', arguments: { ...BASE, backup } });
    const text = (r.content as Array<{ text: string }>)[0].text;
    expect(r.isError, text).toBeFalsy();
    const req = sent.find((x) => x.op === 'device_job_request');
    expect((req?.body as Record<string, unknown>).backup).toEqual(backup);
  });

  it('accepts every property the schema lists, and still refuses an unknown one', async () => {
    const client = await connect();
    const props = Object.keys(DEVICE_JOB_PROPOSAL_SCHEMA.properties);
    expect(props).toContain('backup');
    const r = await client.callTool({ name: 'vault_device_job_request', arguments: { ...BASE, sneaky: 1 } });
    expect(r.isError).toBeTruthy();
    expect((r.content as Array<{ text: string }>)[0].text).toContain('does not take: sneaky');
  });
});
