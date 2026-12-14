/**
 * 2.13.2: 2.13.1 let backup through the MCP tool but the helper's socket handler copied the proposal's
 * fields from its own list, which still lacked backup, so the request reached the owner without its
 * delivery folder. The socket handler, the check and the tool must take exactly the same fields.
 */
import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { DEVICE_JOB_PROPOSAL_SCHEMA, FIELDS, proposalFromMessage, validateDeviceJobProposal } from '../src/device-job-request.js';

const BASE = {
  name: 'Nightly site backup', what: 'export-file', task: 'wundervault', device: 'NGB9-P0KE-P3MQ-1XFQ',
  run_on: { entry_id: '948e369180ec4c43984a82f31b7bb236', destination: 'wv-agent@129.146.202.158' },
  schedule: { kind: 'daily', time: '03:45', tz: 'America/Los_Angeles' }, timeout_s: 900,
  file: { max_bytes: 1000000000, keep: 7 }, why: 'test',
};

describe('the socket handler keeps every field the tool takes', () => {
  it('FIELDS is exactly the tool schema', () => {
    expect([...FIELDS].sort()).toEqual(Object.keys(DEVICE_JOB_PROPOSAL_SCHEMA.properties).sort());
  });

  it('a socket message with backup keeps its delivery folder through the check', () => {
    const backup = { profile: 'site-wundervault', deliver_to: '/tank/backups/wundervault' };
    const p = proposalFromMessage({ op: 'device_job_request', token: 't', ...BASE, backup });
    expect(p).not.toHaveProperty('op');
    expect(p).not.toHaveProperty('token');
    const checked = validateDeviceJobProposal(p);
    expect(checked.ok).toBe(true);
    expect(checked.ok && checked.proposal.backup).toEqual(backup);
  });

  it('a bad delivery folder sent over the socket is refused, not dropped', () => {
    const p = proposalFromMessage({ op: 'device_job_request', ...BASE, backup: { profile: 'site-wundervault', deliver_to: 'relative' } });
    const checked = validateDeviceJobProposal(p);
    expect(checked.ok).toBe(false);
  });

  it('agent.ts builds the proposal with proposalFromMessage, not its own list', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'agent.ts'), 'utf8');
    const block = src.slice(src.indexOf("case 'device_job_request'"), src.indexOf("case 'device_job_request'") + 600);
    expect(block).toContain('proposalFromMessage(');
    expect(block).not.toMatch(/\[\s*'name',\s*'what'/);
  });
});

describe('1.20 F1: stand-in keys in a proposal', () => {
  const RUN = { ...BASE, what: 'run-task', run_on: 'this device', file: undefined } as Record<string, unknown>;
  delete RUN.file;
  it('a run-task on this device keeps its stand-ins through the socket and the check', () => {
    const standins = [{ profile: 'lse', entry_id: 'q2dpkzPDLF3jD_ZEgAmEsKLm66Per34b' }];
    const p = proposalFromMessage({ op: 'device_job_request', ...RUN, standins });
    const checked = validateDeviceJobProposal(p);
    expect(checked.ok).toBe(true);
    expect(checked.ok && checked.proposal.standins).toEqual(standins);
  });
  it('refuses stand-ins on another server, an unknown profile, a duplicate, or more than 4', () => {
    const one = { profile: 'lse', entry_id: 'q2dpkzPDLF3jD_ZEgAmEsKLm66Per34b' };
    expect(validateDeviceJobProposal({ ...RUN, run_on: { device: 'ABCD-EFGH-JKMN-PQRS' }, standins: [one] }).ok).toBe(false);
    expect(validateDeviceJobProposal({ ...BASE, standins: [one] }).ok).toBe(false);
    expect(validateDeviceJobProposal({ ...RUN, standins: [{ ...one, profile: 'stripe' }] }).ok).toBe(false);
    expect(validateDeviceJobProposal({ ...RUN, standins: [one, one] }).ok).toBe(false);
    expect(validateDeviceJobProposal({ ...RUN, standins: [1, 2, 3, 4, 5].map((i) => ({ profile: 'lse', entry_id: `entry_id_000${i}` })) }).ok).toBe(false);
    expect(validateDeviceJobProposal({ ...RUN, standins: [{ ...one, value: 'secret' }] }).ok).toBe(false);
  });
});
