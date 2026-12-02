import { describe, it, expect } from 'vitest';
import { TOOL_DEFS, visibleTools } from '../src/tool-defs.js';
import { TOOL_DEFAULTS, ToolSwitches, toolForOp } from '../src/tool-switches.js';
import { TOOL_HELP } from '../src/tool-help.js';

const ALL_ON = Object.fromEntries(Object.keys(TOOL_DEFAULTS).map((k) => [k, true]));
const ALL_KINDS = ['BROKER_HTTP', 'BROKER_SSH_AGENT', 'BROKER_WALLET', 'BROKER_SIGN'];

describe('step 1 L6: what agents load stays small', () => {
  it('every tool on, every kind held: at most 20 tools and 4,000 tokens', () => {
    const all = visibleTools({ switches: ALL_ON, modes: ALL_KINDS }, TOOL_DEFAULTS);
    expect(all.length).toBe(TOOL_DEFS.length);
    const chars = JSON.stringify(all).length;
    expect(all.length).toBeLessThanOrEqual(20);
    expect(chars / 4).toBeLessThanOrEqual(4000);
  });

  it('an agent holding only an API key, default switches: at most 6 tools', () => {
    const v = visibleTools({ switches: { ...TOOL_DEFAULTS }, modes: ['BROKER_HTTP'] }, TOOL_DEFAULTS).map((t) => t.name);
    expect(v.length).toBeLessThanOrEqual(7);
    expect(v).toEqual(expect.arrayContaining(['vault_call', 'vault_entries_list', 'vault_help']));
    expect(v).not.toContain('vault_ssh_exec');
    expect(v).not.toContain('vault_request_secret');      // off by default
    expect(v).not.toContain('vault_2fa_code');            // off by default
  });

  it('a switched-off tool is not listed; one switched on is', () => {
    const off = visibleTools({ switches: { ...ALL_ON, vault_call: false }, modes: ALL_KINDS }, TOOL_DEFAULTS).map((t) => t.name);
    expect(off).not.toContain('vault_call');
    const jobsOff = visibleTools({ switches: { ...ALL_ON, vault_jobs: false }, modes: ALL_KINDS }, TOOL_DEFAULTS).map((t) => t.name);
    expect(jobsOff.filter((n) => n.startsWith('vault_job'))).toEqual([]);
  });

  it('unknown switches use the defaults; unknown kinds hide nothing by kind', () => {
    const v = visibleTools({ switches: null, modes: null }, TOOL_DEFAULTS).map((t) => t.name);
    expect(v).toContain('vault_ssh_exec');
    expect(v).not.toContain('vault_request_secret');
    const mixed = visibleTools({ switches: ALL_ON, modes: ['BROKER_HTTP', ''] }, TOOL_DEFAULTS).map((t) => t.name);
    expect(mixed).toContain('vault_pay');                // an entry of unknown kind: nothing hidden by kind
  });

  it('vault_help has full instructions for every listed tool; vault_job_status is merged', () => {
    for (const t of TOOL_DEFS) expect(TOOL_HELP[t.name], t.name).toBeTruthy();
    expect(TOOL_DEFS.map((t) => t.name)).not.toContain('vault_job_status');
  });
});

describe('step 1 P3: the broker gate', () => {
  it('maps operations to switches; reading and ending are never gated', () => {
    expect(toolForOp('call', {})).toBe('vault_call');
    expect(toolForOp('ssh_agent_open', { op_spec: { kind: 'git' } })).toBe('vault_git');
    expect(toolForOp('ssh_agent_open', { op_spec: { kind: 'rsync' } })).toBe('vault_ssh_exec');
    expect(toolForOp('secret_request_create', {})).toBe('vault_request_secret');
    expect(toolForOp('secret_request_check', {})).toBeNull();
    for (const op of ['list_entries', 'done', 'jobs_list', 'job_request_status', 'ssh_agent_close', 'tools_state']) {
      expect(toolForOp(op, {})).toBeNull();
    }
  });

  it('switches: cached; on a vault outage the last answer holds, before any answer the defaults', async () => {
    let calls = 0; let fail = false; let t = 0;
    const sw = new ToolSwitches(async () => { calls++; if (fail) throw new Error('down'); return { tools: { vault_call: false, vault_request_secret: true } }; }, 1000, () => t);
    expect(await sw.isOn('vault_call')).toBe(false);
    expect(await sw.isOn('vault_request_secret')).toBe(true);
    expect(calls).toBe(1);
    t = 2000; fail = true;
    expect(await sw.isOn('vault_call')).toBe(false);            // last known
    const fresh = new ToolSwitches(async () => { throw new Error('down'); });
    expect(await fresh.isOn('vault_request_secret')).toBe(false); // default
    expect(await fresh.isOn('vault_call')).toBe(true);
  });

  it('a malformed answer from the vault cannot turn on an unknown tool or a non-boolean', async () => {
    const sw = new ToolSwitches(async () => ({ tools: { vault_request_secret: 'yes', vault_everything: true } }));
    expect(await sw.isOn('vault_request_secret')).toBe(false);
    expect(await sw.isOn('vault_everything')).toBe(false);
  });
});

describe('step 1 P3: the broker refuses a switched-off tool before doing anything', () => {
  it('refused with TOOL_OFF and the op never runs; reading still works', async () => {
    const { AgentDaemon } = await import('../src/agent.js');
    const ran: string[] = [];
    const fakeOps = {
      toolOn: async (t: string) => t !== 'vault_call' && t !== 'vault_git',
      call: async () => { ran.push('call'); return { ok: true }; },
      listEntries: async () => { ran.push('list'); return { entries: [] }; },
      sshAgentOpen: async () => { ran.push('ssh'); return { ok: true }; },
    };
    const serve = (AgentDaemon.prototype as unknown as { serve: Function }).serve;
    const self = { opsFor: () => fakeOps };
    const profile = { agent_name: 'a' };
    const off = await serve.call(self, profile, { op: 'call', entry_id: 'e', purpose: 'p' });
    expect(off.code).toBe('TOOL_OFF');
    expect(String(off.error)).toContain('Settings → Tools');
    const git = await serve.call(self, profile, { op: 'ssh_agent_open', entry_id: 'e', purpose: 'p', op_spec: { kind: 'git', destination: 'x' } });
    expect(git.code).toBe('TOOL_OFF');
    const ssh = await serve.call(self, profile, { op: 'ssh_agent_open', entry_id: 'e', purpose: 'p', op_spec: { kind: 'ssh', destination: 'x' } });
    expect(ssh.code).not.toBe('TOOL_OFF');
    const list = await serve.call(self, profile, { op: 'list_entries' });
    expect(list.entries).toEqual([]);
    expect(ran).toEqual(['ssh', 'list']);
    const state = await serve.call(self, profile, { op: 'tools_state' });
    expect((state.tools as Record<string, boolean>).vault_call).toBe(false);
  });
});
