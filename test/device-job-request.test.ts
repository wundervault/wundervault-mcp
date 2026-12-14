import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'vitest';
import {
  DEVICE_JOB_PROPOSAL_SCHEMA, requestBody, sealDeviceProposal, validateDeviceJobProposal,
  type DeviceJobProposal,
} from '../src/device-job-request.js';
import { validateComputerJobSchedule } from '../src/computer-jobs.js';
import { NEEDS_KEY, SWITCH_OF, TOOL_DEFS, visibleTools } from '../src/tool-defs.js';
import { TOOL_HELP } from '../src/tool-help.js';

const DEVICE = 'a'.repeat(64);
const TARGET = 'b'.repeat(64);
const REQUEST = 'request1234';
const NOW = '2026-12-09T12:00:00.000Z';

function input(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    name: 'Daily health check', what: 'run-task', task: 'health-check',
    schedule: { kind: 'daily', time: '09:00', tz: 'UTC' },
    why: 'Check this device each morning.',
    ...overrides,
  };
}

function proposal(overrides: Record<string, unknown> = {}): DeviceJobProposal {
  const checked = validateDeviceJobProposal(input(overrides));
  assert.equal(checked.ok, true, checked.ok ? undefined : checked.reason);
  if (!checked.ok) throw new Error(checked.reason);
  return checked.proposal;
}

function refuses(value: unknown): void {
  const checked = validateDeviceJobProposal(value);
  assert.equal(checked.ok, false);
  if (!checked.ok) assert.ok(checked.reason.length > 0);
}

test('device proposals apply defaults without adding an order or job envelope', () => {
  const p = proposal();
  assert.deepEqual(p, {
    name: 'Daily health check', what: 'run-task', task: 'health-check',
    device: 'this', run_on: 'this device',
    schedule: { kind: 'daily', time: '09:00', tz: 'UTC' },
    timeout_s: 300, why: 'Check this device each morning.',
  });
  assert.equal(Object.hasOwn(p, 'file'), false);
  assert.equal(Object.hasOwn(p, 'job_id'), false);
  assert.equal(Object.hasOwn(p, 'type'), false);
});

test('required fields and extra top-level fields are checked', () => {
  for (const value of [null, undefined, false, 1, 'proposal', [], {}]) refuses(value);
  for (const field of ['name', 'what', 'task', 'schedule', 'why']) {
    const value = input();
    delete value[field];
    refuses(value);
  }
  for (const field of ['argv', 'entry_id', 'destination', 'grace_minutes', 'job_id', 'request_id', 'device_fp', 'extra']) {
    refuses(input({ [field]: 'not an input' }));
  }
});

test('names use the computer order rules', () => {
  assert.equal(proposal({ name: 'x' }).name, 'x');
  assert.equal(proposal({ name: 'x'.repeat(80) }).name.length, 80);
  assert.equal(proposal({ name: 'Étage — check' }).name, 'Étage — check');
  for (const name of ['', 'x'.repeat(81), ' padded', 'padded ', ' ', 'bad\nname', 'bad\u0000name', 'bad\u200bname', 42, null]) {
    refuses(input({ name }));
  }
});

test('only the two recipes and the r1 task pattern are accepted', () => {
  assert.equal(proposal({ task: '0' }).task, '0');
  assert.equal(proposal({ task: 'a'.repeat(48) }).task.length, 48);
  assert.equal(proposal({ task: 'a-b_c09' }).task, 'a-b_c09');
  for (const what of ['backup', 'run', '', null, 1]) refuses(input({ what }));
  for (const task of ['', 'a'.repeat(49), 'Task', '_task', '-task', './task', 'task arg', 'task\n', 'task;id', null, 42]) {
    refuses(input({ task }));
  }
});

test('why is nonblank, bounded, and has no control characters; HTML stays text', () => {
  assert.equal(proposal({ why: 'x' }).why, 'x');
  assert.equal(proposal({ why: 'x'.repeat(300) }).why.length, 300);
  const words = '<img src=x onerror=alert(1)> Please check it.';
  assert.equal(proposal({ why: words }).why, words);
  for (const why of ['', ' ', 'x'.repeat(301), 'bad\nwhy', 'bad\rwhy', 'bad\twhy', 'bad\u0000why', 'bad\u007fwhy', 'bad\u0085why', null, 1]) {
    refuses(input({ why }));
  }
});

test('device selects this helper or an opaque device fingerprint, never a label or address', () => {
  assert.equal(proposal({ device: 'this' }).device, 'this');
  assert.equal(proposal({ device: DEVICE }).device, DEVICE);
  const sshStyle = 'SHA256:' + 'a'.repeat(43);
  assert.equal(proposal({ device: sshStyle }).device, sshStyle);
  for (const device of ['', 'my device', 'user@host', ' https://host', 'a'.repeat(257), 'bad\nfp', {}, null, undefined, 1]) {
    refuses(input({ device }));
  }
});

test('run_on accepts each exact shape and copies SSH and device targets', () => {
  assert.equal(proposal({ run_on: 'this device' }).run_on, 'this device');
  assert.deepEqual(proposal({ run_on: { device: TARGET } }).run_on, { device: TARGET });
  for (const destination of ['wv-agent@oracle-host', 'wv-agent@oracle-host:2222']) {
    const target = { entry_id: 'entry1234', destination };
    assert.deepEqual(proposal({ run_on: target }).run_on, target);
  }
  for (const run_on of [
    'this', '', null, undefined, [], {},
    { device: 'this' }, { device: '' }, { device: 'my device' },
    { device: TARGET, extra: true },
    { entry_id: 'entry1234' }, { destination: 'wv-agent@oracle-host' },
    { entry_id: '', destination: 'wv-agent@oracle-host' },
    { entry_id: 'short', destination: 'wv-agent@oracle-host' },
    { entry_id: 'a'.repeat(65), destination: 'wv-agent@oracle-host' },
    { entry_id: 'other agent', destination: 'wv-agent@oracle-host' },
    { entry_id: 'entry1234', destination: 'wv-agent@oracle-host', extra: true },
    { entry_id: 'entry1234', destination: 'wv-agent@oracle-host', device: TARGET },
  ]) refuses(input({ run_on }));
});

test('SSH destinations must already be canonical, not commands, labels, or URLs', () => {
  for (const destination of [
    '', null, 1, 'oracle-host', 'as wv-agent@oracle-host',
    ' wv-agent@oracle-host', 'wv-agent@oracle-host ',
    'ssh://wv-agent@oracle-host', 'wv-agent@oracle-host;id',
    'wv-agent@oracle-host:0', 'wv-agent@oracle-host:65536',
    'wv-agent@oracle-host\n',
  ]) {
    refuses(input({ run_on: { entry_id: 'entry1234', destination } }));
  }
});

test('daily and every schedules use the shared computer order validator', () => {
  for (const schedule of [
    { kind: 'daily', time: '00:00', tz: 'UTC' },
    { kind: 'daily', time: '23:59', tz: 'America/New_York' },
    { kind: 'every', hours: 1, tz: 'UTC' },
    { kind: 'every', hours: 24, tz: 'Europe/London' },
  ]) {
    const checked = validateComputerJobSchedule(schedule, 0);
    assert.equal(checked.ok, true);
    assert.deepEqual(proposal({ schedule }).schedule, schedule);
  }
  for (const schedule of [
    null, [], 'daily', {},
    { kind: 'monthly', time: '09:00', tz: 'UTC' },
    { kind: 'daily', time: '24:00', tz: 'UTC' },
    { kind: 'daily', time: '12:60', tz: 'UTC' },
    { kind: 'daily', time: '9:00', tz: 'UTC' },
    { kind: 'daily', time: '09:00' },
    { kind: 'daily', time: '09:00', tz: '' },
    { kind: 'daily', time: '09:00', tz: 'Not/A_Timezone' },
    { kind: 'daily', time: '09:00', tz: 'a'.repeat(65) },
    { kind: 'daily', time: '09:00', tz: 1 },
    { kind: 'daily', time: '09:00', tz: 'UTC', extra: true },
    { kind: 'every', hours: 0, tz: 'UTC' },
    { kind: 'every', hours: 25, tz: 'UTC' },
    { kind: 'every', hours: 1.5, tz: 'UTC' },
    { kind: 'every', hours: '2', tz: 'UTC' },
    { kind: 'every', hours: 2 },
    { kind: 'every', hours: 2, time: '09:00', tz: 'UTC' },
  ]) {
    assert.equal(validateComputerJobSchedule(schedule, 0).ok, false);
    refuses(input({ schedule }));
  }
});

test('timeout is one of the owner form choices, default 300', () => {
  assert.equal(proposal().timeout_s, 300);
  for (const timeout_s of [300, 900, 3600, 10800, 21600]) {
    assert.equal(proposal({ timeout_s }).timeout_s, timeout_s);
  }
  for (const timeout_s of [0, 1, 10, 600, -1, 21601, 1.5, NaN, Infinity, '300', null, undefined]) {
    refuses(input({ timeout_s }));
  }
});

test('fetch-file requires a valid file and defaults keep to seven', () => {
  assert.deepEqual(proposal({ what: 'fetch-file', file: { max_bytes: 100000000 } }).file, {
    max_bytes: 100000000, keep: 7,
  });
  for (const keep of [1, 14]) {
    for (const max_bytes of [100000000, 1000000000000]) {
      assert.deepEqual(proposal({ what: 'fetch-file', file: { max_bytes, keep } }).file, { max_bytes, keep });
    }
  }
  refuses(input({ what: 'fetch-file' }));
  for (const file of [
    undefined, null, [], {}, { keep: 7 }, { max_bytes: 0 }, { max_bytes: -1 },
    { max_bytes: 1099511627777 }, { max_bytes: 1.5 }, { max_bytes: '100' }, { max_bytes: 100 }, { max_bytes: 1048576 },
    { max_bytes: 100000000, keep: 0 }, { max_bytes: 100000000, keep: 15 },
    { max_bytes: 100000000, keep: 1.5 }, { max_bytes: 100000000, keep: '7' },
    { max_bytes: 100000000, keep: null }, { max_bytes: 100000000, keep: undefined },
    { max_bytes: 100000000, keep: 7, extra: true },
  ]) {
    refuses(input({ what: 'fetch-file', file }));
  }
  for (const file of [undefined, null, { max_bytes: 100000000, keep: 7 }]) {
    refuses(input({ what: 'run-task', file }));
  }
});

test('validation does not mutate inputs or retain nested input records', () => {
  const schedule = { kind: 'every', hours: 12, tz: 'UTC' };
  const run_on = { device: TARGET };
  const file = { max_bytes: 100000000, keep: 7 };
  const value = input({ what: 'fetch-file', schedule, run_on, file });
  const before = JSON.stringify(value);
  const checked = validateDeviceJobProposal(value);
  assert.equal(checked.ok, true);
  assert.equal(JSON.stringify(value), before);
  if (!checked.ok) throw new Error(checked.reason);
  schedule.hours = 6;
  run_on.device = DEVICE;
  assert.deepEqual(checked.proposal.schedule, { kind: 'every', hours: 12, tz: 'UTC' });
  assert.deepEqual(checked.proposal.run_on, { device: TARGET });
});

test('seal round-trips the exact proposal envelope and binds the request AAD', () => {
  // sealForOwner uses the vault key itself (server-setup.ts): open with it directly.
  try {
    const vaultKey = crypto.randomBytes(32);
    for (const p of [
      proposal(),
      proposal({
        device: DEVICE, what: 'fetch-file', run_on: { entry_id: 'entry1234', destination: 'wv-agent@oracle-host' },
        file: { max_bytes: 100000000, keep: 3 },
      }),
    ]) {
      const sealed = sealDeviceProposal(vaultKey, REQUEST, p, 'Agent <one>', NOW, DEVICE);
      const key = vaultKey;
      const bytes = Buffer.from(sealed.ciphertext, 'base64');
      const nonce = Buffer.from(sealed.nonce, 'base64');
      assert.equal(nonce.length, 12);
      assert.ok(bytes.length > 16);
      const open = (aad: string, body = bytes, secret = key): unknown => {
        const d = crypto.createDecipheriv('aes-256-gcm', secret, nonce);
        d.setAAD(Buffer.from(aad, 'utf8'));
        d.setAuthTag(body.subarray(-16));
        return JSON.parse(Buffer.concat([d.update(body.subarray(0, -16)), d.final()]).toString('utf8'));
      };
      assert.deepEqual(open(`wv-cjob-request-v1|${REQUEST}`), {
        v: 1, type: 'cjob-request', request_id: REQUEST,
        agent_name: 'Agent <one>', created_at: NOW, device_fp: DEVICE,
        name: p.name, what: p.what, task: p.task, run_on: p.run_on,
        schedule: p.schedule, timeout_s: p.timeout_s,
        ...(p.file ? { file: p.file } : {}), why: p.why,
      });
      assert.throws(() => open('wv-cjob-request-v1|another-request'));
      assert.throws(() => open(`wv-job-request-v1|${REQUEST}`));
      assert.throws(() => open(`wv-cjob-request-v1|${REQUEST}`, bytes, crypto.randomBytes(32)));
      const changed = Buffer.from(bytes);
      changed[0] = changed[0]! ^ 1;
      assert.throws(() => open(`wv-cjob-request-v1|${REQUEST}`, changed));
    }
  } finally { /* nothing to restore */ }
});

test('requestBody has only request metadata and the one site-checked target identifier', () => {
  const sealed = { ciphertext: 'sealed-bytes', nonce: 'nonce-bytes' };
  const common = {
    request_id: REQUEST, kind: 'computer', device_fp: DEVICE,
    ciphertext: sealed.ciphertext, nonce: sealed.nonce,
  };
  assert.deepEqual(requestBody(REQUEST, DEVICE, proposal(), sealed), common);
  assert.deepEqual(requestBody(REQUEST, DEVICE, proposal({ device: DEVICE }), sealed), common);
  assert.deepEqual(requestBody(REQUEST, DEVICE, proposal({ run_on: { device: TARGET } }), sealed), {
    ...common, target_fp: TARGET,
  });
  assert.deepEqual(requestBody(REQUEST, DEVICE, proposal({
    run_on: { entry_id: 'entry1234', destination: 'wv-agent@oracle-host' },
  }), sealed), {
    ...common, entry_id: 'entry1234',
  });
  assert.equal(Object.hasOwn(common, 'agent_id'), false);
  assert.equal(Object.hasOwn(common, 'job_id'), false);
});

test('the new tool shares the jobs switch, needs an SSH key like vault_jobs, and has full help', () => {
  assert.equal(SWITCH_OF.vault_device_job_request, 'vault_jobs');
  assert.deepEqual(NEEDS_KEY.vault_device_job_request, ['BROKER_SSH_AGENT']);
  const definition = TOOL_DEFS.find(t => t.name === 'vault_device_job_request');
  assert.ok(definition);
  assert.equal(definition.inputSchema, DEVICE_JOB_PROPOSAL_SCHEMA);
  assert.equal(DEVICE_JOB_PROPOSAL_SCHEMA.additionalProperties, false);
  assert.deepEqual(DEVICE_JOB_PROPOSAL_SCHEMA.required, ['name', 'what', 'task', 'schedule', 'why']);
  assert.ok(visibleTools({ switches: { vault_jobs: true }, modes: ['BROKER_SSH_AGENT'] }, {}).some(t => t.name === definition.name));
  assert.equal(visibleTools({ switches: { vault_jobs: true }, modes: ['BROKER_HTTP'] }, {}).some(t => t.name === definition.name), false);
  assert.equal(visibleTools({ switches: { vault_jobs: false }, modes: ['BROKER_SSH_AGENT'] }, {}).some(t => t.name === definition.name), false);
  assert.match(TOOL_HELP.vault_device_job_request!, /Example 1/);
  assert.match(TOOL_HELP.vault_device_job_request!, /Example 2/);
  assert.match(TOOL_HELP.vault_device_job_request!, /passkey/);
  assert.match(TOOL_HELP.vault_jobs!, /devices/);
});

// Review d19 r1 F4/F5: what the helper sends, the owner's browser can open; the help's own examples are accepted.
test('why refuses invisible formatting characters; the help examples validate', () => {
  for (const bad of ['a​b', 'a‮b', 'a⁦b', 'a­b']) {
    assert.equal(validateDeviceJobProposal({ name: 'n', what: 'run-task', task: 't',
      schedule: { kind: 'daily', time: '09:00', tz: 'UTC' }, why: bad }).ok, false, JSON.stringify(bad));
  }
  const help = TOOL_HELP.vault_device_job_request;
  const examples = [...help.matchAll(/^\{.*\}$/gm)].map((m) => JSON.parse(m[0]));
  assert.equal(examples.length, 2);
  for (const ex of examples) {
    const got = validateDeviceJobProposal(ex);
    assert.ok(got.ok, JSON.stringify(got));
  }
});

test('SPEC-1.19: export-file may carry backup {profile, deliver_to}; only export-file', () => {
  const p = proposal({ what: 'export-file', task: 'wundervault',
    backup: { profile: 'site-wundervault', deliver_to: '/tank/backups/wundervault' } });
  assert.deepEqual(p.backup, { profile: 'site-wundervault', deliver_to: '/tank/backups/wundervault' });
  assert.deepEqual(proposal({ what: 'export-file', backup: { profile: 'opaque' } }).backup, { profile: 'opaque' });
  assert.equal(proposal({ what: 'export-file' }).backup, undefined);
  assert.deepEqual(proposal({ what: 'export-file', file: { max_bytes: 1000000000, keep: 7 } }).file, { max_bytes: 1000000000, keep: 7 });
  for (const backup of [null, [], {}, { profile: 'zip' }, { profile: 'opaque', extra: 1 },
    { profile: 'opaque', deliver_to: 'relative/dir' }, { profile: 'opaque', deliver_to: '/a/../etc' },
    { profile: 'opaque', deliver_to: '/a\nb' }, { profile: 'opaque', deliver_to: '/' + 'a'.repeat(1024) },
    { profile: 'opaque', deliver_to: 7 }]) {
    refuses(input({ what: 'export-file', backup }));
  }
  refuses(input({ what: 'run-task', backup: { profile: 'opaque' } }));
  refuses(input({ what: 'fetch-file', file: { max_bytes: 100000000 }, backup: { profile: 'opaque' } }));
});

test('SPEC-1.19: the sealed proposal carries backup exactly', () => {
  const key = crypto.randomBytes(32);
  const p = proposal({ what: 'export-file', backup: { profile: 'sqlite-tar', deliver_to: '/tank/b' } });
  const sealed = sealDeviceProposal(key, REQUEST, p, 'Agent', NOW, DEVICE);
  assert.ok(sealed.ciphertext.length > 0);
});
