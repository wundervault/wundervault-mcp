/**
 * Device job proposals wait for the owner's passkey approval. Sealing a proposal does
 * not sign an order, create a job, or grant the agent access to a job's results.
 */
import { SCHEDULE_SCHEMA } from './schedule.js';
import {
  COMPUTER_JOB_NAME, COMPUTER_MAX_TIMEOUT_S, JOB_ARG, RECIPES,
  validComputerJobTimeout, validateComputerJobSchedule, validJobFile,
} from './computer-jobs.js';
import { canonicalDestination, sealForOwner } from './server-setup.js';
import type { JobDefinition } from './jobs.js';
import { BACKUP_PROFILES, DELIVER } from './backup.js';
import { MAX_STANDINS, STANDIN_PROFILES, WEB_HOST, webHeaderOk } from './standin.js';
import { validStep } from './server-setup.js';
import type { CodeInfo } from './code-bundle.js';
import crypto from 'node:crypto';

export type DeviceJobRunOn = 'this device' | { entry_id: string; destination: string } | { device: string };

export interface DeviceJobProposal {
  name: string;
  what: (typeof RECIPES)[number];
  task: string;
  device: string;
  run_on: DeviceJobRunOn;
  schedule: JobDefinition['schedule'];
  timeout_s: number;
  file?: NonNullable<JobDefinition['file']>;
  /** SPEC-1.19: a backup (export-file) may say what is checked and where sealed copies go, so the owner only approves. */
  backup?: { profile: (typeof BACKUP_PROFILES)[number]; deliver_to?: string };
  /** 1.20 F1: vault keys a task on its own device uses through stand-ins; the owner's approval seals them. */
  standins?: { profile: string; entry_id: string; host?: string; header?: string }[];
  /** 1.20 C5: the step the job runs, installed on the server by the owner's same approval. */
  step?: ProposalStep;
  why: string;
}

export const FIELDS = ['name', 'what', 'task', 'device', 'run_on', 'schedule', 'timeout_s', 'file', 'backup', 'standins', 'step', 'why'];

/** 2.13.2: the proposal's own fields out of a socket message (which also carries op and the agent's token).
 *  One list for the tool, the check and the socket: 2.13.1 still dropped backup here, as 2.7.0 dropped file. */
export function proposalFromMessage(m: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(FIELDS.filter((k) => Object.hasOwn(m, k)).map((k) => [k, m[k]]));
}
const REQUIRED = ['name', 'what', 'task', 'schedule', 'why'];
const ENTRY_ID = /^[A-Za-z0-9_-]{8,64}$/;
// Fingerprints are opaque identifiers from vault_jobs, not device names or addresses.
const FINGERPRINT = /^[A-Za-z0-9][A-Za-z0-9_:+/=-]{0,255}$/;
// The owner's job form offers exactly these (vault-cjobs.js TIMEOUTS / SIZES): a proposal the form would refuse
// is refused here first, with a reason the agent can act on.
export const PROPOSAL_TIMEOUTS = [300, 900, 3600, 10800, 21600] as const;
export const PROPOSAL_SIZES = [100_000_000, 1_000_000_000, 5_000_000_000, 20_000_000_000, 100_000_000_000,
  1_000_000_000_000] as const;
const DEFAULT_TIMEOUT_S = 300;
const DEFAULT_KEEP = 7;

const fingerprintSchema = { type: 'string', pattern: FINGERPRINT.source, minLength: 1, maxLength: 256 } as const;

/** The listed tool and its validator share defaults and the order's existing limits. */
export type ProposalStep =
  | { kind: 'export'; profile: 'site-wundervault' }
  | { kind: 'export'; profile: 'folder'; folder: string }
  | { kind: 'task'; script: string; code?: CodeInfo; python?: string[]; writes?: string };

export const DEVICE_JOB_PROPOSAL_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    name: {
      type: 'string', minLength: 1, maxLength: 80,
      allOf: [{ pattern: COMPUTER_JOB_NAME.source }, { pattern: '^\\S(?:[\\s\\S]*\\S)?$' }],
    },
    what: { type: 'string', enum: RECIPES },
    task: { type: 'string', pattern: JOB_ARG.source },
    device: { ...fingerprintSchema, default: 'this', description: '"this", or a fingerprint from vault_jobs devices.' },
    run_on: {
      default: 'this device',
      oneOf: [
        { type: 'string', enum: ['this device'] },
        {
          type: 'object', additionalProperties: false,
          properties: {
            entry_id: { type: 'string', pattern: ENTRY_ID.source },
            destination: {
              type: 'string', minLength: 1, pattern: '^[^\\s@]+@[^\\s@]+$',
              description: 'Canonical user@host[:port], exactly as vault_entries_list shows it (without "as ").',
            },
          },
          required: ['entry_id', 'destination'],
        },
        {
          type: 'object', additionalProperties: false,
          properties: { device: fingerprintSchema }, required: ['device'],
        },
      ],
    },
    schedule: SCHEDULE_SCHEMA,
    timeout_s: { type: 'integer', enum: PROPOSAL_TIMEOUTS, default: DEFAULT_TIMEOUT_S,
      description: 'Seconds: 300, 900, 3600, 10800 or 21600.' },
    file: {
      type: 'object', additionalProperties: false,
      properties: {
        max_bytes: { type: 'integer', enum: PROPOSAL_SIZES, description: '100 MB, 1 GB, 5 GB, 20 GB, 100 GB or 1 TB (bytes, powers of 1000).' },
        keep: { type: 'integer', minimum: 1, maximum: 14, default: DEFAULT_KEEP },
      },
      required: ['max_bytes'],
    },
    backup: {
      type: 'object', additionalProperties: false,
      description: 'export-file only: what the backup is checked as, and the folder on the device where sealed copies are delivered.',
      properties: {
        profile: { type: 'string', enum: [...BACKUP_PROFILES] },
        deliver_to: { type: 'string', maxLength: 1024, description: 'Absolute folder path on the device, e.g. /tank/backups/site.' },
      },
      required: ['profile'],
    },
    step: {
      description: 'Server jobs only: installed there by the same approval. export-file: site-wundervault backup, or a folder tar. run-task: a script (8 KB max, runs as the jobs account).',
      oneOf: [
        { type: 'object', additionalProperties: false, properties: { kind: { type: 'string', enum: ['export'] }, profile: { type: 'string', enum: ['site-wundervault'] } }, required: ['kind', 'profile'] },
        { type: 'object', additionalProperties: false, properties: { kind: { type: 'string', enum: ['export'] }, profile: { type: 'string', enum: ['folder'] },
          folder: { type: 'string', pattern: '^/[A-Za-z0-9._/-]{1,255}$' } }, required: ['kind', 'profile', 'folder'] },
        { type: 'object', additionalProperties: false, properties: { kind: { type: 'string', enum: ['task'] }, script: { type: 'string', minLength: 3, maxLength: 8192 },
          code: { type: 'object', additionalProperties: false, description: 'A folder on this computer, packed and installed read-only in /usr/local/lib/wundervault/code/<task>/ (512 KB packed; hidden files and __pycache__ left out).',
            properties: { folder: { type: 'string', maxLength: 1024 } }, required: ['folder'] },
          python: { type: 'array', minItems: 1, maxItems: 20, description: 'Exact pins, wheels only, into /usr/local/lib/wundervault/venv/<task>/.',
            items: { type: 'string', pattern: '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}==[A-Za-z0-9][A-Za-z0-9.+!-]{0,49}$' } },
          writes: { type: 'string', maxLength: 255, description: 'A folder the jobs account may write, e.g. /tank/data/lse (not a system folder or a home).' } },
          required: ['kind', 'script'] },
      ],
    },
    standins: {
      type: 'array', minItems: 1, maxItems: MAX_STANDINS,
      description: 'run-task on "this device" only: vault keys the task uses through stand-ins. profile lse = London Strategic Edge (LSE_API_KEY…); profile web = any web API on ONE website: give host (e.g. api.example.com) and header ("bearer" for Authorization: Bearer, or a header name such as x-api-key); the task gets WV_STANDIN_URL and WV_API_KEY, WV_API_KEY_2….',
      items: {
        type: 'object', additionalProperties: false,
        properties: { profile: { type: 'string', enum: [...STANDIN_PROFILES] }, entry_id: { type: 'string', pattern: ENTRY_ID.source },
          host: { type: 'string', maxLength: 253 }, header: { type: 'string', maxLength: 41 } },
        required: ['profile', 'entry_id'],
      },
    },
    why: {
      type: 'string', minLength: 1, maxLength: 300,
      pattern: '^(?=[\\s\\S]*\\S)[^\\u0000-\\u001f\\u007f-\\u009f]{1,300}$',
    },
  },
  required: REQUIRED,
  oneOf: [
    { properties: { what: { enum: ['run-task'] } }, not: { anyOf: [{ required: ['file'] }, { required: ['backup'] }] } },
    { properties: { what: { enum: ['fetch-file'] } }, required: ['file'], not: { required: ['backup'] } },
    { properties: { what: { enum: ['export-file'] } } },
  ],
} as const;

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function exact(value: Record<string, unknown>, keys: string[]): boolean {
  return Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k));
}

function fingerprint(value: unknown): value is string {
  return typeof value === 'string' && value !== 'this' && FINGERPRINT.test(value);
}

export function validateDeviceJobProposal(
  input: unknown,
): { ok: true; proposal: DeviceJobProposal } | { ok: false; reason: string } {
  if (!record(input) || Object.keys(input).some(k => !FIELDS.includes(k)) ||
      !REQUIRED.every(k => Object.hasOwn(input, k))) {
    return { ok: false, reason: 'malformed proposal: use only the listed fields and include all required fields' };
  }
  const o = input;
  if (typeof o.name !== 'string' || !COMPUTER_JOB_NAME.test(o.name) || o.name.trim() !== o.name) {
    return { ok: false, reason: 'name must be 1 to 80 characters, without control characters or surrounding whitespace' };
  }
  if (!(RECIPES as readonly unknown[]).includes(o.what)) {
    return { ok: false, reason: 'what must be run-task, fetch-file or export-file' };
  }
  if (typeof o.task !== 'string' || !JOB_ARG.test(o.task)) {
    return { ok: false, reason: 'task must be 1 to 48 lowercase letters, digits, underscores or hyphens, starting with a letter or digit' };
  }
  // No control or invisible formatting characters (bidi overrides, zero-width): the owner's browser refuses
  // them too, so a request it can't review is never sent (review d19 r1 F4).
  if (typeof o.why !== 'string' || !/^[^\p{Cc}\p{Cf}]{1,300}$/u.test(o.why) || !o.why.trim()) {
    return { ok: false, reason: 'why must be 1 to 300 characters, without control or invisible formatting characters' };
  }
  const device = Object.hasOwn(o, 'device') ? o.device : 'this';
  if (device !== 'this' && !fingerprint(device)) {
    return { ok: false, reason: 'device must be "this" or a device fingerprint from vault_jobs' };
  }

  const target = Object.hasOwn(o, 'run_on') ? o.run_on : 'this device';
  let runOn: DeviceJobRunOn;
  if (target === 'this device') {
    runOn = target;
  } else if (record(target) && exact(target, ['device']) && fingerprint(target.device)) {
    runOn = { device: target.device };
  } else if (record(target) && exact(target, ['entry_id', 'destination'])) {
    if (typeof target.entry_id !== 'string' || !ENTRY_ID.test(target.entry_id)) {
      return { ok: false, reason: 'run_on.entry_id must be the id of one of your own SSH entries' };
    }
    const destination = canonicalDestination(target.destination);
    if (typeof target.destination !== 'string' || !destination || destination.text !== target.destination) {
      return { ok: false, reason: 'run_on.destination must be canonical user@host[:port], exactly as vault_entries_list shows it' };
    }
    runOn = { entry_id: target.entry_id, destination: destination.text };
  } else {
    return { ok: false, reason: 'run_on must be "this device", {entry_id, destination}, or {device: fingerprint}' };
  }

  const schedule = validateComputerJobSchedule(o.schedule, 0);
  if (!schedule.ok) {
    return { ok: false, reason: schedule.reason === 'bad timezone'
      ? 'schedule.tz must be a valid time zone'
      : 'schedule must be daily {kind, time: HH:MM, tz} or every {kind, hours: 1 to 24, tz}' };
  }
  const timeout = Object.hasOwn(o, 'timeout_s') ? o.timeout_s : DEFAULT_TIMEOUT_S;
  if (!validComputerJobTimeout(timeout) || !(PROPOSAL_TIMEOUTS as readonly number[]).includes(timeout)) {
    return { ok: false, reason: `timeout_s must be one of ${PROPOSAL_TIMEOUTS.join(', ')}` };
  }

  const hasFile = Object.hasOwn(o, 'file');
  if ((o.what === 'fetch-file' && !hasFile) || (o.what === 'run-task' && hasFile)) {
    return { ok: false, reason: 'file is required for fetch-file and is not allowed for run-task' };
  }
  let backup: DeviceJobProposal['backup'];
  if (Object.hasOwn(o, 'backup')) {
    const b = o.backup;
    if (o.what !== 'export-file') return { ok: false, reason: 'backup is only for export-file' };
    if (!record(b) || !(exact(b, ['profile']) || exact(b, ['profile', 'deliver_to'])) ||
        !(BACKUP_PROFILES as readonly unknown[]).includes(b.profile)) {
      return { ok: false, reason: `backup must be {profile: one of ${BACKUP_PROFILES.join(', ')}, deliver_to?: absolute folder}` };
    }
    if (Object.hasOwn(b, 'deliver_to')) {
      const d = b.deliver_to;
      if (typeof d !== 'string' || d.length > 1024 || !DELIVER.test(d) || d.split('/').some((x) => x === '.' || x === '..')) {
        return { ok: false, reason: 'backup.deliver_to must be an absolute folder path (letters, digits, . _ - and spaces)' };
      }
      backup = { profile: b.profile as (typeof BACKUP_PROFILES)[number], deliver_to: d };
    } else backup = { profile: b.profile as (typeof BACKUP_PROFILES)[number] };
  }
  let standins: DeviceJobProposal['standins'];
  if (Object.hasOwn(o, 'standins')) {
    const v = o.standins;
    if (o.what !== 'run-task' || target !== 'this device') {
      return { ok: false, reason: 'standins are only for run-task on "this device" (the stand-in listens on the device itself)' };
    }
    if (!Array.isArray(v) || v.length < 1 || v.length > MAX_STANDINS) return { ok: false, reason: `standins must list 1 to ${MAX_STANDINS} keys` };
    const out: { profile: string; entry_id: string; host?: string; header?: string }[] = [];
    for (const x of v) {
      const web = record(x) && x.profile === 'web';
      if (!record(x) || !exact(x, web ? ['profile', 'entry_id', 'host', 'header'] : ['profile', 'entry_id']) || typeof x.profile !== 'string' ||
          !(STANDIN_PROFILES as readonly string[]).includes(x.profile) || typeof x.entry_id !== 'string' || !ENTRY_ID.test(x.entry_id)) {
        return { ok: false, reason: 'each stand-in must be {profile: "lse", entry_id} or {profile: "web", entry_id, host, header}' };
      }
      if (web && (typeof x.host !== 'string' || !WEB_HOST.test(x.host))) return { ok: false, reason: 'a web stand-in needs host: the website name, e.g. api.example.com (no https://, no path, no port)' };
      if (web && !webHeaderOk(x.header)) return { ok: false, reason: 'a web stand-in needs header: "bearer", or a header name such as x-api-key' };
      if (out.some((y) => y.entry_id === x.entry_id)) return { ok: false, reason: 'a key is listed twice in standins' };
      if (out.some((y) => y.profile !== x.profile || y.host !== x.host || y.header !== x.header)) return { ok: false, reason: 'all standins in one job must use the same profile (and, for web, the same website and header)' };
      out.push({ profile: x.profile, entry_id: x.entry_id, ...(web ? { host: x.host as string, header: x.header as string } : {}) });
    }
    standins = out;
  }
  let step: ProposalStep | undefined;
  if (Object.hasOwn(o, 'step')) {
    const v = o.step;
    // G3: a task on "this device" may bring a step too; the owner's card installs it through the server card
    // for the same machine (its admin key).
    const here = target === 'this device' && record(v) && v.kind === 'task';
    if (!here && (!record(target) || !Object.hasOwn(target, 'entry_id'))) return { ok: false, reason: 'step is only for a job on a server (run_on {entry_id, destination}), or a task on "this device"' };
    const name = o.task as string;
    const want = record(v) ? (v.kind === 'task' ? ['kind', 'script', ...['code', 'python', 'writes'].filter((k) => Object.hasOwn(v, k))].sort().join(',')
      : v.profile === 'folder' ? 'folder,kind,profile' : 'kind,profile') : '';
    const checked = record(v) && Object.keys(v).sort().join(',') === want && validStep({ ...v, name, ...(v.kind === 'task' && typeof v.script === 'string'
      ? { sha256: crypto.createHash('sha256').update(v.script, 'utf8').digest('hex') } : {}) });
    if (!checked) return { ok: false, reason: 'step must be {kind:"export", profile:"site-wundervault"}, {kind:"export", profile:"folder", folder:"/abs/path"} or {kind:"task", script:"#!..."} (8 KB at most), which may add code {folder}, python ["name==version", …] (1 to 20 exact pins) and writes "/abs/folder" (two deep at least, not a system folder or a home)' };
    if ((checked.kind === 'export') !== (o.what === 'export-file') || (checked.kind === 'task') !== (o.what === 'run-task')) {
      return { ok: false, reason: 'an export step goes with export-file, a task step with run-task' };
    }
    step = checked.kind === 'task' ? { kind: 'task', script: checked.script, ...(checked.code ? { code: checked.code } : {}),
      ...(checked.python ? { python: checked.python } : {}), ...(checked.writes ? { writes: checked.writes } : {}) }
      : checked.profile === 'folder' ? { kind: 'export', profile: 'folder', folder: checked.folder } : { kind: 'export', profile: 'site-wundervault' };
  }
  let file: DeviceJobProposal['file'];
  if (hasFile) {
    const raw = record(o.file) && !Object.hasOwn(o.file, 'keep') ? { ...o.file, keep: DEFAULT_KEEP } : o.file;
    const checked = validJobFile(raw);
    if (!checked || !(PROPOSAL_SIZES as readonly number[]).includes(checked.max_bytes)) {
      return { ok: false, reason: `file must be {max_bytes: one of ${PROPOSAL_SIZES.join(', ')}, keep: 1 to 14}` };
    }
    file = checked;
  }

  return {
    ok: true,
    proposal: {
      name: o.name, what: o.what as DeviceJobProposal['what'], task: o.task,
      device: device as string, run_on: runOn, schedule: schedule.schedule,
      timeout_s: timeout, ...(file ? { file } : {}), ...(backup ? { backup } : {}), ...(standins ? { standins } : {}), ...(step ? { step } : {}), why: o.why,
    },
  };
}

export function sealDeviceProposal(
  vaultKey: Uint8Array,
  requestId: string,
  proposal: DeviceJobProposal,
  agentName: string,
  nowIso: string,
  deviceFp: string,
): { ciphertext: string; nonce: string } {
  return sealForOwner(vaultKey, `wv-cjob-request-v1|${requestId}`, {
    v: 1,
    type: 'cjob-request',
    request_id: requestId,
    agent_name: agentName,
    created_at: nowIso,
    device_fp: deviceFp,
    name: proposal.name,
    what: proposal.what,
    task: proposal.task,
    run_on: proposal.run_on,
    schedule: proposal.schedule,
    timeout_s: proposal.timeout_s,
    ...(proposal.file ? { file: proposal.file } : {}),
    ...(proposal.backup ? { backup: proposal.backup } : {}),
    ...(proposal.standins ? { standins: proposal.standins } : {}),
    ...(proposal.step ? { step: proposal.step } : {}),
    why: proposal.why,
  });
}

/** deviceFp is the resolved running device, not the optional run_on target. */
export function requestBody(
  requestId: string,
  deviceFp: string,
  proposal: DeviceJobProposal,
  sealed: { ciphertext: string; nonce: string },
): {
  request_id: string; kind: 'computer'; device_fp: string; ciphertext: string; nonce: string;
  entry_id?: string; target_fp?: string;
} {
  const target = proposal.run_on;
  return {
    request_id: requestId,
    kind: 'computer',
    device_fp: deviceFp,
    ciphertext: sealed.ciphertext,
    nonce: sealed.nonce,
    ...(typeof target === 'object' && 'entry_id' in target ? { entry_id: target.entry_id } : {}),
    ...(typeof target === 'object' && 'device' in target ? { target_fp: target.device } : {}),
  };
}
