/**
 * What agents load every session (SPEC-step1 L2/L3/L6): one or two sentences per tool, input
 * notes only where the name is not enough. The full instructions live in tool-help.ts and come
 * back from vault_help; the rules an agent can break are stated again in each refusal.
 *
 * Budget (test/tool-budget.test.ts): every tool listed ≤ 20 tools and ≤ 4,000 tokens (chars / 4).
 */
import { DEVICE_JOB_PROPOSAL_SCHEMA } from './device-job-request.js';

/** Which Settings → Tools switch governs each listed tool (vault_help, vault_done, vault_entries_list: none). */
export const SWITCH_OF: Record<string, string> = {
  vault_call: 'vault_call', vault_save_secret: 'vault_save_secret', vault_new_key: 'vault_new_key',
  vault_send_secret: 'vault_send_secret', vault_ssh_exec: 'vault_ssh_exec', vault_git: 'vault_git',
  vault_job_request: 'vault_jobs', vault_device_job_request: 'vault_jobs', vault_jobs: 'vault_jobs', vault_job_run_now: 'vault_jobs',
  vault_sign: 'vault_sign', vault_pay: 'vault_pay', vault_2fa_code: 'vault_2fa_code',
  vault_request_secret: 'vault_request_secret',
};

/** The kinds of key a tool needs at least one of (entry_mode). Absent = needs no key. */
export const NEEDS_KEY: Record<string, string[]> = {
  vault_call: ['BROKER_HTTP'], vault_new_key: ['BROKER_HTTP'], vault_send_secret: ['BROKER_HTTP'],
  vault_2fa_code: ['BROKER_HTTP'], vault_ssh_exec: ['BROKER_SSH_AGENT'], vault_git: ['BROKER_SSH_AGENT'],
  vault_job_request: ['BROKER_SSH_AGENT'], vault_jobs: ['BROKER_SSH_AGENT'],
  // SPEC-d19: same as vault_jobs, which lists the devices it names.
  vault_device_job_request: ['BROKER_SSH_AGENT'], vault_job_run_now: ['BROKER_SSH_AGENT'],
  vault_pay: ['BROKER_WALLET'], vault_sign: ['BROKER_SIGN'],
};

const S = { type: 'string' } as const;
const purpose = { type: 'string', description: 'Why (logged; shown to the owner when they are asked).' } as const;

export const TOOL_DEFS = [
  {
    name: 'vault_help',
    description: 'Full instructions for one Wundervault tool: every input, limits and examples.',
    inputSchema: { type: 'object', properties: { tool: S }, required: ['tool'] },
  },
  {
    name: 'vault_done',
    description: 'Say you have finished your owner\'s task: ends the time-limited approvals they gave you (by their setting).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'vault_entries_list',
    description: 'List the vault entries you may use: id, name, kind and offered operations. Never a value.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'vault_call',
    description: 'Call a web service with a vaulted key you never see. Use operation_id + args, or describe request '
      + '{origin:{scheme,host,port}, method, path, query?, body?, headers?}. Signing recipes, stored logins and '
      + 'first-use key placement: see vault_help.',
    inputSchema: {
      type: 'object',
      properties: { entry_id: S, operation_id: S, args: { type: 'object' }, request: { type: 'object' }, purpose },
      required: ['entry_id', 'purpose'],
    },
  },
  {
    name: 'vault_save_secret',
    description: 'Save a secret you already have into the owner\'s vault without reading it into the chat: give exactly '
      + 'one of from_file, from_command (no shell) or value. It waits under the owner\'s Needs you.',
    inputSchema: {
      type: 'object',
      properties: {
        save_as: S, from_file: S, from_command: { type: 'array', items: S }, value: S,
        pick: { type: 'object', description: '{env:"NAME"} or {json:"a.b"}' }, service: S, purpose,
      },
      required: ['save_as', 'purpose'],
    },
  },
  {
    name: 'vault_request_secret',
    description: 'Ask the owner for a one-time secret you must use yourself (an installer password). They type it in '
      + 'their vault; the helper writes it to save_to (in your home) and deletes it later. Never ask in the chat.',
    inputSchema: {
      type: 'object',
      properties: {
        label: S, why: S, save_to: S, replace: { type: 'boolean' },
        delete_after_minutes: { type: 'integer', minimum: 1, maximum: 1440 },
        request_id: S, wait_seconds: { type: 'number', maximum: 300 }, cancel: { type: 'boolean' },
      },
    },
  },
  {
    name: 'vault_job_request',
    description: 'Propose a scheduled job the helper runs on a server with an everyday SSH key. The owner approves it '
      + 'on the Jobs page; nothing runs before. Output stays on the helper.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        name: { type: 'string', minLength: 1, maxLength: 80 },
        entry_id: S,
        destination: { type: 'string', description: 'user@host[:port]' },
        argv: { type: 'array', minItems: 1, maxItems: 64, items: { type: 'string', minLength: 1, maxLength: 4096 } },
        schedule: {
          oneOf: [
            { type: 'object', additionalProperties: false, properties: {
              kind: { type: 'string', enum: ['daily'] }, time: { type: 'string', pattern: '^([01][0-9]|2[0-3]):[0-5][0-9]$' },
              tz: { type: 'string', minLength: 1, maxLength: 64 } }, required: ['kind', 'time', 'tz'] },
            { type: 'object', additionalProperties: false, properties: {
              kind: { type: 'string', enum: ['every'] }, hours: { type: 'integer', minimum: 1, maximum: 24 },
              tz: { type: 'string', minLength: 1, maxLength: 64 } }, required: ['kind', 'hours', 'tz'] },
          ],
        },
        timeout_s: { type: 'integer', minimum: 10, maximum: 21600, default: 300 },
        grace_minutes: { type: 'integer', minimum: 5, maximum: 1440, default: 30 },
        why: { type: 'string', minLength: 1, maxLength: 300 },
        file: {
          type: 'object', additionalProperties: false, description: 'Only for a job that brings back a file (a backup).',
          properties: { max_bytes: { type: 'integer', minimum: 1, maximum: 1099511627776 }, keep: { type: 'integer', minimum: 1, maximum: 14, default: 7 } },
          required: ['max_bytes'],
        },
      },
      required: ['name', 'entry_id', 'destination', 'argv', 'schedule', 'why'],
    },
  },
  {
    name: 'vault_device_job_request',
    description: 'Propose a job for one of the owner\'s devices; nothing runs until the owner approves it with their passkey. '
      + 'run_on names this device, one of your SSH keys + its destination as vault_entries_list shows it, or a device from vault_jobs\' devices list.',
    inputSchema: DEVICE_JOB_PROPOSAL_SCHEMA,
  },
  {
    name: 'vault_jobs',
    description: 'Your jobs: name, schedule, state and last run; also lists the owner\'s devices. With request_id: a job request\'s state and its job id once approved, not device job results.',
    inputSchema: { type: 'object', additionalProperties: false, properties: { request_id: S, job_id: S } },
  },
  {
    name: 'vault_job_run_now',
    description: 'Run an approved job once now, exactly as stored (at most once per 10 minutes).',
    inputSchema: { type: 'object', additionalProperties: false, properties: { job_id: S, purpose }, required: ['job_id', 'purpose'] },
  },
  {
    name: 'vault_send_secret',
    description: 'Put vaulted secrets into Cloudflare Worker secrets without seeing them. The owner approves each pairing once.',
    inputSchema: {
      type: 'object',
      properties: {
        using: { type: 'string', description: 'Entry id of a Cloudflare token that can edit Workers.' },
        account: S,
        items: { type: 'array', maxItems: 20, items: { type: 'object', properties: { secret: S, worker: S, name: S }, required: ['secret', 'worker', 'name'] } },
        purpose,
      },
      required: ['using', 'account', 'items', 'purpose'],
    },
  },
  {
    name: 'vault_new_key',
    description: 'Make a new key at a supported service (Resend, Cloudflare, SendGrid, OpenAI, Twilio, OpenRouter); it goes '
      + 'straight into the owner\'s vault, never to you. Rotating a key has a required order: see vault_help.',
    inputSchema: {
      type: 'object',
      properties: { entry_id: S, request: { type: 'object' }, save_as: S, replaces_entry_id: S, purpose },
      required: ['entry_id', 'request', 'save_as', 'purpose'],
    },
  },
  {
    name: 'vault_pay',
    description: 'Pay an x402 402 Payment Required (USDC on Base or Solana) from a vaulted wallet. Returns the header to retry with.',
    inputSchema: {
      type: 'object',
      properties: { entry_id: S, payment_required: {}, accept_index: { type: 'number' }, purpose },
      required: ['entry_id', 'payment_required', 'purpose'],
    },
  },
  {
    name: 'vault_git',
    description: 'git push, pull, fetch, clone or ls-remote over SSH with a vaulted key. Only approved servers; no hooks or submodules.',
    inputSchema: {
      type: 'object',
      properties: {
        entry_id: S, purpose, subcommand: { type: 'string', enum: ['push', 'pull', 'fetch', 'clone', 'ls-remote'] },
        repo_dir: S, remote: S, url: { type: 'string', description: 'clone only' }, target_dir: { type: 'string', description: 'clone only' },
        refspecs: { type: 'array', items: S }, flags: { type: 'array', items: S }, timeout_seconds: { type: 'number', maximum: 870 },
      },
      required: ['entry_id', 'purpose', 'subcommand', 'repo_dir'],
    },
  },
  {
    name: 'vault_2fa_code',
    description: 'Get the current authenticator code for a vaulted login, to type into a sign-in. The owner approves each.',
    inputSchema: { type: 'object', properties: { entry_id: S, purpose }, required: ['entry_id', 'purpose'] },
  },
  {
    name: 'vault_sign',
    description: 'Sign data with a vaulted signing key; the owner approves every signature. Returns the signature and public key.',
    inputSchema: {
      type: 'object',
      properties: { entry_id: S, data: S, encoding: { type: 'string', enum: ['utf8', 'base64', 'hex'] }, purpose },
      required: ['entry_id', 'data', 'purpose'],
    },
  },
  {
    name: 'vault_ssh_exec',
    description: 'Run a command (remote_argv, no shell) or an rsync copy (rsync_args) on an approved server with a vaulted SSH key. '
      + 'Admin keys wait for the owner to allow admin access; use the everyday key for reading.',
    inputSchema: {
      type: 'object',
      properties: {
        entry_id: S, destination: { type: 'string', description: 'user@host[:port]' }, purpose,
        remote_argv: { type: 'array', items: S }, rsync_args: { type: 'array', items: S },
        timeout_seconds: { type: 'number' }, working_dir: S,
      },
      required: ['entry_id', 'destination', 'purpose'],
    },
  },
] as const;

export type ToolDef = (typeof TOOL_DEFS)[number];

export interface ListingState {
  /** Settings → Tools switches; null when unknown (then the defaults apply). */
  switches: Record<string, boolean> | null;
  /** entry_mode of every entry this agent holds; null when unknown (then nothing is hidden by kind). */
  modes: string[] | null;
}

/** The tools to list for this agent (SPEC-step1 L5). */
export function visibleTools(state: ListingState, defaults: Record<string, boolean>): ToolDef[] {
  const sw = state.switches ?? defaults;
  return TOOL_DEFS.filter((t) => {
    const s = SWITCH_OF[t.name];
    if (s && sw[s] !== true) return false;
    const need = NEEDS_KEY[t.name];
    if (need && state.modes !== null && state.modes.every((m) => m !== '') && !need.some((k) => state.modes!.includes(k))) return false;
    return true;
  });
}
