import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { scheduleText } from './schedule.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  ListToolsRequestSchema,
  CallToolRequestSchema,
  CallToolResultSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { RequestHandlerExtra } from '@modelcontextprotocol/sdk/shared/protocol.js';
import { BrokerClient, brokerClient } from './broker-client.js';
import { runSshWithAgent, type BrokeredOp } from './ssh-agent.js';
import {
  validateGitRequest, resolveGitUrls, runGit, gitEnv, sshCommandFor, buildGitArgv, parseGitSshUrl,
} from './git-op.js';
import type { AgentRequest } from './http-broker.js';
import type { VaultEntry } from './types.js';
import { VERSION } from './version.js';
import { renderBody } from './render.js';
import { readSaveSource } from './save-source.js';
import { SecretRequests } from './secret-request.js';
import { TOOL_DEFAULTS } from './tool-switches.js';
import { DEVICE_JOB_PROPOSAL_SCHEMA } from './device-job-request.js';
import { visibleTools, type ListingState } from './tool-defs.js';
import { TOOL_HELP } from './tool-help.js';
import { describeLogins, everydayPartners, permissionDeniedHint } from './ssh-logins.js';
export { renderBody } from './render.js';

export { DIRECTIVE } from './directive.js';

// ── Three tools, and none of them returns a key ──────────────────────────────
//
// 1.0 is brokered only. vault_exec, vault_entry_get, vault_entry_inject_env, vault_rsync
// and vault_entry_forget handed the agent a key's value — in a command's environment, a
// file, or the tool result — and are retired with the hand-over mode on the server. What
// is left: list the entries, make a web call with a key (vault_call), or run ssh/rsync
// with a key the broker signs for (vault_ssh_exec). A removed name is "Unknown tool".

// ── Talking to the broker ─────────────────────────────────────────────────────
//
// There is no credential loading here any more, and that is the point of the phase.
//
// This process runs as the AGENT's uid. It used to open the per-agent socket, receive
// `{api_key, enc_key, vault_url}`, and derive `vault_key` in its own memory — so the uid
// split protected the store on disk and the broker's memory while the socket handed the
// key straight back. Every `entry_mode` check in this file ran here too, in the agent's
// own process, which is why `types.ts` described them as "enforced client-side".
//
// Now the socket serves operations. The checks that matter run in the broker; the ones
// left here are a faster, friendlier error and nothing more. Deleting every one of them
// must not change what an agent can obtain — that is acceptance check 3.5, and there is
// a test for it.

// ── Sandbox / demo mode ─────────────────────────────────────────────────────
// When WUNDERVAULT_MOCK=1, tool calls return representative DEMO responses
// instead of contacting the local wundervault-agent daemon. This exists so
// automated directory scanners / CI (e.g. Glama) can start the server with no
// daemon or credentials, exercise every tool, and validate the build. It is OFF
// by default and is never enabled in production, so the real vault path is
// untouched. Every response is explicitly labelled — no real secret is ever
// involved.
const MOCK_MODE = process.env.WUNDERVAULT_MOCK === '1' || process.env.WUNDERVAULT_MOCK === 'true';
const MOCK_NOTE = '\n\n[DEMO MODE — WUNDERVAULT_MOCK is set; no real vault was contacted and no real secret was used.]';
/** Plan A3: the idle agent's background check (kinds of key held, not logged by the site). */
export const HEARTBEAT_MS = 300_000;

/** An admin session's command may run only until its admin access ends (site SPEC-admin-access D7). */
export function adminTimeoutMs(opened: Record<string, unknown>, timeoutMs: number): number {
  const until = Date.parse(String(opened.admin_until ?? ''));
  if (!Number.isFinite(until)) return timeoutMs;
  return Math.max(1, Math.min(timeoutMs, until - Date.now()));
}

export const ADMIN_ENDED = 'Admin access ended, so the connection was closed. Ask your owner to allow admin access again if you need more time.';

/**
 * While an admin command runs, ask the helper app every 3 s whether its signing session is
 * still open; when it is not (End now, done, the time is up), abort, which kills the command
 * and its connection. A plain session gets a no-op watcher.
 */
export const SESSION_CLOSED = 'The helper app closed this connection (you said you were done, or the owner ended it).';

/**
 * While an SSH/git command runs, ask the helper app every 3 s whether its signing session is
 * still open, and stop the command when it is not (vault_done with "end", End now, the time is
 * up). An admin session also stops at admin_until even if the helper can't be reached.
 * Every session is watched, not only admin ones: vault_done closes them all, and a command left
 * running would make "closed" untrue (helper review round 1, F2). The helper is local, so a
 * poll is cheap.
 */
export function watchAdminSession(
  broker: { send(op: string, payload?: Record<string, unknown>): Promise<Record<string, unknown>> },
  opened: Record<string, unknown>, sessionId: string, everyMs = 3_000,
): { signal: AbortSignal; stop(): void } {
  const ac = new AbortController();
  const admin = typeof opened.admin_until === 'string';
  const until = admin ? Date.parse(opened.admin_until as string) : NaN;
  const end = Number.isFinite(until) ? setTimeout(() => ac.abort(ADMIN_ENDED), Math.max(1, until - Date.now())) : undefined;
  const poll = setInterval(() => {
    broker.send('ssh_agent_status', { session_id: sessionId }).then((st) => {
      if (st && st.open === false) ac.abort(admin ? ADMIN_ENDED : SESSION_CLOSED);
    }, () => { /* an admin session is still bounded by its end timer */ });
  }, everyMs);
  (poll as unknown as { unref?: () => void }).unref?.();
  return { signal: ac.signal, stop() { if (end) clearTimeout(end); clearInterval(poll); } };
}

function mockToolResult(name: string, args: Record<string, any>) {
  switch (name) {
    case 'vault_job_request':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Demo request demo-job-request is pending. The owner approves it on the Jobs page in their vault, with their passkey. Nothing runs until then. Check vault_job_status with request_id demo-job-request.${MOCK_NOTE}` }] });
    case 'vault_device_job_request':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Demo request demo-device-job is pending. The owner approves it on the Jobs page in their vault, with their passkey. Nothing runs until then. Check vault_jobs with request_id demo-device-job.${MOCK_NOTE}` }] });
    case 'vault_job_status':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Request ${args.request_id ?? 'demo-job-request'}: pending. No job has been created yet.${MOCK_NOTE}` }] });
    case 'vault_jobs':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Jobs (1):\n  [demo-job] Nightly backup — daily at 03:15 (UTC); active; last run: ok at 2026-11-23T03:15:00Z.${MOCK_NOTE}` }] });
    case 'vault_job_run_now':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Demo: would ask for one run of job ${args.job_id ?? 'demo-job'}, using only its approved definition. Nothing was run.${MOCK_NOTE}` }] });
    case 'vault_entries_list':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Vault entries (4):\n  [demo-0001]  DEMO_API_KEY  (tier: 1, web service)\n  [demo-0002]  DEMO_SSH_KEY  (tier: 1, SSH)\n`
        + `  [demo-0003]  DEMO_WALLET  (tier: 1, wallet)\n  [demo-0004]  DEMO_SIGNING_KEY  (tier: 2, signing key)${MOCK_NOTE}` }] });
    case 'vault_ssh_exec':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `✅ Ran on ${args.destination ?? 'demo-host'} (exit 0). 1 signature, key never left the server.${MOCK_NOTE}` }] });
    case 'vault_call':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `✅ ${args.operation_id ?? args.request?.method ?? 'demo.op'} returned 200. Credential was used, not disclosed.${MOCK_NOTE}` }] });
    case 'vault_new_key':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Demo made a new key. It went straight into the owner's vault as "${args.save_as ?? 'new key'}" and is waiting for the owner. You were not given the key.${MOCK_NOTE}` }] });
    case 'vault_request_secret':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Demo: the owner would get a link to type "${args.label ?? 'the value'}"; the helper would write it to ${args.save_to ?? 'your file'} (mode 600). Nothing was asked.${MOCK_NOTE}` }] });
    case 'vault_save_secret':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Demo saved "${args.save_as ?? 'secret'}" into the owner's vault; it is waiting for the owner. Nothing was read.${MOCK_NOTE}` }] });
    case 'vault_send_secret':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Demo: would put ${Array.isArray(args.items) ? args.items.length : 0} secret(s) into Cloudflare Worker settings after the owner approves. Nothing was sent.${MOCK_NOTE}` }] });
    case 'vault_pay':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `✅ Paid 0.01 USDC on base-sepolia inside the owner's rules. Send this header when you retry: `
        + `PAYMENT-SIGNATURE: demo-payment-header. The wallet key never left the broker.${MOCK_NOTE}` }] });
    case 'vault_done':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `Done. The owner's approvals for this agent were ended.${MOCK_NOTE}` }] });
    case 'vault_sign':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `✅ Signed after the owner approved. signature: ZGVtby1zaWduYXR1cmU=  public_key: ZGVtby1wdWJsaWMta2V5  `
        + `algorithm: ed25519. The signing key never left the broker.${MOCK_NOTE}` }] });
    case 'vault_git':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `✅ git ${args.subcommand ?? 'push'} completed (exit 0). 1 signature; the key never left the broker.${MOCK_NOTE}` }] });
    case 'vault_2fa_code':
      return CallToolResultSchema.parse({ content: [{ type: 'text', text:
        `✅ Authenticator code: 123456 (valid for 25 more seconds). The setup key never left the broker.${MOCK_NOTE}` }] });
    default:
      return CallToolResultSchema.parse({ content: [{ type: 'text', text: `Unknown tool: ${name}${MOCK_NOTE}` }], isError: true });
  }
}

// ── Built-in instructions (SPEC-agent-asks-release B1) ──────────────────────────
//
// Every MCP client that connects is told this, before any tool is called. Short and fixed: an
// agent that has never read our docs should still never ask its owner to paste a secret.
export const SERVER_INSTRUCTIONS = [
  'Wundervault keeps the owner\'s secrets; you use them without seeing them.',
  '- Never ask the owner to type, paste or send a secret in the chat.',
  '- To USE a secret, it must be in the vault (vault_entries_list). If it is not there, ask the owner to save it in their vault.',
  '- If a vault tool says the owner must approve, wait for it. Do not ask the owner to tell you "done".',
].join('\n');

/** Tools retired because they handed the agent a value (1.0). Asking for one says so. */
export const RETIRED_VALUE_TOOLS = new Set([
  'vault_entry_get', 'vault_exec', 'vault_entry_inject_env', 'vault_rsync', 'vault_entry_forget', 'vault_reveal',
]);

// ── Server Factory ─────────────────────────────────────────────────────────────

export function createServer(args: { url?: string; secretRequests?: SecretRequests } = {}) {
  // `--url` no longer decides where the vault is, and that is deliberate rather than an
  // oversight. The vault URL is part of the credential the broker holds; letting this
  // process override it would let an agent point its own broker-fetched identity at a
  // server the agent chose — which is the same attack the enrolment origin allowlist
  // exists to stop, one layer down. It is ignored loudly rather than silently, because a
  // flag that appears to work and does nothing is worse than one that is refused.
  if (args.url) {
    process.stderr.write(
      `[wundervault] --url is ignored: the vault URL comes from the broker, with the\n`
      + `[wundervault] credential it belongs to. Set WUNDERVAULT_SETUP_ORIGIN on the broker\n`
      + `[wundervault] for a self-hosted install.\n`);
  }

  const server = new Server(
    { name: 'wundervault-mcp', version: VERSION },
    { capabilities: { tools: { listChanged: true } }, instructions: SERVER_INSTRUCTIONS },
  );
  // B2: what this process is waiting for. It lives as long as the process: the private keys
  // that open the owner's answers exist only here.
  const asks = args.secretRequests ?? new SecretRequests((op, payload) => brokerClient().send(op, payload));

  // ── Tool Definitions ──────────────────────────────────────────────────────

  // What this agent may see, asked of the broker (which the agent cannot change). Cached 30 s.
  let listing: { at: number; state: ListingState } | null = null;
  let listed: string | null = null;
  const listingState = async (fresh = false): Promise<ListingState> => {
    if (MOCK_MODE) return { switches: Object.fromEntries(Object.keys(TOOL_DEFAULTS).map((k) => [k, true])), modes: null };
    if (!fresh && listing && Date.now() - listing.at < 30_000) return listing.state;
    let state: ListingState = { switches: listing?.state.switches ?? null, modes: listing?.state.modes ?? null };
    try {
      const b = brokerClient();
      const within = <T,>(p: Promise<T>) => Promise.race([p, new Promise<never>((_, no) => setTimeout(() => no(new Error('slow')), 3000).unref?.())]);
      // Plan A3: the kinds of key held, not the listing — the listing is the owner's "Listed its
      // secrets" row, and this runs with nobody asking. A locked vault answers no kinds: unknown,
      // so the tools are listed by the switches alone (a lock must not hide them).
      const [t, e] = await Promise.all([within(b.send('tools_state')), within(b.send('entry_kinds'))]);
      state = {
        switches: t && !t.error && t.tools && typeof t.tools === 'object' ? t.tools as Record<string, boolean> : state.switches,
        modes: e && !e.error && Array.isArray(e.kinds)
          ? (e.vault_locked === true ? null : (e.kinds as unknown[]).map((x) => String(x ?? '')))
          : state.modes,
      };
    } catch { /* keep what we knew; the broker refuses anything switched off anyway */ }
    listing = { at: Date.now(), state };
    return state;
  };
  const names = (st: ListingState) => visibleTools(st, TOOL_DEFAULTS).map((t) => t.name).join(',');
  /** After a call: if what this agent may use changed (a switch, a new kind of key), say so. */
  const noticeChanges = async (fresh = false) => {
    if (listed === null) return;
    const now = names(await listingState(fresh));
    if (now !== listed) { listed = now; await server.sendToolListChanged().catch(() => {}); }
  };

  // An agent that is connected but idle still hears when its list changes (review r1 F3). Every
  // 5 minutes (plan A3): the site counts an agent active if seen in the last 10, so not 10.
  if (!MOCK_MODE) {
    const watch = setInterval(() => { void noticeChanges(true).catch(() => {}); }, HEARTBEAT_MS);
    watch.unref?.();
    server.onclose = () => clearInterval(watch);
  }

  // SPEC-step1 L5: list only what this agent can use — switched on in Settings → Tools, and a key
  // of the right kind held. Unknown (broker unreachable) lists by the default switches only.
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const tools = visibleTools(await listingState(), TOOL_DEFAULTS);
    listed = tools.map((t) => t.name).join(',');
    return { tools: tools as unknown as Record<string, unknown>[] };
  });

  // ── Tool Call Handler ─────────────────────────────────────────────────────

  const handleCall = async (
    request: { params: { name: string; arguments?: Record<string, unknown> } },
    _extra: RequestHandlerExtra<any, any>,
  ): Promise<any> => {
    if (request.params.name === 'vault_help') {
      const want = String((request.params.arguments ?? {} as Record<string, unknown>).tool ?? '');
      const text = TOOL_HELP[want];
      return CallToolResultSchema.parse(text
        ? { content: [{ type: 'text', text: `${want}\n\n${text}${MOCK_MODE ? MOCK_NOTE : ''}` }] }
        : { isError: true, content: [{ type: 'text', text: `No tool named "${want}". Tools: ${Object.keys(TOOL_HELP).join(', ')}.` }] });
    }
    if (MOCK_MODE) {
      return mockToolResult(request.params.name, (request.params.arguments ?? {}) as Record<string, any>);
    }
    if (RETIRED_VALUE_TOOLS.has(request.params.name)) {
      return CallToolResultSchema.parse({ isError: true, content: [{ type: 'text', text:
        `${request.params.name} no longer exists: no Wundervault tool hands an agent a secret's value. `
        + `Use the secret through the vault instead (vault_call, vault_ssh_exec, vault_git, vault_send_secret).` }] });
    }
    let broker: BrokerClient;
    try {
      broker = brokerClient();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return CallToolResultSchema.parse({ content: [{ type: 'text', text: `❌ Vault unavailable: ${msg}` }] });
    }

    try {
      if (request.params.name === 'vault_done') {
        const data = await broker.sendOrThrow('done');
        const n = Number(data.ended ?? 0);
        const text = data.setting === 'keep'
          ? 'Noted. Your owner keeps approvals until their timers run out, so nothing was ended.'
          : `Done. ${n} approval${n === 1 ? '' : 's'} the owner gave you ${n === 1 ? 'was' : 'were'} ended; `
            + 'the next use of an "ask me first" secret will ask again.'
            + (Number(data.ssh_closed ?? 0) > 0 ? ` ${Number(data.ssh_closed)} open SSH connection(s) were closed.` : '');
        return CallToolResultSchema.parse({ content: [{ type: 'text', text }] });
      }

      if (request.params.name === 'vault_entries_list') {
        const data = await broker.sendOrThrow('list_entries');
        const entries: VaultEntry[] = (data.entries as VaultEntry[]) ?? [];
        if (!entries.length) {
          return CallToolResultSchema.parse({ content: [{ type: 'text', text: 'Vault is empty — no entries available.' }] });
        }
        const lines = [`Vault entries (${entries.length}):\n`];
        for (const e of entries) {
          const use = e.entry_mode === 'BROKER_SSH_AGENT' ? 'SSH key → vault_ssh_exec'
            : e.entry_mode === 'BROKER_HTTP' ? 'web-service secret → vault_call'
            : e.entry_mode === 'BROKER_WALLET' ? 'wallet → vault_pay'
            : e.entry_mode === 'BROKER_SIGN' ? 'signing key → vault_sign'
            : 'not usable until the owner sets how it is used';
          const ops = e.operations?.length ? `; operations: ${e.operations.join(', ')}` : '';
          const admin = (e as { admin_access?: boolean }).admin_access === true
            ? '; ADMIN key: needs admin access, which your owner allows for 5-60 minutes; use an everyday key for anything that only reads' : '';
          // Everyday hint (2.9.0): the login each SSH key is set up for, and an admin key's everyday partner.
          const logins = e.entry_mode === 'BROKER_SSH_AGENT' ? describeLogins(e.ssh_logins ?? []) : '';
          const partner = admin ? everydayPartners(e, entries) : '';
          lines.push(`  [${e.id}]  ${e.secret_name}  (tier: ${e.access_tier ?? 'read'}; ${use}${logins}${ops}${admin}${partner})`);
        }
        return CallToolResultSchema.parse({ content: [{ type: 'text', text: lines.join('\n') }] });
      }

      if (request.params.name === 'vault_call') {
        const a = request.params.arguments as Record<string, unknown>;
        const entry_id = String(a?.entry_id ?? '');
        const operation_id = String(a?.operation_id ?? '');
        const purpose = String(a?.purpose ?? '');
        const callArgs = (a?.args ?? {}) as Record<string, unknown>;
        const fail = (text: string) => CallToolResultSchema.parse({ content: [{ type: 'text', text }], isError: true });
        const agentReq = a?.request as AgentRequest | undefined;
        if (!entry_id || !purpose) return fail('vault_call needs entry_id and purpose.');
        if (!operation_id && !agentReq) return fail('vault_call needs either operation_id or request.');
        if (operation_id && agentReq) return fail('Give either operation_id or request, not both.');

        // THE WHOLE OPERATION HAPPENS IN THE BROKER.
        //
        // Everything that used to be here — fetching the entry, unwrapping the vault key,
        // decrypting the credential, verifying the signed operation definition, the tier
        // gate, the tier-2 wait, the destination record, the SSRF guard and the outbound
        // request — ran in this process, as the agent's uid, holding the plaintext.
        // `SPEC-tiered-broker.md` said of tier 1 that "the key never reaches the agent"; it
        // was describing this code, and it was not true of it.
        //
        // What comes back is a status, a body and a tier. No credential crosses the
        // socket in either direction.
        const r = await broker.send('call', {
          entry_id,
          purpose: purpose.slice(0, 200),
          ...(operation_id ? { operation_id } : {}),
          ...(operation_id ? { args: callArgs } : {}),
          ...(agentReq ? { request: agentReq } : {}),
        });
        if (r.error) return fail(String(r.error));

        return CallToolResultSchema.parse({
          content: [{ type: 'text', text:
            `✅ ${r.label} → HTTP ${r.status} (tier ${r.tier}). The credential was used here, not returned to you.\n`
            + `${renderBody(r.body)}${r.notice ? `\n\n${r.notice}` : ''}` }],
        });
      }

      if (request.params.name === 'vault_new_key') {
        const a = (request.params.arguments ?? {}) as Record<string, unknown>;
        const fail = (text: string) => CallToolResultSchema.parse({ content: [{ type: 'text', text }], isError: true });
        const entry_id = String(a.entry_id ?? '');
        const purpose = String(a.purpose ?? '');
        const save_as = typeof a.save_as === 'string' ? a.save_as : '';
        if (!entry_id || !purpose || !save_as || !a.request || typeof a.request !== 'object') {
          return fail('vault_new_key needs entry_id, request, save_as and purpose.');
        }
        const r = await broker.send('new_key', {
          entry_id, purpose: purpose.slice(0, 200), request: a.request, save_as,
          ...(typeof a.replaces_entry_id === 'string' && a.replaces_entry_id ? { replaces_entry_id: a.replaces_entry_id } : {}),
        });
        if (r.error) return fail(String(r.error));
        return CallToolResultSchema.parse({
          content: [{ type: 'text', text: `${r.notice ?? ''}\n${renderBody(r.body)}`.trim() }],
        });
      }

      if (request.params.name === 'vault_send_secret') {
        const a = (request.params.arguments ?? {}) as Record<string, unknown>;
        const fail = (text: string) => CallToolResultSchema.parse({ content: [{ type: 'text', text }], isError: true });
        const purpose = String(a.purpose ?? '');
        if (!purpose || a.using === undefined || a.account === undefined || !Array.isArray(a.items)) {
          return fail('vault_send_secret needs using, account, items and purpose.');
        }
        const r = await broker.send('send_secret', { using: a.using, account: a.account, items: a.items, purpose: purpose.slice(0, 200) });
        if (r.error) return fail(String(r.error));
        const rows = (Array.isArray(r.results) ? r.results : []) as Array<Record<string, unknown>>;
        const lines = rows.map((x) => `${x.sent ? '✅' : '❌'} ${x.name} in Worker ${x.worker}`
          + (x.sent ? ` set (encrypted Worker secret, HTTP ${x.status})` : `: ${String(x.error ?? 'not set')}${x.status ? ` (HTTP ${x.status})` : ''}${x.code ? ` [${x.code}]` : ''}`));
        return CallToolResultSchema.parse({
          content: [{ type: 'text', text: `${r.sent} of ${rows.length} set${r.asked ? ' (the owner approved the list)' : ''}. `
            + `The values went from the vault to Cloudflare; you were not given them.\n${lines.join('\n')}` }],
          ...(Number(r.sent) === rows.length ? {} : { isError: true }),
        });
      }

      if (['vault_job_request', 'vault_device_job_request', 'vault_job_status', 'vault_jobs', 'vault_job_run_now'].includes(request.params.name)) {
        const a = (request.params.arguments ?? {}) as Record<string, unknown>;
        const fail = (text: string) => CallToolResultSchema.parse({ content: [{ type: 'text', text }], isError: true });
        let r: Record<string, unknown> = {};
        let text = '';
        if (request.params.name === 'vault_job_request') {
          if (typeof a.why !== 'string' || !a.why.trim()) return fail('vault_job_request needs why.');
          r = await broker.send('job_request', {
            name: a.name,
            entry_id: a.entry_id,
            destination: a.destination,
            argv: a.argv,
            schedule: a.schedule,
            timeout_s: a.timeout_s,
            grace_minutes: a.grace_minutes,
            why: a.why,
            // 2.7.1: every field the tool takes must pass through here, or it is silently dropped.
            ...(a.file !== undefined ? { file: a.file } : {}),
          });
          if (!r.error) {
            text = `Request ${r.request_id}: ${r.state}.\n${r.notice}\nExpires: ${r.expires_at}.`;
          }
        } else if (request.params.name === 'vault_device_job_request') {
          // SPEC-d19: every field passes through as given; the helper validates them all (extra fields refused).
          if (typeof a.why !== 'string' || !a.why.trim()) return fail('vault_device_job_request needs why.');
          // Only the tool's fields reach the helper; anything else is refused there as an extra field.
          // 2.13.1: read from the tool's own schema, so a field the tool lists can't be refused here (2.13.0 refused backup).
          const allowed = Object.keys(DEVICE_JOB_PROPOSAL_SCHEMA.properties);
          const extra = Object.keys(a).filter((k) => !allowed.includes(k));
          if (extra.length) return fail(`vault_device_job_request does not take: ${extra.join(', ')}.`);
          // SPEC-1.20 G1: the job's code is packed here, where the agent's files are readable; the helper keeps it.
          let send: Record<string, unknown> = { ...a };
          let leftOut: string[] = [];
          const st = a.step as Record<string, unknown> | undefined;
          if (st && typeof st === 'object' && Object.hasOwn(st, 'code')) {
            const c = st.code as Record<string, unknown> | null;
            if (!c || typeof c !== 'object' || Object.keys(c).join(',') !== 'folder' || typeof c.folder !== 'string') {
              return fail('step.code must be {folder: "/absolute/path"}.');
            }
            try {
              const { packCode } = await import('./code-bundle.js');
              const packed = packCode(c.folder);
              leftOut = packed.skipped;
              send = { ...a, step: { ...st, code: { bundle_b64: packed.bundle.toString('base64') } } };
            } catch (e) { return fail((e as Error).message); }
          }
          r = await broker.send('device_job_request', send);
          if (!r.error) {
            text = `Request ${r.request_id}: ${r.state}.\n${r.notice}\nExpires: ${r.expires_at}.`;
            // Review G r1 B5: what the code bundle left out, so a task that needs one of them can be fixed first.
            if (leftOut.length) text += `\nLeft out of the code (hidden files and __pycache__ are never sent): ${leftOut.slice(0, 20).join(', ')}${leftOut.length > 20 ? ` and ${leftOut.length - 20} more` : ''}.`;
          }
        } else if (request.params.name === 'vault_job_status'
            || (request.params.name === 'vault_jobs' && typeof a.request_id === 'string' && a.request_id.trim())) {
          // SPEC-step1 L1: vault_jobs with request_id answers what vault_job_status did; the old
          // name still works for one release and says where it went.
          if (typeof a.request_id !== 'string' || !a.request_id.trim()) return fail('vault_jobs needs request_id for a request\'s state.');
          r = await broker.send('job_request_status', { request_id: a.request_id });
          if (!r.error && request.params.name === 'vault_job_status') r.moved = true;
          if (!r.error) {
            text = `Request ${r.id}: ${r.state}.`
              + (r.job_id ? ` Job: ${r.job_id}.` : '')
              + (r.decided_at ? ` Decided: ${r.decided_at}.` : '')
              + (r.expires_at ? ` Expires: ${r.expires_at}.` : '')
              + (r.moved ? ' (vault_job_status is now vault_jobs with request_id.)' : '');
          }
        } else if (request.params.name === 'vault_jobs') {
          r = await broker.send('jobs_list', {});
          if (!r.error) {
            const rows = (Array.isArray(r.jobs) ? r.jobs : []) as Array<Record<string, unknown>>;
            const lines = rows.map(row => {
              const schedule = scheduleText(row);
              const last = row.last_run && typeof row.last_run === 'object'
                ? row.last_run as Record<string, unknown> : null;
              const result = last
                ? `${last.ok ? 'ok' : 'failed'} at ${last.started_at}`
                  + (!last.ok && last.exit_code !== undefined ? ` (exit ${last.exit_code})` : '')
                : 'not run yet';
              return `  [${row.id}] ${row.name ?? row.id} — ${schedule}; ${row.state}; last run: ${result}.`;
            });
            const wanted = typeof a.job_id === 'string' && a.job_id.trim() ? a.job_id.trim() : '';
            const shown = wanted ? lines.filter((_, i) => rows[i].id === wanted) : lines;
            text = wanted
              ? (shown.length ? shown.join('\n').trim() : `No job ${wanted} for this agent.`)
              : rows.length ? `Jobs (${rows.length}):\n${lines.join('\n')}` : 'No jobs for this agent.';
            // SPEC-d19: the owner's devices with the helper app, for vault_device_job_request.
            const devices = (Array.isArray(r.devices) ? r.devices : []) as Array<Record<string, unknown>>;
            if (!wanted && devices.length) {
              text += `\nDevices (for vault_device_job_request):\n` + devices.map(d =>
                `  ${String(d.label ?? '').slice(0, 80) || 'device'} — ${d.fingerprint}${d.this ? ' (this device)' : ''}`).join('\n');
            }
          }
        } else {
          if (typeof a.job_id !== 'string' || !a.job_id.trim() ||
              typeof a.purpose !== 'string' || !a.purpose.trim()) {
            return fail('vault_job_run_now needs job_id and purpose.');
          }
          r = await broker.send('job_run_now', { job_id: a.job_id, purpose: a.purpose });
          if (!r.error) text = String(r.notice);
        }
        const errorText = r.error
          ? String(r.error) + (r.request_id ? ` Request id: ${r.request_id}.` : '')
          : '';
        return CallToolResultSchema.parse({
          content: [{ type: 'text', text: r.error ? errorText : text }],
          ...(r.error ? { isError: true } : {}),
        });
      }

      if (request.params.name === 'vault_request_secret') {
        const a = (request.params.arguments ?? {}) as Record<string, unknown>;
        const text = await requestSecretTool(asks, a);
        return CallToolResultSchema.parse({ content: [{ type: 'text', text: text.text }], ...(text.error ? { isError: true } : {}) });
      }

      if (request.params.name === 'vault_save_secret') {
        const a = (request.params.arguments ?? {}) as Record<string, unknown>;
        const fail = (text: string) => CallToolResultSchema.parse({ content: [{ type: 'text', text }], isError: true });
        const purpose = String(a.purpose ?? '');
        const save_as = typeof a.save_as === 'string' ? a.save_as : '';
        if (!save_as || !purpose) return fail('vault_save_secret needs save_as and purpose.');
        // Read HERE, in the agent's own process and as the agent's user (spec S2). Only the
        // value crosses to the helper; nothing of it comes back.
        const got = await readSaveSource({ from_file: a.from_file, from_command: a.from_command, value: a.value, pick: a.pick });
        if (!got.ok) return fail(`Not saved: ${got.error}`);
        const r = await broker.send('save_secret', {
          save_as, purpose: purpose.slice(0, 200), value: got.value,
          source: { type: got.type, label: got.label },
          ...(typeof a.service === 'string' && a.service ? { service: a.service } : {}),
        });
        if (r.error) return fail(String(r.error));
        return CallToolResultSchema.parse({
          content: [{ type: 'text', text: `${r.notice ?? ''}\n${renderBody(r.body)}`.trim() }],
        });
      }

      if (request.params.name === 'vault_pay' || request.params.name === 'vault_sign') {
        const a = (request.params.arguments ?? {}) as Record<string, unknown>;
        const fail = (text: string) => CallToolResultSchema.parse({ content: [{ type: 'text', text }], isError: true });
        const entry_id = String(a.entry_id ?? '');
        const purpose = String(a.purpose ?? '');
        if (!entry_id || !purpose) return fail(`${request.params.name} needs entry_id and purpose.`);
        if (request.params.name === 'vault_pay') {
          if (a.payment_required === undefined) return fail('vault_pay needs payment_required.');
          const r = await broker.send('pay', {
            entry_id, purpose: purpose.slice(0, 200), payment_required: a.payment_required,
            ...(a.accept_index !== undefined ? { accept_index: a.accept_index } : {}),
          });
          if (r.error) return fail(String(r.error));
          return CallToolResultSchema.parse({ content: [{ type: 'text', text:
            `✅ Signed a payment of ${r.amount_usdc} USDC on ${r.network} to ${r.payee}`
            + `${r.inside_rules ? ' (inside the owner\'s rules)' : ' (approved by the owner)'}. `
            + `Retry your request with this header:\n${r.header}: ${r.value}` }] });
        }
        if (typeof a.data !== 'string') return fail('vault_sign needs data as a string.');
        const r = await broker.send('sign', {
          entry_id, purpose: purpose.slice(0, 200), data: a.data, ...(a.encoding ? { encoding: a.encoding } : {}),
        });
        if (r.error) return fail(String(r.error));
        return CallToolResultSchema.parse({ content: [{ type: 'text', text:
          `✅ Signed (${r.algorithm}). The key was used in the broker, not returned to you.\n`
          + `signature: ${r.signature}\npublic key: ${r.public_key}` }] });
      }

      if (request.params.name === 'vault_git') {
        const a = (request.params.arguments ?? {}) as Record<string, unknown>;
        const fail = (text: string) => CallToolResultSchema.parse({ content: [{ type: 'text', text }], isError: true });
        const entry_id = String(a.entry_id ?? '');
        const purpose = String(a.purpose ?? '');
        const repoDir = typeof a.repo_dir === 'string' ? a.repo_dir : '';
        if (!entry_id || !purpose || !repoDir) return fail('vault_git needs entry_id, purpose, subcommand and repo_dir.');
        const { entry_id: _e, purpose: _p, repo_dir: _r, timeout_seconds: _t, ...reqRaw } = a;
        const v = validateGitRequest(reqRaw);
        if (!v.ok) return fail(`Refused: ${v.reason}. Nothing connected.`);
        // 870, not 900: the signing session lives timeout + 30 s and the broker caps it at 900,
        // so git can never outlast the session that signs for it (round 1, B4).
        const timeoutSeconds = Math.max(1, Math.min(Number(a.timeout_seconds ?? 120) || 120, 870));
        // Resolved with git's own rules (pushurl, insteadOf) and with ssh disabled, so
        // working out WHERE git would go cannot itself connect anywhere.
        const resolved = await resolveGitUrls(v.req, repoDir, runGit, gitEnv(process.env, 'false'));
        if (!resolved.ok) return fail(`Refused: ${resolved.reason}. Nothing connected.`);
        const first = parseGitSshUrl(resolved.urls[0]);
        const destination = first.ok ? (first.user ? `${first.user}@${first.host}` : first.host) : '';
        const op: BrokeredOp = { kind: 'git', destination, urls: resolved.urls, subcommand: v.req.subcommand };
        const opened = await broker.send('ssh_agent_open', {
          entry_id, purpose: purpose.slice(0, 200), op_spec: op, ttl_seconds: timeoutSeconds + 30,
        });
        if (opened.error) return fail(String(opened.error));
        const sessionId = String(opened.session_id ?? '');
        const watch = watchAdminSession(broker, opened, sessionId);
        let r: { code: number; stdout: string; stderr: string };
        let signs = 0;
        try {
          r = await runGit(
            buildGitArgv(v.req), repoDir,
            gitEnv(process.env, sshCommandFor(String(opened.socket_path ?? ''), String(opened.public_key_path ?? ''),
              typeof opened.known_hosts_path === 'string' ? opened.known_hosts_path : undefined)),
            adminTimeoutMs(opened, timeoutSeconds * 1000),
            watch.signal,
          );
        } finally {
          watch.stop();
          const closed = await broker.send('ssh_agent_close', { session_id: sessionId }).catch(() => ({ signs: 0 }));
          signs = Number((closed as { signs?: unknown }).signs ?? 0);
        }
        const head = r.code === 0
          ? `✅ git ${v.req.subcommand} completed (exit 0).`
          : `❌ git ${v.req.subcommand} failed (exit ${r.code}).`;
        return CallToolResultSchema.parse({
          content: [{ type: 'text', text:
            `${head}\n${signs} signature(s) for ${String(opened.audited_host ?? destination)}; the key never left the broker.\n`
            + `--- stdout ---\n${r.stdout || '(empty)'}\n--- stderr ---\n${r.stderr || '(empty)'}` }],
          isError: r.code !== 0,
        });
      }

      if (request.params.name === 'vault_2fa_code') {
        const a = (request.params.arguments ?? {}) as Record<string, unknown>;
        const fail = (text: string) => CallToolResultSchema.parse({ content: [{ type: 'text', text }], isError: true });
        const entry_id = String(a.entry_id ?? '');
        const purpose = String(a.purpose ?? '');
        if (!entry_id || !purpose) return fail('vault_2fa_code needs entry_id and purpose.');
        const r = await broker.send('2fa_code', { entry_id, purpose: purpose.slice(0, 200) });
        if (r.error) return fail(String(r.error));
        return CallToolResultSchema.parse({ content: [{ type: 'text', text:
          `✅ Authenticator code: ${r.code} (valid for ${r.expires_in_seconds} more seconds). The setup key never left the broker.` }] });
      }

      if (request.params.name === 'vault_ssh_exec') {
        const entry_id = String((request.params.arguments as Record<string, unknown>)?.entry_id ?? '');
        const destination = String((request.params.arguments as Record<string, unknown>)?.destination ?? '');
        const purpose = String((request.params.arguments as Record<string, unknown>)?.purpose ?? '');
        const remoteArgvRaw = (request.params.arguments as Record<string, unknown>)?.remote_argv;
        const rsyncArgsRaw = (request.params.arguments as Record<string, unknown>)?.rsync_args;
        const timeoutSeconds = Number((request.params.arguments as Record<string, unknown>)?.timeout_seconds ?? 120);
        const workingDir = (request.params.arguments as Record<string, unknown>)?.working_dir as string | undefined;

        const fail = (text: string) => CallToolResultSchema.parse({ content: [{ type: 'text', text }], isError: true });
        if (!entry_id || !destination || !purpose) {
          return fail('vault_ssh_exec needs entry_id, destination and purpose.');
        }

        const remoteArgv = Array.isArray(remoteArgvRaw) ? remoteArgvRaw.map(String) : undefined;
        const rsyncArgs = Array.isArray(rsyncArgsRaw) ? rsyncArgsRaw.map(String) : undefined;
        if ((remoteArgv && rsyncArgs) || (!remoteArgv && !rsyncArgs)) {
          return fail('Give exactly one of remote_argv or rsync_args.');
        }

        const op: BrokeredOp = remoteArgv
          ? { kind: 'ssh', destination, remoteArgv }
          : { kind: 'rsync', destination, rsyncArgs: rsyncArgs as string[] };

        // THE KEY STAYS WITH THE BROKER AND THE COMMAND STAYS HERE.
        //
        // This used to fetch the entry, decrypt the private key into this process, and
        // run a signing agent on its own socket — so "the key never left this server" was
        // true of the network and false of the machine: the agent held the key.
        //
        // Now the broker loads the key, checks the destination against the entry's
        // ssh_hosts allowlist (which used to be checked HERE, by the caller, about
        // itself), and serves the ssh-agent protocol on a socket of its own. `ssh` runs
        // in this process, as this uid, and authenticates by asking the broker to sign.
        //
        // The command deliberately does NOT move to the broker. A broker that runs a
        // caller-supplied command hands that caller code execution as the uid that owns
        // /var/lib/wundervault, which is every credential on this machine.
        const opened = await broker.send('ssh_agent_open', {
          entry_id,
          purpose: purpose.slice(0, 200),
          op_spec: op,
          ttl_seconds: Math.max(1, Math.min(timeoutSeconds, 900)) + 30,
        });
        if (opened.error) return fail(String(opened.error));

        const sessionId = String(opened.session_id ?? '');
        const watch = watchAdminSession(broker, opened, sessionId);
        let r: { exitCode: number; stdout: string; stderr: string };
        let signs = 0;
        let endedNote = '';
        try {
          r = await runSshWithAgent({
            signal: watch.signal,
            op,
            socketPath: String(opened.socket_path ?? ''),
            publicKeyPath: String(opened.public_key_path ?? ''),
            ...(typeof opened.known_hosts_path === 'string' ? { knownHostsPath: opened.known_hosts_path } : {}),
            cwd: workingDir,
            timeoutMs: adminTimeoutMs(opened, Math.max(1, Math.min(timeoutSeconds, 900)) * 1000),
          });
        } finally {
          watch.stop();
          // iamwyse real run: End now cuts the server side first, so ssh exits 255 before the
          // watch's next poll and the agent saw only "exit 255". Ask once, before closing, so a
          // session the owner ended says so.
          if (typeof opened.admin_until === 'string' && !watch.signal.aborted) {
            const st = await broker.send('ssh_agent_status', { session_id: sessionId }).catch(() => null);
            if (st && st.open === false && st.ended_by) endedNote = `\n${ADMIN_ENDED}`;
          }
          // Always closed, including on a throw and on a timeout. The broker also expires
          // the session on its own timer, because a client that dies between opening and
          // closing must not leave an ambient signing socket behind — a close that only
          // happens when the caller remembers is not a close.
          const closed = await broker.send('ssh_agent_close', { session_id: sessionId })
            .catch(() => ({ signs: 0 }));
          signs = Number((closed as { signs?: unknown }).signs ?? 0);
        }

        const hint = permissionDeniedHint(r.exitCode, r.stderr, destination);
        const head = r.exitCode === 0
          ? `✅ ${op.kind} on ${destination} completed (exit 0).`
          : `❌ ${op.kind} on ${destination} failed (exit ${r.exitCode}).${r.exitCode !== 0 ? endedNote : ''}`;
        return CallToolResultSchema.parse({
          content: [{ type: 'text', text:
            `${head}\n${signs} signature(s); the key never left the broker.\n`
            + `--- stdout ---\n${r.stdout || '(empty)'}\n--- stderr ---\n${r.stderr || '(empty)'}`
            + (hint ? `\n${hint}` : '') }],
          isError: r.exitCode !== 0,
        });
      }


      return CallToolResultSchema.parse({ content: [{ type: 'text', text: `Unknown tool: ${request.params.name}` }] });

    } catch (err: unknown) {
      const status = (err as any)?.status;
      if (status === 401) {
        return CallToolResultSchema.parse({ content: [{ type: 'text', text: '❌ Unauthorized — agent credentials invalid or revoked.' }] });
      }
      if (status === 404) {
        return CallToolResultSchema.parse({ content: [{ type: 'text', text: '❌ Vault entry not found or not accessible.' }] });
      }
      const msg = err instanceof Error ? err.message : String(err);
      return CallToolResultSchema.parse({ content: [{ type: 'text', text: `❌ Error: ${msg}` }] });
    }
  };
  server.setRequestHandler(CallToolRequestSchema, async (request, extra: RequestHandlerExtra<any, any>) => {
    const out = await handleCall(request, extra);
    void noticeChanges().catch(() => {});
    return out;
  });

  return server;
}


/** vault_request_secret: ask, check, or cancel (SPEC-agent-asks-release B2). Never returns the value. */
export async function requestSecretTool(asks: SecretRequests, a: Record<string, unknown>): Promise<{ text: string; error?: boolean }> {
  const describe = (p: { id: string; label: string; state: string; detail: string; saveTo: string }) => {
    switch (p.state) {
      case 'waiting': return `Still waiting for the owner to type "${p.label}" (request ${p.id}). Check again with request_id.`;
      case 'written': return `Done: the owner typed "${p.label}". ${p.detail} Read it from the file when you need it; do not print it into the chat.`;
      default: return `Request ${p.id} for "${p.label}" ended: ${p.detail}`;
    }
  };
  if (typeof a.request_id === 'string' && a.request_id) {
    if (a.cancel === true) {
      const p = await asks.cancel(a.request_id);
      return p ? { text: describe(p) } : { text: 'No request with that id was made in this session.', error: true };
    }
    const secs = Math.max(0, Math.min(300, Number(a.wait_seconds ?? 0) || 0));
    const p = await asks.wait(a.request_id, secs * 1000);
    if (!p) return { text: 'No request with that id was made in this session. (A request ends with the session that made it.)', error: true };
    return { text: describe(p), error: p.state !== 'waiting' && p.state !== 'written' };
  }
  const r = await asks.create({ label: a.label, why: a.why, save_to: a.save_to, replace: a.replace, delete_after_minutes: a.delete_after_minutes });
  if (!r.ok) return { text: r.error, error: true };
  return { text:
    `Asked. Give the owner this link and message, word for word:\n\n`
    + `  ${r.link}\n`
    + `  "Please open this one-time secret link and type ${r.p.label} there, not in the chat. It goes straight to my computer."\n\n`
    + `It also shows under Needs you in their vault. It stays open for 1 hour. When it is answered, the helper writes the `
    + `value to ${r.p.saveTo} (mode 600) and deletes it ${r.p.deleteAfterMin} minutes later. Check with request_id "${r.p.id}" (wait_seconds up to 300).` };
}
