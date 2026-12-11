import crypto from 'node:crypto';
import { hmacForApiKey, decryptVaultKey } from './crypto.js';
import type { BrokerSigner } from './broker-sign.js';
import type { VaultEntry, ProfileResponse, SecretsResponse, SecretResponse } from './types.js';
import { pinAccountFor, resolveEntry, resolveList } from './entry-view.js';
import type { SetupPins } from './setup-seal.js';
import { VERSION } from './version.js';

const TIMEOUT = 30_000;

/** How long a tool call waits for the owner to answer an approval. */
/** Plan I: the admin window that ended last for this agent and key, as the site recorded it. */
export interface AdminWindow {
  id: string; opened_at: string | null; ended_at: string; allowed_minutes: number | null;
  used_minutes: number | null; ended_how: string; words: string;
}

export const APPROVAL_WAIT_MS = 90_000;
/**
 * SPEC-agent-asks-release Part D: an admin-key call is HELD until the owner opens admin access
 * (by approving the request, or from the key's page), then runs, instead of failing and needing
 * the owner to tell the agent "done". Bounded; tests shorten it.
 */
export const adminHold = { ms: 5 * 60_000, everyMs: 5_000 };

export type ApprovalOutcome = 'approved' | 'declined' | 'expired' | 'unanswered';

/**
 * What an agent is told when an approval did not come (2.0.1, B4). One wording for every tool,
 * so "the owner hasn't looked yet" never reads like "the owner said no", and never names a
 * server endpoint the agent has no way to call.
 */
export function approvalNotGivenMessage(outcome: Exclude<ApprovalOutcome, 'approved'>, what = 'this secret'): string {
  if (outcome === 'declined') return `The vault owner declined this use of ${what}. Nothing was sent.`;
  if (outcome === 'expired') {
    return `The approval request for ${what} expired before the vault owner answered. Nothing was sent. `
      + 'Make the same call again to ask again.';
  }
  return `Waited ${APPROVAL_WAIT_MS / 1000} seconds for the vault owner to approve using ${what}; no answer yet. `
    + 'Nothing was sent. The request stays open in their vault for a day: when they approve it, make the '
    + 'same call again.';
}

export const ADMIN_ACCESS_REQUIRED = 'ADMIN_ACCESS_REQUIRED';

/** The agent's words when an admin key is used without admin access (spec §4). Never "window". */
export function adminAccessRequiredMessage(what?: string, requestId?: string): string {
  return `${ADMIN_ACCESS_REQUIRED}: ${what ? what + ' ' : 'this key '}needs admin access, which your owner must allow. `
    + (requestId ? `A request was sent (${requestId}); ask again once your owner has allowed it, ` : 'Ask ')
    + 'or ask your owner to allow admin access from the vault. Use the everyday key for anything that only reads, '
    + 'and call vault_done when you have finished.';
}

export class ApprovalNotGiven extends Error {
  constructor(public readonly outcome: Exclude<ApprovalOutcome, 'approved'>, what?: string) {
    super(approvalNotGivenMessage(outcome, what));
    this.name = 'ApprovalNotGiven';
  }
}

/** The server's view of one activity-log chain: one per account and broker key. */
export interface AnchorState {
  /** Opaque: the same value for every agent of one account on this machine. */
  stream: string;
  seq: number | null;
  head: string | null;
  updated_at?: string | null;
  /**
   * The highest line our server has held for over a year. Lines up to here may be pruned;
   * a log that starts after it has lost lines it should still have (round 1, F1).
   */
  prunable_through?: number | null;
}

export class AgentVaultAPI {
  private hmacB64: string;
  private vaultKey: Uint8Array | null = null;

  constructor(
    private apiKey: string,
    private encKey: Uint8Array,
    private baseUrl: string = 'https://wundervault.com',
    /**
     * PHASE 6. The broker's signer, or null on a machine that has never paired.
     *
     * Null is not a way to opt out of the check: the SERVER decides which agents may go
     * unsigned, from a column the owner's repair writes. A signer that is null against a
     * broker-held agent produces a refusal naming the upgrade, which is the correct
     * outcome — not a quiet downgrade to the weaker path.
     */
    private signer: BrokerSigner | null = null,
    private pins: SetupPins | null = null,
  ) {
    this.hmacB64 = hmacForApiKey(apiKey, encKey);
  }

  private headers(): Record<string, string> {
    return {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${this.apiKey}`,
      'X-Api-Key-Hmac': this.hmacB64,
      'X-Via-MCP': 'wundervault-mcp',
      'X-Wundervault-MCP-Version': VERSION,
    };
  }

  /**
   * The headers for one request, signed when this machine has a broker identity.
   *
   * Every call goes through here, so a method added later is signed without anyone having
   * to remember — the same reason the server puts its check in one place.
   */
  private signedHeaders(
    method: string, url: string, body?: string,
  ): Record<string, string> {
    const base = this.headers();
    if (!this.signer) return base;
    // Signed from the PARSED url, not from the path string that was passed in. The
    // server verifies against the raw path it received, and `new URL()` applies the same
    // encoding `fetch` will put on the wire — so signing the unparsed string would be
    // signing something merely equivalent to what is sent. No current path needs
    // encoding, which is why this would have failed the first time one did.
    const u = new URL(url);
    return { ...base, ...this.signer.sign(method, u.pathname, u.search.replace(/^\?/, ''), body) };
  }

  private async fetchJson<T>(
    path: string, params?: Record<string, string>, extraHeaders?: Record<string, string>,
  ): Promise<T> {
    let url = `${this.baseUrl}${path}`;
    // Built once and signed as built. Re-serialising the params for the signature would
    // mean signing a string that is merely equivalent to the one sent, and the server
    // compares bytes.
    const query = params ? new URLSearchParams(params).toString() : '';
    if (query) url += `?${query}`;
    const resp = await fetch(url, {
      method: 'GET',
      headers: { ...this.signedHeaders('GET', url), ...extraHeaders },
      signal: AbortSignal.timeout(TIMEOUT),
    });
    if (!resp.ok) {
      const text = await resp.text().catch(() => '');
      const err: any = new Error(`HTTP ${resp.status}: ${text}`);
      err.status = resp.status;
      throw err;
    }
    return resp.json() as Promise<T>;
  }

  /**
   * Ask the server whether this brokered call may proceed.
   *
   * Deliberately asked BEFORE anything is sent upstream: a tier-2 call that needs
   * consent must never reach the network, and the tier and the approvals live on the
   * server, so the decision does too.
   */
  async checkOperation(body: {
    entry_id: string;
    purpose: string;
    /**
     * The destination — sent for TIER 2 ONLY.
     *
     * Where an owner's agents send their keys is a behavioural profile: which services,
     * how often, at what hour, and for a self-hosted destination the shape of an internal
     * network. None of it helps anyone read a secret and all of it is what a breach or a
     * subpoena reaches, so it stays in the local store rather than being accumulated
     * server-side one routine call at a time.
     *
     * Tier 2 is the exception because tier 2 IS a human reviewing one specific request,
     * and nobody can approve what they cannot see. That is consented disclosure for a
     * single call. The server enforces this: it refuses a tier-2 check that omits them,
     * so a client that lied about the tier to withhold the destination gets a 422 rather
     * than a quiet downgrade.
     */
    origin?: string; method?: string; path?: string;
    body_sha256?: string;
    /**
     * One bit, computed locally: has this entry been used against this origin before?
     *
     * This is what replaced the server answering the same question from its access log —
     * which required it to hold every destination for ever in order to send one email.
     * The server learns that a first sighting happened, never which destination caused
     * it.
     */
    first_sighting?: boolean;
    /**
     * BUILD 2. What is being checked: a web call (default), a payment, a signature, or a
     * stamp recipe. For the last three, `detail` is what the owner is shown on a pending
     * approval — the only time the server holds a payee, an amount, a recipe or a digest,
     * and it erases it when the request is decided or expires.
     */
    kind?: 'call' | 'payment' | 'signature' | 'recipe' | '2fa';
    detail?: Record<string, unknown>;
    /** A payment the owner's rules already allow. Logged without detail; tier 1 only. */
    within_rules?: boolean;
    /** The approved request this call is spending. Single use, burned on the server. */
    approval_id?: string;
    /**
     * SPEC-send-a-secret R11. On a recipe ask: entry ids of "Ask me first" values the same owner
     * approval lets this helper read once each. On a call check: `bundle_id`, the approved and
     * spent recipe request whose read this spends (the check carries nothing else).
     */
    bundle?: string[];
    bundle_id?: string;
    /** Spec #19: on a locked account the detail travels sealed (wv-t2op-1), under this broker-made id. */
    request_id?: string;
    detail_ciphertext?: string;
    detail_nonce?: string;
    origin_mac?: string;
  }): Promise<{ allowed: boolean; tier: string; request_id?: string; message?: string;
                emailed?: boolean; fetch_grant?: string }> {
    // Serialised once. The bytes that are hashed for the signature must be the bytes
    // that are sent, and JSON.stringify called twice is two chances to differ.
    const payload = JSON.stringify(body);
    const resp = await fetch(`${this.baseUrl}/agent/vault/operation-check`, {
      method: 'POST',
      headers: {
        // headers() already says Content-Type. A second, differently-cased copy here made
        // Node send "application/json, application/json", which FastAPI does not read as
        // JSON: every operation check answered 422 (1.0 rehearsal, 2026-10-20).
        ...this.signedHeaders('POST', `${this.baseUrl}/agent/vault/operation-check`, payload),
        'X-WV-Want-Fetch-Grant': '1',
      },
      body: payload,
      signal: AbortSignal.timeout(TIMEOUT),
    });
    if (!resp.ok) {
      const text = await resp.text().catch(() => '');
      // Too many approval requests already waiting (site, owner 2026-11-13): say the server's plain sentence.
      let waiting = '';
      try { const b = JSON.parse(text); if (b?.detail?.error === 'too_many_waiting') waiting = String(b.detail.message || ''); } catch { /* not JSON */ }
      const err: any = new Error(waiting ? `Refused: ${waiting}` : `HTTP ${resp.status}: ${text}`);
      err.status = resp.status;
      if (waiting) err.code = 'TOO_MANY_WAITING';
      throw err;
    }
    return resp.json() as Promise<{ allowed: boolean; tier: string; request_id?: string;
                                    message?: string; emailed?: boolean; fetch_grant?: string }>;
  }

  /** POST a JSON body, signed. A refusal throws with `status` and the parsed `body`. */
  private async postJson<T>(path: string, body: unknown): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    // Serialised once: the bytes hashed for the signature are the bytes sent.
    const payload = JSON.stringify(body);
    const resp = await fetch(url, {
      method: 'POST',
      headers: this.signedHeaders('POST', url, payload),   // one Content-Type, from headers()
      body: payload,
      signal: AbortSignal.timeout(TIMEOUT),
    });
    if (!resp.ok) {
      const text = await resp.text().catch(() => '');
      const err: any = new Error(`HTTP ${resp.status}: ${text}`);
      err.status = resp.status;
      try { err.body = JSON.parse(text); } catch { /* not JSON */ }
      throw err;
    }
    return resp.json() as Promise<T>;
  }

  private async sendJson<T>(method: 'PUT' | 'DELETE', path: string, body?: unknown): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const resp = await fetch(url, {
      method,
      headers: this.signedHeaders(method, url, payload),
      ...(payload === undefined ? {} : { body: payload }),
      signal: AbortSignal.timeout(TIMEOUT),
    });
    if (!resp.ok) {
      const text = await resp.text().catch(() => '');
      const err: any = new Error(`HTTP ${resp.status}: ${text}`);
      err.status = resp.status;
      try { err.body = JSON.parse(text); } catch { /* not JSON */ }
      throw err;
    }
    return resp.json() as Promise<T>;
  }

  /** A slot for a key about to be made (SPEC-helper-fetch-and-save): asked BEFORE the service is called. */
  async reserveIncoming(id: string, nameMac: string, kind?: 'saved'): Promise<{ id: string; state: string }> {
    // `kind` only when it is not the default, so an older site still takes a made key.
    return this.postJson('/agent/vault/incoming/reserve', { id, name_mac: nameMac, ...(kind ? { kind } : {}) });
  }

  /** The locked new key, once. The same delivery again is answered the same way. */
  async deliverIncoming(id: string, blob: { ciphertext: string; nonce: string; name_mac?: string; kind?: 'saved' }): Promise<{ id: string; state: string }> {
    return this.sendJson('PUT', `/agent/vault/incoming/${encodeURIComponent(id)}`, blob);
  }

  /** Give back a slot that was never filled. */
  async unreserveIncoming(id: string): Promise<{ removed: boolean }> {
    return this.sendJson('DELETE', `/agent/vault/incoming/${encodeURIComponent(id)}`);
  }

  /** The vault's own address, for links the owner opens. */
  get vaultUrl(): string { return this.baseUrl; }

  /** Ask the owner to type a value for this agent's computer (SPEC-agent-asks B2). Only the public key travels. */
  async createSecretRequest(body: { id: string; label: string; why: string; public_key: string; kem_public_key?: string;
      device_fp?: string; device_sig?: string; delete_after_minutes?: number }):
      Promise<{ id: string; state: string; expires_at: string }> {
    return this.postJson('/agent/vault/secret-requests', body);
  }

  /** The request's state; an answer comes back ONCE (the server wipes it as it answers). */
  async checkSecretRequest(id: string): Promise<{ id: string; state: string; ciphertext?: string; eph_key?: string; nonce?: string }> {
    return this.fetchJson(`/agent/vault/secret-requests/${encodeURIComponent(id)}`);
  }

  async cancelSecretRequest(id: string): Promise<{ cancelled: boolean }> {
    return this.sendJson('DELETE', `/agent/vault/secret-requests/${encodeURIComponent(id)}`);
  }

  /** End this agent's approvals according to the owner's setting. */
  async agentDone(): Promise<{ ended: number; setting: 'end' | 'keep' }> {
    return this.postJson('/agent/vault/done', {});
  }

  /**
   * The server's copy of this machine's activity-log chain (activity-anchor.ts). Only a
   * paired broker has one: the server refuses an agent that is not bonded to a broker key.
   */
  async getActivityAnchor(): Promise<AnchorState> {
    return this.fetchJson<AnchorState>('/agent/activity-anchor');
  }

  /** Extend the server's chain with the digests of the lines after its `seq`. */
  async postActivityAnchor(body: { from_seq: number; start_prev?: string; digests: string[] }): Promise<AnchorState> {
    return this.postJson<AnchorState>('/agent/activity-anchor', body);
  }

  /**
   * Update now (SPEC-update-now U5/U7): the orders the owner sealed for THIS broker with THIS
   * agent's vault key. Reporting the broker's version here is how the vault knows it is behind.
   */
  async getBrokerOrders(brokerVersion: string): Promise<{ orders: { id: string; agent_id: string; ciphertext: string; nonce: string; kind?: string }[] }> {
    return this.fetchJson('/agent/broker/orders', { broker_version: brokerVersion });
  }

  async postBrokerOrderState(id: string, state: string, detail: string): Promise<void> {
    await this.postJson(`/agent/broker/orders/${encodeURIComponent(id)}/state`, { state, detail });
  }

  /** Guided setup (SPEC-admin-access §13): the sealed PASS/FAIL lines of a setup-family order. */
  async postBrokerOrderResult(id: string, ciphertext: string, nonce: string): Promise<void> {
    await this.postJson(`/agent/broker/orders/${encodeURIComponent(id)}/result`, { ciphertext, nonce });
  }

  /** D14: this agent's admin accesses that have ended and still need a change check. */
  /** Only for the admin entries this computer set up (it can check nothing else). */
  /** Vault jobs (phase 2): this agent's jobs as the server knows them (state, version, run-now). */
  async getJobs(): Promise<{ jobs: import('./jobs.js').JobStatus[] }> {
    return this.fetchJson('/agent/jobs');
  }

  /** A job run's public summary: never the command, server or output. */
  async postJobRun(id: string, body: import('./jobs.js').JobRun): Promise<void> {
    await this.postJson(`/agent/jobs/${encodeURIComponent(id)}/runs`, body);
  }

  /** Vault jobs: an agent's proposed job, sealed for the owner; only the owner can approve it. */
  async postJobRequest(body: { request_id: string; entry_id?: string; ciphertext: string; nonce: string;
    kind?: 'computer'; device_fp?: string; target_fp?: string }):
    Promise<{ id: string; state: 'pending'; expires_at: string }> {
    return this.postJson('/agent/job-requests', body);
  }

  async getJobRequest(id: string): Promise<{ id: string; state: 'pending' | 'approved' | 'declined' | 'expired';
    job_id: string | null; decided_at: string | null; expires_at: string }> {
    return this.fetchJson(`/agent/job-requests/${encodeURIComponent(id)}`);
  }

  async postJobRunNow(id: string): Promise<void> {
    await this.postJson(`/agent/jobs/${encodeURIComponent(id)}/run-now`, {});
  }

  async getServerChecksDue(entries: string[]): Promise<{ due: { request_id: string; entry_id: string; ended_at: string }[] }> {
    return this.fetchJson('/agent/server-checks/due', { entries: entries.join(',') });
  }

  async postServerCheck(requestId: string, changed: boolean, ciphertext: string, nonce: string): Promise<void> {
    await this.postJson(`/agent/server-checks/${encodeURIComponent(requestId)}`, { changed, ciphertext, nonce });
  }

  /** Tell the owner, through the server, that this machine's log no longer matches. */
  async reportActivityMismatch(body: {
    problem: 'changed' | 'missing' | 'damaged'; server_seq: number; local_last_seq: number | null;
  }): Promise<{ retry?: boolean }> {
    return this.postJson<{ retry?: boolean }>('/agent/activity-mismatch', body);
  }

  async getProfile(): Promise<ProfileResponse> {
    return this.fetchJson<ProfileResponse>('/agent/profile');
  }

  async listSecrets(): Promise<SecretsResponse> {
    const resp = await this.fetchJson<SecretsResponse>('/agent/vault/secrets');
    if (!this.pins) return resp;
    const result = await resolveList(resp, {
      vaultKey: () => this.ensureVaultKey(),
      pins: this.pins,
      account: pinAccountFor(this.apiKey),
    });
    return { entries: result.entries };
  }

  /**
   * The heartbeat (plan A3, 2026-12-08): which KINDS of key this agent holds, no names, and not
   * written to the owner's Activity. An older site (404) has no such question, so the listing
   * answers it instead, as before; any other failure is a failure, never the logged listing.
   */
  async entryKinds(): Promise<{ kinds: string[]; vault_locked: boolean }> {
    try {
      const r = await this.fetchJson<{ kinds?: unknown; vault_locked?: unknown }>('/agent/vault/kinds');
      if (!r || !Array.isArray(r.kinds)) throw new Error('the kinds answer was not a list');
      return { kinds: r.kinds.map((k) => String(k ?? '')), vault_locked: r.vault_locked === true };
    } catch (e) {
      if ((e as { status?: number }).status !== 404) throw e;
    }
    const list = await this.listSecrets();
    const entries = list.entries ?? [];
    return {
      kinds: [...new Set(entries.map((x) => String(x.entry_mode ?? '')))],
      vault_locked: entries.some((x) => (x as { vault_locked?: unknown }).vault_locked === true),
    };
  }

  private async resolveSecret(resp: SecretResponse, id: string, withValue = true): Promise<SecretResponse> {
    // withValue=false here means the META view (full setup, no value): see getSecretMeta.
    if (!this.pins) return resp;
    const result = await resolveEntry(resp, {
      requestedId: id,
      vaultKey: () => this.ensureVaultKey(),
      pins: this.pins,
      account: pinAccountFor(this.apiKey),
      withValue,
      metaView: !withValue,
    });
    if (!result.ok) {
      throw Object.assign(new Error(result.message), { code: result.code });
    }
    return result.entry;
  }

  /** Read setup and configuration without spending an approval or resolving the value. */
  /** Settings → Tools: this account's switches (SPEC-step1). Names and on/off only. */
  async toolSettings(): Promise<{ tools?: unknown }> {
    return await this.fetchJson(`/agent/vault/tools`);
  }

  /** Is this agent's admin access to one key still on? Never returns a value. */
  async adminAccessStatus(id: string, withLast = false): Promise<{ admin: boolean; open: boolean; until: string | null; paused?: boolean; last_window?: AdminWindow }> {
    // `last` (plan I) only when asked: the 3-second session poll stays the cheap question.
    return await this.fetchJson(`/agent/vault/admin-access/${id}`, withLast ? { last: '1' } : undefined);
  }

  async getSecretMeta(id: string): Promise<SecretResponse> {
    try {
      return await this.resolveSecret(
        await this.fetchJson<SecretResponse>(`/agent/vault/secrets/${id}`, { purpose: '', meta: '1' }),
        id, false,
      );
    } catch (err: any) {
      const requestId = err?.status === 403
        ? String(err.message).match(/tier2-requests\/([A-Za-z0-9_-]+)/)?.[1]
        : undefined;
      if (requestId) {
        throw Object.assign(new Error('This server does not support ungated secret metadata.'), {
          code: 'META_UNSUPPORTED',
        });
      }
      throw err;
    }
  }

  /**
   * Fetch one entry's ciphertext. Carries NO purpose.
   *
   * The agent's reason for a call stays on the owner's machine, in the broker's local
   * destination log (2026-09-15 network-shape decision): the hosted access log records which
   * agent used which key and when, never why. The parameter is still sent, empty, because the
   * route requires it and a server that predates this would otherwise refuse the fetch.
   * A tier-2 web call's reason reaches the owner through `checkOperation`, beside the
   * destination they are being asked to approve — never on this path.
   */
  async getSecret(id: string, grant?: string): Promise<SecretResponse> {
    try {
      return await this.resolveSecret(
        await this.fetchJson<SecretResponse>(
          `/agent/vault/secrets/${id}`, { purpose: '' },
          grant === undefined ? undefined : { 'X-WV-Fetch-Grant': grant },
        ), id,
      );
    } catch (err: any) {
      // Tier-2 gate: the 403 detail carries a pending approval-request id.
      // Park here and poll it so the human's approval resolves this same
      // tool call instead of forcing a blind retry later.
      const requestId = err?.status === 403
        ? String(err.message).match(/tier2-requests\/([A-Za-z0-9_-]+)/)?.[1]
        : undefined;
      if (!requestId) throw err;
      const adminKey = String(err?.message ?? '').includes(ADMIN_ACCESS_REQUIRED);
      const outcome = adminKey ? await this.holdForAdminWindow(requestId, id) : await this.waitForTier2Outcome(requestId);
      if (outcome !== 'approved' && adminKey) {
        const name = await this.quotedNameOf(id);
        const text = outcome === 'declined'
          ? `${ADMIN_ACCESS_REQUIRED}: your owner declined admin access${name ? ` for ${name}` : ''}. Nothing was run. `
            + 'Use the everyday key, or ask your owner before trying again.'
          : outcome === 'unanswered'
            ? `${ADMIN_ACCESS_REQUIRED}: this call waited ${Math.round(adminHold.ms / 60_000)} minutes for your owner to open `
              + `admin access${name ? ` for ${name}` : ''}, and it was not opened. Nothing was run. Your request (${requestId}) `
              + 'is still waiting in their vault; calling again waits on that same request and does not ask a second time.'
            : adminAccessRequiredMessage(name, requestId);
        throw Object.assign(new Error(text), {
          code: ADMIN_ACCESS_REQUIRED, request_id: requestId,
        });
      }
      // Not the server's 403 (2.0.1, B4): it named an endpoint the agent cannot use and read as
      // a refusal even when the owner simply had not looked yet. The same words as every tool,
      // with the secret's name (review round 1, F2), which this refused fetch never returned.
      if (outcome !== 'approved') throw new ApprovalNotGiven(outcome, await this.quotedNameOf(id));
      return await this.resolveSecret(
        await this.fetchJson<SecretResponse>(`/agent/vault/secrets/${id}`, { purpose: '' }), id,
      );
    }
  }

  /**
   * Poll a tier-2 approval request for up to ~90s. True once approved.
   *
   * Running out of patience is not the same as being refused, and the difference is
   * worth reporting. A denial means somebody looked and said no. A timeout means nobody
   * looked at all — which is the only signal this system ever gets that the terminal had
   * no one reading it. So the deadline expiring reports itself, and the server turns that
   * into the second, louder notice.
   *
   * Only the expiry reports. A denial and an explicit expiry both mean a human was
   * involved or the request is already dead, and mailing about either would make the
   * escalation routine — at which point it stops being read, which is the failure mode
   * that matters for a channel whose entire job is to work at 3am.
   */
  /** An entry's name, quoted, for a message; undefined when the list can't be read. Best effort:
   *  it runs only on a call that has already failed, and must not fail it differently. */
  private async quotedNameOf(id: string): Promise<string | undefined> {
    try {
      const e = (await this.listSecrets()).entries.find((x) => x.id === id);
      return e?.secret_name ? `"${e.secret_name}"` : undefined;
    } catch {
      return undefined;
    }
  }

  /**
   * Part D: wait for admin access to open, by EITHER path: the owner approves this request, or
   * opens admin access for this key from the vault (another approval row; the request itself then
   * stays pending). One poll every few seconds, no new request: the server reuses the pending one.
   */
  async holdForAdminWindow(requestId: string, entryId: string): Promise<ApprovalOutcome> {
    const deadline = Date.now() + adminHold.ms;
    while (Date.now() < deadline) {
      await new Promise(r => setTimeout(r, Math.min(adminHold.everyMs, Math.max(0, deadline - Date.now()))));
      // Every answer is checked against the deadline as it arrives (review C/D r1 F2): a slow
      // network must not stretch the hold past what the agent was told.
      try {
        const res = await this.fetchJson<{ status: string }>(`/agent/vault/tier2-requests/${requestId}`);
        if (res.status === 'denied') return 'declined';
        if (res.status === 'expired') {
          // The request lapsed, but the owner may have opened admin access from the key's page
          // (review C/D r2 F2): that still counts, within the hold.
          try {
            const open = (await this.adminAccessStatus(entryId)).open;
            if (open && Date.now() <= deadline) return 'approved';
          } catch { /* fall through */ }
          return 'expired';
        }
        if (Date.now() > deadline) break;
        if (res.status === 'approved') return 'approved';
      } catch { /* transient: keep holding */ }
      if (Date.now() > deadline) break;
      try {
        const open = (await this.adminAccessStatus(entryId)).open;
        if (Date.now() > deadline) break;
        if (open) return 'approved';
      } catch { /* transient: keep holding */ }
    }
    await this.reportUnanswered(requestId);
    return 'unanswered';
  }

  async waitForTier2Approval(requestId: string): Promise<boolean> {
    return (await this.waitForTier2Outcome(requestId)) === 'approved';
  }

  /** The same wait, saying how it ended, so the agent can be told which (2.0.1, B4). */
  async waitForTier2Outcome(requestId: string): Promise<ApprovalOutcome> {
    const deadline = Date.now() + APPROVAL_WAIT_MS;
    while (Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 5_000));
      try {
        const res = await this.fetchJson<{ status: string }>(
          `/agent/vault/tier2-requests/${requestId}`,
        );
        if (res.status === 'approved') return 'approved';
        if (res.status === 'denied') return 'declined';
        if (res.status === 'expired') return 'expired';
      } catch {
        // transient poll error — keep waiting until the deadline
      }
    }
    await this.reportUnanswered(requestId);
    return 'unanswered';
  }

  /**
   * Poll an approval for up to `ms` and return its status and, once approved, the owner's
   * sealed token. BUILD 2: for payments, signatures and recipes the broker does not take
   * the server's word for `approved` — it opens the token itself (wallet.ts openOwnerToken).
   */
  async waitForOwnerApproval(requestId: string, ms = 90_000): Promise<{ status: string; owner_token?: unknown }> {
    const deadline = Date.now() + ms;
    let last = 'pending';
    for (;;) {
      try {
        const res = await this.fetchJson<{ status: string; owner_token?: unknown }>(
          `/agent/vault/tier2-requests/${requestId}`,
        );
        last = res.status;
        if (res.status !== 'pending') return res;
      } catch {
        // transient poll error — keep waiting until the deadline
      }
      if (Date.now() + 5_000 > deadline) break;
      await new Promise(r => setTimeout(r, 5_000));
    }
    await this.reportUnanswered(requestId);
    return { status: last };
  }

  /**
   * Tell the server nobody answered, so the owner hears about it a second time.
   *
   * Best effort by design. This runs at the end of a call that has already failed, and
   * the caller is about to report that failure; turning a broken notification into a
   * different error would replace an accurate message ("approval never came") with a
   * misleading one ("could not reach Wundervault"). The server is idempotent on its side,
   * so a retried call cannot multiply the mail.
   */
  private async reportUnanswered(requestId: string): Promise<void> {
    try {
      const path = `/agent/vault/tier2-requests/${requestId}/unanswered`;
      await fetch(`${this.baseUrl}${path}`, {
        method: 'POST',
        headers: this.signedHeaders('POST', `${this.baseUrl}${path}`),
        signal: AbortSignal.timeout(TIMEOUT),
      });
    } catch { /* the call already failed; do not fail it differently */ }
  }

  /**
   * Decrypt vault_key_for_agent blob: AES-256-GCM.
   * Blob format: 60 raw bytes = 12B nonce + 32B ciphertext + 16B GCM tag.
   * Cached after first call.
   */
  async ensureVaultKey(): Promise<Uint8Array> {
    if (this.vaultKey !== null) return this.vaultKey;
    const data = await this.getProfile();
    this.vaultKey = decryptVaultKey(this.encKey, data.vault_key_for_agent);
    return this.vaultKey;
  }
}
