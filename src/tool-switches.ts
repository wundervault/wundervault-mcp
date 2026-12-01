/**
 * Settings → Tools, the helper's side (SPEC-step1 P3, L5).
 *
 * The owner switches tools on and off in the vault. The broker — which runs as its own user, so
 * the agent cannot change it — refuses an operation whose tool is off, and the MCP server does not
 * list it. The vault refuses the requests it can tell apart as well.
 *
 * When the vault can't be reached, the last answer this process saw is used; before any answer,
 * the defaults (the two tools that start off stay off).
 */

export const TOOL_DEFAULTS: Record<string, boolean> = {
  vault_call: true, vault_save_secret: true, vault_new_key: true, vault_send_secret: true,
  vault_ssh_exec: true, vault_git: true, vault_jobs: true, vault_sign: true, vault_pay: true,
  vault_2fa_code: false, vault_request_secret: false,
};

/** Which switch governs one broker operation; null = always allowed (reading, ending, closing). */
export function toolForOp(op: string, msg: Record<string, unknown>): string | null {
  switch (op) {
    case 'call': return 'vault_call';
    case 'new_key': return 'vault_new_key';
    case 'save_secret': return 'vault_save_secret';
    case 'secret_request_create': return 'vault_request_secret';
    case 'send_secret': return 'vault_send_secret';
    case 'job_request': case 'job_run_now': return 'vault_jobs';
    case 'pay': return 'vault_pay';
    case 'sign': return 'vault_sign';
    case '2fa_code': return 'vault_2fa_code';
    case 'ssh_agent_open': {
      const kind = (msg.op_spec as { kind?: unknown } | undefined)?.kind;
      return kind === 'git' ? 'vault_git' : 'vault_ssh_exec';
    }
    default: return null;
  }
}

export function toolOffMessage(tool: string): string {
  return `Refused: ${tool} is turned off in your owner's Settings → Tools. Nothing was done. `
    + 'Ask your owner to turn it on if it is needed.';
}

export const TOOL_OFF = 'TOOL_OFF';

export class ToolSwitches {
  private last: Record<string, boolean> | null = null;
  private at = 0;
  private inflight: Promise<Record<string, boolean>> | null = null;

  constructor(
    private fetch: () => Promise<{ tools?: unknown }>,
    // Short: a tool the owner switches off stops within seconds (review r1 F5).
    private ttlMs = 10_000,
    private now: () => number = Date.now,
  ) {}

  async get(): Promise<Record<string, boolean>> {
    if (this.last && this.now() - this.at < this.ttlMs) return this.last;
    if (!this.inflight) {
      this.inflight = (async () => {
        try {
          const r = await this.fetch();
          const t = r && typeof r.tools === 'object' && r.tools ? r.tools as Record<string, unknown> : null;
          if (!t) throw new Error('no tools');
          const merged: Record<string, boolean> = { ...TOOL_DEFAULTS };
          for (const k of Object.keys(TOOL_DEFAULTS)) if (typeof t[k] === 'boolean') merged[k] = t[k] as boolean;
          this.last = merged;
          this.at = this.now();
          return merged;
        } catch {
          return this.last ?? { ...TOOL_DEFAULTS };
        } finally {
          this.inflight = null;
        }
      })();
    }
    return this.inflight;
  }

  async isOn(tool: string): Promise<boolean> {
    return (await this.get())[tool] === true;
  }
}
