import { parseGitSshUrl } from './git-op.js';

type SshLogin = {
  user: string;
  host: string;
};

type LoginOp = {
  kind: 'ssh' | 'rsync' | 'git';
  destination: string;
  rsyncArgs?: string[];
  urls?: string[];
};

const SSH_LOGIN = /^([a-z_][a-z0-9_.-]{0,31})@([^:@\s/]+)$/;

function parseLogin(value: unknown): SshLogin | null {
  if (typeof value !== 'string') return null;

  const match = SSH_LOGIN.exec(value);
  if (!match || match[0] !== value) return null;

  return { user: match[1], host: match[2] };
}

/** Read raw hosts and any logins pinned to them. */
export function parseSshHosts(
  list: string[],
): { hosts: string[]; logins: Map<string, string[]> } {
  const hosts = new Set<string>();
  const logins = new Map<string, string[]>();

  if (!Array.isArray(list)) return { hosts: [], logins };

  for (const entry of list) {
    if (typeof entry !== 'string') continue;

    if (!entry.includes('@')) {
      // Bare entries retain the existing raw host check.
      hosts.add(entry);
      continue;
    }

    const login = parseLogin(entry);
    if (!login) continue;

    hosts.add(login.host);
    // Logins are keyed by the LOWER-CASED host (review r1 F1): with ['h', 'wv-agent@H'] the bare 'h'
    // must not let opc@h past a login written in another case. The host check itself stays exact.
    const key = login.host.toLowerCase();
    const users = logins.get(key) ?? [];
    if (!users.includes(login.user)) users.push(login.user);
    logins.set(key, users);
  }

  return { hosts: [...hosts], logins };
}

/** Explain a missing or incorrect login for a pinned host. */
export function loginRefusal(
  host: string,
  user: string | undefined,
  logins: Map<string, string[]>,
): string | null {
  const users = logins.get(host.toLowerCase());
  if (!users || users.length === 0 || (user !== undefined && users.includes(user))) {
    return null;
  }

  const destinations = users.map(login => `${login}@${host}`).join(' or ');
  const prefix = `Refused: this key is set up for ${destinations}; `;
  return user === undefined
    ? `${prefix}you gave no login. Write the destination as ${destinations}.`
    : `${prefix}you connected as ${user}@${host}.`;
}

/** Return valid login entries without duplicates. */
export function sshLoginsOf(list: string[]): string[] {
  if (!Array.isArray(list)) return [];

  const logins = new Set<string>();
  for (const entry of list) {
    if (parseLogin(entry)) logins.add(entry);
  }
  return [...logins];
}

/** Keep login descriptions short enough for the entry list. */
export function describeLogins(logins: string[]): string {
  if (logins.length === 0) return '';

  const shown = logins.slice(0, 5).join(', ');
  const remaining = logins.length - 5;
  return ` · as ${shown}${remaining > 0 ? ` and ${remaining} more` : ''}`;
}

/** Find everyday SSH keys on the admin key's login hosts. */
export function everydayPartners(
  admin: { ssh_logins?: string[] },
  others: Array<{
    id: string;
    secret_name: string;
    admin_access?: boolean;
    entry_mode?: string;
    ssh_logins?: string[];
  }>,
): string {
  const hosts = parseSshHosts(admin.ssh_logins ?? []).logins;
  const partners: string[] = [];

  for (const host of hosts.keys()) {
    for (const entry of others) {
      if (entry.admin_access || entry.entry_mode !== 'BROKER_SSH_AGENT') continue;

      for (const destination of sshLoginsOf(entry.ssh_logins ?? [])) {
        const login = parseLogin(destination);
        if (login && login.host.toLowerCase() === host) {
          partners.push(`"${entry.secret_name}" [${entry.id}] as ${destination}`);
        }
      }
    }
  }

  return partners.length === 0 ? '' : `; for reads use ${partners.join(' or ')}`;
}

/** Add guidance only for SSH public-key authentication failures. */
export function permissionDeniedHint(
  exitCode: number,
  stderr: string,
  destination: string,
): string | null {
  if (exitCode !== 255 || !stderr.includes('Permission denied (publickey')) {
    return null;
  }

  return `The server refused the key for ${destination}. Use the destination shown for this key in vault_entries_list; an everyday key and an admin key on the same server usually log in as different users.`;
}

function destinationLogin(value: unknown): SshLogin | { host: string; user?: undefined } | null {
  if (typeof value !== 'string' || value.length === 0) return null;

  const at = value.lastIndexOf('@');
  const host = at === -1 ? value : value.slice(at + 1);
  const user = at === -1 ? undefined : value.slice(0, at);
  if (!host || /[:@\s/]/.test(host)) return null;
  if (user !== undefined && (!user || /[:\s/]/.test(user))) return null;

  return user === undefined ? { host } : { host, user };
}

/** Check every destination's login; host validation stays with the caller. */
export function destinationLoginRefusal(
  op: LoginOp,
  list: string[],
): string | null {
  if (!op || typeof op !== 'object') return null;

  const { logins } = parseSshHosts(list);

  if (op.kind === 'git') {
    if (!Array.isArray(op.urls)) return null;

    for (const url of op.urls) {
      if (typeof url !== 'string') continue;
      const parsed = parseGitSshUrl(url);
      if (!parsed.ok) continue;

      const refusal = loginRefusal(parsed.host, parsed.user, logins);
      if (refusal) return refusal;
    }
    return null;
  }

  if (op.kind !== 'ssh' && op.kind !== 'rsync') return null;

  const destination = destinationLogin(op.destination);
  if (destination) {
    const refusal = loginRefusal(destination.host, destination.user, logins);
    if (refusal) return refusal;
  }

  if (op.kind === 'rsync' && Array.isArray(op.rsyncArgs)) {
    for (const arg of op.rsyncArgs) {
      if (typeof arg !== 'string') continue;

      const colon = arg.indexOf(':');
      const slash = arg.indexOf('/');
      if (colon <= 0 || (slash !== -1 && slash < colon)) continue;

      const remote = destinationLogin(arg.slice(0, colon));
      if (!remote) continue;

      const refusal = loginRefusal(remote.host, remote.user, logins);
      if (refusal) return refusal;
    }
  }

  return null;
}
