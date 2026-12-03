import { describe, it, expect } from 'vitest';
import {
  parseSshHosts,
  loginRefusal,
  sshLoginsOf,
  describeLogins,
  everydayPartners,
  permissionDeniedHint,
  destinationLoginRefusal,
} from '../src/ssh-logins.js';

describe('parseSshHosts', () => {
  it('combines bare hosts and login hosts in insertion order', () => {
    const parsed = parseSshHosts([
      'first',
      'wv-agent@h',
      'h',
      'deploy@first',
      'wv-agent@h',
      'deploy@h',
      'last',
    ]);
    expect(parsed.hosts).toEqual(['first', 'h', 'last']);
    expect([...parsed.logins]).toEqual([
      ['h', ['wv-agent', 'deploy']],
      ['first', ['deploy']],
    ]);
  });

  it('ignores malformed login entries entirely', () => {
    const junk = [
      '@h',
      'Root@h',
      '9user@h',
      'bad+user@h',
      `${'a'.repeat(33)}@h`,
      'user@',
      'user@@h',
      'user@h:22',
      'user@h/path',
      'user@two hosts',
      'user@h\n',
    ];
    expect(parseSshHosts(junk)).toEqual({
      hosts: [],
      logins: new Map(),
    });
    expect(sshLoginsOf(junk)).toEqual([]);
  });

  it('keeps bare entries exact for the host check but keys logins by lower-cased host (r1 F1)', () => {
    const parsed = parseSshHosts(['H', 'h:22', 'wv-agent@H', 'deploy@h']);
    expect(parsed.hosts).toEqual(['H', 'h:22', 'h']);
    expect([...parsed.logins]).toEqual([['h', ['wv-agent', 'deploy']]]);
    expect(loginRefusal('h', 'opc', parsed.logins)).toBe(
      'Refused: this key is set up for wv-agent@h or deploy@h; you connected as opc@h.',
    );
    expect(loginRefusal('H', 'deploy', parsed.logins)).toBeNull();
  });

  it('returns login entries deduped in their original order', () => {
    expect(sshLoginsOf([
      'h',
      'wv-agent@h',
      'deploy@other',
      'deploy@h',
      'wv-agent@h',
      'user@h:22',
    ])).toEqual(['wv-agent@h', 'deploy@other', 'deploy@h']);
  });
});

describe('loginRefusal and SSH destinations', () => {
  it('leaves host-only keys unchanged', () => {
    const list = ['1.2.3.4'];
    const parsed = parseSshHosts(list);
    expect(parsed.hosts).toEqual(['1.2.3.4']);
    expect(loginRefusal('1.2.3.4', 'opc', parsed.logins)).toBeNull();
    expect(loginRefusal('1.2.3.4', undefined, parsed.logins)).toBeNull();
    expect(destinationLoginRefusal({
      kind: 'ssh',
      destination: 'opc@1.2.3.4',
    }, list)).toBeNull();
  });

  it('accepts a login-only host and refuses the wrong or missing user', () => {
    const list = ['wv-agent@1.2.3.4'];
    expect(parseSshHosts(list).hosts).toEqual(['1.2.3.4']);
    expect(destinationLoginRefusal({
      kind: 'ssh',
      destination: 'wv-agent@1.2.3.4',
    }, list)).toBeNull();
    expect(destinationLoginRefusal({
      kind: 'ssh',
      destination: 'opc@1.2.3.4',
    }, list)).toBe(
      'Refused: this key is set up for wv-agent@1.2.3.4; you connected as opc@1.2.3.4.',
    );
    expect(destinationLoginRefusal({
      kind: 'ssh',
      destination: '1.2.3.4',
    }, list)).toBe(
      'Refused: this key is set up for wv-agent@1.2.3.4; you gave no login. Write the destination as wv-agent@1.2.3.4.',
    );
  });

  it('enforces the login even when a bare compatibility host is present', () => {
    expect(destinationLoginRefusal({
      kind: 'ssh',
      destination: 'opc@1.2.3.4',
    }, ['1.2.3.4', 'wv-agent@1.2.3.4'])).toBe(
      'Refused: this key is set up for wv-agent@1.2.3.4; you connected as opc@1.2.3.4.',
    );
  });

  it('allows every pinned user and lists all choices in order', () => {
    const { logins } = parseSshHosts(['wv-agent@h', 'deploy@h', 'wv-agent@h']);
    expect(loginRefusal('h', 'wv-agent', logins)).toBeNull();
    expect(loginRefusal('h', 'deploy', logins)).toBeNull();
    expect(loginRefusal('h', 'opc', logins)).toBe(
      'Refused: this key is set up for wv-agent@h or deploy@h; you connected as opc@h.',
    );
    expect(loginRefusal('h', undefined, logins)).toBe(
      'Refused: this key is set up for wv-agent@h or deploy@h; you gave no login. Write the destination as wv-agent@h or deploy@h.',
    );
    expect(loginRefusal('other', 'opc', logins)).toBeNull();
  });

  it('splits the destination at the last at sign', () => {
    expect(destinationLoginRefusal({
      kind: 'ssh',
      destination: 'prefix@opc@h',
    }, ['wv-agent@h'])).toBe(
      'Refused: this key is set up for wv-agent@h; you connected as prefix@opc@h.',
    );
  });

  it('leaves unparseable destinations to the host check', () => {
    for (const destination of ['', '@h', 'opc@', 'opc@h/path', 'opc@h:22', 'two hosts']) {
      expect(destinationLoginRefusal({
        kind: 'ssh',
        destination,
      }, ['wv-agent@h'])).toBeNull();
    }
  });
});

describe('rsync login destinations', () => {
  const list = ['wv-agent@1.2.3.4'];

  it('checks both the destination and every remote argument', () => {
    expect(destinationLoginRefusal({
      kind: 'rsync',
      destination: 'wv-agent@1.2.3.4',
      rsyncArgs: ['-a', './local', 'wv-agent@1.2.3.4:/x'],
    }, list)).toBeNull();
    expect(destinationLoginRefusal({
      kind: 'rsync',
      destination: 'wv-agent@1.2.3.4',
      rsyncArgs: ['-a', 'wv-agent@1.2.3.4:/x', 'opc@1.2.3.4:/y'],
    }, list)).toBe(
      'Refused: this key is set up for wv-agent@1.2.3.4; you connected as opc@1.2.3.4.',
    );
    expect(destinationLoginRefusal({
      kind: 'rsync',
      destination: 'opc@1.2.3.4',
      rsyncArgs: ['wv-agent@1.2.3.4:/x', './local'],
    }, list)).toBe(
      'Refused: this key is set up for wv-agent@1.2.3.4; you connected as opc@1.2.3.4.',
    );
  });

  it('refuses a remote argument without a required user', () => {
    expect(destinationLoginRefusal({
      kind: 'rsync',
      destination: 'wv-agent@1.2.3.4',
      rsyncArgs: ['1.2.3.4:/x', './local'],
    }, list)).toBe(
      'Refused: this key is set up for wv-agent@1.2.3.4; you gave no login. Write the destination as wv-agent@1.2.3.4.',
    );
  });

  it('ignores local paths whose slash comes before the colon', () => {
    expect(destinationLoginRefusal({
      kind: 'rsync',
      destination: 'wv-agent@1.2.3.4',
      rsyncArgs: ['./opc@1.2.3.4:/x', '/tmp/opc@1.2.3.4:/x', 'plain-file'],
    }, list)).toBeNull();
  });

  it('returns the first refusal in destination and argument order', () => {
    const hosts = ['wv-agent@h', 'deploy@other'];
    expect(destinationLoginRefusal({
      kind: 'rsync',
      destination: 'opc@h',
      rsyncArgs: ['root@other:/x'],
    }, hosts)).toBe(
      'Refused: this key is set up for wv-agent@h; you connected as opc@h.',
    );
    expect(destinationLoginRefusal({
      kind: 'rsync',
      destination: 'wv-agent@h',
      rsyncArgs: ['root@other:/x', 'opc@h:/y'],
    }, hosts)).toBe(
      'Refused: this key is set up for deploy@other; you connected as root@other.',
    );
  });
});

describe('git login destinations', () => {
  it('refuses the wrong user in scp-form and ssh URLs', () => {
    for (const url of ['opc@h:r.git', 'ssh://opc@h/r.git', 'ssh://opc@h:2222/r.git']) {
      expect(destinationLoginRefusal({
        kind: 'git',
        destination: 'wv-agent@h',
        urls: [url],
      }, ['wv-agent@h'])).toBe(
        'Refused: this key is set up for wv-agent@h; you connected as opc@h.',
      );
    }
  });

  it('allows matching users and checks every URL', () => {
    expect(destinationLoginRefusal({
      kind: 'git',
      destination: 'opc@h',
      urls: ['wv-agent@h:r.git', 'ssh://wv-agent@h/r.git'],
    }, ['wv-agent@h'])).toBeNull();
    expect(destinationLoginRefusal({
      kind: 'git',
      destination: 'wv-agent@h',
      urls: ['wv-agent@h:r.git', 'ssh://opc@h/r.git'],
    }, ['wv-agent@h'])).toBe(
      'Refused: this key is set up for wv-agent@h; you connected as opc@h.',
    );
  });

  it('refuses URLs with no user on a login-pinned host', () => {
    // 'h:r.git' alone is not a git SSH address (a one-letter host reads as a drive letter); use a real host.
    for (const url of ['gitbox:r.git', 'ssh://gitbox/r.git']) {
      expect(destinationLoginRefusal({
        kind: 'git',
        destination: 'wv-agent@gitbox',
        urls: [url],
      }, ['wv-agent@gitbox'])).toBe(
        'Refused: this key is set up for wv-agent@gitbox; you gave no login. Write the destination as wv-agent@gitbox.',
      );
    }
  });

  it('leaves malformed URLs to the host check and continues checking valid ones', () => {
    const urls = ['https://h/r.git', 'ext::sh -c x', '', 'ssh://'];
    expect(destinationLoginRefusal({
      kind: 'git',
      destination: 'wv-agent@h',
      urls,
    }, ['wv-agent@h'])).toBeNull();
    expect(destinationLoginRefusal({
      kind: 'git',
      destination: 'wv-agent@h',
      urls: [...urls, 'opc@h:r.git'],
    }, ['wv-agent@h'])).toBe(
      'Refused: this key is set up for wv-agent@h; you connected as opc@h.',
    );
  });

  it('does not throw on non-text parts received at runtime', () => {
    const junk = [null, 42, {}] as unknown as string[];
    expect(destinationLoginRefusal({
      kind: 'git',
      destination: 'wv-agent@h',
      urls: junk,
    }, ['wv-agent@h'])).toBeNull();
    expect(destinationLoginRefusal({
      kind: 'rsync',
      destination: null as unknown as string,
      rsyncArgs: junk,
    }, ['wv-agent@h'])).toBeNull();
  });
});

describe('entry login descriptions', () => {
  it('describes everyday and admin logins and names the everyday partner', () => {
    const everyday = {
      id: 'everyday-id',
      secret_name: 'Oracle key · everyday',
      entry_mode: 'BROKER_SSH_AGENT',
      ssh_logins: sshLoginsOf(['h', 'wv-agent@h']),
    };
    const admin = { ssh_logins: sshLoginsOf(['h', 'opc@h']) };

    expect(describeLogins(everyday.ssh_logins)).toBe(' · as wv-agent@h');
    expect(describeLogins(admin.ssh_logins) + everydayPartners(admin, [everyday])).toBe(
      ' · as opc@h; for reads use "Oracle key · everyday" [everyday-id] as wv-agent@h',
    );
  });

  it('adds nothing for host-only keys', () => {
    const hostOnly = { ssh_logins: sshLoginsOf(['h']) };
    expect(describeLogins(hostOnly.ssh_logins)).toBe('');
    expect(everydayPartners(hostOnly, [{
      id: 'everyday-id',
      secret_name: 'Everyday',
      entry_mode: 'BROKER_SSH_AGENT',
      ssh_logins: ['wv-agent@h'],
    }])).toBe('');
  });

  it('shows at most five logins and counts the remainder', () => {
    const logins = ['a@h', 'b@h', 'c@h', 'd@h', 'e@h', 'f@h', 'g@h'];
    expect(describeLogins(logins.slice(0, 5))).toBe(' · as a@h, b@h, c@h, d@h, e@h');
    expect(describeLogins(logins.slice(0, 6))).toBe(
      ' · as a@h, b@h, c@h, d@h, e@h and 1 more',
    );
    expect(describeLogins(logins)).toBe(
      ' · as a@h, b@h, c@h, d@h, e@h and 2 more',
    );
  });

  it('excludes admin keys, other modes, missing modes, and unrelated hosts', () => {
    expect(everydayPartners({ ssh_logins: ['opc@h'] }, [
      {
        id: 'admin',
        secret_name: 'Admin',
        admin_access: true,
        entry_mode: 'BROKER_SSH_AGENT',
        ssh_logins: ['root@h'],
      },
      {
        id: 'other-mode',
        secret_name: 'Other mode',
        entry_mode: 'BROKER_HTTP',
        ssh_logins: ['user@h'],
      },
      {
        id: 'no-mode',
        secret_name: 'No mode',
        ssh_logins: ['user@h'],
      },
      {
        id: 'other-host',
        secret_name: 'Other host',
        entry_mode: 'BROKER_SSH_AGENT',
        ssh_logins: ['user@elsewhere'],
      },
      {
        id: 'host-only',
        secret_name: 'Host only',
        entry_mode: 'BROKER_SSH_AGENT',
        ssh_logins: ['h'],
      },
    ])).toBe('');
  });

  it('lists partners by admin host, entry, and login order without duplicate logins', () => {
    expect(everydayPartners({ ssh_logins: ['opc@h', 'root@other', 'root@h'] }, [
      {
        id: 'one',
        secret_name: 'First',
        admin_access: false,
        entry_mode: 'BROKER_SSH_AGENT',
        ssh_logins: ['deploy@other', 'wv-agent@h', 'deploy@h', 'wv-agent@h'],
      },
      {
        id: 'two',
        secret_name: 'Second',
        entry_mode: 'BROKER_SSH_AGENT',
        ssh_logins: ['reader@h'],
      },
    ])).toBe(
      '; for reads use "First" [one] as wv-agent@h or "First" [one] as deploy@h or "Second" [two] as reader@h or "First" [one] as deploy@other',
    );
  });

  it('handles missing login metadata', () => {
    expect(everydayPartners({}, [])).toBe('');
    expect(everydayPartners({ ssh_logins: ['opc@h'] }, [{
      id: 'one',
      secret_name: 'No setup',
      entry_mode: 'BROKER_SSH_AGENT',
    }])).toBe('');
  });
});

describe('permissionDeniedHint', () => {
  it('explains exit 255 with a publickey denial and names the destination', () => {
    expect(permissionDeniedHint(
      255,
      'opc@h: Permission denied (publickey).\n',
      'opc@h',
    )).toBe(
      'The server refused the key for opc@h. Use the destination shown for this key in vault_entries_list; an everyday key and an admin key on the same server usually log in as different users.',
    );
    expect(permissionDeniedHint(
      255,
      'Permission denied (publickey,password).',
      'wv-agent@h',
    )).toContain('The server refused the key for wv-agent@h.');
  });

  it('does not add a hint for other exits or errors', () => {
    expect(permissionDeniedHint(1, 'Permission denied (publickey).', 'opc@h')).toBeNull();
    expect(permissionDeniedHint(0, 'Permission denied (publickey).', 'opc@h')).toBeNull();
    expect(permissionDeniedHint(255, 'Connection refused', 'opc@h')).toBeNull();
    expect(permissionDeniedHint(255, 'Permission denied (password).', 'opc@h')).toBeNull();
    expect(permissionDeniedHint(255, '', 'opc@h')).toBeNull();
  });
});

describe('review r1 F1: a login is enforced whatever the case of its host', () => {
  it('[h, wv-agent@H] refuses opc@h and allows wv-agent@h', () => {
    expect(destinationLoginRefusal({ kind: 'ssh', destination: 'opc@h' }, ['h', 'wv-agent@H'])).toContain('you connected as opc@h');
    expect(destinationLoginRefusal({ kind: 'ssh', destination: 'wv-agent@h' }, ['h', 'wv-agent@H'])).toBeNull();
    expect(destinationLoginRefusal({ kind: 'rsync', destination: 'wv-agent@h', rsyncArgs: ['a', 'opc@H:/b'] }, ['h', 'wv-agent@h'])).toContain('opc@H');
  });
});
