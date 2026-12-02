import { describe, it, expect } from 'vitest';
import { checkRsyncOptions, checkSshDestination } from '../src/ssh-agent.js';

const ALLOW = ['good.example'];
const rsync = (rsyncArgs: string[]) => ({ kind: 'rsync' as const, destination: 'good.example', rsyncArgs });

// Every option our own deploys and copies have used through vault_ssh_exec (from session history).
const USED = ['--checksum', '--chmod=D700,F600', '--chmod=D755,F644', '--chmod=F600', '--chmod=F644', '--chmod=F664',
  '--chmod=F755', '--delete', '--files-from=/tmp/x/scratchpad/deploy-181.txt', '--itemize-changes', '--mkpath',
  '--out-format=%i %n', '--out-format=%n', '--relative', '--stats', '-a', '-aR', '-av', '-i', '-rc', '-rcn', '-rlpt',
  '-rlptn', '-rtv', '-t'];

describe('rsync option allowlist (step 1 R1)', () => {
  it('accepts every option our real deploys have used', () => {
    for (const o of USED) expect(checkRsyncOptions([o, './a', 'good.example:/b'])).toBeNull();
    expect(checkSshDestination(rsync(['-a', '--files-from=/tmp/list.txt', '--relative', '--chmod=F644', '.', 'opc@good.example:/srv/app/']), ALLOW).ok).toBe(true);
  });

  const refused: Array<[string, string[]]> = [
    ['-e', ['-e', 'ssh -o ProxyCommand=x', './a', 'good.example:/b']],
    ['-e in a bundle', ['-ave', 'sh', './a', 'good.example:/b']],
    ['--rsh=', ['--rsh=ssh -F /dev/null', './a', 'good.example:/b']],
    ['--rsync-path=', ['-a', '--rsync-path=rm -rf ~; rsync', './a', 'good.example:/b']],
    ['-M', ['-M--fake-super', './a', 'good.example:/b']],
    ['--remote-option', ['--remote-option=--log-file=/x', './a', 'good.example:/b']],
    ['--server', ['--server', '--sender', '.', 'x']],
    ['--daemon', ['--daemon']],
    ['--config', ['--config=/tmp/c']],
    ['--password-file', ['--password-file=/tmp/p', './a', 'good.example:/b']],
    ['remote files-from', ['--files-from=good.example:/etc/list', '.', 'good.example:/b']],
    ['bare valued option', ['--files-from', '/tmp/list', '.', 'good.example:/b']],
    ['upper-case trick', ['--RSYNC-PATH=x', './a', 'good.example:/b']],
    ['remove-source-files', ['--remove-source-files', 'good.example:/b', './a']],
    ['delete-excluded (review r1 F2)', ['-a', '--delete', '--delete-excluded', '--exclude=k', './a', 'good.example:/b']],
    ['inplace', ['--inplace', './a', 'good.example:/b']],
  ];
  for (const [name, args] of refused) {
    it(`refuses ${name} before any connection`, () => {
      const r = checkSshDestination(rsync(args), ALLOW);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error).toMatch(/^Refused:/);
    });
  }

  it('treats everything after -- as paths', () => {
    expect(checkRsyncOptions(['-a', '--', '-e-looking-file', 'good.example:/b'])).toBeNull();
  });

  it('the refusal lists what is allowed', () => {
    expect(checkRsyncOptions(['--rsh=x'])).toMatch(/Allowed: .*--files-from=VALUE/);
  });
});
