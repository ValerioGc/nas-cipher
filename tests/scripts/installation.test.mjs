import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { fakeCommand, INSTALLATION, run, workspace } from './helpers.mjs';

const scripts = ['install.sh', 'scripts/check.sh', 'scripts/uninstall.sh'].map((name) =>
  join(INSTALLATION, name),
);

let temp;
let binary;

beforeEach(() => {
  temp = workspace();
  binary = join(temp.path, 'nas-cipher');
  writeFileSync(binary, '');
});

afterEach(() => temp.remove());

/** PATH with a systemctl that answers `active` with `state` and writes down every other call. */
function systemd(state) {
  fakeCommand(
    temp.path,
    'systemctl',
    `if [[ $1 == is-active ]]; then [[ ${state} == active ]]; else printf '%s\\n' "$*" >> "${join(temp.path, 'calls')}"; fi`,
  );
  return { PATH: `${temp.path}:${process.env.PATH}` };
}

describe('the installation scripts', () => {
  for (const script of scripts) {
    it(`${script} parses, stops on an unset variable and explains itself`, () => {
      execFileSync('bash', ['-n', script]);
      const source = readFileSync(script, 'utf8');
      const lines = source.split('\n');

      assert.match(source, /^set -[eu]*u[eo]*/m);
      assert.equal(lines[0], '#!/usr/bin/env bash');
      assert.ok(lines.slice(1, 12).filter((line) => line.startsWith('#')).length > 0);
    });
  }

  it('installs only files that are in the package', () => {
    const install = readFileSync(join(INSTALLATION, 'install.sh'), 'utf8');
    const referenced = [...install.matchAll(/\$here\/([\w./@-]+)/g)]
      .map(([, path]) => path)
      .filter((path) => path !== 'bin/nas-cipher');

    assert.ok(referenced.length > 0);
    for (const path of referenced) {
      assert.ok(existsSync(join(INSTALLATION, path)), `install.sh copies ${path}`);
    }
  });
});

describe('install.sh', () => {
  const dryRun = (args = [], env = systemd('inactive')) =>
    run(join(INSTALLATION, 'install.sh'), { args: ['--dry-run', ...args, binary], env });

  it('changes nothing in a dry run, and says so', () => {
    const result = dryRun();

    assert.equal(result.code, 0);
    assert.match(result.output, /Dry run: no change will be applied\./);
    for (const line of result.stdout.split('\n').filter((l) => /^\s+\[dry run\]/.test(l))) {
      assert.match(line, /\[dry run\] (install|systemctl|groupadd --system nas-cipher|touch)\b/);
    }
  });

  it('installs the binary, the unit and the tools, and leaves the engine off', () => {
    const { stdout } = dryRun();

    assert.match(stdout, /\/usr\/local\/bin\/nas-cipher/);
    assert.match(stdout, /\/etc\/systemd\/system\/nas-cipher\.service/);
    assert.match(stdout, /\/usr\/local\/lib\/nas-cipher\/check\.sh/);
    assert.match(stdout, /\/usr\/local\/lib\/nas-cipher\/uninstall\.sh/);
    assert.match(stdout, /\[dry run\] systemctl daemon-reload/);
    assert.doesNotMatch(stdout, /systemctl (enable|restart|start)/);
    assert.match(stdout, /installed, not enabled/);
    assert.match(stdout, /turn off: +sudo systemctl disable --now nas-cipher/);
  });

  it('turns the engine on with --enable', () => {
    const { code, stdout } = dryRun(['--enable']);

    assert.equal(code, 0);
    assert.match(stdout, /\[dry run\] systemctl enable nas-cipher/);
    assert.match(stdout, /\[dry run\] systemctl restart nas-cipher/);
  });

  it('starts a running engine again on the new binary without enabling it', () => {
    const { stdout } = dryRun([], systemd('active'));

    assert.match(stdout, /\[dry run\] systemctl restart nas-cipher/);
    assert.doesNotMatch(stdout, /systemctl enable/);
  });

  it('makes the group of the socket before the unit that names it', () => {
    const { stdout } = dryRun();
    const group = stdout.search(/group nas-cipher already there|groupadd --system nas-cipher/);

    assert.ok(group >= 0);
    assert.ok(group < stdout.indexOf('/etc/systemd/system/nas-cipher.service'));
  });

  it('never touches the keys', () => {
    for (const line of dryRun(['--enable']).stdout.split('\n').filter((l) => l.includes('[dry run]'))) {
      assert.doesNotMatch(line, /\/var\/lib|keys/);
    }
  });

  it('refuses to go on without a binary, and an option it does not know', () => {
    const missing = run(join(INSTALLATION, 'install.sh'), {
      args: ['--dry-run', join(temp.path, 'nothing')],
    });
    assert.notEqual(missing.code, 0);
    assert.match(missing.output, /binary not found/);

    const unknown = run(join(INSTALLATION, 'install.sh'), { args: ['--wipe-everything'] });
    assert.equal(unknown.code, 2);
    assert.match(unknown.output, /unknown option/);
  });
});

describe('check.sh', () => {
  it('reports what is missing, and fails', () => {
    fakeCommand(temp.path, 'systemctl', 'exit 3');
    fakeCommand(temp.path, 'getent', 'exit 2');
    const { code, output } = run(join(INSTALLATION, 'scripts/check.sh'), {
      env: { PATH: `${temp.path}:${process.env.PATH}` },
    });

    assert.equal(code, 1);
    assert.match(output, /\[KO\] {3}group nas-cipher missing/);
    assert.match(output, /\[--\] {3}not enabled, the security center turns it on/);
    assert.match(output, /\[--\] {3}service not running/);
  });
});

describe('uninstall.sh', () => {
  const source = readFileSync(join(INSTALLATION, 'scripts/uninstall.sh'), 'utf8');

  /** The section that stops the engine, run with a systemctl that knows the unit or not. */
  function service(loadState) {
    const section = source.slice(
      source.indexOf('load=$(systemctl show "$NAME.service"'),
      source.indexOf('rm -rf /run/nas-cipher'),
    );
    const script = join(temp.path, 'service.sh');
    writeFileSync(script, `set -euo pipefail\nNAME=nas-cipher\n${section}`);
    fakeCommand(
      temp.path,
      'systemctl',
      `if [[ $1 == show ]]; then echo ${loadState}; else printf '%s\\n' "$*" >> "${join(temp.path, 'calls')}"; fi`,
    );
    fakeCommand(temp.path, 'rm', ':');
    return run(script, { env: { PATH: `${temp.path}:${process.env.PATH}` } });
  }

  it('stops, disables and removes the unit when systemd knows it', () => {
    const result = service('loaded');

    assert.equal(result.code, 0);
    assert.match(result.output, /stopped, disabled and unit removed/);
    assert.match(readFileSync(join(temp.path, 'calls'), 'utf8'), /disable --now nas-cipher\.service/);
  });

  it('says the engine was not installed when systemd does not know its unit', () => {
    const result = service('not-found');

    assert.equal(result.code, 0);
    assert.match(result.output, /it was not installed/);
  });

  it('removes the group only when the installation made it', () => {
    assert.match(
      source,
      /if \[\[ -f \$TOOLS_DIR\/group-created \]\] && getent group "\$GROUP" >\/dev\/null; then\n\s+groupdel "\$GROUP"/,
    );
  });

  it('keeps the keys unless asked, and asks before deleting them', () => {
    const purge = source.slice(source.indexOf('if $purge; then'));
    assert.match(
      purge,
      /if \$confirmed; then\n\s+answer=delete\n\s+else\n\s+read -r -p "   Type 'delete' to confirm: " answer\n\s+fi/,
    );
    assert.match(purge, /with the 24 words of the recovery key/);
    assert.match(purge, /the keys stay/);
  });

  it('refuses an option it does not know', () => {
    const { code, output } = run(join(INSTALLATION, 'scripts/uninstall.sh'), {
      args: ['--everything'],
    });

    assert.equal(code, 2);
    assert.match(output, /unknown option --everything/);
  });
});

describe('the unit', () => {
  const unit = readFileSync(join(INSTALLATION, 'files/nas-cipher.service'), 'utf8')
    .split('\n')
    .filter((line) => !line.startsWith('#'))
    .join('\n');

  it('runs the engine as a dynamic user, without network, on the data disks only', () => {
    for (const line of [
      'ExecStartPre=+/usr/bin/install -d -m 0770 -o nas-os -g nas-cipher /run/nas-cipher',
      'ExecStart=/usr/local/bin/nas-cipher serve --listen /run/nas-cipher/cipher.sock --keys /var/lib/nas-cipher/keys --root /srv/storage',
      'DynamicUser=yes',
      'User=nas-cipher-engine\n',
      'SupplementaryGroups=nas-cipher nas-storage',
      'StateDirectory=nas-cipher',
      'StateDirectoryMode=0700',
      'ReadWritePaths=-/run/nas-cipher -/srv/storage',
      'PrivateNetwork=yes',
      'RestrictAddressFamilies=AF_UNIX\n',
      'CapabilityBoundingSet=\n',
      'ProtectSystem=strict',
      'WantedBy=multi-user.target',
    ]) {
      assert.ok(unit.includes(line), line);
    }
  });

  it('names its dynamic user unlike the group install.sh makes, or systemd refuses to start it', () => {
    const [, group] = readFileSync(join(INSTALLATION, 'install.sh'), 'utf8').match(/^readonly GROUP=(.+)$/m);
    const [, user] = unit.match(/^User=(.+)$/m);

    assert.notEqual(user, group);
  });
});
