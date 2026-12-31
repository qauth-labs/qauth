/**
 * `image-app-files.mjs` finds what it is there to find (#1844). That it passes
 * on the images is CI's to show, in the jobs that build them: here no file can
 * belong to another user.
 */
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const SCRIPT = readFileSync(join(import.meta.dirname, 'image-app-files.mjs'));

/** The script on `directory`, given to Node on standard input as CI gives it. */
function check(directory: string) {
  const { status, stderr } = spawnSync(
    process.execPath,
    ['--input-type=module', '-', directory],
    { input: SCRIPT, encoding: 'utf8' }
  );
  return { status, problems: stderr.trimEnd().split('\n') };
}

describe('image-app-files.mjs', () => {
  let app = '';

  beforeEach(() => {
    app = mkdtempSync(join(tmpdir(), 'image-app-files-'));
    mkdirSync(join(app, 'server'));
    writeFileSync(join(app, 'server/index.mjs'), 'the program');
  });

  afterEach(() => {
    chmodSync(join(app, 'server'), 0o755);
    rmSync(app, { recursive: true, force: true });
  });

  it('names each file that can be changed and each directory that takes a new one, and changes nothing', () => {
    const { status, problems } = check(app);
    expect(status).toBe(1);
    expect(problems).toEqual(
      expect.arrayContaining([
        `${app}: a file can be created in it`,
        `${app}/server: a file can be created in it`,
        `${app}/server/index.mjs: can be changed`,
      ])
    );
    expect(readFileSync(join(app, 'server/index.mjs'), 'utf8')).toBe(
      'the program'
    );
    expect(readdirSync(app)).toEqual(['server']);
    expect(readdirSync(join(app, 'server'))).toEqual(['index.mjs']);
  });

  it('names a file the user owns, which a mode alone does not protect', () => {
    chmodSync(join(app, 'server/index.mjs'), 0o444);
    chmodSync(join(app, 'server'), 0o555);
    const { status, problems } = check(app);
    expect(status).toBe(1);
    expect(problems).toEqual(
      expect.arrayContaining([
        `${app}/server: belongs to this user`,
        `${app}/server/index.mjs: belongs to this user`,
      ])
    );
  });

  it('fails on a directory that holds no program', () => {
    rmSync(join(app, 'server/index.mjs'));
    expect(check(app).problems).toContain(`${app}: holds no file`);
    expect(check(join(app, 'missing')).status).not.toBe(0);
  });
});
