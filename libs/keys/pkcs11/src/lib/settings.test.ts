import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';

import type { KekWarning } from '@qauth-labs/server-keys/custody';
import { InvalidConfigurationError } from '@qauth-labs/shared-errors';
import { afterAll, describe, expect, it } from 'vitest';

import { readPinFile } from './pin-file';
import { readPkcs11Settings } from './settings';

const dir = mkdtempSync(join(tmpdir(), 'qauth-pkcs11-settings-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
let next = 0;

function file(content: string | Buffer, mode = 0o600): string {
  const path = join(dir, `file-${next++}`);
  writeFileSync(path, content);
  chmodSync(path, mode);
  return path;
}

const PIN = 'pin-7c41-SECRET';
const MODULE = file('a stand-in for a PKCS#11 library', 0o755);

const SETTINGS = {
  KEK_PKCS11_MODULE: MODULE,
  KEK_PKCS11_SLOT: '0',
  KEK_PKCS11_KEY_LABEL: 'qauth-kek',
  KEK_PKCS11_PIN_PATH: file(`${PIN}\n`),
};

function read(env: Record<string, string>, warnings: KekWarning[] = []) {
  return readPkcs11Settings(env, (warning) => warnings.push(warning));
}

function refusal(run: () => unknown): InvalidConfigurationError {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(InvalidConfigurationError);
    return error as InvalidConfigurationError;
  }
  throw new Error('expected an InvalidConfigurationError');
}

const posix = process.platform !== 'win32';

describe('the PKCS#11 settings', () => {
  it('reads the library, slot, label and PIN file, with AES-GCM by default', () => {
    const warnings: KekWarning[] = [];

    expect(read(SETTINGS, warnings)).toEqual({
      modulePath: MODULE,
      slot: 0n,
      keyLabel: 'qauth-kek',
      pinPath: SETTINGS.KEK_PKCS11_PIN_PATH,
      mechanism: 'aes-gcm',
    });
    expect(warnings).toEqual([]);
  });

  it('keeps no PIN in what it returns', () => {
    expect(
      inspect(read(SETTINGS), { depth: Infinity, showHidden: true })
    ).not.toContain(PIN);
  });

  it.each([
    ['1', 1n],
    ['  42 ', 42n],
    ['0x2a', 42n],
    ['0X7FFF0001', 0x7fff0001n],
    ['18446744073709551615', 2n ** 64n - 1n],
  ])('reads the slot %j', (value, slot) => {
    expect(read({ ...SETTINGS, KEK_PKCS11_SLOT: value }).slot).toBe(slot);
  });

  it.each([
    '-1',
    '1.5',
    'slot-1',
    '18446744073709551616',
    '0x',
    '0x10000000000000000',
    '1e3',
  ])('refuses the slot %j', (value) => {
    const error = refusal(() => read({ ...SETTINGS, KEK_PKCS11_SLOT: value }));
    expect(error.message).toMatch(/^KEK_PKCS11_SLOT must be the ID of a slot/);
    expect(error.details).toEqual({
      variable: 'KEK_PKCS11_SLOT',
      value: value.trim(),
    });
  });

  it.each(['aes-gcm', 'aes-key-wrap'])(
    'reads the mechanism %s',
    (mechanism) => {
      expect(
        read({ ...SETTINGS, KEK_PKCS11_MECHANISM: mechanism }).mechanism
      ).toBe(mechanism);
    }
  );

  it('refuses another mechanism', () => {
    const error = refusal(() =>
      read({ ...SETTINGS, KEK_PKCS11_MECHANISM: 'aes-cbc' })
    );
    expect(error.message).toMatch(
      /^KEK_PKCS11_MECHANISM must be aes-gcm or aes-key-wrap/
    );
  });

  it.each([
    'KEK_PKCS11_MODULE',
    'KEK_PKCS11_SLOT',
    'KEK_PKCS11_KEY_LABEL',
    'KEK_PKCS11_PIN_PATH',
  ])('needs %s, and counts a blank one as missing', (variable) => {
    for (const value of [undefined, '', '   ']) {
      const env: Record<string, string> = { ...SETTINGS };
      if (value === undefined) delete env[variable];
      else env[variable] = value;
      const error = refusal(() => read(env));
      expect(error.message).toMatch(
        new RegExp(`^KEK_PROVIDER=pkcs11 needs ${variable}: `)
      );
      expect(error.details).toEqual({ variable });
    }
  });

  it('refuses a label that is too long or holds a control character', () => {
    for (const value of ['k'.repeat(65), 'qauth\nkek', 'qauth\u0085kek']) {
      const error = refusal(() =>
        read({ ...SETTINGS, KEK_PKCS11_KEY_LABEL: value })
      );
      expect(error.message).toMatch(
        /^KEK_PKCS11_KEY_LABEL must be a key label of at most 64/
      );
    }
    expect(
      read({ ...SETTINGS, KEK_PKCS11_KEY_LABEL: 'k'.repeat(64) }).keyLabel
    ).toHaveLength(64);
  });

  it('needs the library as an absolute path to a regular file', () => {
    expect(
      refusal(() => read({ ...SETTINGS, KEK_PKCS11_MODULE: 'libsofthsm2.so' }))
        .message
    ).toMatch(/must be an absolute path/);
    expect(
      refusal(() => read({ ...SETTINGS, KEK_PKCS11_MODULE: dir })).message
    ).toMatch(/must name a regular file/);
    expect(
      refusal(() =>
        read({ ...SETTINGS, KEK_PKCS11_MODULE: join(dir, 'missing.so') })
      ).message
    ).toMatch(/does not exist/);
  });

  it.runIf(posix)('warns when group or others can write the library', () => {
    const warnings: KekWarning[] = [];

    read({ ...SETTINGS, KEK_PKCS11_MODULE: file('library', 0o775) }, warnings);

    expect(warnings).toEqual([
      {
        variable: 'KEK_PKCS11_MODULE',
        message: expect.stringMatching(
          /group or others can write \(mode 775\)/
        ),
      },
    ]);
  });

  it('never reads the PIN from a variable, and never echoes it', () => {
    for (const variable of ['KEK_PKCS11_PIN', 'KEK_PKCS11_USER_PIN']) {
      const error = refusal(() => read({ ...SETTINGS, [variable]: PIN }));
      expect(error.message).toMatch(/never reads the PIN from a variable/);
      expect(error.message).toMatch(/KEK_PKCS11_PIN_PATH/);
      expect(error.details).toEqual({ variables: [variable] });
      expect(
        inspect(error, { depth: Infinity, showHidden: true })
      ).not.toContain(PIN);
    }
  });

  it('refuses any other KEK_PKCS11_* variable, naming it without its value', () => {
    const error = refusal(() =>
      read({
        ...SETTINGS,
        KEK_PKCS11_TOKEN_LABEL: 'secret-ish',
        KEK_PKCS11_LIBRARY: '/x.so',
      })
    );

    expect(error.message).toMatch(
      /^KEK_PROVIDER=pkcs11 reads only KEK_PKCS11_MODULE, /
    );
    expect(error.details).toEqual({
      variables: ['KEK_PKCS11_LIBRARY', 'KEK_PKCS11_TOKEN_LABEL'],
    });
    expect(JSON.stringify(error.details)).not.toContain('secret-ish');
  });

  it('ignores a blank unknown variable, as Compose passes an absent one', () => {
    expect(() => read({ ...SETTINGS, KEK_PKCS11_PIN: '' })).not.toThrow();
  });

  it('warns about each variable of the default provider, which it ignores', () => {
    const warnings: KekWarning[] = [];

    read({ ...SETTINGS, KEK: 'a2V5', KEK_PREVIOUS_PATH: '/k' }, warnings);

    expect(warnings.map((warning) => warning.variable)).toEqual([
      'KEK',
      'KEK_PREVIOUS_PATH',
    ]);
    expect(warnings[0]?.message).toMatch(/does not read it/);
  });
});

describe('the PIN file', () => {
  it('reads the PIN without the whitespace around it', () => {
    expect(
      readPinFile(file(`  ${PIN}\r\n`), 'KEK_PKCS11_PIN_PATH').toString()
    ).toBe(PIN);
    expect(
      readPinFile(file('pässwörd'), 'KEK_PKCS11_PIN_PATH').toString()
    ).toBe('pässwörd');
  });

  it.runIf(posix)('warns when group or others can read it', () => {
    const warnings: KekWarning[] = [];

    read({ ...SETTINGS, KEK_PKCS11_PIN_PATH: file(PIN, 0o640) }, warnings);

    expect(warnings).toEqual([
      {
        variable: 'KEK_PKCS11_PIN_PATH',
        message: expect.stringMatching(
          /group or others can read or write \(mode 640\)/
        ),
      },
    ]);
  });

  it.each([
    ['is empty', '\n \n', /is empty/],
    ['holds two lines', `${PIN}\nsecond-${PIN}\n`, /on one line/],
    ['holds a control character', `${PIN}\u0000`, /no control characters/],
    ['is not UTF-8', Buffer.from([0x70, 0xff, 0x70]), /as UTF-8 text/],
    ['is too long', 'p'.repeat(257), /longer than 256 bytes/],
    ['is too large', 'p'.repeat(5000), /larger than 4096 bytes/],
  ])(
    'refuses a file that %s, without its content',
    (_what, content, message) => {
      const path = file(content);

      const error = refusal(() => readPinFile(path, 'KEK_PKCS11_PIN_PATH'));

      expect(error.message).toMatch(message);
      expect(error.details).toEqual({ variable: 'KEK_PKCS11_PIN_PATH', path });
      expect(
        inspect(error, { depth: Infinity, showHidden: true })
      ).not.toContain(PIN);
    }
  );

  it('refuses a missing file, a directory and a relative path', () => {
    expect(
      refusal(() =>
        read({ ...SETTINGS, KEK_PKCS11_PIN_PATH: join(dir, 'missing-pin') })
      ).message
    ).toMatch(/does not exist/);
    const sub = join(dir, 'a-directory');
    mkdirSync(sub);
    expect(
      refusal(() => read({ ...SETTINGS, KEK_PKCS11_PIN_PATH: sub })).message
    ).toMatch(/must name a regular file/);
    expect(
      refusal(() => read({ ...SETTINGS, KEK_PKCS11_PIN_PATH: 'pin.txt' }))
        .message
    ).toMatch(/must be an absolute path/);
  });
});
