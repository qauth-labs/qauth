import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { inspect } from 'node:util';

import {
  isKeyCustodyError,
  type KeyCustodyErrorCode,
} from '@qauth-labs/server-keys';
import {
  encodeKeyAad,
  type KekProvider,
  type KekWarning,
  KEY_AAD_VERSION,
  type KeyAad,
  runKekProviderContract,
} from '@qauth-labs/server-keys/custody';
import {
  afterAll,
  beforeAll,
  describe,
  expect,
  it,
  type TestContext,
  vi,
} from 'vitest';

import { type SoftHsm, startSoftHsm, type TestToken } from '../testing/softhsm';
import { createHsmSession, KEY_SCAN_MAX_AGE_MS, OPEN_BACKOFF_MS } from './hsm';
import {
  createKekProvider,
  createPkcs11KekProvider,
} from './pkcs11-kek-provider';
import { type Pkcs11Mechanism, readPkcs11Settings } from './settings';
import {
  AES_GCM_WRAPPED_BYTES,
  AES_KEY_WRAP_WRAPPED_BYTES,
  FORMAT_AES_GCM,
  FORMAT_AES_KEY_WRAP,
  wrapDataKey,
} from './wrapping';

/**
 * The provider against SoftHSM (#579): the KEK provider contract over both
 * mechanisms, key versions, a dropped session and the PIN.
 *
 * Needs SoftHSM's library and the built binding; skips locally without them
 * and fails on CI (`../testing/softhsm.ts`).
 */

const KEY = 'qauth-kek';

const AAD: KeyAad = Object.freeze({
  realmId: '7b0e9a52-6f7c-4c55-9e43-2d7f1c0a9b11',
  purpose: 'token_signing',
  scopeId: null,
  kid: 'kid-1',
  algorithm: 'EdDSA',
  version: KEY_AAD_VERSION,
});

let hsm: SoftHsm | undefined;
/** The contract's token: one AES-256 key, version 01. */
let main: TestToken;

function running(): SoftHsm {
  if (hsm === undefined) throw new Error('SoftHSM is not running');
  return hsm;
}

/** `it`, skipped without SoftHSM; the contract kit registers its cases through it. */
function live(name: string, test: () => Promise<void>, timeout?: number): void {
  it(
    name,
    async (context: TestContext) => {
      if (hsm === undefined) context.skip();
      await test();
    },
    timeout
  );
}

function env(
  token: TestToken,
  extra: Record<string, string> = {}
): Record<string, string> {
  return {
    KEK_PKCS11_MODULE: running().modulePath,
    KEK_PKCS11_SLOT: token.slot.toString(),
    KEK_PKCS11_KEY_LABEL: KEY,
    KEK_PKCS11_PIN_PATH: token.pinFile,
    ...extra,
  };
}

function provider(
  token: TestToken,
  extra: Record<string, string> = {},
  warnings: KekWarning[] = []
): KekProvider {
  return createKekProvider({
    env: env(token, extra),
    warn: (warning) => warnings.push(warning),
  }) as KekProvider;
}

/** A provider on a clock the test moves. */
function providerAt(
  token: TestToken,
  clock: { now: number },
  extra: Record<string, string> = {},
  warnings: KekWarning[] = []
): KekProvider {
  const warn = (warning: KekWarning) => warnings.push(warning);
  return createPkcs11KekProvider({
    settings: readPkcs11Settings(env(token, extra), warn),
    binding: running().binding,
    warn,
    now: () => clock.now,
  });
}

async function expectCode(
  promise: Promise<unknown>,
  code: KeyCustodyErrorCode
): Promise<Error> {
  const error = await promise.then(
    () => {
      throw new Error(`expected ${code}, but the call succeeded`);
    },
    (reason: unknown) => reason
  );
  expect(
    isKeyCustodyError(error, code),
    `expected ${code}, got ${String(error)}`
  ).toBe(true);
  return error as Error;
}

/** Everything an error could show in a log: message, details, causes, own properties. */
function everythingIn(value: unknown): string {
  return [
    inspect(value, { depth: Infinity, showHidden: true, getters: true }),
    JSON.stringify(value, (_key, field: unknown) =>
      field instanceof Error
        ? Object.assign({}, field, {
            message: field.message,
            stack: field.stack,
          })
        : field
    ),
    String(value),
  ].join('\n');
}

let tokens = 0;
/** A fresh token with one good AES-256 key, version 01. */
function freshToken(pin = `pin-${tokens}-2741`): TestToken {
  const token = running().createToken(`qauth-test-${tokens++}`, pin);
  token.generateKey({ label: KEY, id: '01' });
  return token;
}

beforeAll(() => {
  hsm = startSoftHsm();
  if (hsm === undefined) return;
  main = freshToken();
});

afterAll(() => {
  hsm?.stop();
});

describe('the KEK provider contract against SoftHSM', () => {
  for (const mechanism of ['aes-gcm', 'aes-key-wrap'] as const) {
    runKekProviderContract({
      name: `pkcs11 (SoftHSM, ${mechanism})`,
      createProvider: () => provider(main, { KEK_PKCS11_MECHANISM: mechanism }),
      describe,
      it: live,
    });
  }
});

describe('pkcs11 against SoftHSM', () => {
  live(
    'wraps with AES-GCM by default, under the key label and its CKA_ID',
    async () => {
      const dataKey = randomBytes(32);

      const { wrapped, kekRef } = await provider(main).wrap(dataKey, AAD);

      expect(kekRef).toBe(`pkcs11:${KEY}#01`);
      expect(wrapped.length).toBe(AES_GCM_WRAPPED_BYTES);
      expect(wrapped[0]).toBe(FORMAT_AES_GCM);
    }
  );

  live(
    'wraps with AES key wrap when KEK_PKCS11_MECHANISM=aes-key-wrap',
    async () => {
      const { wrapped } = await provider(main, {
        KEK_PKCS11_MECHANISM: 'aes-key-wrap',
      }).wrap(randomBytes(32), AAD);

      expect(wrapped.length).toBe(AES_KEY_WRAP_WRAPPED_BYTES);
      expect(wrapped[0]).toBe(FORMAT_AES_KEY_WRAP);
    }
  );

  for (const mechanism of ['aes-gcm', 'aes-key-wrap'] as const) {
    live(`refuses the wrong associated data (${mechanism})`, async () => {
      const kek = provider(main, { KEK_PKCS11_MECHANISM: mechanism });
      const { wrapped, kekRef } = await kek.wrap(randomBytes(32), AAD);

      for (const other of [
        { ...AAD, kid: 'kid-2' },
        { ...AAD, realmId: '00000000-0000-4000-8000-000000000000' },
        { ...AAD, scopeId: 'scope-1' },
      ]) {
        await expectCode(
          kek.unwrap(wrapped, other, kekRef),
          'KEY_DECRYPTION_FAILED'
        );
      }
    });
  }

  live('unwraps both formats, whichever mechanism it wraps with', async () => {
    const dataKey = randomBytes(32);
    const gcm = await provider(main).wrap(dataKey, AAD);
    const keyWrap = await provider(main, {
      KEK_PKCS11_MECHANISM: 'aes-key-wrap',
    }).wrap(dataKey, AAD);

    for (const mechanism of [
      'aes-gcm',
      'aes-key-wrap',
    ] satisfies Pkcs11Mechanism[]) {
      const kek = provider(main, { KEK_PKCS11_MECHANISM: mechanism });
      expect(
        Buffer.from(await kek.unwrap(gcm.wrapped, AAD, gcm.kekRef))
      ).toEqual(dataKey);
      expect(
        Buffer.from(await kek.unwrap(keyWrap.wrapped, AAD, keyWrap.kekRef))
      ).toEqual(dataKey);
    }
  });

  live('runs concurrent calls on its one session one at a time', async () => {
    const kek = provider(main);
    const keys = Array.from({ length: 16 }, () => randomBytes(32));

    const wrapped = await Promise.all(
      keys.map((dataKey) => kek.wrap(dataKey, AAD))
    );
    const opened = await Promise.all(
      wrapped.map(({ wrapped: bytes, kekRef }) =>
        kek.unwrap(bytes, AAD, kekRef)
      )
    );

    expect(opened.map((bytes) => Buffer.from(bytes))).toEqual(keys);
  });

  live('refuses a kekRef of another label without asking the HSM', async () => {
    const kek = provider(main);
    const { wrapped } = await kek.wrap(randomBytes(32), AAD);

    await expectCode(
      kek.unwrap(wrapped, AAD, 'pkcs11:another-kek#01'),
      'KEK_UNKNOWN_REF'
    );
    await expectCode(
      kek.unwrap(wrapped, AAD, 'vault:transit/keys/qauth-kek#v1'),
      'KEK_UNKNOWN_REF'
    );
  });

  live('refuses a version the token does not hold', async () => {
    const kek = provider(main);
    const { wrapped } = await kek.wrap(randomBytes(32), AAD);

    await expectCode(
      kek.unwrap(wrapped, AAD, `pkcs11:${KEY}#09`),
      'KEK_UNKNOWN_REF'
    );
  });

  live('is closed for good once closed', async () => {
    const kek = provider(main);
    await kek.wrap(randomBytes(32), AAD);
    await kek.close?.();

    await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_UNAVAILABLE');
  });
});

describe('key versions', () => {
  live(
    'wraps under the highest CKA_ID, and still opens rows of the earlier one',
    async () => {
      const token = freshToken();
      const clock = { now: 0 };
      const warnings: KekWarning[] = [];
      const kek = providerAt(token, clock, {}, warnings);
      const dataKey = randomBytes(32);
      const first = await kek.wrap(dataKey, AAD);
      expect(first.kekRef).toBe(`pkcs11:${KEY}#01`);

      token.generateKey({ label: KEY, id: '02' });
      // Not picked up before the next scan.
      expect((await kek.wrap(randomBytes(32), AAD)).kekRef).toBe(
        `pkcs11:${KEY}#01`
      );
      clock.now += KEY_SCAN_MAX_AGE_MS;
      const second = await kek.wrap(dataKey, AAD);

      expect(second.kekRef).toBe(`pkcs11:${KEY}#02`);
      // A new wrapping version is announced: a planted key would show here.
      expect(warnings.map((warning) => warning.message)).toEqual([
        expect.stringMatching(/now wrapped under .* CKA_ID 02, no longer 01/),
      ]);
      expect(
        Buffer.from(await kek.unwrap(first.wrapped, AAD, first.kekRef))
      ).toEqual(dataKey);
      expect(
        Buffer.from(await kek.unwrap(second.wrapped, AAD, second.kekRef))
      ).toEqual(dataKey);
      // A row under one version does not open under the other.
      await expectCode(
        kek.unwrap(first.wrapped, AAD, `pkcs11:${KEY}#02`),
        'KEY_DECRYPTION_FAILED'
      );
    }
  );

  live(
    'finds a version added since its last scan when a row names it',
    async () => {
      const token = freshToken();
      const clock = { now: 0 };
      const writer = provider(token);
      const reader = providerAt(token, clock);
      await reader.wrap(randomBytes(32), AAD);

      token.generateKey({ label: KEY, id: '0a' });
      const dataKey = randomBytes(32);
      const row = await writer.wrap(dataKey, AAD);
      expect(row.kekRef).toBe(`pkcs11:${KEY}#0a`);
      clock.now += 60_000;

      expect(
        Buffer.from(await reader.unwrap(row.wrapped, AAD, row.kekRef))
      ).toEqual(dataKey);
    }
  );

  live(
    'refuses to wrap when the newest version is not an AES-256 key',
    async () => {
      const token = freshToken();
      token.generateKey({ label: KEY, id: '02', bytes: 16 });
      const kek = provider(token);

      const error = await expectCode(
        kek.wrap(randomBytes(32), AAD),
        'KEK_ACCESS_DENIED'
      );
      expect(String(error.cause)).toMatch(/CKA_ID 02\) is not 256 bits long/);
      const health = await kek.health();
      expect(health.ok).toBe(false);
      expect(health.reason).toMatch(/^KEK_ACCESS_DENIED: .*not 256 bits long/);
    }
  );

  live('refuses two keys that share a version', async () => {
    const token = freshToken();
    token.generateKey({ label: KEY, id: '01' });

    const error = await expectCode(
      provider(token).wrap(randomBytes(32), AAD),
      'KEK_ACCESS_DENIED'
    );
    expect(String(error.cause)).toMatch(/shares its CKA_ID/);
  });

  live('reports a token without the key', async () => {
    const token = running().createToken(
      `qauth-empty-${tokens++}`,
      'pin-empty-1'
    );

    const health = await provider(token).health();

    expect(health).toMatchObject({ ok: false, provider: 'pkcs11' });
    expect(health.reason).toMatch(/holds no secret key labelled qauth-kek/);
  });

  live(
    'refuses to wrap under a key that can leave the HSM, and warns while unwrapping',
    async () => {
      const token = running().createToken(
        `qauth-leaky-${tokens++}`,
        'pin-leaky-1'
      );
      token.generateKey({ label: KEY, id: '01', extractable: true });
      const warnings: KekWarning[] = [];
      const kek = provider(token, {}, warnings);

      const error = await expectCode(
        kek.wrap(randomBytes(32), AAD),
        'KEK_ACCESS_DENIED'
      );
      expect(String(error.cause)).toMatch(
        /can leave the HSM \(CKA_EXTRACTABLE is true\)/
      );

      // A row wrapped before: made under the key directly.
      const dataKey = randomBytes(32);
      const session = createHsmSession({
        binding: running().binding,
        modulePath: running().modulePath,
        slot: token.slot,
        keyLabel: KEY,
        pinPath: token.pinFile,
        warn: () => undefined,
      });
      const wrapped = await session.run(async (context) => {
        const key = context.unwrappingKey('01');
        if (key === undefined) throw new Error('no key 01');
        return wrapDataKey(context, key, 'aes-gcm', dataKey, encodeKeyAad(AAD));
      });
      await session.close();

      expect(
        Buffer.from(await kek.unwrap(wrapped, AAD, `pkcs11:${KEY}#01`))
      ).toEqual(dataKey);
      expect(warnings.map((warning) => warning.message)).toEqual([
        expect.stringMatching(/CKA_ID 01 can leave the HSM .*Unwraps go on/),
      ]);
    }
  );
});

describe('a dropped session', () => {
  live('is opened again by the next call, which succeeds', async () => {
    const token = freshToken();
    const kek = provider(token);
    const dataKey = randomBytes(32);
    const { wrapped, kekRef } = await kek.wrap(dataKey, AAD);

    token.dropSessions();
    expect(Buffer.from(await kek.unwrap(wrapped, AAD, kekRef))).toEqual(
      dataKey
    );

    token.dropSessions();
    expect((await kek.wrap(dataKey, AAD)).kekRef).toBe(kekRef);
    expect(await kek.health()).toMatchObject({ ok: true, kekRef });
  });

  live('is opened again after the library was finalized under it', async () => {
    const token = freshToken();
    const kek = provider(token);
    const dataKey = randomBytes(32);
    const { wrapped, kekRef } = await kek.wrap(dataKey, AAD);

    running().finalize();

    expect(Buffer.from(await kek.unwrap(wrapped, AAD, kekRef))).toEqual(
      dataKey
    );
  });
});

describe('the PIN', () => {
  const PIN = 'pin-SECRET-73419';
  const WRONG = 'pin-WRONG-91527';
  let token: TestToken;
  beforeAll(() => {
    if (hsm === undefined) return;
    token = freshToken(PIN);
  });

  live('logs in with the PIN file, and shows the PIN nowhere', async () => {
    const warnings: KekWarning[] = [];
    const kek = provider(token, {}, warnings);
    const { wrapped, kekRef } = await kek.wrap(randomBytes(32), AAD);
    await kek.unwrap(wrapped, AAD, kekRef);
    const health = await kek.health();

    expect(health.ok).toBe(true);
    for (const shown of [kek, health, warnings])
      expect(everythingIn(shown)).not.toContain(PIN);
  });

  live(
    'refuses a wrong PIN as access denied, without either PIN in what it reports',
    async () => {
      const warnings: KekWarning[] = [];
      const pinFile = running().writeFile(`${WRONG}\n`);
      // A token no session of this process is logged in to: a login is the
      // application's, so another session's would let any PIN through.
      const locked = freshToken(PIN);
      locked.dropSessions();
      const kek = provider(locked, { KEK_PKCS11_PIN_PATH: pinFile }, warnings);
      const logins = vi.spyOn(running().pkcs11, 'C_Login');

      const wrapError = await expectCode(
        kek.wrap(randomBytes(32), AAD),
        'KEK_ACCESS_DENIED'
      );
      const unwrapError = await expectCode(
        kek.unwrap(
          Buffer.alloc(AES_GCM_WRAPPED_BYTES, FORMAT_AES_GCM),
          AAD,
          `pkcs11:${KEY}#01`
        ),
        'KEK_ACCESS_DENIED'
      );
      const health = await kek.health();

      // One login for the three calls: each try counts against the token.
      expect(logins).toHaveBeenCalledTimes(1);
      logins.mockRestore();
      expect(String(wrapError.cause)).toMatch(
        /C_Login returned CKR_PIN_INCORRECT/
      );
      expect(health).toMatchObject({ ok: false, provider: 'pkcs11' });
      expect(health.reason).toBe(
        'KEK_ACCESS_DENIED: C_Login returned CKR_PIN_INCORRECT'
      );
      for (const shown of [wrapError, unwrapError, health, warnings, kek]) {
        const text = everythingIn(shown);
        expect(text).not.toContain(WRONG);
        expect(text).not.toContain(PIN);
      }
    }
  );
});

describe('a refused PIN', () => {
  live('is not tried again until the PIN file changes', async () => {
    const token = freshToken('pin-RIGHT-5521');
    token.dropSessions();
    const pinFile = running().writeFile('pin-STALE-0042\n');
    const clock = { now: 0 };
    const kek = providerAt(token, clock, { KEK_PKCS11_PIN_PATH: pinFile });
    const logins = vi.spyOn(running().pkcs11, 'C_Login');
    try {
      await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
      clock.now += 60_000;
      const held = await expectCode(
        kek.wrap(randomBytes(32), AAD),
        'KEK_ACCESS_DENIED'
      );
      // A second provider of the process holds back too.
      clock.now += 60_000;
      await expectCode(
        providerAt(token, clock, { KEK_PKCS11_PIN_PATH: pinFile }).wrap(
          randomBytes(32),
          AAD
        ),
        'KEK_ACCESS_DENIED'
      );

      expect(logins).toHaveBeenCalledTimes(1);
      expect(String(held.cause)).toMatch(
        /C_Login returned CKR_PIN_INCORRECT; no new login is tried until the file KEK_PKCS11_PIN_PATH names changes/
      );

      writeFileSync(pinFile, 'pin-RIGHT-5521\n');
      clock.now += 60_000;
      expect((await kek.wrap(randomBytes(32), AAD)).kekRef).toBe(
        `pkcs11:${KEY}#01`
      );
      expect(logins).toHaveBeenCalledTimes(2);
    } finally {
      logins.mockRestore();
    }
  });
});

describe('an HSM that cannot be reached', () => {
  live(
    'is not called again until the backoff ends, which doubles while it fails',
    async () => {
      const clock = { now: 0 };
      const kek = providerAt(main, clock, { KEK_PKCS11_SLOT: '4243' });
      const lists = vi.spyOn(running().pkcs11, 'C_GetSlotList');
      try {
        await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
        await expectCode(
          kek.unwrap(Buffer.alloc(61, 1), AAD, `pkcs11:${KEY}#01`),
          'KEK_ACCESS_DENIED'
        );
        expect(lists).toHaveBeenCalledTimes(1);

        clock.now += OPEN_BACKOFF_MS;
        await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
        expect(lists).toHaveBeenCalledTimes(2);
        clock.now += OPEN_BACKOFF_MS;
        await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
        expect(lists).toHaveBeenCalledTimes(2);
        clock.now += OPEN_BACKOFF_MS;
        await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
        expect(lists).toHaveBeenCalledTimes(3);
      } finally {
        lists.mockRestore();
      }
    }
  );
});

describe('the attributes of the KEK', () => {
  live(
    'refuses a public key, which a session could use without logging in',
    async () => {
      const token = running().createToken(
        `qauth-public-${tokens++}`,
        'pin-public-1'
      );
      token.generateKey({ label: KEY, id: '01', private: false });

      const error = await expectCode(
        provider(token).wrap(randomBytes(32), AAD),
        'KEK_ACCESS_DENIED'
      );
      expect(String(error.cause)).toMatch(
        /is a public object, usable without logging in/
      );
    }
  );

  live(
    'wraps under an imported key, warning that its value has been outside the HSM',
    async () => {
      const token = running().createToken(
        `qauth-imported-${tokens++}`,
        'pin-imported-1'
      );
      token.generateKey({ label: KEY, id: '01', value: randomBytes(32) });
      const warnings: KekWarning[] = [];
      const kek = provider(token, {}, warnings);

      const { wrapped, kekRef } = await kek.wrap(randomBytes(32), AAD);
      await kek.unwrap(wrapped, AAD, kekRef);

      expect(warnings.map((warning) => warning.message)).toEqual([
        expect.stringMatching(
          /CKA_ID 01 has had its value outside the HSM \(CKA_ALWAYS_SENSITIVE is false, CKA_NEVER_EXTRACTABLE is false\)/
        ),
      ]);
    }
  );

  live('refuses a key of another type alone, not the whole label', async () => {
    const token = freshToken();
    token.generateKey({ label: KEY, id: '00', type: 'des3' });
    const dataKey = randomBytes(32);

    const { wrapped, kekRef } = await provider(token).wrap(dataKey, AAD);
    expect(kekRef).toBe(`pkcs11:${KEY}#01`);
    expect(
      Buffer.from(await provider(token).unwrap(wrapped, AAD, kekRef))
    ).toEqual(dataKey);

    token.generateKey({ label: KEY, id: '02', type: 'des3' });
    const error = await expectCode(
      provider(token).wrap(dataKey, AAD),
      'KEK_ACCESS_DENIED'
    );
    expect(String(error.cause)).toMatch(
      /CKA_ID 02\) (is not an AES key|has attributes the token does not give)/
    );
  });
});

describe('a version read before', () => {
  live(
    'is read again after the scan interval, so a key fixed by an operator opens rows again',
    async () => {
      const token = freshToken();
      const clock = { now: 0 };
      const kek = providerAt(token, clock);
      const dataKey = randomBytes(32);
      const { wrapped, kekRef } = await kek.wrap(dataKey, AAD);

      // The same version under a second key: neither can say which one a row needs.
      token.generateKey({ label: KEY, id: '0001' });
      clock.now += KEY_SCAN_MAX_AGE_MS;
      const error = await expectCode(
        kek.unwrap(wrapped, AAD, kekRef),
        'KEK_ACCESS_DENIED'
      );
      expect(String(error.cause)).toMatch(
        /shares its CKA_ID with another key of the label/
      );

      token.destroyKeys(KEY, '0001');
      clock.now += KEY_SCAN_MAX_AGE_MS;
      expect(Buffer.from(await kek.unwrap(wrapped, AAD, kekRef))).toEqual(
        dataKey
      );
    }
  );

  live(
    'is kept when a scan fails on the device, not marked unusable',
    async () => {
      const clock = { now: 0 };
      const kek = providerAt(main, clock);
      const dataKey = randomBytes(32);
      const { wrapped, kekRef } = await kek.wrap(dataKey, AAD);
      const deviceMemory = Object.assign(new Error('CKR_DEVICE_MEMORY'), {
        name: 'Pkcs11Error',
        code: 0x31,
      });
      const pkcs11 = running().pkcs11;
      const read = pkcs11.C_GetAttributeValue.bind(pkcs11);
      // The key IDs read; the device fails on the attributes after them.
      const reads = vi
        .spyOn(pkcs11, 'C_GetAttributeValue')
        .mockImplementation((session, handle, template) => {
          if (template.length === 1) return read(session, handle, template);
          throw deviceMemory;
        });
      try {
        clock.now += KEY_SCAN_MAX_AGE_MS;
        await expectCode(kek.unwrap(wrapped, AAD, kekRef), 'KEK_UNAVAILABLE');
      } finally {
        reads.mockRestore();
      }
      expect(Buffer.from(await kek.unwrap(wrapped, AAD, kekRef))).toEqual(
        dataKey
      );
    }
  );
});

describe('a key-wrap object the token does not destroy', () => {
  live('retires the session, and the call succeeds on a new one', async () => {
    const kek = provider(main, { KEK_PKCS11_MECHANISM: 'aes-key-wrap' });
    const dataKey = randomBytes(32);
    const refused = Object.assign(new Error('CKR_ACTION_PROHIBITED'), {
      name: 'Pkcs11Error',
      code: 0x1b,
    });
    const destroys = vi.spyOn(running().pkcs11, 'C_DestroyObject');
    const closes = vi.spyOn(running().pkcs11, 'C_CloseSession');
    try {
      destroys.mockImplementationOnce(() => {
        throw refused;
      });
      const { wrapped, kekRef } = await kek.wrap(dataKey, AAD);
      expect(closes).toHaveBeenCalledTimes(1);

      destroys.mockImplementationOnce(() => {
        throw refused;
      });
      expect(Buffer.from(await kek.unwrap(wrapped, AAD, kekRef))).toEqual(
        dataKey
      );
      expect(closes).toHaveBeenCalledTimes(2);

      destroys.mockImplementation(() => {
        throw refused;
      });
      const error = await expectCode(kek.wrap(dataKey, AAD), 'KEK_UNAVAILABLE');
      expect(String(error.cause)).toMatch(
        /^Pkcs11SessionRetiredError: C_DestroyObject returned/
      );
    } finally {
      destroys.mockRestore();
      closes.mockRestore();
    }
  });
});

describe('closing', () => {
  live(
    'waits for a call already made, and refuses the calls after it',
    async () => {
      const kek = provider(main);
      const dataKey = randomBytes(32);

      const pending = kek.wrap(dataKey, AAD);
      const closing = kek.close?.();
      const { wrapped, kekRef } = await pending;
      await closing;

      expect(kekRef).toBe(`pkcs11:${KEY}#01`);
      await expectCode(kek.unwrap(wrapped, AAD, kekRef), 'KEK_UNAVAILABLE');
      expect(
        Buffer.from(await provider(main).unwrap(wrapped, AAD, kekRef))
      ).toEqual(dataKey);
    }
  );
});

describe('a setting the HSM refuses', () => {
  live('a slot that does not exist is access denied', async () => {
    const kek = provider(main, { KEK_PKCS11_SLOT: '4242' });

    const error = await expectCode(
      kek.wrap(randomBytes(32), AAD),
      'KEK_ACCESS_DENIED'
    );
    expect(String(error.cause)).toMatch(/CKR_SLOT_ID_INVALID/);
  });

  live('a file that is not a PKCS#11 library is access denied', async () => {
    const notALibrary = running().writeFile('not a library\n', 0o644);
    const kek = provider(main, { KEK_PKCS11_MODULE: notALibrary });

    const error = await expectCode(
      kek.wrap(randomBytes(32), AAD),
      'KEK_ACCESS_DENIED'
    );
    expect(String(error.cause)).toMatch(/^Pkcs11CallError: load failed/);
  });
});
