import { randomBytes } from 'node:crypto';
import { inspect } from 'node:util';

import { isKeyCustodyError, type KeyCustodyErrorCode } from '@qauth-labs/server-keys';
import {
  encodeKeyAad,
  type KekProvider,
  type KekWarning,
  KEY_AAD_VERSION,
  type KeyAad,
  runKekProviderContract,
} from '@qauth-labs/server-keys/custody';
import { afterAll, beforeAll, describe, expect, it, type TestContext } from 'vitest';

import { type SoftHsm, startSoftHsm, type TestToken } from '../testing/softhsm';
import { createHsmSession, KEY_SCAN_MAX_AGE_MS } from './hsm';
import { createKekProvider, createPkcs11KekProvider } from './pkcs11-kek-provider';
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

function env(token: TestToken, extra: Record<string, string> = {}): Record<string, string> {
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
  extra: Record<string, string> = {}
): KekProvider {
  const warn = () => undefined;
  return createPkcs11KekProvider({
    settings: readPkcs11Settings(env(token, extra), warn),
    binding: running().binding,
    warn,
    now: () => clock.now,
  });
}

async function expectCode(promise: Promise<unknown>, code: KeyCustodyErrorCode): Promise<Error> {
  const error = await promise.then(
    () => {
      throw new Error(`expected ${code}, but the call succeeded`);
    },
    (reason: unknown) => reason
  );
  expect(isKeyCustodyError(error, code), `expected ${code}, got ${String(error)}`).toBe(true);
  return error as Error;
}

/** Everything an error could show in a log: message, details, causes, own properties. */
function everythingIn(value: unknown): string {
  return [
    inspect(value, { depth: Infinity, showHidden: true, getters: true }),
    JSON.stringify(value, (_key, field: unknown) =>
      field instanceof Error ? { ...field, message: field.message, stack: field.stack } : field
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
  live('wraps with AES-GCM by default, under the key label and its CKA_ID', async () => {
    const dataKey = randomBytes(32);

    const { wrapped, kekRef } = await provider(main).wrap(dataKey, AAD);

    expect(kekRef).toBe(`pkcs11:${KEY}#01`);
    expect(wrapped.length).toBe(AES_GCM_WRAPPED_BYTES);
    expect(wrapped[0]).toBe(FORMAT_AES_GCM);
  });

  live('wraps with AES key wrap when KEK_PKCS11_MECHANISM=aes-key-wrap', async () => {
    const { wrapped } = await provider(main, { KEK_PKCS11_MECHANISM: 'aes-key-wrap' }).wrap(
      randomBytes(32),
      AAD
    );

    expect(wrapped.length).toBe(AES_KEY_WRAP_WRAPPED_BYTES);
    expect(wrapped[0]).toBe(FORMAT_AES_KEY_WRAP);
  });

  for (const mechanism of ['aes-gcm', 'aes-key-wrap'] as const) {
    live(`refuses the wrong associated data (${mechanism})`, async () => {
      const kek = provider(main, { KEK_PKCS11_MECHANISM: mechanism });
      const { wrapped, kekRef } = await kek.wrap(randomBytes(32), AAD);

      for (const other of [
        { ...AAD, kid: 'kid-2' },
        { ...AAD, realmId: '00000000-0000-4000-8000-000000000000' },
        { ...AAD, scopeId: 'scope-1' },
      ]) {
        await expectCode(kek.unwrap(wrapped, other, kekRef), 'KEY_DECRYPTION_FAILED');
      }
    });
  }

  live('unwraps both formats, whichever mechanism it wraps with', async () => {
    const dataKey = randomBytes(32);
    const gcm = await provider(main).wrap(dataKey, AAD);
    const keyWrap = await provider(main, { KEK_PKCS11_MECHANISM: 'aes-key-wrap' }).wrap(
      dataKey,
      AAD
    );

    for (const mechanism of ['aes-gcm', 'aes-key-wrap'] satisfies Pkcs11Mechanism[]) {
      const kek = provider(main, { KEK_PKCS11_MECHANISM: mechanism });
      expect(Buffer.from(await kek.unwrap(gcm.wrapped, AAD, gcm.kekRef))).toEqual(dataKey);
      expect(Buffer.from(await kek.unwrap(keyWrap.wrapped, AAD, keyWrap.kekRef))).toEqual(dataKey);
    }
  });

  live('runs concurrent calls on its one session one at a time', async () => {
    const kek = provider(main);
    const keys = Array.from({ length: 16 }, () => randomBytes(32));

    const wrapped = await Promise.all(keys.map((dataKey) => kek.wrap(dataKey, AAD)));
    const opened = await Promise.all(
      wrapped.map(({ wrapped: bytes, kekRef }) => kek.unwrap(bytes, AAD, kekRef))
    );

    expect(opened.map((bytes) => Buffer.from(bytes))).toEqual(keys);
  });

  live('refuses a kekRef of another label without asking the HSM', async () => {
    const kek = provider(main);
    const { wrapped } = await kek.wrap(randomBytes(32), AAD);

    await expectCode(kek.unwrap(wrapped, AAD, 'pkcs11:another-kek#01'), 'KEK_UNKNOWN_REF');
    await expectCode(
      kek.unwrap(wrapped, AAD, 'vault:transit/keys/qauth-kek#v1'),
      'KEK_UNKNOWN_REF'
    );
  });

  live('refuses a version the token does not hold', async () => {
    const kek = provider(main);
    const { wrapped } = await kek.wrap(randomBytes(32), AAD);

    await expectCode(kek.unwrap(wrapped, AAD, `pkcs11:${KEY}#09`), 'KEK_UNKNOWN_REF');
  });

  live('is closed for good once closed', async () => {
    const kek = provider(main);
    await kek.wrap(randomBytes(32), AAD);
    await kek.close?.();

    await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_UNAVAILABLE');
  });
});

describe('key versions', () => {
  live('wraps under the highest CKA_ID, and still opens rows of the earlier one', async () => {
    const token = freshToken();
    const clock = { now: 0 };
    const kek = providerAt(token, clock);
    const dataKey = randomBytes(32);
    const first = await kek.wrap(dataKey, AAD);
    expect(first.kekRef).toBe(`pkcs11:${KEY}#01`);

    token.generateKey({ label: KEY, id: '02' });
    // Not picked up before the next scan.
    expect((await kek.wrap(randomBytes(32), AAD)).kekRef).toBe(`pkcs11:${KEY}#01`);
    clock.now += KEY_SCAN_MAX_AGE_MS;
    const second = await kek.wrap(dataKey, AAD);

    expect(second.kekRef).toBe(`pkcs11:${KEY}#02`);
    expect(Buffer.from(await kek.unwrap(first.wrapped, AAD, first.kekRef))).toEqual(dataKey);
    expect(Buffer.from(await kek.unwrap(second.wrapped, AAD, second.kekRef))).toEqual(dataKey);
    // A row under one version does not open under the other.
    await expectCode(kek.unwrap(first.wrapped, AAD, `pkcs11:${KEY}#02`), 'KEY_DECRYPTION_FAILED');
  });

  live('finds a version added since its last scan when a row names it', async () => {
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

    expect(Buffer.from(await reader.unwrap(row.wrapped, AAD, row.kekRef))).toEqual(dataKey);
  });

  live('refuses to wrap when the newest version is not an AES-256 key', async () => {
    const token = freshToken();
    token.generateKey({ label: KEY, id: '02', bytes: 16 });
    const kek = provider(token);

    const error = await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
    expect(String(error.cause)).toMatch(/CKA_ID 02\) is not 256 bits long/);
    const health = await kek.health();
    expect(health.ok).toBe(false);
    expect(health.reason).toMatch(/^KEK_ACCESS_DENIED: .*not 256 bits long/);
  });

  live('refuses two keys that share a version', async () => {
    const token = freshToken();
    token.generateKey({ label: KEY, id: '01' });

    const error = await expectCode(provider(token).wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
    expect(String(error.cause)).toMatch(/shares its CKA_ID/);
  });

  live('reports a token without the key', async () => {
    const token = running().createToken(`qauth-empty-${tokens++}`, 'pin-empty-1');

    const health = await provider(token).health();

    expect(health).toMatchObject({ ok: false, provider: 'pkcs11' });
    expect(health.reason).toMatch(/holds no secret key labelled qauth-kek/);
  });

  live(
    'refuses to wrap under a key that can leave the HSM, and warns while unwrapping',
    async () => {
      const token = running().createToken(`qauth-leaky-${tokens++}`, 'pin-leaky-1');
      token.generateKey({ label: KEY, id: '01', extractable: true });
      const warnings: KekWarning[] = [];
      const kek = provider(token, {}, warnings);

      const error = await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
      expect(String(error.cause)).toMatch(/can leave the HSM \(CKA_EXTRACTABLE is true\)/);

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
      session.close();

      expect(Buffer.from(await kek.unwrap(wrapped, AAD, `pkcs11:${KEY}#01`))).toEqual(dataKey);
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
    expect(Buffer.from(await kek.unwrap(wrapped, AAD, kekRef))).toEqual(dataKey);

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

    expect(Buffer.from(await kek.unwrap(wrapped, AAD, kekRef))).toEqual(dataKey);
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
    for (const shown of [kek, health, warnings]) expect(everythingIn(shown)).not.toContain(PIN);
  });

  live('refuses a wrong PIN as access denied, without either PIN in what it reports', async () => {
    const warnings: KekWarning[] = [];
    const pinFile = running().writeFile(`${WRONG}\n`);
    // A token no session of this process is logged in to: a login is the
    // application's, so another session's would let any PIN through.
    const locked = freshToken(PIN);
    locked.dropSessions();
    const kek = provider(locked, { KEK_PKCS11_PIN_PATH: pinFile }, warnings);

    const wrapError = await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
    const unwrapError = await expectCode(
      kek.unwrap(Buffer.alloc(AES_GCM_WRAPPED_BYTES, FORMAT_AES_GCM), AAD, `pkcs11:${KEY}#01`),
      'KEK_ACCESS_DENIED'
    );
    const health = await kek.health();

    expect(String(wrapError.cause)).toMatch(/C_Login returned CKR_PIN_INCORRECT/);
    expect(health).toMatchObject({ ok: false, provider: 'pkcs11' });
    expect(health.reason).toBe('KEK_ACCESS_DENIED: C_Login returned CKR_PIN_INCORRECT');
    for (const shown of [wrapError, unwrapError, health, warnings, kek]) {
      const text = everythingIn(shown);
      expect(text).not.toContain(WRONG);
      expect(text).not.toContain(PIN);
    }
  });
});

describe('a setting the HSM refuses', () => {
  live('a slot that does not exist is access denied', async () => {
    const kek = provider(main, { KEK_PKCS11_SLOT: '4242' });

    const error = await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
    expect(String(error.cause)).toMatch(/CKR_SLOT_ID_INVALID/);
  });

  live('a file that is not a PKCS#11 library is access denied', async () => {
    const notALibrary = running().writeFile('not a library\n', 0o644);
    const kek = provider(main, { KEK_PKCS11_MODULE: notALibrary });

    const error = await expectCode(kek.wrap(randomBytes(32), AAD), 'KEK_ACCESS_DENIED');
    expect(String(error.cause)).toMatch(/^Pkcs11CallError: load failed/);
  });
});
