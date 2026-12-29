import {
  getSignatureBackend,
  resetSignatureBackends,
  type SignatureBackend,
} from '@qauth-labs/core-crypto';
import type { NativeAddonStatus } from '@qauth-labs/crypto-native';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  bootMlDsaBackend,
  MlDsaBackendBootError,
  type MlDsaBackendBootOptions,
  mlDsaBackendReport,
  mlDsaSignatureCount,
  resetMlDsaBackendBoot,
} from './ml-dsa-backend';

/** The ML-DSA-65 backend's boot step (#1196, #1197). */

const DIGEST = 'ab'.repeat(32);
const FILE = 'qauth-crypto-native.linux-x64-musl.node';
const EXPECTED = [FILE, 'qauth-crypto-native.linux-x64.node'];
/** SIGNING_ALGORITHM_MODE=ed25519+ml-dsa-65: EdDSA and both ML-DSA parameter sets (#1198). */
const BOTH: ['EdDSA', 'ML-DSA-65', 'ML-DSA-87'] = [
  'EdDSA',
  'ML-DSA-65',
  'ML-DSA-87',
];
const ML_DSA = ['ML-DSA-65', 'ML-DSA-87'];
const ABSENT: NativeAddonStatus = { state: 'absent', expected: EXPECTED };

function recordingLog() {
  return { info: vi.fn(), warn: vi.fn() };
}

function loaded(integrity: 'verified' | 'unverified'): NativeAddonStatus {
  return {
    state: 'loaded',
    file: FILE,
    digest: DIGEST,
    integrity,
    diagnostics: [],
  };
}

/** A signer process with ML-DSA-65 on and the default setting, unless `overrides` say otherwise. */
function options(
  overrides: Partial<MlDsaBackendBootOptions> = {}
): MlDsaBackendBootOptions {
  return {
    log: recordingLog(),
    enabledSignatureAlgorithms: BOTH,
    holdsSigner: true,
    setting: 'native',
    register: vi.fn(),
    ...overrides,
  };
}

afterEach(() => {
  resetSignatureBackends();
  resetMlDsaBackendBoot();
});

describe('bootMlDsaBackend', () => {
  it('registers a verified binding and names it, its digest and its integrity in the log', () => {
    const log = recordingLog();
    const register = vi.fn<(backend: SignatureBackend) => void>();

    const backend = bootMlDsaBackend(
      options({ log, status: loaded('verified'), register })
    );

    expect(backend).toBe('native');
    // One backend per parameter set, both from the binding (#1198).
    expect(
      register.mock.calls.map(([registered]) => registered.algorithm)
    ).toEqual([
      // Every set the binding has, ML-DSA-44 included (#1241): the registry's
      // own gate refuses a set the operator did not enable.
      'ML-DSA-44',
      ...ML_DSA,
    ]);
    expect(log.info).toHaveBeenCalledExactlyOnceWith(
      {
        mlDsaBackend: 'native',
        binding: FILE,
        sha256: DIGEST,
        integrity: 'verified',
        mlDsaEnabled: true,
        algorithms: ML_DSA,
        signs: true,
      },
      'ML-DSA-65 backend: native'
    );
    expect(log.warn).not.toHaveBeenCalled();
    expect(mlDsaBackendReport()).toEqual({
      backend: 'native',
      integrity: 'verified',
      signs: true,
    });
  });

  it('installs in the registry every ML-DSA-65 call site reads a backend that is the native one', () => {
    const before = getSignatureBackend('ML-DSA-65', BOTH);
    const seed = before.exportKey(
      before.generateKeyPair({ extractable: true }).privateKey
    );

    bootMlDsaBackend(
      options({ status: loaded('verified'), register: undefined })
    );

    const registered = getSignatureBackend('ML-DSA-65', BOTH);
    expect(registered).not.toBe(before);
    // Its keys are the native backend's (#248 F2): the native sign() takes
    // them, and the TypeScript one refuses them.
    const key = registered.importKey(seed, 'private');
    expect(key.backend).toBe('native');
    expect(() => before.sign(key, new Uint8Array([1]))).toThrow();
    // ML-DSA-87 is served by the binding as well (#1198).
    const key87 = getSignatureBackend('ML-DSA-87', BOTH).importKey(
      seed,
      'private'
    );
    expect(key87).toMatchObject({ alg: 'ML-DSA-87', backend: 'native' });
  });

  it('warns once when the binding loaded without a sidecar (permissive)', () => {
    const log = recordingLog();

    bootMlDsaBackend(options({ log, status: loaded('unverified') }));

    expect(log.info.mock.calls[0]?.[0]).toMatchObject({
      integrity: 'unverified',
    });
    expect(log.warn).toHaveBeenCalledTimes(1);
    expect(log.warn.mock.calls[0]?.[1]).toMatch(/loaded unverified/);
    expect(mlDsaBackendReport()).toMatchObject({ integrity: 'unverified' });
  });

  it('says whether SIGNING_ALGORITHM_MODE enables ML-DSA-65 at all, and whether this process signs', () => {
    const log = recordingLog();

    bootMlDsaBackend(
      options({
        log,
        enabledSignatureAlgorithms: ['EdDSA'],
        status: loaded('verified'),
      })
    );

    expect(log.info.mock.calls[0]?.[0]).toMatchObject({
      mlDsaEnabled: false,
      algorithms: [],
      signs: false,
    });
  });

  it('signs with the native binding where it loads, even when ML_DSA_BACKEND allows the TypeScript backend', () => {
    const log = recordingLog();

    const backend = bootMlDsaBackend(
      options({ log, setting: 'typescript', status: loaded('verified') })
    );

    expect(backend).toBe('native');
    expect(log.info.mock.calls[0]?.[1]).toBe('ML-DSA-65 backend: native');
    expect(log.warn).not.toHaveBeenCalled();
  });

  describe('where no binding is installed', () => {
    it('refuses to start a process that signs ML-DSA-65, naming the setting that allows the TypeScript backend', () => {
      const log = recordingLog();
      const register = vi.fn();
      const boot = () =>
        bootMlDsaBackend(options({ log, status: ABSENT, register }));

      expect(boot).toThrow(MlDsaBackendBootError);
      expect(boot).toThrow(/This process signs ML-DSA-65/);
      expect(boot).toThrow(
        /looked for qauth-crypto-native\.linux-x64-musl\.node, /
      );
      expect(boot).toThrow(/set ML_DSA_BACKEND=typescript: a weaker choice/);
      expect(register).not.toHaveBeenCalled();
      expect(log.info).not.toHaveBeenCalled();
      expect(mlDsaBackendReport()).toBeUndefined();
    });

    it('signs with the TypeScript backend when ML_DSA_BACKEND=typescript, and warns that it is the weaker choice', () => {
      const log = recordingLog();
      const register = vi.fn<(backend: SignatureBackend) => void>();

      const backend = bootMlDsaBackend(
        options({ log, setting: 'typescript', status: ABSENT, register })
      );

      expect(backend).toBe('typescript');
      expect(
        register.mock.calls.map(([registered]) => registered.algorithm)
      ).toEqual(ML_DSA);
      expect(log.info).toHaveBeenCalledExactlyOnceWith(
        {
          mlDsaBackend: 'typescript',
          lookedFor: EXPECTED,
          mlDsaEnabled: true,
          algorithms: ML_DSA,
          signs: true,
        },
        'ML-DSA-65 backend: typescript'
      );
      expect(log.warn).toHaveBeenCalledExactlyOnceWith(
        { variable: 'ML_DSA_BACKEND', mlDsaBackend: 'typescript' },
        expect.stringMatching(
          /^ML_DSA_BACKEND=typescript: this process signs ML-DSA-65/
        )
      );
      expect(mlDsaBackendReport()).toEqual({
        backend: 'typescript',
        integrity: 'none',
        signs: true,
      });
    });

    it('keeps the TypeScript backend in a process that only verifies, without the setting', () => {
      const log = recordingLog();

      const backend = bootMlDsaBackend(
        options({ log, holdsSigner: false, status: ABSENT })
      );

      expect(backend).toBe('typescript');
      expect(log.info).toHaveBeenCalledExactlyOnceWith(
        {
          mlDsaBackend: 'typescript',
          lookedFor: EXPECTED,
          mlDsaEnabled: true,
          algorithms: ML_DSA,
          signs: false,
        },
        'ML-DSA-65 backend: typescript'
      );
      expect(log.warn).not.toHaveBeenCalled();
    });

    it('keeps the TypeScript backend in a signer while SIGNING_ALGORITHM_MODE leaves ML-DSA-65 off', () => {
      const log = recordingLog();
      const register = vi.fn();

      const backend = bootMlDsaBackend(
        options({
          log,
          enabledSignatureAlgorithms: ['EdDSA'],
          status: ABSENT,
          register,
        })
      );

      expect(backend).toBe('typescript');
      expect(register).not.toHaveBeenCalled();
      expect(log.info.mock.calls[0]?.[0]).toMatchObject({
        mlDsaEnabled: false,
        algorithms: [],
        signs: false,
      });
      expect(log.warn).not.toHaveBeenCalled();
    });
  });

  it.each(['native', 'typescript'] as const)(
    'stops the boot on a refused binding with ML_DSA_BACKEND=%s, registers nothing and names the reason',
    (setting) => {
      const log = recordingLog();
      const register = vi.fn();
      const boot = () =>
        bootMlDsaBackend(
          options({
            log,
            enabledSignatureAlgorithms: ['EdDSA'],
            setting,
            status: {
              state: 'refused',
              file: FILE,
              reasons: [`checksum mismatch for /app/${FILE}`],
            },
            register,
          })
        );

      expect(boot).toThrow(MlDsaBackendBootError);
      expect(boot).toThrow(
        /qauth-crypto-native\.linux-x64-musl\.node is present but was refused: checksum mismatch/
      );
      expect(register).not.toHaveBeenCalled();
      expect(log.info).not.toHaveBeenCalled();
    }
  );

  it('counts the signatures the registered backend makes, under the backend that made them', async () => {
    bootMlDsaBackend(
      options({ setting: 'typescript', status: ABSENT, register: undefined })
    );
    const backend = getSignatureBackend('ML-DSA-65', BOTH);
    const { privateKey, publicKey } = backend.generateKeyPair();
    const message = new TextEncoder().encode('a JWS signing input');

    const signature = backend.sign(privateKey, message);
    backend.sign(privateKey, message);
    await backend.verify(publicKey, message, signature);

    expect(mlDsaSignatureCount('typescript')).toBe(2);
    expect(mlDsaSignatureCount('native')).toBe(0);
  });

  it('counts no signature that fails', () => {
    bootMlDsaBackend(
      options({ setting: 'typescript', status: ABSENT, register: undefined })
    );
    const backend = getSignatureBackend('ML-DSA-65', BOTH);
    const { publicKey } = backend.generateKeyPair();

    expect(() => backend.sign(publicKey, new Uint8Array([1]))).toThrow();
    expect(mlDsaSignatureCount('typescript')).toBe(0);
  });

  it("reads this process's binding when no status is given", () => {
    const log = recordingLog();

    const backend = bootMlDsaBackend(options({ log, holdsSigner: false }));

    expect(['native', 'typescript']).toContain(backend);
    expect(log.info.mock.calls[0]?.[1]).toBe(`ML-DSA-65 backend: ${backend}`);
  });
});
