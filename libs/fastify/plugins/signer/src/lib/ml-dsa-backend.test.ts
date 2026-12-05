import {
  getSignatureBackend,
  resetSignatureBackends,
  type SignatureBackend,
} from '@qauth-labs/core-crypto';
import { mlDsaNativeBackend, type NativeAddonStatus } from '@qauth-labs/crypto-native';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { bootMlDsaBackend, MlDsaBackendBootError } from './ml-dsa-backend';

/** The ML-DSA-65 backend's boot step (#1196). */

const DIGEST = 'ab'.repeat(32);
const FILE = 'qauth-crypto-native.linux-x64-musl.node';
const BOTH: ['EdDSA', 'ML-DSA-65'] = ['EdDSA', 'ML-DSA-65'];

function recordingLog() {
  return { info: vi.fn(), warn: vi.fn() };
}

function loaded(integrity: 'verified' | 'unverified'): NativeAddonStatus {
  return { state: 'loaded', file: FILE, digest: DIGEST, integrity, diagnostics: [] };
}

afterEach(() => {
  resetSignatureBackends();
});

describe('bootMlDsaBackend', () => {
  it('registers a verified binding and names it, its digest and its integrity in the log', () => {
    const log = recordingLog();
    const register = vi.fn<(backend: SignatureBackend) => void>();

    const backend = bootMlDsaBackend({
      log,
      enabledSignatureAlgorithms: BOTH,
      status: loaded('verified'),
      register,
    });

    expect(backend).toBe('native');
    expect(register).toHaveBeenCalledExactlyOnceWith(mlDsaNativeBackend);
    expect(log.info).toHaveBeenCalledExactlyOnceWith(
      {
        mlDsaBackend: 'native',
        binding: FILE,
        sha256: DIGEST,
        integrity: 'verified',
        mlDsaEnabled: true,
      },
      'ML-DSA-65 backend: native'
    );
    expect(log.warn).not.toHaveBeenCalled();
  });

  it('installs the native backend in the registry every ML-DSA-65 call site reads', () => {
    expect(getSignatureBackend('ML-DSA-65', BOTH)).not.toBe(mlDsaNativeBackend);

    bootMlDsaBackend({
      log: recordingLog(),
      enabledSignatureAlgorithms: BOTH,
      status: loaded('verified'),
    });

    expect(getSignatureBackend('ML-DSA-65', BOTH)).toBe(mlDsaNativeBackend);
  });

  it('warns once when the binding loaded without a sidecar (permissive)', () => {
    const log = recordingLog();

    bootMlDsaBackend({
      log,
      enabledSignatureAlgorithms: BOTH,
      status: loaded('unverified'),
      register: vi.fn(),
    });

    expect(log.info.mock.calls[0]?.[0]).toMatchObject({ integrity: 'unverified' });
    expect(log.warn).toHaveBeenCalledTimes(1);
    expect(log.warn.mock.calls[0]?.[1]).toMatch(/loaded unverified/);
  });

  it('says whether SIGNING_ALGORITHM_MODE enables ML-DSA-65 at all', () => {
    const log = recordingLog();

    bootMlDsaBackend({
      log,
      enabledSignatureAlgorithms: ['EdDSA'],
      status: loaded('verified'),
      register: vi.fn(),
    });

    expect(log.info.mock.calls[0]?.[0]).toMatchObject({ mlDsaEnabled: false });
  });

  it('keeps the TypeScript backend where no binding is built, and names what it looked for', () => {
    const log = recordingLog();
    const register = vi.fn();
    const expected = [FILE, 'qauth-crypto-native.linux-x64.node'];

    const backend = bootMlDsaBackend({
      log,
      enabledSignatureAlgorithms: BOTH,
      status: { state: 'absent', expected },
      register,
    });

    expect(backend).toBe('typescript');
    expect(register).not.toHaveBeenCalled();
    expect(log.info).toHaveBeenCalledExactlyOnceWith(
      { mlDsaBackend: 'typescript', lookedFor: expected, mlDsaEnabled: true },
      'ML-DSA-65 backend: typescript'
    );
  });

  it('stops the boot on a refused binding, registers nothing and names the reason', () => {
    const log = recordingLog();
    const register = vi.fn();
    const boot = () =>
      bootMlDsaBackend({
        log,
        enabledSignatureAlgorithms: ['EdDSA'],
        status: {
          state: 'refused',
          file: FILE,
          reasons: [`checksum mismatch for /app/${FILE}`],
        },
        register,
      });

    expect(boot).toThrow(MlDsaBackendBootError);
    expect(boot).toThrow(
      /qauth-crypto-native\.linux-x64-musl\.node is present but was refused: checksum mismatch/
    );
    expect(register).not.toHaveBeenCalled();
    expect(log.info).not.toHaveBeenCalled();
  });

  it("reads this process's binding when no status is given", () => {
    const log = recordingLog();

    const backend = bootMlDsaBackend({ log, enabledSignatureAlgorithms: BOTH, register: vi.fn() });

    expect(['native', 'typescript']).toContain(backend);
    expect(log.info.mock.calls[0]?.[1]).toBe(`ML-DSA-65 backend: ${backend}`);
  });
});
