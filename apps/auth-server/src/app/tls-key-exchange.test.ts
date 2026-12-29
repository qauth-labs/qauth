import tls from 'node:tls';

import { PREFERRED_TLS_GROUPS } from '@qauth-labs/core-crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  bootTlsKeyExchange,
  TlsKeyExchangeBootError,
} from './tls-key-exchange';

/** The TLS key exchange's boot step (#1188). */

const initialDefault = tls.DEFAULT_ECDH_CURVE;

afterEach(() => {
  tls.DEFAULT_ECDH_CURVE = initialDefault;
});

function recordingLog() {
  return { info: vi.fn(), warn: vi.fn() };
}

describe('bootTlsKeyExchange', () => {
  it('starts on the OpenSSL this Node.js links, and logs its version and the group lists', () => {
    const log = recordingLog();

    bootTlsKeyExchange({ log, allowX25519Downgrade: false });

    expect(log.info).toHaveBeenCalledTimes(1);
    const [fields, message] = log.info.mock.calls[0] as [
      Record<string, unknown>,
      string,
    ];
    expect(message).toBe(
      'TLS key exchange: hybrid post-quantum X25519MLKEM768'
    );
    expect(fields).toEqual({
      openssl: process.versions.openssl,
      internalGroups: 'X25519MLKEM768',
      outboundGroups: PREFERRED_TLS_GROUPS,
      defaultGroups: PREFERRED_TLS_GROUPS,
    });
    expect(log.warn).not.toHaveBeenCalled();
  });

  it("sets QAuth's group list as the default of every TLS context that names none", () => {
    bootTlsKeyExchange({ log: recordingLog(), allowX25519Downgrade: false });

    expect(tls.DEFAULT_ECDH_CURVE).toBe(PREFERRED_TLS_GROUPS);
  });

  it('refuses an OpenSSL without ML-KEM, and changes nothing', () => {
    const log = recordingLog();
    const boot = () =>
      bootTlsKeyExchange({
        log,
        allowX25519Downgrade: false,
        stack: {
          opensslVersion: '3.5.8',
          acceptsGroups: (groups) => !groups.includes('MLKEM'),
        },
      });

    expect(boot).toThrow(TlsKeyExchangeBootError);
    expect(boot).toThrow(/lacks X25519MLKEM768/);
    expect(tls.DEFAULT_ECDH_CURVE).toBe(initialDefault);
    expect(log.info).not.toHaveBeenCalled();
  });

  it('refuses an OpenSSL older than 3.5', () => {
    expect(() =>
      bootTlsKeyExchange({
        log: recordingLog(),
        allowX25519Downgrade: false,
        stack: { opensslVersion: '3.0.15', acceptsGroups: () => true },
      })
    ).toThrow(/OpenSSL 3\.0\.15: QAuth needs OpenSSL 3\.5\.0 or later/);
  });

  it('warns when the internal downgrade to X25519 is on', () => {
    const log = recordingLog();

    bootTlsKeyExchange({ log, allowX25519Downgrade: true });

    expect(
      (log.info.mock.calls[0] as [Record<string, unknown>])[0]['internalGroups']
    ).toBe('X25519MLKEM768/X25519');
    expect(log.warn).toHaveBeenCalledTimes(1);
    expect(log.warn.mock.calls[0]?.[1]).toMatch(
      /^INTERNAL_TLS_ALLOW_X25519_DOWNGRADE is on/
    );
  });
});
