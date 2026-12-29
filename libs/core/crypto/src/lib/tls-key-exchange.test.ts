import { connect } from 'node:tls';

import { describe, expect, it, vi } from 'vitest';

import {
  createTlsKeyExchangeRecorder,
  describeTlsKeyExchange,
  INTERNAL_TLS_GROUPS,
  INTERNAL_TLS_GROUPS_WITH_X25519_DOWNGRADE,
  isPostQuantumTlsGroup,
  negotiatedTlsGroup,
  NODE_TLS_STACK,
  PREFERRED_TLS_GROUPS,
  QAUTH_TLS_GROUP_LISTS,
  tlsKeyExchangeProblem,
  type TlsStackProbe,
} from './tls-key-exchange';

/** A socket whose handshake reported `info`. */
const socketWith = (info: unknown) => ({ getEphemeralKeyInfo: () => info });

describe('the group lists', () => {
  it('pin internal traffic to the hybrid group alone', () => {
    expect(INTERNAL_TLS_GROUPS).toBe('X25519MLKEM768');
  });

  it('rank the hybrid group first in the downgrade, in a tuple of its own', () => {
    expect(INTERNAL_TLS_GROUPS_WITH_X25519_DOWNGRADE).toBe(
      'X25519MLKEM768/X25519'
    );
  });

  it('prefer the hybrid group with a classical fallback elsewhere, sending both key shares', () => {
    expect(PREFERRED_TLS_GROUPS).toBe(
      '*X25519MLKEM768:*X25519:P-256:P-384:P-521'
    );
  });

  it('each parse in the OpenSSL this Node.js links', () => {
    for (const groups of QAUTH_TLS_GROUP_LISTS) {
      expect(NODE_TLS_STACK.acceptsGroups(groups), groups).toBe(true);
    }
  });
});

describe('negotiatedTlsGroup', () => {
  it('reads the hybrid group of a TLS 1.3 client socket', () => {
    expect(
      negotiatedTlsGroup(
        socketWith({
          type: 'TLSGroup',
          name: 'X25519MLKEM768',
          size: undefined,
        })
      )
    ).toBe('X25519MLKEM768');
  });

  it('reads a classical ECDH group', () => {
    expect(
      negotiatedTlsGroup(
        socketWith({ type: 'ECDH', name: 'X25519', size: 253 })
      )
    ).toBe('X25519');
  });

  it('names a TLS 1.2 finite-field Diffie-Hellman exchange by its size', () => {
    expect(negotiatedTlsGroup(socketWith({ type: 'DH', size: 2048 }))).toBe(
      'DH-2048'
    );
    expect(negotiatedTlsGroup(socketWith({ type: 'DH' }))).toBe('DH');
    expect(isPostQuantumTlsGroup('DH-2048')).toBe(false);
  });

  it('says none for a key exchange with no ephemeral key', () => {
    expect(negotiatedTlsGroup(socketWith({}))).toBe('none');
  });

  it('never asks a real TLS socket whose connection is not up yet, which would crash Node.js', () => {
    const socket = connect({ host: '127.0.0.1', port: 9 });
    socket.on('error', () => undefined);
    try {
      expect(socket.pending).toBe(true);
      expect(negotiatedTlsGroup(socket)).toBeUndefined();
    } finally {
      socket.destroy();
    }
    expect(negotiatedTlsGroup(socket)).toBeUndefined();
  });

  it('cannot tell on a server socket, a plain socket, or one that throws', () => {
    expect(negotiatedTlsGroup(socketWith(null))).toBeUndefined();
    expect(negotiatedTlsGroup({})).toBeUndefined();
    expect(negotiatedTlsGroup(undefined)).toBeUndefined();
    expect(
      negotiatedTlsGroup({
        getEphemeralKeyInfo: () => {
          throw new Error('closed');
        },
      })
    ).toBeUndefined();
  });
});

describe('isPostQuantumTlsGroup', () => {
  it('counts the ML-KEM groups as post-quantum and every other one as classical', () => {
    expect(isPostQuantumTlsGroup('X25519MLKEM768')).toBe(true);
    expect(isPostQuantumTlsGroup('SecP256r1MLKEM768')).toBe(true);
    expect(isPostQuantumTlsGroup('X25519')).toBe(false);
    expect(isPostQuantumTlsGroup('prime256v1')).toBe(false);
    expect(isPostQuantumTlsGroup('none')).toBe(false);
    expect(isPostQuantumTlsGroup(undefined)).toBe(false);
  });
});

describe('describeTlsKeyExchange', () => {
  it('informs of a hybrid key exchange', () => {
    expect(describeTlsKeyExchange('PostgreSQL', 'X25519MLKEM768')).toEqual({
      level: 'info',
      message:
        'PostgreSQL: TLS key exchange X25519MLKEM768, hybrid post-quantum',
    });
  });

  it('warns of a classical one and says what to enable', () => {
    const { level, message } = describeTlsKeyExchange('Redis', 'X25519');
    expect(level).toBe('warn');
    expect(message).toMatch(/^Redis: TLS key exchange X25519, classical only/);
    expect(message).toContain('enable X25519MLKEM768 on the server');
  });

  it('names RSA key transport', () => {
    expect(describeTlsKeyExchange('SMTP', 'none').message).toContain(
      'with no ephemeral key (RSA key transport)'
    );
  });
});

describe('createTlsKeyExchangeRecorder', () => {
  it('logs the group once, and again only when it changes', () => {
    const log = { info: vi.fn(), warn: vi.fn() };
    const record = createTlsKeyExchangeRecorder('PostgreSQL', log);
    const hybrid = socketWith({ type: 'TLSGroup', name: 'X25519MLKEM768' });

    record(hybrid);
    record(hybrid);
    expect(log.info).toHaveBeenCalledTimes(1);
    expect(log.warn).not.toHaveBeenCalled();

    record(socketWith({ type: 'ECDH', name: 'X25519', size: 253 }));
    expect(log.warn).toHaveBeenCalledTimes(1);

    record(hybrid);
    expect(log.info).toHaveBeenCalledTimes(2);
  });

  it('warns of a TLS 1.2 finite-field Diffie-Hellman exchange', () => {
    const log = { info: vi.fn(), warn: vi.fn() };
    createTlsKeyExchangeRecorder(
      'PostgreSQL',
      log
    )(socketWith({ type: 'DH', size: 2048 }));
    expect(log.info).not.toHaveBeenCalled();
    expect(log.warn).toHaveBeenCalledWith(
      expect.stringMatching(
        /^PostgreSQL: TLS key exchange DH-2048, classical only/
      )
    );
  });

  it('skips a socket whose group cannot be told', () => {
    const log = { info: vi.fn(), warn: vi.fn() };
    createTlsKeyExchangeRecorder('Redis', log)({});
    expect(log.info).not.toHaveBeenCalled();
    expect(log.warn).not.toHaveBeenCalled();
  });
});

describe('the boot check', () => {
  /** A stack with `version` that takes every group list unless `refuse` names it. */
  const stack = (
    version: string | undefined,
    refuse: (groups: string) => boolean = () => false
  ): TlsStackProbe => ({
    opensslVersion: version,
    acceptsGroups: (groups) => !refuse(groups),
  });

  it('passes the OpenSSL this Node.js links', () => {
    expect(tlsKeyExchangeProblem()).toBeUndefined();
  });

  it('passes OpenSSL 3.5 and later with ML-KEM', () => {
    expect(tlsKeyExchangeProblem(stack('3.5.0'))).toBeUndefined();
    expect(tlsKeyExchangeProblem(stack('3.6.1'))).toBeUndefined();
    expect(tlsKeyExchangeProblem(stack('4.0.0'))).toBeUndefined();
  });

  it('refuses an OpenSSL older than 3.5', () => {
    for (const version of ['3.4.1', '3.0.13+quic', '1.1.1w']) {
      expect(tlsKeyExchangeProblem(stack(version)), version).toContain(
        `linked against OpenSSL ${version}: QAuth needs OpenSSL 3.5.0`
      );
    }
  });

  it('refuses an OpenSSL without ML-KEM', () => {
    const problem = tlsKeyExchangeProblem(
      stack('3.5.8', (groups) => groups.includes('MLKEM'))
    );
    expect(problem).toMatch(
      /refuses the TLS group list X25519MLKEM768: it lacks X25519MLKEM768/
    );
  });

  it('refuses a version it cannot read', () => {
    expect(tlsKeyExchangeProblem(stack(undefined))).toMatch(/cannot be read/);
    expect(tlsKeyExchangeProblem(stack('BoringSSL'))).toMatch(/cannot be read/);
  });
});
