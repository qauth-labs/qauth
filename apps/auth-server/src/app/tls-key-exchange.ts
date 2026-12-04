import tls from 'node:tls';

import {
  HYBRID_TLS_GROUP,
  NODE_TLS_STACK,
  PREFERRED_TLS_GROUPS,
  tlsKeyExchangeProblem,
  type TlsStackProbe,
} from '@qauth-labs/core-crypto';

import { internalTlsGroups } from './internal/tls-files';

/**
 * THE TLS KEY EXCHANGE AT BOOT (issue #1188).
 *
 * Every TLS connection QAuth makes or accepts runs the hybrid post-quantum
 * key exchange X25519MLKEM768 where the other side can: the internal
 * listener and its client pin it, and every other connection prefers it
 * (`@qauth-labs/core-crypto`'s group lists). This step runs first in
 * `main.ts`: it refuses to start on a Node.js whose OpenSSL cannot do it, and
 * says in the log which OpenSSL runs and which group lists QAuth sets.
 */

/** The boot was refused: this Node.js cannot run the hybrid key exchange. */
export class TlsKeyExchangeBootError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TlsKeyExchangeBootError';
  }
}

/** What {@link bootTlsKeyExchange} logs to. */
export interface TlsKeyExchangeBootLogger {
  info(fields: Record<string, unknown>, message: string): void;
  warn(fields: Record<string, unknown>, message: string): void;
}

/** Options for {@link bootTlsKeyExchange}. */
export interface TlsKeyExchangeBootOptions {
  readonly log: TlsKeyExchangeBootLogger;
  /** INTERNAL_TLS_ALLOW_X25519_DOWNGRADE. */
  readonly allowX25519Downgrade: boolean;
  /** The TLS stack to check: this process's unless a test gives another. */
  readonly stack?: TlsStackProbe;
}

/**
 * Check this process's TLS stack, set QAuth's group list as the default of
 * every TLS connection that names none, and log what runs.
 *
 * The default (`tls.DEFAULT_ECDH_CURVE`, `auto` in Node.js, which leaves
 * OpenSSL's own list) reaches every TLS context made without an `ecdhCurve`
 * of its own: the OpenTelemetry export, and any client a library opens. The
 * connections QAuth opens itself set their list explicitly as well, and the
 * egress client's fetch processes, which never run this, set theirs.
 *
 * @throws TlsKeyExchangeBootError when the linked OpenSSL is older than 3.5
 *   or lacks X25519MLKEM768
 */
export function bootTlsKeyExchange(options: TlsKeyExchangeBootOptions): void {
  const stack = options.stack ?? NODE_TLS_STACK;
  const problem = tlsKeyExchangeProblem(stack);
  if (problem !== undefined) throw new TlsKeyExchangeBootError(problem);

  tls.DEFAULT_ECDH_CURVE = PREFERRED_TLS_GROUPS;
  const internalGroups = internalTlsGroups(options.allowX25519Downgrade);
  options.log.info(
    {
      openssl: stack.opensslVersion,
      internalGroups,
      outboundGroups: PREFERRED_TLS_GROUPS,
      defaultGroups: tls.DEFAULT_ECDH_CURVE,
    },
    `TLS key exchange: hybrid post-quantum ${HYBRID_TLS_GROUP}`
  );
  if (options.allowX25519Downgrade) {
    options.log.warn(
      { variable: 'INTERNAL_TLS_ALLOW_X25519_DOWNGRADE', internalGroups },
      'INTERNAL_TLS_ALLOW_X25519_DOWNGRADE is on: the internal listener and client accept the classical X25519 key exchange from a peer that offers nothing else, and traffic recorded from it can be decrypted once X25519 is broken'
    );
  }
}
