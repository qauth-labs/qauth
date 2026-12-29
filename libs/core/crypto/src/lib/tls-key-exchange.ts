import type { Agent } from 'node:https';
import { createSecureContext } from 'node:tls';

/**
 * HYBRID POST-QUANTUM KEY EXCHANGE ON TLS (issue #1188, ADR-005).
 *
 * A signature protects a token only from the day forgery works. A key
 * exchange that breaks later exposes every session recorded before it
 * ("harvest now, decrypt later"), so only a post-quantum key exchange
 * protects traffic recorded today. QAuth names the TLS groups of every
 * connection it makes or accepts, instead of leaving them to OpenSSL's
 * default list, which a Node.js update, an `OPENSSL_CONF` file or a TLS
 * library swap could change without a word:
 *
 * - internal traffic, where both ends are QAuth, is pinned to
 *   {@link INTERNAL_TLS_GROUPS}: a peer that cannot do it fails the handshake;
 * - every other connection QAuth opens, to a server it does not control,
 *   prefers the hybrid group and falls back to classical groups
 *   ({@link PREFERRED_TLS_GROUPS}).
 *
 * X25519MLKEM768 runs X25519 and ML-KEM-768 (FIPS 203) side by side and
 * derives the session keys from both shared secrets, so it holds while
 * either half does. Each list is an OpenSSL group list, the form Node's
 * `ecdhCurve` option takes (`SSL_CTX_set1_groups_list`), in OpenSSL 3.5's
 * syntax: `*` marks a group the client sends a key share for, `/` ends a
 * tuple of groups a server ranks above the next.
 */

/** The hybrid group: X25519 with ML-KEM-768. IANA TLS Supported Groups 0x11EC. */
export const HYBRID_TLS_GROUP = 'X25519MLKEM768';

/**
 * The groups of internal traffic (#496): the hybrid group alone. Both ends
 * are QAuth, which refuses to start without it, so no classical fallback is
 * needed, and a peer that offers none fails the handshake.
 */
export const INTERNAL_TLS_GROUPS = HYBRID_TLS_GROUP;

/**
 * The groups of internal traffic with `INTERNAL_TLS_ALLOW_X25519_DOWNGRADE`:
 * the hybrid group still ranks first, in a tuple of its own, so a peer that
 * can do it gets it even when its first key share is X25519 (the server asks
 * again for the hybrid share); a peer that offers X25519 alone, such as a
 * metrics scraper built without ML-KEM, gets X25519.
 */
export const INTERNAL_TLS_GROUPS_WITH_X25519_DOWNGRADE = `${HYBRID_TLS_GROUP}/X25519`;

/**
 * The groups of a connection QAuth opens to a server it does not control:
 * outbound calls through the egress client, Postgres, Redis, SMTP and the
 * key management services. The hybrid group comes first and the server picks
 * it when it can. A server without ML-KEM still connects, over X25519 or a
 * NIST curve.
 *
 * The client sends two key shares, the hybrid and X25519, as OpenSSL 3.5's
 * own default does, so a classical server needs no extra round trip.
 * OpenSSL's default list also ends with X448 and the finite-field groups
 * `ffdhe2048` and `ffdhe3072`; this one leaves them out, as no server QAuth
 * talks to needs them.
 */
export const PREFERRED_TLS_GROUPS = `*${HYBRID_TLS_GROUP}:*X25519:P-256:P-384:P-521`;

/** Every group list QAuth sets on a TLS connection: the boot check proves each parses. */
export const QAUTH_TLS_GROUP_LISTS: readonly string[] = Object.freeze([
  INTERNAL_TLS_GROUPS,
  INTERNAL_TLS_GROUPS_WITH_X25519_DOWNGRADE,
  PREFERRED_TLS_GROUPS,
]);

/** The first OpenSSL release with X25519MLKEM768 and the group list syntax above. */
export const MIN_OPENSSL_VERSION = '3.5.0';

/** {@link MIN_OPENSSL_VERSION}'s major and minor numbers. */
const MIN_OPENSSL_PARTS = [3, 5] as const;

/**
 * Whether `group`, a negotiated group's name, is post-quantum: a hybrid such
 * as X25519MLKEM768 or SecP256r1MLKEM768, or ML-KEM alone. Every other group
 * is classical, and so is a key exchange with no ephemeral key at all (RSA
 * key transport in TLS 1.2).
 */
export function isPostQuantumTlsGroup(group: string | undefined): boolean {
  return group !== undefined && /MLKEM/i.test(group);
}

/** What `TLSSocket.getEphemeralKeyInfo()` returns, as far as it is read here. */
interface EphemeralKeyInfoSocket {
  /** `true` while the socket's connection is not up yet, or after it is destroyed. */
  pending?: unknown;
  getEphemeralKeyInfo?: () => unknown;
}

/**
 * The group the TLS handshake of a client socket negotiated, from
 * `getEphemeralKeyInfo()`: `X25519MLKEM768`, `X25519`, `prime256v1` and so
 * on; `DH-<bits>` for a TLS 1.2 finite-field Diffie-Hellman exchange, which
 * Node.js reports by size alone; or `none` when the connection used no
 * ephemeral key (RSA key transport in TLS 1.2). `undefined` when it cannot be
 * told: a socket that is not a TLS client socket (Node.js answers `null` on a
 * server socket), one whose handshake has not finished, or one whose
 * connection is not up or is gone. Read it once the socket's `secureConnect`
 * has fired.
 */
export function negotiatedTlsGroup(socket: unknown): string | undefined {
  const candidate = socket as EphemeralKeyInfoSocket | null | undefined;
  const read = candidate?.getEphemeralKeyInfo;
  if (typeof read !== 'function') return undefined;
  // Node.js 26.10 crashes the whole process when a TLS socket whose
  // connection is not up yet is asked (`pending`): never ask one.
  if (candidate?.pending === true) return undefined;
  let info: unknown;
  try {
    info = read.call(socket);
  } catch {
    return undefined;
  }
  if (info === null || typeof info !== 'object') return undefined;
  const { name, type, size } = info as {
    name?: unknown;
    type?: unknown;
    size?: unknown;
  };
  if (typeof name === 'string' && name.length > 0) return name;
  if (type === 'DH')
    return Number.isSafeInteger(size) ? `DH-${String(size)}` : 'DH';
  return Object.keys(info).length === 0 ? 'none' : undefined;
}

/** What a log line says about the key exchange of one connection. */
export interface TlsKeyExchangeDescription {
  /** `info` for a post-quantum group, `warn` for a classical one. */
  readonly level: 'info' | 'warn';
  readonly message: string;
}

/**
 * The log line for the group `group` that the server named `service`
 * negotiated, such as `PostgreSQL`: one sentence, with no address and no
 * secret.
 */
export function describeTlsKeyExchange(
  service: string,
  group: string
): TlsKeyExchangeDescription {
  if (isPostQuantumTlsGroup(group)) {
    return {
      level: 'info',
      message: `${service}: TLS key exchange ${group}, hybrid post-quantum`,
    };
  }
  const what =
    group === 'none' ? 'with no ephemeral key (RSA key transport)' : group;
  return {
    level: 'warn',
    message: `${service}: TLS key exchange ${what}, classical only: traffic recorded today can be decrypted once it is broken; enable ${HYBRID_TLS_GROUP} on the server (see the TLS key exchange guide)`,
  };
}

/** The part of a logger {@link createTlsKeyExchangeRecorder} writes to: one string per line. */
export interface TlsKeyExchangeLogger {
  info(message: string): void;
  warn(message: string): void;
}

/**
 * Record the key exchange of each connection to one service, such as the
 * database pool's: call the result with each TLS socket once its handshake is
 * done. It logs the group when it differs from the last one it logged, so a
 * pool writes one line at start and one more only when the server's answer
 * changes. A socket whose group cannot be told is skipped.
 */
export function createTlsKeyExchangeRecorder(
  service: string,
  log: TlsKeyExchangeLogger
): (socket: unknown) => void {
  const record = createTlsGroupRecorder(service, log);
  return (socket) => record(negotiatedTlsGroup(socket));
}

/**
 * {@link createTlsKeyExchangeRecorder} for a connection another process holds,
 * which reports the group itself, as {@link negotiatedTlsGroup} tells it.
 */
export function createTlsGroupRecorder(
  service: string,
  log: TlsKeyExchangeLogger
): (group: string | undefined) => void {
  let last: string | undefined;
  return (group) => {
    if (group === undefined || group === last) return;
    last = group;
    const { level, message } = describeTlsKeyExchange(service, group);
    log[level](message);
  };
}

/**
 * Hand each new TLS connection of `agent` to `onSecured` once its handshake
 * is done, such as a {@link createTlsKeyExchangeRecorder}'s recorder. A
 * connection the agent reuses was handed over when it was made. Wraps the
 * agent's own `createConnection`, which for an `https.Agent` returns the TLS
 * socket at once.
 *
 * @returns `agent`
 */
export function observeTlsConnections<T extends Agent>(
  agent: T,
  onSecured: (socket: unknown) => void
): T {
  const create = agent.createConnection.bind(agent);
  agent.createConnection = (options, callback) => {
    const socket = create(options, callback);
    socket?.once('secureConnect', () => onSecured(socket));
    return socket;
  };
  return agent;
}

/** What the boot check reads of the TLS stack: Node's own, unless a test gives another. */
export interface TlsStackProbe {
  /** The linked OpenSSL's version, `process.versions.openssl`. */
  readonly opensslVersion: string | undefined;
  /** Whether a TLS context takes `groups` as its group list. */
  acceptsGroups(groups: string): boolean;
}

/** The TLS stack of this process. */
export const NODE_TLS_STACK: TlsStackProbe = Object.freeze({
  opensslVersion: process.versions.openssl,
  acceptsGroups(groups: string): boolean {
    try {
      createSecureContext({ ecdhCurve: groups });
      return true;
    } catch {
      return false;
    }
  },
});

/** `major.minor.patch` of an OpenSSL version string such as `3.5.8` or `3.0.13+quic`. */
function versionParts(
  version: string
): readonly [number, number, number] | undefined {
  const match = /^(\d+)\.(\d+)\.(\d+)/.exec(version);
  if (match === null) return undefined;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

/**
 * The boot check: why this process cannot run QAuth's key exchange, or
 * `undefined` when it can. The linked OpenSSL must be
 * {@link MIN_OPENSSL_VERSION} or later and take every list of
 * {@link QAUTH_TLS_GROUP_LISTS}: an OpenSSL built without ML-KEM refuses the
 * hybrid group. The answer names what to change, never a secret.
 */
export function tlsKeyExchangeProblem(
  probe: TlsStackProbe = NODE_TLS_STACK
): string | undefined {
  const version = probe.opensslVersion;
  const parts = version === undefined ? undefined : versionParts(version);
  const [minMajor, minMinor] = MIN_OPENSSL_PARTS;
  if (parts === undefined) {
    return `The OpenSSL version of this Node.js (${version ?? 'none'}) cannot be read: QAuth needs OpenSSL ${MIN_OPENSSL_VERSION} or later for the hybrid post-quantum TLS key exchange ${HYBRID_TLS_GROUP}`;
  }
  const [major, minor] = parts;
  if (major < minMajor || (major === minMajor && minor < minMinor)) {
    return `This Node.js is linked against OpenSSL ${version}: QAuth needs OpenSSL ${MIN_OPENSSL_VERSION} or later for the hybrid post-quantum TLS key exchange ${HYBRID_TLS_GROUP}; run a Node.js build with its bundled OpenSSL`;
  }
  for (const groups of QAUTH_TLS_GROUP_LISTS) {
    if (!probe.acceptsGroups(groups)) {
      return `The linked OpenSSL ${version} refuses the TLS group list ${groups}: it lacks ${HYBRID_TLS_GROUP}, so QAuth cannot protect its traffic with a post-quantum key exchange; run a Node.js build with its bundled OpenSSL, or an OpenSSL built with ML-KEM`;
    }
  }
  return undefined;
}
