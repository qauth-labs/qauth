import { randomUUID } from 'node:crypto';
import { isIPv4, type Socket } from 'node:net';
import type { Server as TlsServer, TLSSocket } from 'node:tls';

import type {
  DeniedCertificates,
  InternalPeerRole,
  InternalPeerRoles,
  ServiceRole,
} from '@qauth-labs/server-config';
import { ForbiddenError } from '@qauth-labs/shared-errors';
import Fastify, {
  type FastifyBaseLogger,
  type FastifyInstance,
  type FastifyReply,
  type FastifyRequest,
  LogController,
  type RouteOptions,
} from 'fastify';
import fp from 'fastify-plugin';
import {
  serializerCompiler,
  validatorCompiler,
  type ZodTypeProvider,
} from 'fastify-type-provider-zod';

import { env } from '../../config/env';
import { clientAddressKey } from '../helpers/client-address';
import { closeWithApp } from '../helpers/listener-close';
import {
  answerClientError,
  answerFrameworkError,
  answerRouteNotFound,
  answerUnknownRouteBeforeBody,
  requestDeadlineOptions,
} from '../helpers/request-bounds';
import errorHandler from '../plugins/error-handler';
import { requestIdPlugin } from '../plugins/request-id';
import { describeServiceRoles, routeRolesProblem } from '../service-roles';
import { createDeniedCertificateCheck } from './denied-certificates';
import {
  certificateSans,
  loggableSans,
  type PeerRefusal,
  type PeerRoleResolution,
  resolvePeerRole,
} from './peer-certificate';
import {
  enabledInternalRouteModules,
  internalModuleProblem,
  type InternalRouteModule,
  internalRouteModulesFor,
  internalRouteProblem,
} from './route-manifest';
import {
  describeCertificate,
  internalSecureContextOptions,
  type InternalTlsFiles,
  internalTlsGroups,
  type InternalTlsMaterial,
  watchInternalTlsFiles,
} from './tls-files';

/**
 * THE INTERNAL LISTENER (ADR-019 Decision 8, issue #496).
 *
 * The roles of a distributed deployment call one another on a second HTTP
 * server of the process, bound to INTERNAL_HOST and INTERNAL_PORT, apart from
 * the public listener: the signer service first (#497). A metrics scraper
 * reads each process's metrics there too (#500), so every process runs it
 * while METRICS_ENABLED is on. `main.ts` builds it
 * with {@link createInternalServer} on a process whose roles need it
 * (`servesInternalListener`), the app installs its routes and shares its
 * decorators with {@link installInternalApi}, and `main.ts` listens on it
 * once the app is ready. It closes with the public listener.
 *
 * With the internal TLS files it serves mutual TLS, TLS 1.3 only, with the
 * hybrid post-quantum key exchange X25519MLKEM768 alone (#1188): the
 * handshake fails for a client that presents no certificate or one the CA
 * file did not issue, and for one that offers no X25519MLKEM768 key exchange
 * unless INTERNAL_TLS_ALLOW_X25519_DOWNGRADE lets X25519 in. A peer that passes is known by a subject alternative
 * name of its certificate: INTERNAL_PEER_ROLES maps it to the role it calls
 * as, `request.peerRole`, and a request from a peer with no role is refused
 * with 403 before any route, or the 404 of a path no route serves, is
 * reached. A certificate INTERNAL_TLS_DENIED_CERTIFICATES lists has no role,
 * whatever its names (#1859). A route module names the peer roles that may call it, and a peer
 * of another role gets 403 on its routes. The certificate files are read
 * again when they change, so a rotated certificate is served with no restart.
 *
 * The handshake checks the peer's certificate once per connection, so each
 * request checks again what may have changed since: a request after the
 * certificate's `notAfter`, or on a connection made before the TLS files were
 * last reloaded (a CA replaced among them), is refused with 403. Every 403
 * closes its connection, so the peer connects again under the files served
 * then.
 *
 * Without the TLS files it serves plain HTTP, which only a single process
 * reaches, on a loopback address (`service-roles.ts`): while the roles are
 * split, the boot refuses a process without the files. There a request from
 * a loopback address calls as `plainHttpPeerRole`, `metrics` in `main.ts`,
 * so a local scraper reads the process's metrics and nothing else (#500);
 * any other request has no peer role and is refused.
 *
 * The listener is not routed by host (ADR-019 Decision 1): a route takes the
 * realm from the request body or from what the caller's role may do, never
 * from the `Host` header. The admin API keeps its own listener and its own
 * rule (Decision 7): a peer's certificate grants nothing there, and every
 * admin call still needs its admin token.
 *
 * HTTP/1.1 only, as the public listener (`main.ts`): `find-my-way`'s HTTP/2
 * advisory stays inert only while no listener serves HTTP/2.
 */

declare module 'fastify' {
  interface FastifyRequest {
    /**
     * The service role the peer's certificate maps to in INTERNAL_PEER_ROLES:
     * set on every request of the internal listener that reaches a route
     * (#496), and never on the public or the admin listener. Read it with
     * {@link requestPeerRole}.
     */
    peerRole?: InternalPeerRole;
    /**
     * Which peer called, set with {@link peerRole}: its certificate's SHA-256
     * fingerprint, or `loopback` for a plain-HTTP caller. Two processes with
     * one certificate are one peer. Read it with {@link requestPeerIdentity},
     * such as to bound a peer's rate (#497).
     */
    peerIdentity?: string;
  }
}

/**
 * The role the caller of an internal route calls as. Every request that
 * reaches a route of the internal listener has one.
 *
 * @throws Error on a request of another listener: a route that reads it
 *   belongs on the internal listener only
 */
export function requestPeerRole(request: FastifyRequest): InternalPeerRole {
  const role = request.peerRole;
  if (role === undefined) {
    throw new Error(
      'requestPeerRole: the request did not come through the internal listener'
    );
  }
  return role;
}

/** The internal listener's TLS files and what they hold at boot. */
export interface InternalServerTls {
  readonly files: InternalTlsFiles;
  /** The files' contents, read and checked at boot (`readInternalTlsFiles`). */
  readonly material: InternalTlsMaterial;
  /** How often the files are read again; the default of `tls-files.ts` unless set. */
  readonly reloadIntervalMs?: number;
  /**
   * INTERNAL_TLS_ALLOW_X25519_DOWNGRADE: accept a peer that offers the
   * classical X25519 key exchange alone. Off unless set.
   */
  readonly allowX25519Downgrade?: boolean;
  /**
   * INTERNAL_TLS_DENIED_CERTIFICATES: the certificates that give a peer no
   * role, whatever their names. None unless set.
   */
  readonly deniedCertificates?: DeniedCertificates;
}

/** Options for {@link createInternalServer}. */
export interface InternalServerOptions {
  /** The logger the listener writes to: in `main.ts`, the public server's, as a child. */
  readonly loggerInstance?: FastifyBaseLogger;
  /** Serve mutual TLS with these files; unset, plain HTTP. */
  readonly tls?: InternalServerTls;
  /** The role each known peer SAN calls as: INTERNAL_PEER_ROLES. */
  readonly peerRoles: InternalPeerRoles;
  /**
   * Without `tls`, the role a request from a loopback address calls as: the
   * plain-HTTP listener of a single process (#500), which `main.ts` gives
   * `metrics`. Ignored with `tls`, where only a certificate gives a role.
   * Unset, a plain-HTTP request has no role and is refused.
   */
  readonly plainHttpPeerRole?: InternalPeerRole;
  /** The cap of one peer's connections, with `tls`; {@link INTERNAL_MAX_CONNECTIONS_PER_PEER} unless set. */
  readonly maxConnectionsPerPeer?: number;
}

/**
 * Which peer called an internal route: see `FastifyRequest.peerIdentity`.
 *
 * @throws Error on a request of another listener
 */
export function requestPeerIdentity(request: FastifyRequest): string {
  const identity = request.peerIdentity;
  if (identity === undefined) {
    throw new Error(
      'requestPeerIdentity: the request did not come through the internal listener'
    );
  }
  return identity;
}

/** The parts of a connection the peer check reads: a TLS socket's, when it is one. */
type PeerSocket = Partial<
  Pick<TLSSocket, 'authorized' | 'getPeerX509Certificate' | 'remoteAddress'>
>;

/**
 * Whether `address`, a socket's remote address, is a loopback address:
 * `127.0.0.0/8`, `::1`, or an IPv4 loopback address mapped into IPv6.
 */
export function isLoopbackAddress(address: string | undefined): boolean {
  if (address === undefined) return false;
  const v4 = address.startsWith('::ffff:')
    ? address.slice('::ffff:'.length)
    : address;
  return address === '::1' || (isIPv4(v4) && v4.startsWith('127.'));
}

/** What the listener knows of a connection's peer, resolved at its first request. */
type SocketPeer = PeerRoleResolution & {
  /** `FastifyRequest.peerIdentity`. */
  readonly identity: string;
  readonly sans: string[];
  /** When the peer's certificate stops being valid, in ms since the epoch: never without one. */
  readonly notAfterMs: number;
};

/**
 * The role of the peer on `socket`: on a plain-HTTP connection,
 * `plainHttpPeerRole` when the peer's address is a loopback address and none
 * otherwise; none on a TLS connection whose certificate did not verify, or
 * that `deniedAs` finds on the list; and otherwise the role its certificate's
 * SANs map to.
 */
function resolveSocketPeer(
  socket: PeerSocket,
  peerRoles: InternalPeerRoles,
  deniedAs: ReturnType<typeof createDeniedCertificateCheck>,
  plainHttpPeerRole: InternalPeerRole | undefined
): SocketPeer {
  const none: SocketPeer = {
    refused: 'no-certificate',
    identity: 'none',
    sans: [],
    notAfterMs: Number.POSITIVE_INFINITY,
  };
  if (typeof socket.getPeerX509Certificate !== 'function') {
    // A plain-HTTP connection: no TLS socket, so no certificate at all.
    return plainHttpPeerRole !== undefined &&
      isLoopbackAddress(socket.remoteAddress)
      ? {
          role: plainHttpPeerRole,
          identity: 'loopback',
          sans: [],
          notAfterMs: Number.POSITIVE_INFINITY,
        }
      : none;
  }
  if (socket.authorized !== true) return none;
  const certificate = socket.getPeerX509Certificate();
  if (certificate === undefined) return none;
  const sans = certificateSans(certificate.subjectAltName);
  // An unreadable date counts as expired.
  const notAfterMs = certificate.validToDate.getTime();
  const listed = deniedAs(certificate);
  return {
    ...(listed === undefined
      ? resolvePeerRole(sans, peerRoles)
      : { refused: 'denied' }),
    // A denied peer is the certificate on the list, whichever copy it presents.
    identity: `sha256:${listed ?? certificate.fingerprint256}`,
    sans: loggableSans(sans),
    notAfterMs: Number.isNaN(notAfterMs) ? 0 : notAfterMs,
  };
}

/**
 * Which TLS files each connection's handshake ran under: a generation the
 * listener bumps on every reload of its files, and the one each connection
 * was accepted in. A handshake runs under the files served when its
 * connection was accepted, however late it ends, so a connection whose
 * handshake spans a reload is of the generation before it.
 */
class TlsGenerations {
  private generation = 0;
  private readonly sockets = new WeakMap<object, number>();

  /** The generation of the files served now. */
  get current(): number {
    return this.generation;
  }

  /** The files changed: every connection made before now is of an older generation. */
  bump(): void {
    this.generation += 1;
  }

  /** `socket` completed a handshake that began under the files of `generation`. */
  stamp(socket: object, generation: number): void {
    this.sockets.set(socket, generation);
  }

  /** The generation `socket` was made in: the current one for a socket never stamped (plain HTTP). */
  of(socket: object): number {
    return this.sockets.get(socket) ?? this.generation;
  }
}

/**
 * Refuse an internal request with 403 and close its connection once the
 * answer is sent: the peer connects again, and its next handshake checks its
 * certificate under the TLS files served then.
 */
function refuseInternalRequest(reply: FastifyReply, message: string): never {
  reply.header('connection', 'close');
  throw new ForbiddenError(message);
}

/** `qauth_internal_peer_refusals_total`'s `reason` for each refusal. */
const PEER_REFUSAL_REASONS = {
  'no-certificate': 'no_certificate',
  unknown: 'unknown',
  ambiguous: 'ambiguous',
  denied: 'denied',
} as const satisfies Record<PeerRefusal, string>;

/**
 * The peer check: an `onRequest` hook of the listener's root, registered
 * after the request id (so a refusal carries it) and before the answer to an
 * unknown path (so a peer with no role learns nothing of the routes).
 *
 * A connection's peer cannot change, TLS 1.3 having no renegotiation, so its
 * role is resolved once per connection. What the handshake checked can stop
 * holding while the connection lives, kept alive or resumed: each request is
 * refused once the certificate's `notAfter` has passed, or once the TLS files
 * the handshake ran under were replaced.
 *
 * Every request of a peer with no role is counted by reason. Whoever holds a
 * certificate that was denied for its leaked key may call without end, so its
 * refusals write one line a minute.
 */
const peerRolePlugin = fp<{
  readonly peerRoles: InternalPeerRoles;
  readonly deniedCertificates: DeniedCertificates | undefined;
  readonly plainHttpPeerRole: InternalPeerRole | undefined;
  readonly generations: TlsGenerations;
}>(
  async (
    fastify,
    { peerRoles, deniedCertificates, plainHttpPeerRole, generations }
  ) => {
    const deniedAs = createDeniedCertificateCheck(deniedCertificates);
    const deniedLog = new LogSampler(REFUSAL_LOG_INTERVAL_MS);
    const resolved = new WeakMap<
      object,
      SocketPeer & { readonly generation: number }
    >();
    fastify.decorateRequest('peerRole', undefined);
    fastify.decorateRequest('peerIdentity', undefined);
    fastify.addHook('onRequest', async (request, reply) => {
      const socket = request.raw.socket;
      let peer = resolved.get(socket);
      if (peer === undefined) {
        peer = {
          ...resolveSocketPeer(
            socket as PeerSocket,
            peerRoles,
            deniedAs,
            plainHttpPeerRole
          ),
          generation: generations.of(socket),
        };
        resolved.set(socket, peer);
      }
      if (peer.generation < generations.current) {
        request.log.debug(
          'Refused an internal request on a connection made before the TLS files were reloaded'
        );
        refuseInternalRequest(
          reply,
          'The internal TLS files changed since this connection was made: connect again'
        );
      }
      if (Date.now() >= peer.notAfterMs) {
        request.log.warn(
          {
            sans: peer.sans,
            notAfter: new Date(peer.notAfterMs).toISOString(),
          },
          'Refused an internal request: the peer certificate has expired'
        );
        refuseInternalRequest(reply, 'The peer certificate has expired');
      }
      if ('role' in peer) {
        request.peerRole = peer.role;
        request.peerIdentity = peer.identity;
        return;
      }
      fastify.metrics.internalPeerRefusals.inc({
        reason: PEER_REFUSAL_REASONS[peer.refused],
      });
      if (peer.refused === 'denied') {
        const suppressed = deniedLog.take(peer.identity, Date.now());
        if (suppressed !== undefined) {
          request.log.warn(
            {
              refused: peer.refused,
              peer: peer.identity,
              sans: peer.sans,
              suppressed,
            },
            'Refused an internal request: INTERNAL_TLS_DENIED_CERTIFICATES lists the peer certificate'
          );
        }
      } else {
        request.log.warn(
          { refused: peer.refused, sans: peer.sans },
          'Refused an internal request: the peer certificate maps to no role in INTERNAL_PEER_ROLES'
        );
      }
      refuseInternalRequest(
        reply,
        'The peer has no role on the internal listener'
      );
    });
  },
  { name: '@qauth-labs/internal-peer-role' }
);

/** The listener's answer to a path no route serves, as an `onRequest` hook after the peer check. */
const unknownRoutePlugin = fp(
  async (fastify) => {
    fastify.addHook('onRequest', answerUnknownRouteBeforeBody);
  },
  { name: '@qauth-labs/internal-unknown-route' }
);

/** How long a connection may take to complete its TLS handshake. */
export const INTERNAL_HANDSHAKE_TIMEOUT_MS = 10_000;

/**
 * The most connections the internal listener holds open at once; past it, a
 * new connection is closed before its handshake. Room for 32 peer processes
 * with the internal client's default pool of 32 connections each
 * (`client.ts`), while a flood of connections that never complete a
 * handshake cannot take the process's file descriptors from the public
 * listener and the database pool.
 */
export const INTERNAL_MAX_CONNECTIONS = 1_024;

/**
 * The most connections that may wait for their TLS handshake at once, a
 * quarter of {@link INTERNAL_MAX_CONNECTIONS}: the rest is left to peers that
 * completed one. Past it, the connection that has waited longest is closed,
 * not the new one, so a host that opens connections and sends nothing loses
 * its own, while a peer's handshake, a few milliseconds long, completes.
 */
export const INTERNAL_MAX_PENDING_HANDSHAKES = 256;

/** The most of them one remote address, an IPv6 one by its /64, may have: past it, its own oldest one is closed. */
export const INTERNAL_MAX_PENDING_HANDSHAKES_PER_ADDRESS = 128;

/**
 * The most connections one peer certificate holds open at once, a quarter of
 * {@link INTERNAL_MAX_CONNECTIONS}; past it, a new connection of that
 * certificate is closed once its handshake shows who it is. So one peer, a
 * runaway or one an attacker took over, cannot take the connections of the
 * others: eight processes that share a certificate fit, with the internal
 * client's default pool of 32 each.
 */
export const INTERNAL_MAX_CONNECTIONS_PER_PEER = 256;

/** The shortest time between two log lines about refused handshakes. */
const REFUSAL_LOG_INTERVAL_MS = 60_000;

/** The most refusal reasons {@link LogSampler} keeps a count for. */
const MAX_SAMPLED_REASONS = 32;

/**
 * Lets one event per reason through per interval and counts the others, so
 * a stream of the same refusal writes one line a minute, with how many it
 * stands for, while a new reason is still logged at once. The reasons are
 * the TLS layer's error codes, a closed set; past {@link MAX_SAMPLED_REASONS}
 * they share one count.
 */
class LogSampler {
  private readonly intervalMs: number;
  private readonly reasons = new Map<
    string,
    { last: number; skipped: number }
  >();

  constructor(intervalMs: number) {
    this.intervalMs = intervalMs;
  }

  /** The count of events of `reason` skipped since the last one let through, or `undefined` to skip this one. */
  take(reason: string, now: number): number | undefined {
    const key =
      this.reasons.has(reason) || this.reasons.size < MAX_SAMPLED_REASONS
        ? reason
        : 'other';
    const entry = this.reasons.get(key) ?? {
      last: Number.NEGATIVE_INFINITY,
      skipped: 0,
    };
    this.reasons.set(key, entry);
    if (now - entry.last < this.intervalMs) {
      entry.skipped += 1;
      return undefined;
    }
    const skipped = entry.skipped;
    entry.last = now;
    entry.skipped = 0;
    return skipped;
  }
}

/** A connection whose TLS handshake has not ended. */
interface PendingHandshake {
  readonly socket: Socket;
  readonly address: string;
  /** The generation of the TLS files its handshake runs under. */
  readonly generation: number;
}

/**
 * What names a connection from its TCP accept to its TLS socket: the address
 * and port of both ends. A peer may use one port of its own to two addresses
 * of this host at once, so its end alone names no connection.
 */
function connectionKey(
  socket: Pick<
    Socket,
    'localAddress' | 'localPort' | 'remoteAddress' | 'remotePort'
  >
): string {
  const { localAddress, localPort, remoteAddress, remotePort } = socket;
  return [localAddress, localPort, remoteAddress, remotePort].join(' ');
}

/**
 * Follow each connection from its TCP accept to the end of its handshake: hold
 * those that wait for it to {@link INTERNAL_MAX_PENDING_HANDSHAKES}, and to
 * {@link INTERNAL_MAX_PENDING_HANDSHAKES_PER_ADDRESS} for one address, closing
 * the longest-waiting one past either, and stamp each that completes with the
 * TLS files' generation at its accept.
 *
 * Past the whole cap, the one closed is of the address with the most waiting,
 * so an address that floods pays for it before any other does.
 */
function followHandshakes(
  tlsServer: TlsServer,
  generations: TlsGenerations,
  log: FastifyBaseLogger
): void {
  /** In the order they were accepted. */
  const pending = new Map<string, PendingHandshake>();
  const perAddress = new Map<string, number>();
  const closedLog = new LogSampler(REFUSAL_LOG_INTERVAL_MS);

  /** Forget the connection `key` names, unless a later one took the name. */
  const settle = (key: string, entry: PendingHandshake | undefined): void => {
    if (entry === undefined || pending.get(key) !== entry) return;
    pending.delete(key);
    const left = (perAddress.get(entry.address) ?? 1) - 1;
    if (left <= 0) perAddress.delete(entry.address);
    else perAddress.set(entry.address, left);
  };

  const closeOldestOf = (address: string): void => {
    for (const [key, entry] of pending) {
      if (entry.address !== address) continue;
      const waiting = perAddress.get(address);
      settle(key, entry);
      entry.socket.destroy();
      const suppressed = closedLog.take('pending_handshakes', Date.now());
      if (suppressed !== undefined) {
        log.warn(
          { remoteAddress: address, waiting, suppressed },
          'Closed an internal connection: too many connections are waiting for their TLS handshake'
        );
      }
      return;
    }
  };

  tlsServer.on('connection', (socket: Socket) => {
    const key = connectionKey(socket);
    const address = clientAddressKey({ socket });
    // A connection closed whose 'close' has not run yet may have left its name.
    settle(key, pending.get(key));
    const entry: PendingHandshake = {
      socket,
      address,
      generation: generations.current,
    };
    pending.set(key, entry);
    const waiting = (perAddress.get(address) ?? 0) + 1;
    perAddress.set(address, waiting);
    socket.once('close', () => settle(key, entry));
    if (waiting > INTERNAL_MAX_PENDING_HANDSHAKES_PER_ADDRESS) {
      closeOldestOf(address);
    } else if (pending.size > INTERNAL_MAX_PENDING_HANDSHAKES) {
      const [busiest] = [...perAddress].reduce((most, next) =>
        next[1] > most[1] ? next : most
      );
      closeOldestOf(busiest);
    }
  });

  // Registered after the HTTP layer's own listener, and run in the same
  // emit, so before the connection's first request is read.
  tlsServer.on('secureConnection', (socket: TLSSocket) => {
    const key = connectionKey(socket);
    const entry = pending.get(key);
    // One this listener did not see accepted counts as made before any reload.
    generations.stamp(socket, entry?.generation ?? -1);
    settle(key, entry);
  });
}

/**
 * Hold each peer certificate, by its SHA-256 fingerprint, to `max` open
 * connections: past it, a new connection is closed once its handshake ends,
 * before its first request is read, and a line a minute is logged.
 */
function limitConnectionsPerPeer(
  tlsServer: TlsServer,
  max: number,
  log: FastifyBaseLogger
): void {
  const open = new Map<string, number>();
  const closedLog = new LogSampler(REFUSAL_LOG_INTERVAL_MS);
  tlsServer.on('secureConnection', (socket: TLSSocket) => {
    const fingerprint = socket.getPeerCertificate()?.fingerprint256;
    if (typeof fingerprint !== 'string' || fingerprint.length === 0) return;
    const count = open.get(fingerprint) ?? 0;
    if (count >= max) {
      const skipped = closedLog.take('per_peer_cap', Date.now());
      if (skipped !== undefined) {
        log.warn(
          { peer: `sha256:${fingerprint}`, open: count, suppressed: skipped },
          'Closed an internal connection: its peer certificate holds the most connections one peer may'
        );
      }
      socket.destroy();
      return;
    }
    open.set(fingerprint, count + 1);
    socket.once('close', () => {
      const left = (open.get(fingerprint) ?? 1) - 1;
      if (left <= 0) open.delete(fingerprint);
      else open.set(fingerprint, left);
    });
  });
}

/**
 * A refused connection about the client's certificate, rather than a dropped
 * one: no certificate, or one the CA file did not issue. For the second,
 * Node.js completes the handshake, then closes the connection before any
 * request is read, and the reason is the socket's `authorizationError`.
 */
function isCertificateRefusal(
  error: Error,
  socket: Pick<TLSSocket, 'authorizationError'>
): boolean {
  const code = (error as NodeJS.ErrnoException).code ?? '';
  return (
    socket.authorizationError !== undefined ||
    /CERTIFICATE|UNKNOWN_CA|VERIFY/.test(code) ||
    /certificate/i.test(error.message)
  );
}

/**
 * A refused connection whose client offered no key exchange the listener
 * takes: under the pinned X25519MLKEM768, a peer built without ML-KEM, such
 * as an older metrics scraper.
 */
function isKeyExchangeRefusal(error: Error): boolean {
  const code = (error as NodeJS.ErrnoException).code ?? '';
  return (
    code === 'ERR_SSL_NO_SUITABLE_KEY_SHARE' ||
    code === 'ERR_SSL_NO_SHARED_GROUPS' ||
    /no suitable key share|no shared groups/i.test(error.message)
  );
}

/**
 * Build the internal listener's Fastify instance, with the server-wide rules
 * of `main.ts`'s public instance and the admin listener's:
 *
 * - the Zod validator and serializer compilers, set before any route, so ajv
 *   (and with it `fast-uri`) never validates an internal request;
 * - HTTP/1.1 only;
 * - REQUEST_TIMEOUT_MS bounds an unfinished request;
 * - the router's refusals, unreadable requests and unknown paths answer
 *   problem documents, an unknown path before its body is read;
 * - every request has an id the server made;
 * - no proxy is trusted, and no route is chosen by host;
 * - with `tls`, a client certificate the CA file issued is required at the
 *   handshake, and the files are read again while the listener listens;
 * - with `tls`, the key exchange is X25519MLKEM768 alone, or with X25519 too
 *   under `tls.allowX25519Downgrade`;
 * - every request is checked for its peer's role before anything else, and
 *   for a certificate that expired or TLS files replaced since its connection
 *   was made; each 403 closes its connection;
 * - at most {@link INTERNAL_MAX_CONNECTIONS} connections are open at once,
 *   and with `tls` at most {@link INTERNAL_MAX_CONNECTIONS_PER_PEER} of one
 *   peer certificate and {@link INTERNAL_MAX_PENDING_HANDSHAKES} that have
 *   not completed their handshake.
 */
export function createInternalServer(
  options: InternalServerOptions
): FastifyInstance {
  const { tls } = options;
  const groups = internalTlsGroups(tls?.allowX25519Downgrade === true);
  const deadline = requestDeadlineOptions(env.REQUEST_TIMEOUT_MS);
  const server = Fastify({
    ...(options.loggerInstance === undefined
      ? { logger: false }
      : { loggerInstance: options.loggerInstance }),
    ...(tls === undefined
      ? {}
      : {
          https: {
            ...internalSecureContextOptions(tls.material, groups),
            requestCert: true,
            rejectUnauthorized: true,
            // Node's default is 120 s: a connection that never completes its
            // handshake is dropped within this.
            handshakeTimeout: INTERNAL_HANDSHAKE_TIMEOUT_MS,
            // With `https` set, Fastify reads the headers timeout here, not
            // from `http` (`requestDeadlineOptions`).
            headersTimeout: deadline.http.headersTimeout,
          },
        }),
    requestIdHeader: false,
    genReqId: () => randomUUID(),
    logController: new LogController({ requestIdLogLabel: 'reqId' }),
    trustProxy: false,
    routerOptions: { ignoreTrailingSlash: true },
    exposeHeadRoutes: false,
    ...deadline,
    frameworkErrors: answerFrameworkError,
    clientErrorHandler: answerClientError,
  }).withTypeProvider<ZodTypeProvider>() as unknown as FastifyInstance;

  // The listener makes every request id itself, so Fastify's
  // `requestIdHeader` stays unset: the root's own answers echo the id in
  // this header instead.
  server.decorate('requestIdEchoHeader', env.REQUEST_ID_HEADER);
  server.setValidatorCompiler(validatorCompiler);
  server.setSerializerCompiler(serializerCompiler);
  server.setNotFoundHandler(answerRouteNotFound);
  server.server.maxConnections = INTERNAL_MAX_CONNECTIONS;
  const generations = new TlsGenerations();
  void server.register(errorHandler);
  void server.register(requestIdPlugin);
  void server.register(peerRolePlugin, {
    peerRoles: options.peerRoles,
    deniedCertificates: tls?.deniedCertificates,
    // Only a listener without TLS has plain-HTTP connections.
    plainHttpPeerRole:
      tls === undefined ? options.plainHttpPeerRole : undefined,
    generations,
  });
  void server.register(unknownRoutePlugin);

  if (tls !== undefined) {
    const tlsServer = server.server as unknown as TlsServer;
    followHandshakes(tlsServer, generations, server.log);
    limitConnectionsPerPeer(
      tlsServer,
      options.maxConnectionsPerPeer ?? INTERNAL_MAX_CONNECTIONS_PER_PEER,
      server.log
    );
    const refusalLog = new LogSampler(REFUSAL_LOG_INTERVAL_MS);
    tlsServer.on('tlsClientError', (error, socket) => {
      const fields = {
        err: {
          code: (error as NodeJS.ErrnoException).code,
          message: error.message,
        },
        ...(socket.authorizationError === undefined
          ? {}
          : { authorizationError: String(socket.authorizationError) }),
      };
      if (isKeyExchangeRefusal(error)) {
        const suppressed = refusalLog.take('key_exchange', Date.now());
        if (suppressed !== undefined) {
          server.log.warn(
            { ...fields, suppressed, groups },
            'Refused an internal TLS connection at the handshake: the peer offers no X25519MLKEM768 key exchange; upgrade the peer to one that does (OpenSSL 3.5, Go 1.24 or later), or set INTERNAL_TLS_ALLOW_X25519_DOWNGRADE=true while it cannot'
          );
        }
      } else if (isCertificateRefusal(error, socket)) {
        // At most one line a minute per reason: a TLS health check that
        // presents no certificate would otherwise write one per probe.
        const reason = String(
          socket.authorizationError ??
            (error as NodeJS.ErrnoException).code ??
            'unknown'
        );
        const suppressed = refusalLog.take(reason, Date.now());
        if (suppressed !== undefined) {
          server.log.warn(
            { ...fields, suppressed },
            'Refused an internal TLS connection at the handshake'
          );
        }
      } else {
        server.log.debug(
          fields,
          'An internal TLS connection failed at the handshake'
        );
      }
    });
    let watcher: { stop(): void } | undefined;
    server.addHook('onListen', async () => {
      watcher ??= watchInternalTlsFiles(
        tls.files,
        tls.material,
        (material) => {
          // A new context for new connections, with new session ticket keys
          // (`setSecureContext` makes them), so no session made before
          // resumes after. Every connection made before is of an older
          // generation now: the idle ones close, and the next request on a
          // busy one is refused with 403 and closes it, so each peer
          // connects again under the new files.
          tlsServer.setSecureContext(
            internalSecureContextOptions(material, groups)
          );
          generations.bump();
          server.server.closeIdleConnections();
          server.log.info(
            { certificate: describeCertificate(material.cert) },
            'Reloaded the internal TLS files'
          );
        },
        {
          ...(tls.reloadIntervalMs === undefined
            ? {}
            : { intervalMs: tls.reloadIntervalMs }),
          onError: (error) => {
            server.log.warn(
              { err: { message: error.message } },
              'The internal TLS files changed but cannot be used yet; the listener keeps the files it serves'
            );
          },
          onWarning: (message) => {
            server.log.warn(message);
          },
          onUnreadable: (error) => {
            server.log.warn(
              { err: { message: error.message } },
              'The internal TLS files cannot be read; the listener keeps the files it serves, until their certificate expires'
            );
          },
          onReadable: () => {
            server.log.info('The internal TLS files can be read again');
          },
        }
      );
    });
    server.addHook('onClose', async () => {
      watcher?.stop();
    });
  }

  return server;
}

/** Options for {@link installInternalApi}. */
export interface InternalApiOptions {
  /** The roles of this process: the modules of these roles register. */
  readonly roles: readonly ServiceRole[];
  /**
   * TEST SUPPORT — the route modules to register in place of the manifest's
   * that the settings switch on (`enabledInternalRouteModules`), such as a
   * fixture route. `main.ts` never sets it.
   */
  readonly modules?: readonly InternalRouteModule[];
}

/**
 * How long the internal listener waits for its calls in flight when the
 * server closes, before it closes their connections: under the 10 s Fastify
 * gives a `preClose` hook. It closes at the same time as the admin listener
 * (`helpers/listener-close.ts`), so a process with both stops within the
 * longer of their two graces.
 */
export const INTERNAL_CLOSE_GRACE_MS = 8_000;

/** How often a closing internal listener closes the connections that went idle. */
const IDLE_SWEEP_MS = 50;

/**
 * Close the internal listener: it takes no new call, lets each call in
 * flight finish, and closes each keep-alive connection as soon as it is idle,
 * and any still open after {@link INTERNAL_CLOSE_GRACE_MS}.
 */
export async function closeInternalServer(
  internal: FastifyInstance
): Promise<void> {
  const closing = internal.close();
  const sweep = setInterval(
    () => internal.server.closeIdleConnections(),
    IDLE_SWEEP_MS
  );
  const deadline = setTimeout(
    () => internal.server.closeAllConnections(),
    INTERNAL_CLOSE_GRACE_MS
  );
  try {
    await closing;
  } finally {
    clearInterval(sweep);
    clearTimeout(deadline);
  }
}

/**
 * Install the internal listener's routes on `internal`, the instance
 * {@link createInternalServer} built, from `source`, the app scope that
 * registered the database, cache and signer plugins: the listener shares
 * their decorators, so one pool, one Redis client and one signer serve every
 * listener of the process.
 *
 * Each module of the process's roles registers in its own scope, under its
 * prefix, its routes tagged with the module's roles, and refuses with 403 a
 * peer whose role is not among the module's `peerRoles`. The boot is refused
 * for a module that names no peer role, and for a route outside `/internal/`
 * or with no role this process holds.
 *
 * `internal` stops accepting requests when `source` begins to close, before
 * the database closes, and while any other listener of the app closes.
 */
export async function installInternalApi(
  internal: FastifyInstance,
  source: FastifyInstance,
  options: InternalApiOptions
): Promise<void> {
  internal.decorate('db', source.db);
  internal.decorate('dbPool', source.dbPool);
  internal.decorate('repositories', source.repositories);
  internal.decorate('redis', source.redis);
  internal.decorate('signer', source.signer);
  // The process's metrics registry, which the metrics module serves (#500).
  internal.decorate('metrics', source.metrics);
  // Never routed by host: no request of the listener has a realm until a
  // route takes it from the request body or from the caller's role.
  internal.decorateRequest('realm', null);
  internal.decorateRequest('realmHost', null);

  const registered: RouteOptions[] = [];
  internal.addHook('onRoute', (route) => {
    registered.push(route);
  });

  const modules = internalRouteModulesFor(
    options.roles,
    options.modules ?? enabledInternalRouteModules(env)
  );
  const unguarded = modules
    .map((entry) => internalModuleProblem(entry))
    .filter((problem) => problem !== undefined);
  if (unguarded.length > 0) throw new Error(unguarded.join('\n'));
  for (const entry of modules) {
    const plugin = (await entry.load()).default;
    await internal.register(async (scope) => {
      scope.addHook('onRoute', (route) => {
        route.config = { ...route.config, serviceRoles: entry.roles };
      });
      // After the root's peer check: every request here has a peer role.
      scope.addHook('onRequest', async (request, reply) => {
        const role = request.peerRole;
        if (role !== undefined && entry.peerRoles.includes(role)) return;
        request.log.warn(
          { peerRole: role, module: entry.module },
          "Refused an internal request: the module does not admit the peer's role"
        );
        refuseInternalRequest(reply, "The peer's role may not call this route");
      });
      await scope.register(plugin, { prefix: entry.prefix });
    });
  }
  await internal.after();

  const unplaced = registered
    .map(
      (route) =>
        internalRouteProblem(route) ?? routeRolesProblem(route, options.roles)
    )
    .filter((problem) => problem !== undefined);
  if (unplaced.length > 0) throw new Error(unplaced.join('\n'));

  internal.log.info(
    {
      serviceRoles: describeServiceRoles(options.roles),
      modules: modules.map((entry) => entry.module),
    },
    'Installed the internal listener'
  );

  closeWithApp(source, () => closeInternalServer(internal));
}
