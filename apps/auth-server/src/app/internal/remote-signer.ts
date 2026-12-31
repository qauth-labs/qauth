import { createTlsKeyExchangeRecorder } from '@qauth-labs/core-crypto';
import {
  createRemoteSigner,
  DEFAULT_REMOTE_SIGNER_ATTEMPT_TIMEOUT_MS,
  DEFAULT_REMOTE_SIGNER_MAX_IN_FLIGHT,
  type RemoteSignerEvent,
  type RemoteSignerOptions,
  SIGNER_MAX_ANSWER_BYTES,
  type SignerTransport,
} from '@qauth-labs/fastify-plugin-signer';
import type { DeniedCertificates } from '@qauth-labs/server-config';
import type { FastifyBaseLogger, FastifyInstance } from 'fastify';

import { createInternalClient, InternalClientError } from './client';
import {
  describeCertificate,
  type InternalTlsFiles,
  type InternalTlsMaterial,
  watchInternalTlsFiles,
} from './tls-files';

/**
 * THE REMOTE SIGNER OF A PROCESS WITHOUT THE SIGNER ROLE (ADR-019 Decision 9,
 * issue #497).
 *
 * The signer plugin's remote signer (`createRemoteSigner`) over the internal
 * client (`./client.ts`): every key operation is a call to the signer service
 * at SIGNER_URL, over mutual TLS with this process's certificate, to a server
 * whose certificate holds `serverSan` (SIGNER_SAN, or the URL's host name).
 * The public reads stay local: the realm's verification keys and JWKS come
 * from `realm_public_keys`, so a signer outage stops neither token
 * verification nor the JWKS.
 *
 * The internal TLS files are read again every few seconds, as the internal
 * listener reads them, and a rotated certificate is used for the next calls
 * with no restart. `main.ts` reads the files at boot and the app builds this
 * once its database plugin is registered; it closes with the app.
 */

/** The TLS files of the signer client, as `main.ts` read them at boot. */
export interface RemoteSignerTls {
  readonly files: InternalTlsFiles;
  /** The files' contents, read and checked at boot (`readInternalTlsFiles`). */
  readonly material: InternalTlsMaterial;
  /** How often the files are read again; the default of `tls-files.ts` unless set. */
  readonly reloadIntervalMs?: number;
  /** INTERNAL_TLS_ALLOW_X25519_DOWNGRADE: offer X25519 besides X25519MLKEM768. Off unless set. */
  readonly allowX25519Downgrade?: boolean;
  /**
   * INTERNAL_TLS_DENIED_CERTIFICATES: no call is sent to a signer service that
   * presents one of them (#1859). None unless set.
   */
  readonly deniedCertificates?: DeniedCertificates;
}

/** Where the signer service is and how this process reaches it. */
export interface RemoteSignerSettings {
  /** SIGNER_URL. */
  readonly url: string;
  /** The SAN the signer's certificate must hold (`signerServerSan`). */
  readonly serverSan: string;
  readonly tls: RemoteSignerTls;
  /**
   * The remote signer's deadline, retry pause and circuit breaker; its
   * defaults unless set, which only a test does, to see the circuit close
   * within the test's time.
   */
  readonly limits?: Pick<
    RemoteSignerOptions,
    'attemptTimeoutMs' | 'retryDelayMs' | 'failureThreshold' | 'openMs'
  >;
}

/** The remote signer and how to stop it. */
export interface AppRemoteSigner {
  readonly signer: FastifyInstance['signer'];
  /**
   * Rejects while the signer service presents a certificate that
   * INTERNAL_TLS_DENIED_CERTIFICATES lists: the readiness check
   * `signer_certificate` (#1859). It opens a connection and sends no call.
   * Any other failure passes: a signer that is down takes no process out of
   * rotation (`helpers/readiness.ts`). Absent when no certificate is listed.
   */
  readonly checkSignerCertificate?: () => Promise<void>;
  /** Stop reading the TLS files and close every connection. */
  close(): void;
}

/**
 * The deadline of {@link AppRemoteSigner.checkSignerCertificate}: under a
 * readiness check's own (`DEFAULT_READINESS_CHECK_TIMEOUT_MS`), so a signer
 * that hangs passes the check like one that is down.
 */
const SIGNER_CERTIFICATE_CHECK_TIMEOUT_MS = 1_000;

/** What the operator reads in the log when the client refused the signer's certificate. */
const SIGNER_DENIED_MESSAGE =
  'A call to the signer service was not sent: INTERNAL_TLS_DENIED_CERTIFICATES lists the certificate it presents';

/** What the operator reads in the log about each kind of failed call. */
const FAILURE_MESSAGES: Readonly<Record<string, string>> = Object.freeze({
  unreachable: 'A call to the signer service got no answer',
  signer_failed: 'The signer service could not do its work',
  malformed_answer: 'The signer service gave an answer of another shape',
  not_served:
    'The signer service serves no route for this operation: run the same QAuth version on the signer and on the processes that call it',
  peer_refused:
    "The signer service's listener refused this process's certificate: map its SAN to the process's role in the signer's INTERNAL_PEER_ROLES, or give the process a new certificate if the signer's INTERNAL_TLS_DENIED_CERTIFICATES lists this one",
  role_refused:
    "The signer service refused the call for the role this process's certificate maps to: either that role may not make it (SIGNER_POLICY), or the certificate maps to another role than the process serves (map its SAN to the process's role in the signer's INTERNAL_PEER_ROLES, and give each role a process and a certificate of its own)",
  rate_limited: 'The signer service refused a call for the rate of this peer',
  busy: 'A signer call was not sent: its realm has too many calls running or waiting',
});

/** Write what the remote signer reports to `log`: never a value of a request. */
export function logRemoteSignerEvent(
  log: FastifyBaseLogger,
  event: RemoteSignerEvent
): void {
  switch (event.type) {
    case 'circuit_opened':
      if (event.realmId !== undefined) {
        log.error(
          {
            failures: event.failures,
            openMs: event.openMs,
            realmId: event.realmId,
          },
          "The signer service answered none of a realm's calls in time: that realm's calls answer 503 at once until one gets through"
        );
        return;
      }
      log.error(
        { failures: event.failures, openMs: event.openMs },
        'The signer service failed calls in a row: calls to it answer 503 at once until one gets through'
      );
      return;
    case 'circuit_closed':
      log.info(
        event.realmId === undefined ? {} : { realmId: event.realmId },
        'The signer service answers again'
      );
      return;
    case 'call_failed': {
      const fields = {
        operation: event.operation,
        reason: event.reason,
        ...(event.status === undefined ? {} : { status: event.status }),
        ...(event.code === undefined ? {} : { code: event.code }),
      };
      // One line per call while the circuit is open would flood the log.
      if (event.reason === 'circuit_open') {
        log.debug(
          fields,
          'A signer call answered 503 at once: the circuit is open'
        );
        return;
      }
      log.warn(
        fields,
        event.code === 'server_denied'
          ? SIGNER_DENIED_MESSAGE
          : (FAILURE_MESSAGES[event.reason] ??
              'A call to the signer service failed')
      );
      return;
    }
  }
}

/**
 * Build the remote signer over `settings`, reading the realms' public keys
 * through `publishedKeys`.
 *
 * @throws TypeError when the settings do not make an internal client (a URL
 *   that is not `https`, a SAN that does not parse, a key that is not the
 *   certificate's own)
 */
export function createAppRemoteSigner(
  settings: RemoteSignerSettings,
  dependencies: {
    readonly publishedKeys: RemoteSignerOptions['publishedKeys'];
    readonly log: FastifyBaseLogger;
  }
): AppRemoteSigner {
  const { log } = dependencies;
  const deniedCertificates =
    settings.tls.deniedCertificates ?? new Set<string>();
  const client = createInternalClient({
    url: settings.url,
    cert: settings.tls.material.cert,
    key: settings.tls.material.key,
    ca: settings.tls.material.ca,
    expectedServerSan: settings.serverSan,
    // The remote signer aborts each attempt at its own deadline; the
    // client's is the same, so neither waits past it.
    timeoutMs:
      settings.limits?.attemptTimeoutMs ??
      DEFAULT_REMOTE_SIGNER_ATTEMPT_TIMEOUT_MS,
    maxResponseBytes: SIGNER_MAX_ANSWER_BYTES,
    // A connection for each call the remote signer lets run, so none waits
    // for one inside its deadline.
    maxSockets: DEFAULT_REMOTE_SIGNER_MAX_IN_FLIGHT,
    allowX25519Downgrade: settings.tls.allowX25519Downgrade === true,
    deniedCertificates,
    // One line at the first connection, and one more only when the signer
    // service's key exchange changes (#1188).
    onSecureConnection: createTlsKeyExchangeRecorder('The signer service', {
      info: (message) => log.info(message),
      warn: (message) => log.warn(message),
    }),
  });
  const transport: SignerTransport = {
    async send({ path, body, signal }) {
      const response = await client.request({
        method: 'POST',
        path,
        headers: { 'content-type': 'application/json' },
        body,
        signal,
      });
      return { status: response.status, body: response.body };
    },
  };
  const signer = createRemoteSigner({
    ...settings.limits,
    transport,
    publishedKeys: dependencies.publishedKeys,
    onEvent: (event) => logRemoteSignerEvent(log, event),
  });
  const watcher = watchInternalTlsFiles(
    settings.tls.files,
    settings.tls.material,
    (material) => {
      // Throws for a key that is not the certificate's own: the watcher
      // keeps the credentials in use and reports it below.
      client.reloadCredentials(material);
      log.info(
        { certificate: describeCertificate(material.cert) },
        "Reloaded the signer client's internal TLS files"
      );
    },
    {
      ...(settings.tls.reloadIntervalMs === undefined
        ? {}
        : { intervalMs: settings.tls.reloadIntervalMs }),
      onError: (error) => {
        log.warn(
          { err: { message: error.message } },
          'The internal TLS files changed but cannot be used yet; the signer client keeps the files it uses'
        );
      },
      onWarning: (message) => log.warn(message),
      onUnreadable: (error) => {
        log.warn(
          { err: { message: error.message } },
          'The internal TLS files cannot be read; the signer client keeps the files it uses, until their certificate expires'
        );
      },
      onReadable: () => log.info('The internal TLS files can be read again'),
    }
  );
  const checkSignerCertificate = async (): Promise<void> => {
    try {
      await client.checkServer(SIGNER_CERTIFICATE_CHECK_TIMEOUT_MS);
    } catch (error) {
      if (
        error instanceof InternalClientError &&
        error.code !== 'server_denied'
      )
        return;
      throw error;
    }
  };
  return {
    signer,
    ...(deniedCertificates.size === 0 ? {} : { checkSignerCertificate }),
    close(): void {
      watcher.stop();
      client.close();
    },
  };
}
