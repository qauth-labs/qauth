import { X509Certificate } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import {
  createSecureContext,
  rootCertificates,
  type SecureContextOptions,
} from 'node:tls';

import {
  INTERNAL_TLS_GROUPS,
  INTERNAL_TLS_GROUPS_WITH_X25519_DOWNGRADE,
} from '@qauth-labs/core-crypto';

/**
 * THE INTERNAL TLS FILES (ADR-019 Decision 8, issue #496).
 *
 * `INTERNAL_TLS_CERT_PATH`, `INTERNAL_TLS_KEY_PATH` and `INTERNAL_TLS_CA_PATH`
 * name PEM files: this process's certificate (with any intermediates after
 * it), its private key, and the CA certificates that issue every internal
 * peer's certificate. A mesh or a SPIFFE agent writes such files and rotates
 * them in place, so the internal listener reads them again when they change,
 * with no restart ({@link watchInternalTlsFiles}).
 *
 * Internal traffic is TLS 1.3 only (RFC 8446): both ends are QAuth's own, so
 * no older peer needs a fallback. For the same reason its key exchange is the
 * hybrid post-quantum X25519MLKEM768 alone (#1188): a peer that offers no
 * other fails the handshake, unless INTERNAL_TLS_ALLOW_X25519_DOWNGRADE lets
 * X25519 in ({@link internalTlsGroups}).
 */

/** The three files, by path. */
export interface InternalTlsFiles {
  /** INTERNAL_TLS_CERT_PATH. */
  readonly certPath: string;
  /** INTERNAL_TLS_KEY_PATH. */
  readonly keyPath: string;
  /** INTERNAL_TLS_CA_PATH. */
  readonly caPath: string;
}

/** The three files' contents. */
export interface InternalTlsMaterial {
  readonly cert: Buffer;
  readonly key: Buffer;
  readonly ca: Buffer;
}

/** The variable that names each file, for the messages. */
const VARIABLES = {
  certPath: 'INTERNAL_TLS_CERT_PATH',
  keyPath: 'INTERNAL_TLS_KEY_PATH',
  caPath: 'INTERNAL_TLS_CA_PATH',
} as const satisfies Record<keyof InternalTlsFiles, string>;

/** The only TLS version of internal traffic. */
export const INTERNAL_TLS_VERSION = 'TLSv1.3';

/** How often the listener reads the files again, when nothing else is asked. */
export const DEFAULT_TLS_RELOAD_INTERVAL_MS = 5_000;

/**
 * How many reads in a row fail before a watch reports it: a rotation may
 * leave a file missing for a moment, never for three reads.
 */
export const UNREADABLE_READS_BEFORE_REPORT = 3;

/** A TLS file that cannot be read, or files that do not make a usable identity. */
export class InternalTlsFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InternalTlsFileError';
  }
}

/**
 * The TLS groups of internal traffic, on the listener and on the client
 * alike: X25519MLKEM768 alone, or, with `INTERNAL_TLS_ALLOW_X25519_DOWNGRADE`,
 * X25519MLKEM768 first and X25519 for a peer that offers nothing else.
 */
export function internalTlsGroups(allowX25519Downgrade = false): string {
  return allowX25519Downgrade
    ? INTERNAL_TLS_GROUPS_WITH_X25519_DOWNGRADE
    : INTERNAL_TLS_GROUPS;
}

/**
 * The secure context options of internal traffic: the material, TLS 1.3
 * only, and `groups` as the key exchange, {@link internalTlsGroups}'s pinned
 * hybrid group unless set.
 */
export function internalSecureContextOptions(
  material: InternalTlsMaterial,
  groups: string = internalTlsGroups()
): SecureContextOptions {
  return {
    cert: material.cert,
    key: material.key,
    ca: material.ca,
    minVersion: INTERNAL_TLS_VERSION,
    maxVersion: INTERNAL_TLS_VERSION,
    ecdhCurve: groups,
  };
}

/** Each PEM certificate of a file, in order. */
const PEM_CERTIFICATE =
  /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

/** The SHA-256 fingerprints of the public root CAs Node.js trusts by default, read once. */
let publicRoots: ReadonlySet<string> | undefined;

function publicRootFingerprints(): ReadonlySet<string> {
  publicRoots ??= new Set(
    rootCertificates.map((pem) => new X509Certificate(pem).fingerprint256)
  );
  return publicRoots;
}

/**
 * The CA file's certificates, every one of which must parse, and none of
 * which may be a public root CA: the listener trusts each certificate the
 * file holds to issue a peer, so a system bundle there would let any
 * certificate a public CA issued pass the handshake.
 *
 * @throws InternalTlsFileError
 */
function caCertificates(ca: Buffer): X509Certificate[] {
  const pems = ca.toString('latin1').match(PEM_CERTIFICATE) ?? [];
  const refused = new InternalTlsFileError(
    `${VARIABLES.caPath} does not hold a PEM CA certificate: it issues every internal peer's certificate`
  );
  if (pems.length === 0) throw refused;
  const certificates = pems.map((pem) => {
    try {
      return new X509Certificate(pem);
    } catch {
      throw refused;
    }
  });
  const roots = publicRootFingerprints();
  const publicRoot = certificates.find((certificate) =>
    roots.has(certificate.fingerprint256)
  );
  if (publicRoot !== undefined) {
    throw new InternalTlsFileError(
      `${VARIABLES.caPath} holds a public root CA (${publicRoot.subject.replace(/\n/g, ', ')}): it must hold only the CA that issues QAuth's internal peers, never a system bundle, or any publicly issued certificate passes the handshake`
    );
  }
  return certificates;
}

/**
 * Check that `material` makes a usable identity: the certificate parses and
 * has not expired, every certificate of the CA file parses and none is a
 * public root CA, and the private key belongs to the certificate. The
 * message names the files, never their contents.
 *
 * @returns what is usable but likely a mistake, for the log: a CA file with
 *   no certificate marked as a CA (`basicConstraints` `CA:TRUE`)
 * @throws InternalTlsFileError
 */
export function checkInternalTlsMaterial(
  material: InternalTlsMaterial,
  now: Date = new Date()
): readonly string[] {
  let certificate: X509Certificate;
  try {
    certificate = new X509Certificate(material.cert);
  } catch {
    throw new InternalTlsFileError(
      `${VARIABLES.certPath} does not hold a PEM certificate: the internal listener and the internal client present it`
    );
  }
  // An expired certificate would fail every peer's handshake. One not valid
  // yet is let through: a fresh certificate's start may sit a few seconds
  // ahead of this clock, and peers check it themselves.
  if (new Date(certificate.validTo).getTime() <= now.getTime()) {
    throw new InternalTlsFileError(
      `${VARIABLES.certPath} holds a certificate that expired on ${certificate.validTo}`
    );
  }
  const authorities = caCertificates(material.ca);
  try {
    createSecureContext(internalSecureContextOptions(material));
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new InternalTlsFileError(
      `${VARIABLES.keyPath} and ${VARIABLES.certPath} do not make a TLS identity (${reason}): the key must be the certificate's own`
    );
  }
  return authorities.some((certificate) => certificate.ca)
    ? []
    : [
        `${VARIABLES.caPath} holds no CA certificate (none has basicConstraints CA:TRUE): put there the CA that issues the internal peers' certificates`,
      ];
}

/** Which variable names a file that cannot be read, and why it cannot. */
function unreadableFile(
  files: InternalTlsFiles,
  name: keyof InternalTlsFiles,
  error: unknown
): string {
  const code = (error as NodeJS.ErrnoException).code ?? 'unreadable';
  return `${VARIABLES[name]} names ${files[name]}, which cannot be read (${code})`;
}

/** Options for {@link readInternalTlsFiles}. */
export interface InternalTlsReadOptions {
  /** Called with each thing that is usable but likely a mistake, for the log. */
  readonly onWarning?: (message: string) => void;
}

/**
 * Read the three files and check them ({@link checkInternalTlsMaterial}).
 * Synchronous: it runs once, at boot, before the listener exists. Besides
 * what the check warns of, it warns when the key file is readable by its
 * group or by others: a warning, not a refusal, as a Kubernetes secret
 * volume mounts its files 0644 unless told otherwise.
 *
 * @throws InternalTlsFileError naming the variable of a file that cannot be read
 */
export function readInternalTlsFiles(
  files: InternalTlsFiles,
  options: InternalTlsReadOptions = {}
): InternalTlsMaterial {
  const read = (name: keyof InternalTlsFiles): Buffer => {
    try {
      return readFileSync(files[name]);
    } catch (error) {
      throw new InternalTlsFileError(unreadableFile(files, name, error));
    }
  };
  const material = {
    cert: read('certPath'),
    key: read('keyPath'),
    ca: read('caPath'),
  };
  const warnings = [...checkInternalTlsMaterial(material)];
  const keyMode = statSync(files.keyPath).mode & 0o777;
  if ((keyMode & 0o044) !== 0) {
    warnings.push(
      `${VARIABLES.keyPath} names ${files.keyPath}, which its group or others may read (mode ${keyMode.toString(8).padStart(4, '0')}): make it readable by this process's user only, such as 0400 (a Kubernetes secret's defaultMode)`
    );
  }
  for (const warning of warnings) options.onWarning?.(warning);
  return material;
}

/** What a log line says about a certificate: never its key, nor the whole PEM. */
export function describeCertificate(cert: Buffer): Record<string, string> {
  try {
    const parsed = new X509Certificate(cert);
    return {
      serialNumber: parsed.serialNumber,
      validTo: parsed.validTo,
      fingerprint256: parsed.fingerprint256,
    };
  } catch {
    return {};
  }
}

/** Options for {@link watchInternalTlsFiles}. */
export interface InternalTlsWatchOptions {
  /** How often the files are read again. {@link DEFAULT_TLS_RELOAD_INTERVAL_MS} unless set. */
  readonly intervalMs?: number;
  /**
   * Called when the files changed but cannot be used yet, such as a key
   * written before its certificate: the material in use stays. Called once
   * per distinct set of contents, not on every read.
   */
  readonly onError?: (error: InternalTlsFileError) => void;
  /** Called with what the check warns of in new files it hands over ({@link checkInternalTlsMaterial}). */
  readonly onWarning?: (message: string) => void;
  /**
   * Called once {@link UNREADABLE_READS_BEFORE_REPORT} reads in a row could
   * not read a file, with an error that names the variable of each such file:
   * the material in use stays, and expires. Not called again until the files
   * could be read ({@link onReadable}).
   */
  readonly onUnreadable?: (error: InternalTlsFileError) => void;
  /** Called at the first read of all three files after {@link onUnreadable}. */
  readonly onReadable?: () => void;
}

/** A running watch; {@link stop} ends it. */
export interface InternalTlsWatcher {
  stop(): void;
}

/**
 * Read the three files without checking them.
 *
 * @throws InternalTlsFileError naming the variable of each file that cannot be read
 */
async function readMaterial(
  files: InternalTlsFiles
): Promise<InternalTlsMaterial> {
  const problems: string[] = [];
  const read = async (
    name: keyof InternalTlsFiles
  ): Promise<Buffer | undefined> => {
    try {
      return await readFile(files[name]);
    } catch (error) {
      problems.push(unreadableFile(files, name, error));
      return undefined;
    }
  };
  const [cert, key, ca] = await Promise.all([
    read('certPath'),
    read('keyPath'),
    read('caPath'),
  ]);
  if (cert === undefined || key === undefined || ca === undefined) {
    throw new InternalTlsFileError(problems.sort().join('; '));
  }
  return { cert, key, ca };
}

function sameMaterial(a: InternalTlsMaterial, b: InternalTlsMaterial): boolean {
  return a.cert.equals(b.cert) && a.key.equals(b.key) && a.ca.equals(b.ca);
}

/**
 * Read the files every `intervalMs` and hand each new, usable set of contents
 * to `onChange`. A rotation that writes the certificate and the key one after
 * the other leaves the material in use until both match, and a file that
 * cannot be read for a moment changes nothing; one that stays unreadable is
 * reported once, and its return once. Contents are compared, not
 * modification times, so a file swapped through a symbolic link (as a
 * Kubernetes secret volume does) or rewritten within one second is seen.
 *
 * The timer does not keep the process alive.
 */
export function watchInternalTlsFiles(
  files: InternalTlsFiles,
  initial: InternalTlsMaterial,
  onChange: (material: InternalTlsMaterial) => void,
  options: InternalTlsWatchOptions = {}
): InternalTlsWatcher {
  let current = initial;
  let refused: InternalTlsMaterial | undefined;
  /** The reads that failed since the last one that did not. */
  let failedReads = 0;
  let reading = false;
  let stopped = false;

  const check = async (): Promise<void> => {
    let next: InternalTlsMaterial;
    try {
      next = await readMaterial(files);
    } catch (error) {
      // Mid-rotation, a file may be missing for a moment: read again later.
      failedReads += 1;
      if (!stopped && failedReads === UNREADABLE_READS_BEFORE_REPORT) {
        options.onUnreadable?.(error as InternalTlsFileError);
      }
      return;
    }
    if (stopped) return;
    const wasReported = failedReads >= UNREADABLE_READS_BEFORE_REPORT;
    failedReads = 0;
    if (wasReported) options.onReadable?.();
    if (sameMaterial(next, current)) return;
    if (refused !== undefined && sameMaterial(next, refused)) return;
    let warnings: readonly string[];
    try {
      warnings = checkInternalTlsMaterial(next);
    } catch (error) {
      refused = next;
      options.onError?.(error as InternalTlsFileError);
      return;
    }
    if (stopped) return;
    try {
      onChange(next);
    } catch (error) {
      refused = next;
      const reason = error instanceof Error ? error.message : String(error);
      options.onError?.(
        new InternalTlsFileError(
          `The new internal TLS files were not applied: ${reason}`
        )
      );
      return;
    }
    refused = undefined;
    current = next;
    for (const warning of warnings) options.onWarning?.(warning);
  };

  const timer = setInterval(() => {
    if (reading) return;
    reading = true;
    void check()
      // A callback that throws must not take the process down: the files in
      // use stay, and the next read tries again.
      .catch(() => undefined)
      .finally(() => {
        reading = false;
      });
  }, options.intervalMs ?? DEFAULT_TLS_RELOAD_INTERVAL_MS);
  timer.unref();

  return {
    stop(): void {
      stopped = true;
      clearInterval(timer);
    },
  };
}
