import { lookup } from 'node:dns/promises';
import { closeSync, fstatSync, writeFileSync } from 'node:fs';
import { setPriority } from 'node:os';
import tls, { type SecureVersion } from 'node:tls';

import type { SMTPConnectionOptions } from 'nodemailer';
import SMTPConnection from 'nodemailer/lib/smtp-connection';

/**
 * The program of an SMTP process: one mail over one connection of nodemailer's
 * SMTP client, and the name lookup before it.
 *
 * It runs in a process the server kills at its deadline (`smtp-process.ts`),
 * as the egress client's fetch processes do for HTTP
 * (`@qauth-labs/server-egress`).
 *
 * ## Loaded by Node itself
 *
 * From source, Node runs this file with its own type stripping; in the auth
 * server's bundle it is `smtp-session.js`, compiled from this file
 * (`apps/auth-server/esbuild.config.cjs`). So it imports `node:` builtins and
 * nodemailer only, and uses erasable TypeScript syntax only. The code at the
 * bottom runs only in an SMTP process.
 *
 * The two sides talk in lines of JSON: {@link SmtpRequest}s on standard input,
 * {@link SmtpReply}s on standard output.
 */

/** How the server's process sets up TLS, which the process takes over. */
export interface SmtpTlsSetup {
  /** The server's trust store, as PEM; empty when it uses OpenSSL's own store. */
  readonly ca: readonly string[];
  readonly certFile?: string;
  readonly certDir?: string;
  readonly ciphers: string;
  readonly minVersion: SecureVersion;
  readonly maxVersion: SecureVersion;
}

/** One mail to send. */
export interface SmtpJob {
  readonly tls: SmtpTlsSetup;
  readonly options: SMTPConnectionOptions;
  /** The login, sent once the session is set up when the server offers AUTH. */
  readonly auth?: { readonly user: string; readonly pass: string };
  readonly envelope: {
    readonly from: string | false;
    readonly to: readonly string[];
  };
  /** The composed message, base64. */
  readonly message: string;
}

export type SmtpRequest =
  | { readonly type: 'lookup'; readonly name: string }
  | { readonly type: 'send'; readonly job: SmtpJob };

export type SmtpReply =
  | { readonly type: 'addresses'; readonly addresses: readonly string[] }
  /** The session is set up, TLS included: the key exchange group, when there is one. */
  | { readonly type: 'session'; readonly group?: string }
  | { readonly type: 'sent' }
  | { readonly type: 'failed'; readonly message: string };

/** The argument that marks a process started as an SMTP process. */
export const SMTP_PROCESS_TAG = 'qauth:smtp-process';

/** The most addresses of one name that are handed back. */
const MAX_ADDRESSES = 64;

/** The key exchange group of a TLS client socket, as `negotiatedTlsGroup` of core-crypto tells it. */
function groupOf(socket: unknown): string | undefined {
  const secured = socket as {
    readonly pending?: boolean;
    getEphemeralKeyInfo?(): {
      name?: string;
      type?: string;
      size?: number;
    } | null;
  };
  if (secured.pending === true) return undefined;
  const info = secured.getEphemeralKeyInfo?.();
  if (info === null || info === undefined) return undefined;
  if (info.name) return info.name;
  if (info.type === 'DH') return `DH-${String(info.size)}`;
  return Object.keys(info).length === 0 ? 'none' : undefined;
}

function applyTlsSetup(setup: SmtpTlsSetup): void {
  // OpenSSL reads these when it first loads its store, after this.
  if (setup.certFile !== undefined)
    process.env['SSL_CERT_FILE'] = setup.certFile;
  if (setup.certDir !== undefined) process.env['SSL_CERT_DIR'] = setup.certDir;
  if (setup.ca.length > 0) tls.setDefaultCACertificates([...setup.ca]);
  tls.DEFAULT_CIPHERS = setup.ciphers;
  tls.DEFAULT_MIN_VERSION = setup.minVersion;
  tls.DEFAULT_MAX_VERSION = setup.maxVersion;
}

/** Send one mail; `onSession` gets the socket once TLS is up, STARTTLS included. */
function send(
  job: SmtpJob,
  onSession: (socket: unknown) => void
): Promise<void> {
  return new Promise((resolve, reject) => {
    const connection = new SMTPConnection(job.options);
    const finish = (error?: Error | null): void => {
      connection.close();
      if (error) reject(error);
      else resolve();
    };
    connection.once('error', (error: Error) => finish(error));
    const deliver = (): void => {
      connection.send(
        { from: job.envelope.from, to: [...job.envelope.to] },
        Buffer.from(job.message, 'base64'),
        (error) => finish(error)
      );
    };
    connection.connect((error) => {
      if (error) {
        finish(error);
        return;
      }
      onSession(connection._socket);
      const { auth } = job;
      if (auth === undefined || !connection.allowsAuth) {
        deliver();
        return;
      }
      connection.login(
        { user: auth.user, credentials: { user: auth.user, pass: auth.pass } },
        (loginError) => {
          if (loginError) finish(loginError);
          else deliver();
        }
      );
    });
  });
}

/**
 * Close the descriptors this process got from the server's process beyond its
 * standard streams, listed as `fd:dev:ino` (`inheritedDescriptors` of
 * `@qauth-labs/server-egress`). One is closed only when it is the same file here.
 */
function closeInherited(list: string | undefined): void {
  for (const entry of list ? list.split(',') : []) {
    const [fdText, dev, ino] = entry.split(':');
    const fd = Number(fdText);
    if (!Number.isInteger(fd) || fd <= 2) continue;
    try {
      const stat = fstatSync(fd, { bigint: true });
      if (String(stat.dev) === dev && String(stat.ino) === ino) closeSync(fd);
    } catch {
      // Not open here: nothing to close.
    }
  }
}

function runSmtpProcess(): void {
  // The server's process stays first in line for the CPU, and Linux ends this
  // process before it when memory runs out.
  try {
    setPriority(19);
  } catch {
    // Not permitted: it runs at the default priority.
  }
  try {
    writeFileSync('/proc/self/oom_score_adj', '1000');
  } catch {
    // Not Linux, or not permitted.
  }
  const reply = (message: SmtpReply, last = false): void => {
    process.stdout.write(`${JSON.stringify(message)}\n`, () => {
      if (last) process.exit(0);
    });
  };
  const failed = (error: unknown): void =>
    reply(
      {
        type: 'failed',
        message: error instanceof Error ? error.message : 'failed',
      },
      true
    );

  const handle = async (request: SmtpRequest): Promise<void> => {
    if (request.type === 'lookup') {
      const found = await lookup(request.name, { all: true, verbatim: true });
      reply({
        type: 'addresses',
        addresses: found.slice(0, MAX_ADDRESSES).map(({ address }) => address),
      });
      return;
    }
    applyTlsSetup(request.job.tls);
    await send(request.job, (socket) => {
      const group = groupOf(socket);
      reply({ type: 'session', ...(group === undefined ? {} : { group }) });
    });
    reply({ type: 'sent' }, true);
  };

  let pending = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk: string) => {
    pending += chunk;
    for (
      let end = pending.indexOf('\n');
      end !== -1;
      end = pending.indexOf('\n')
    ) {
      const line = pending.slice(0, end);
      pending = pending.slice(end + 1);
      handle(JSON.parse(line) as SmtpRequest).catch(failed);
    }
  });
  // The server's end closed: this process never outlives its mail.
  process.stdin.on('end', () => process.exit(0));
  process.stdin.on('error', () => process.exit(1));
  process.stdout.on('error', () => process.exit(1));
}

if (process.argv[2] === SMTP_PROCESS_TAG) {
  closeInherited(process.argv[3]);
  runSmtpProcess();
}
