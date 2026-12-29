import { type ChildProcess, spawn } from 'node:child_process';
import { isIP } from 'node:net';
import { setPriority } from 'node:os';
import { dirname, join } from 'node:path';
import tls from 'node:tls';

import {
  hostFamily,
  inheritedDescriptors,
  opensslSetup,
} from '@qauth-labs/server-egress';

import {
  SMTP_PROCESS_TAG,
  type SmtpJob,
  type SmtpReply,
  type SmtpRequest,
} from './smtp-session';

/**
 * The SMTP processes: each mail's name lookup, TLS handshake and SMTP session
 * run in a Node process of their own (`smtp-session.ts`), never in the
 * server's. The deadline stays here, where its timer always fires: a process
 * that passes it is killed, whatever it is doing.
 *
 * A process starts with an empty environment and serves one mail. How many run
 * at once is bounded, in all and per host family (the registrable domain), so
 * one relay that stalls holds a few of them and never all.
 */
export interface SmtpProcessLimits {
  /** SMTP processes alive at once; a killed one counts until it has exited. */
  readonly maxProcesses: number;
  /** Processes the mails to one host family may hold at once. */
  readonly maxProcessesPerFamily: number;
  /** Mails that may wait for a process; any more fail at once. */
  readonly maxWaiting: number;
  /** Mails to one host family that may wait. */
  readonly maxWaitingPerFamily: number;
  /** The time one mail may take, its wait for a process included, in milliseconds. */
  readonly deadlineMs: number;
}

export const DEFAULT_SMTP_PROCESS_LIMITS: Readonly<SmtpProcessLimits> =
  Object.freeze({
    maxProcesses: 12,
    maxProcessesPerFamily: 4,
    maxWaiting: 400,
    maxWaitingPerFamily: 100,
    deadlineMs: 60_000,
  });

/** What one mail does in its process. Started at the first call. */
export interface SmtpProcess {
  /** The addresses of `hostname`, from the system's resolver. */
  lookup(hostname: string): Promise<readonly { readonly address: string }[]>;
  /** Send one mail. `onSession` gets the key exchange group once TLS is up. */
  send(
    job: Omit<SmtpJob, 'tls'>,
    onSession: (group: string | undefined) => void
  ): Promise<void>;
}

export interface SmtpProcesses {
  /**
   * Run `work`, one mail to `host`, with a process of its own once there is
   * room. Rejects at the deadline, with the process killed.
   */
  run<T>(host: string, work: (process: SmtpProcess) => Promise<T>): Promise<T>;
  /** Processes alive and mails waiting, now. */
  stats(): { readonly processes: number; readonly waiting: number };
}

/** The most a process may send in all: its host may have taken it over. */
const MAX_REPLY_BYTES = 64 * 1024;
const MAX_MESSAGE_LENGTH = 512;
const GROUP_NAME = /^[A-Za-z0-9_-]{1,64}$/;

/** Node flags of an SMTP process: none of the server's are passed on. */
const PROCESS_FLAGS = ['--max-old-space-size=128', '--no-addons'];

/**
 * The program of an SMTP process: `smtp-session.ts` beside this module from
 * source, `smtp-session.js` beside the auth server's bundle.
 */
export function smtpSessionProgram(moduleFile: string): string {
  return join(
    dirname(moduleFile),
    moduleFile.endsWith('.ts') ? 'smtp-session.ts' : 'smtp-session.js'
  );
}

/** `reply` when it is one a process may send, each field checked; else `undefined`. */
function parseReply(line: string): SmtpReply | undefined {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return undefined;
  }
  if (typeof value !== 'object' || value === null) return undefined;
  const { type, addresses, group, message } = value as Record<string, unknown>;
  switch (type) {
    case 'addresses':
      return Array.isArray(addresses) &&
        addresses.every(
          (entry) => typeof entry === 'string' && isIP(entry) !== 0
        )
        ? { type, addresses: addresses as string[] }
        : undefined;
    case 'session':
      if (group === undefined) return { type };
      return typeof group === 'string' && GROUP_NAME.test(group)
        ? { type, group }
        : undefined;
    case 'sent':
      return { type };
    case 'failed':
      return typeof message === 'string'
        ? {
            type,
            message: message
              .replace(/[\p{Cc}\u2028\u2029]+/gu, ' ')
              .slice(0, MAX_MESSAGE_LENGTH),
          }
        : undefined;
    default:
      return undefined;
  }
}

/** One process, started at its first request. */
class SmtpChild implements SmtpProcess {
  private child: ChildProcess | undefined;
  private exited: Promise<void> = Promise.resolve();
  private onReply: ((reply: SmtpReply | Error) => void) | undefined;

  lookup(hostname: string): Promise<readonly { readonly address: string }[]> {
    return this.request({ type: 'lookup', name: hostname }, (reply) =>
      reply.type === 'addresses'
        ? { value: reply.addresses.map((address) => ({ address })) }
        : undefined
    );
  }

  send(
    job: Omit<SmtpJob, 'tls'>,
    onSession: (group: string | undefined) => void
  ): Promise<void> {
    const openssl = opensslSetup(
      process.execArgv,
      process.env['NODE_OPTIONS'],
      process.env
    );
    const setup: SmtpJob['tls'] = {
      ca: openssl.opensslStore ? [] : tls.getCACertificates('default'),
      ...(openssl.certFile === undefined ? {} : { certFile: openssl.certFile }),
      ...(openssl.certDir === undefined ? {} : { certDir: openssl.certDir }),
      ciphers: tls.DEFAULT_CIPHERS,
      minVersion: tls.DEFAULT_MIN_VERSION,
      maxVersion: tls.DEFAULT_MAX_VERSION,
    };
    let inSession = false;
    return this.request(
      { type: 'send', job: { ...job, tls: setup } },
      (reply) => {
        if (reply.type === 'session' && !inSession) {
          inSession = true;
          onSession(reply.group);
          return 'more';
        }
        return reply.type === 'sent' && inSession
          ? { value: undefined }
          : undefined;
      }
    );
  }

  /** End the process, at once when it is still at work, and wait until it has exited. */
  async end(): Promise<void> {
    this.child?.kill('SIGKILL');
    await this.exited;
  }

  /** Write `request` and read replies until `take` has the answer, or refuses one. */
  private request<T>(
    request: SmtpRequest,
    take: (reply: SmtpReply) => { readonly value: T } | 'more' | undefined
  ): Promise<T> {
    const child = (this.child ??= this.start());
    return new Promise<T>((resolve, reject) => {
      const settle = (act: () => void): void => {
        this.onReply = undefined;
        act();
      };
      this.onReply = (reply) => {
        if (reply instanceof Error) return settle(() => reject(reply));
        if (reply.type === 'failed')
          return settle(() => reject(new Error(reply.message)));
        const taken = take(reply);
        if (taken === 'more') return;
        if (taken === undefined) {
          return settle(() =>
            reject(new Error('the SMTP process sent an invalid answer'))
          );
        }
        settle(() => resolve(taken.value));
      };
      child.stdin?.write(`${JSON.stringify(request)}\n`);
    });
  }

  private start(): ChildProcess {
    const { flags } = opensslSetup(
      process.execArgv,
      process.env['NODE_OPTIONS'],
      process.env
    );
    const child = spawn(
      process.execPath,
      [
        ...PROCESS_FLAGS,
        ...flags,
        smtpSessionProgram(__filename),
        SMTP_PROCESS_TAG,
        inheritedDescriptors(),
      ],
      // Nothing of the server's environment is the relay's business.
      { env: {}, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true }
    );
    if (child.pid !== undefined) {
      try {
        setPriority(child.pid, 19);
      } catch {
        // Gone already, or not permitted: the program still sets it itself.
      }
    }
    this.exited = new Promise((resolve) => {
      child.once('exit', () => resolve());
      child.once('error', () => {
        if (child.pid === undefined) resolve();
      });
    });
    const lost = (): void =>
      this.onReply?.(new Error('the SMTP process ended without an answer'));
    child.once('error', lost);
    child.once('close', lost);
    // A process that has gone tells through 'close', not through its pipes.
    child.stdin?.on('error', () => undefined);
    child.stdout?.on('error', () => undefined);

    let received = 0;
    let pending = '';
    child.stdout?.setEncoding('utf8');
    child.stdout?.on('data', (chunk: string) => {
      received += chunk.length;
      if (received > MAX_REPLY_BYTES) {
        child.kill('SIGKILL');
        return;
      }
      pending += chunk;
      for (
        let end = pending.indexOf('\n');
        end !== -1;
        end = pending.indexOf('\n')
      ) {
        const reply = parseReply(pending.slice(0, end));
        pending = pending.slice(end + 1);
        this.onReply?.(
          reply ?? new Error('the SMTP process sent an invalid answer')
        );
      }
    });
    return child;
  }
}

export function createSmtpProcesses(
  limits: Partial<SmtpProcessLimits> = {}
): SmtpProcesses {
  const bounds = { ...DEFAULT_SMTP_PROCESS_LIMITS, ...limits };
  let running = 0;
  const runningBy = new Map<string, number>();
  const queue: Array<{ readonly family: string; readonly begin: () => void }> =
    [];

  const hasRoom = (family: string): boolean =>
    running < bounds.maxProcesses &&
    (runningBy.get(family) ?? 0) < bounds.maxProcessesPerFamily;
  const take = (family: string): void => {
    running += 1;
    runningBy.set(family, (runningBy.get(family) ?? 0) + 1);
  };
  const release = (family: string): void => {
    running -= 1;
    const left = (runningBy.get(family) ?? 1) - 1;
    if (left === 0) runningBy.delete(family);
    else runningBy.set(family, left);
    // The mail that has waited longest among those whose family has room.
    const next = queue.findIndex((waiting) => hasRoom(waiting.family));
    if (next !== -1) queue.splice(next, 1)[0]?.begin();
  };

  /** A place for one mail to `family`, or a rejection: the queue is full, or `signal` aborted. */
  const place = (family: string, signal: AbortSignal): Promise<void> => {
    if (hasRoom(family)) {
      take(family);
      return Promise.resolve();
    }
    const ahead = queue.filter((waiting) => waiting.family === family).length;
    if (
      queue.length >= bounds.maxWaiting ||
      ahead >= bounds.maxWaitingPerFamily
    ) {
      return Promise.reject(new Error('too many mails are waiting to be sent'));
    }
    return new Promise((resolve, reject) => {
      const waiting = {
        family,
        begin: () => {
          signal.removeEventListener('abort', leave);
          take(family);
          resolve();
        },
      };
      const leave = (): void => {
        queue.splice(queue.indexOf(waiting), 1);
        reject(signal.reason as Error);
      };
      signal.addEventListener('abort', leave, { once: true });
      queue.push(waiting);
    });
  };

  return {
    async run(host, work) {
      const literal = isIP(host) as 0 | 4 | 6;
      const family = hostFamily(host, literal);
      const deadline = new AbortController();
      const timer = setTimeout(
        () =>
          deadline.abort(
            new Error(
              `ETIMEDOUT: the mail was not sent within ${bounds.deadlineMs / 1000} s`
            )
          ),
        bounds.deadlineMs
      );
      try {
        await place(family, deadline.signal);
        const child = new SmtpChild();
        try {
          const late = new Promise<never>((_resolve, reject) => {
            const fail = (): void => reject(deadline.signal.reason as Error);
            if (deadline.signal.aborted) fail();
            else
              deadline.signal.addEventListener('abort', fail, { once: true });
          });
          return await Promise.race([work(child), late]);
        } finally {
          // The place is free once the process is gone, not before.
          void child.end().then(() => release(family));
        }
      } finally {
        clearTimeout(timer);
      }
    },
    stats: () => ({ processes: running, waiting: queue.length }),
  };
}

/** The processes every realm's SMTP mail shares. */
export const smtpProcesses: SmtpProcesses = createSmtpProcesses();
