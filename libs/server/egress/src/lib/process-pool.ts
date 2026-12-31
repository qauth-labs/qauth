import { type ChildProcess, spawn } from 'node:child_process';
import { fstatSync, readdirSync, readFileSync } from 'node:fs';
import { validateHeaderName, validateHeaderValue } from 'node:http';
import { Socket } from 'node:net';
import { setPriority } from 'node:os';
import { dirname, join } from 'node:path';
import tls from 'node:tls';

import {
  createFrameReader,
  encodeExchange,
  encodeInit,
  type ExchangeFailureReason,
  type ExchangeJob,
  type ExchangeOutcome,
  FETCH_PROCESS_CHANNEL_FD,
  FETCH_PROCESS_FAILURE_REASONS,
  FETCH_PROCESS_TAG,
  FRAME,
  type FromFetchProcess,
  KEY_EXCHANGE_NAME,
  MAX_FAILURE_MESSAGE_BYTES,
  MAX_FAILURE_PAYLOAD_BYTES,
  MAX_FRAME_PAYLOAD_BYTES,
  MAX_HEADER_BYTES,
  MAX_HEADER_NAME_BYTES,
  MAX_HEADER_VALUE_BYTES,
  MAX_KEY_EXCHANGE_BYTES,
  MAX_LOCATION_BYTES,
  MAX_RESPONSE_FIELDS_BYTES,
  MAX_RESPONSE_HEADERS,
  SECURED_PAYLOAD_BYTES,
} from './exchange';
import { hostFamily } from './host-family';

/**
 * The pool of fetch processes that run the egress client's exchanges
 * (`exchange.ts`): the TLS handshake and the HTTP exchange with a host the
 * caller names happen there, never in the server's process.
 *
 * A fetch process is a Node process of its own. It starts with an empty
 * environment, with `/dev/null` as its standard streams and with no file
 * descriptor of the server's but the socket the pool talks to it on, in
 * frames (`exchange.ts`). It runs one exchange at a time and holds nothing
 * between them, and only the exchanges of the origin it was started for: a
 * process that one host has taken over is never handed an exchange with
 * another host, whose answer it could forge (#934).
 *
 * The pool trusts nothing a fetch process sends: a host may have taken the
 * process over. Each frame's header is checked against what the process may
 * send at that moment before its payload is read, and each field of the
 * payload against its own bound before it is decoded. A process that sends
 * anything else is killed, and its call fails.
 *
 * The deadlines stay here, in the server's process, where their timers always
 * fire: the connect time, until the process reports the end of the TLS
 * handshake, and the call's total time. A process that passes either is
 * killed, whatever it is doing, and a fresh one is started in its place when
 * a call needs it. OpenSSL works through a handshake message in one
 * synchronous call that nothing interrupts, so a worker thread stuck there
 * keeps its slot until OpenSSL returns; a process does not.
 */

/** The bounds of a pool. */
export interface ProcessPoolLimits {
  /** Fetch processes alive at once, busy or idle. A killed one counts until it has exited. */
  maxProcesses: number;
  /** Fetch processes the calls to one host family may hold at once (see `host-family.ts`). */
  maxProcessesPerFamily: number;
  /** Calls that may wait for a process, across all families; any more are refused at once. */
  maxWaiting: number;
  /** Calls to one host family that may wait, so one family cannot fill the queue. */
  maxWaitingPerFamily: number;
  /**
   * Fetch processes the calls to destinations a client named
   * ({@link ExchangeJob.clientNamed}) may hold at once, across all families.
   * The rest of {@link maxProcesses} is always there for the other calls.
   */
  maxProcessesClientNamed: number;
  /** Calls to destinations a client named that may wait, across all families. */
  maxWaitingClientNamed: number;
  /**
   * An idle process exits after this long without an exchange, in
   * milliseconds. It serves only a later call to its own origin meanwhile.
   */
  idleTimeoutMs: number;
}

/** The bounds of the pool the egress client uses. */
export const DEFAULT_POOL_LIMITS: Readonly<ProcessPoolLimits> = Object.freeze({
  maxProcesses: 8,
  maxProcessesPerFamily: 2,
  maxWaiting: 64,
  maxWaitingPerFamily: 8,
  maxProcessesClientNamed: 4,
  maxWaitingClientNamed: 32,
  idleTimeoutMs: 60_000,
});

/** What the pool of fetch processes is doing, for metrics. */
export interface EgressPoolStats {
  /** Fetch processes alive, busy or idle; a killed one until it has exited. */
  readonly processes: number;
  /** Processes running an exchange. */
  readonly busy: number;
  /** Calls waiting for a process. */
  readonly waiting: number;
  /** Processes killed because their exchange passed a deadline, since the pool started. */
  readonly deadlineKills: number;
  /** The most processes the pool runs at once. */
  readonly maxProcesses: number;
}

/** A pool of fetch processes. */
export interface ProcessPool {
  /**
   * Run `job` in a fetch process. Never rejects. `signal` aborts the call when
   * its total time runs out: a waiting call leaves the queue, and a running
   * call's process is killed.
   */
  exchange(job: ExchangeJob, signal: AbortSignal): Promise<ExchangeOutcome>;
  stats(): EgressPoolStats;
  /** Refuse waiting and new calls, kill every process, and wait until they have exited. */
  close(): Promise<void>;
}

/**
 * Node flags of a fetch process. None of the server's are passed on: they may
 * load the server's toolchain or preload modules. The heap holds the state of
 * one exchange; bodies are Buffers, which live outside it.
 */
const FETCH_PROCESS_FLAGS = ['--max-old-space-size=64', '--no-addons'];

/** `O_CLOEXEC` in the octal `flags` of `/proc/self/fdinfo/<fd>`. */
const O_CLOEXEC = 0o2000000;

/**
 * The descriptors of this process that a child keeps across the exec: those
 * above the child's standard streams and channel without close-on-exec, as
 * `fd:dev:ino`. A fetch process closes them at its start
 * (`closeInheritedDescriptors` in `exchange.ts`).
 *
 * Node opens every descriptor close-on-exec and marks a low few it inherits,
 * but a supervisor (a CI runner, an init system, a shell) can hand the server
 * higher ones, and libuv's spawn passes them on. Linux only: the flags are
 * read from `/proc/self/fdinfo`. Elsewhere the list is empty.
 */
export function inheritedDescriptors(): string {
  let names: string[];
  try {
    names = readdirSync('/proc/self/fd');
  } catch {
    return '';
  }
  const found: string[] = [];
  for (const name of names) {
    const fd = Number(name);
    if (!Number.isInteger(fd) || fd <= FETCH_PROCESS_CHANNEL_FD) continue;
    try {
      const flags = /^flags:\s*([0-7]+)$/m.exec(
        readFileSync(`/proc/self/fdinfo/${fd}`, 'utf8')
      )?.[1];
      if (flags === undefined || (parseInt(flags, 8) & O_CLOEXEC) !== 0)
        continue;
      const { dev, ino } = fstatSync(fd, { bigint: true });
      found.push(`${fd}:${dev}:${ino}`);
    } catch {
      // Closed between the listing and the read (the listing's own, for one).
    }
  }
  return found.join(',');
}

/** The program of a fetch process, as Node is told to run it. */
interface FetchProcessProgram {
  readonly file: string;
  /** Node's `--input-type` for the file's text. */
  readonly inputType: 'module-typescript' | 'commonjs';
}

/**
 * Where the program of a fetch process is, given the file this module runs
 * from. From source it is `exchange.ts` next to this module, whose types Node
 * strips. In the auth server's bundle it is `egress-exchange.js` beside the
 * bundle, compiled from the same file (`apps/auth-server/esbuild.config.cjs`).
 */
export function fetchProcessProgram(moduleFile: string): FetchProcessProgram {
  return moduleFile.endsWith('.ts')
    ? {
        file: join(dirname(moduleFile), 'exchange.ts'),
        inputType: 'module-typescript',
      }
    : {
        file: join(dirname(moduleFile), 'egress-exchange.js'),
        inputType: 'commonjs',
      };
}

const PROGRAM = fetchProcessProgram(__filename);

let programSource: string | undefined;

/**
 * The program's text. It is handed to Node with `--eval` rather than as a
 * file, so a fetch process reads no file of the server's.
 */
function readProgram(): string {
  programSource ??= readFileSync(PROGRAM.file, 'utf8');
  return programSource;
}

/** Node flags that set up OpenSSL and its trust store, which a fetch process takes from the server. */
const OPENSSL_FLAGS: readonly string[] = [
  '--use-openssl-ca',
  '--use-bundled-ca',
  '--use-system-ca',
  '--openssl-legacy-provider',
  '--openssl-shared-config',
  '--enable-fips',
  '--force-fips',
];

/** How a fetch process sets up OpenSSL: the server's way. */
export interface OpensslSetup {
  /** Node flags for the process. */
  readonly flags: string[];
  /** The server uses OpenSSL's trust store, which the process then uses too. */
  readonly opensslStore: boolean;
  readonly certFile: string | undefined;
  readonly certDir: string | undefined;
}

/**
 * The OpenSSL setup of a process started with `execArgv` and `nodeOptions`
 * (`NODE_OPTIONS`) in `env`. The empty environment of a fetch process would
 * otherwise drop it: `OPENSSL_CONF` becomes `--openssl-config`, the flags in
 * {@link OPENSSL_FLAGS} are passed on, and `SSL_CERT_FILE` and `SSL_CERT_DIR`
 * go over the channel. Nothing else of the environment is read. The mail
 * library's SMTP processes are set up the same way.
 */
export function opensslSetup(
  execArgv: readonly string[],
  nodeOptions: string | undefined,
  env: Readonly<Record<string, string | undefined>>
): OpensslSetup {
  const given = [
    ...(nodeOptions ?? '').split(/\s+/).filter(Boolean),
    ...execArgv,
  ];
  const flags: string[] = [];
  let config: string | undefined;
  for (let i = 0; i < given.length; i += 1) {
    const flag = given[i] ?? '';
    if (OPENSSL_FLAGS.includes(flag)) {
      if (!flags.includes(flag)) flags.push(flag);
    } else if (flag.startsWith('--openssl-config=')) {
      config = flag.slice('--openssl-config='.length);
    } else if (flag === '--openssl-config' && i + 1 < given.length) {
      config = given[i + 1];
      i += 1;
    }
  }
  config ??= env['OPENSSL_CONF'];
  if (config) flags.push(`--openssl-config=${config}`);
  return {
    flags,
    // Node refuses to start with both --use-openssl-ca and --use-bundled-ca.
    opensslStore: flags.includes('--use-openssl-ca'),
    certFile: env['SSL_CERT_FILE'] || undefined,
    certDir: env['SSL_CERT_DIR'] || undefined,
  };
}

/**
 * The origin of `job`: its scheme, always `https`, its host and its port. A
 * fetch process runs the exchanges of one origin only.
 */
function exchangeOrigin(job: ExchangeJob): string {
  const host = job.literalFamily === 6 ? `[${job.hostname}]` : job.hostname;
  return `https://${host}:${job.port}`;
}

/** The largest exchange id: an id is four bytes on the channel. */
const MAX_EXCHANGE_ID = 0xffff_ffff;

/** The longest failure message taken from a fetch process, once on one line. */
const MAX_MESSAGE_LENGTH = 512;

const failed = (
  job: ExchangeJob,
  reason: ExchangeFailureReason,
  what: string
): Extract<ExchangeOutcome, { kind: 'failed' }> => ({
  kind: 'failed',
  reason,
  message: `egress to ${job.hostname} failed: ${what}`,
});

/** What a fetch process sends about the exchange it runs. */
export type ExchangeMessage = Exclude<
  FromFetchProcess,
  { readonly type: 'ready' }
>;

/** Where a fetch process is, as the pool sees it: what it may send next follows from it. */
export interface FetchProcessState {
  /** It has said it is ready. */
  readonly ready: boolean;
  /** The job of the exchange it runs, if any. */
  readonly job: ExchangeJob | undefined;
  /** It has reported the end of that exchange's TLS handshake. */
  readonly secured: boolean;
}

/**
 * The largest payload a frame of `type` from a fetch process may carry now, or
 * `undefined` when the process may not send a frame of that type now. The
 * pool refuses a frame from its header with this, before reading its payload:
 *
 * - until it is ready, `ready` only, empty;
 * - while it runs no exchange, nothing;
 * - while it runs one: `secured` once, the id only; `failure`, with a message
 *   of {@link MAX_FAILURE_MESSAGE_BYTES} at most; and, once it is secured,
 *   `response`, whose body may be as long as the job's `maxResponseBytes`.
 *
 * @internal exported for its tests
 */
export function fetchProcessFrameLimit(
  type: number,
  state: FetchProcessState
): number | undefined {
  if (!state.ready) return type === FRAME.ready ? 0 : undefined;
  if (state.job === undefined) return undefined;
  switch (type) {
    case FRAME.secured:
      return state.secured ? undefined : SECURED_PAYLOAD_BYTES;
    case FRAME.failure:
      return MAX_FAILURE_PAYLOAD_BYTES;
    case FRAME.response:
      return state.secured
        ? Math.min(
            MAX_RESPONSE_FIELDS_BYTES + state.job.maxResponseBytes,
            MAX_FRAME_PAYLOAD_BYTES
          )
        : undefined;
    default:
      return undefined;
  }
}

/** Strict UTF-8: a failure message that is not valid UTF-8 is refused, not repaired. */
const UTF8 = new TextDecoder('utf-8', { fatal: true });

function parseFailure(
  payload: Buffer,
  id: number,
  job: ExchangeJob,
  secured: boolean
): ExchangeMessage | undefined {
  if (payload.length < 7) return undefined;
  const code = payload.readUInt8(4);
  const length = payload.readUInt16BE(5);
  const reason = FETCH_PROCESS_FAILURE_REASONS[code];
  if (reason === undefined) return undefined;
  // The reason is the pool's where it can tell. A `timeout` is never the
  // process's to give: the pool keeps the deadlines. The body cap is passed
  // only once a response is coming, after the TLS handshake: a `size` before
  // the process reported that is not one it could have met. After it, `size`
  // or `network` is the process's word, as only the process sees the bytes.
  if (reason === 'timeout' || (reason === 'size' && !secured)) return undefined;
  if (length > MAX_FAILURE_MESSAGE_BYTES || payload.length !== 7 + length)
    return undefined;
  let text: string;
  try {
    text = UTF8.decode(payload.subarray(7));
  } catch {
    return undefined;
  }
  // The message reaches errors and logs: it must be the exchange's own,
  // naming the host, on one line and without format characters. OpenSSL's
  // end with a line break. Its length is bounded above, before this runs.
  const prefix = `egress to ${job.hostname} failed: `;
  const line = text
    .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ')
    .trimEnd()
    .slice(0, MAX_MESSAGE_LENGTH);
  return {
    type: 'outcome',
    id,
    outcome: {
      kind: 'failed',
      reason,
      message: text.startsWith(prefix)
        ? line
        : `${prefix}the fetch process gave no reason`,
    },
  };
}

function parseResponse(
  payload: Buffer,
  id: number,
  job: ExchangeJob
): ExchangeMessage | undefined {
  let at = 4;
  /** Whether `n` more bytes are there to read. */
  const has = (n: number): boolean => payload.length - at >= n;

  if (!has(4)) return undefined;
  const status = payload.readUInt16BE(at);
  const count = payload.readUInt16BE(at + 2);
  at += 4;
  if (status < 100 || status > 999 || count > MAX_RESPONSE_HEADERS)
    return undefined;

  const headers: Record<string, string> = {};
  let headerBytes = 0;
  for (let i = 0; i < count; i += 1) {
    if (!has(2)) return undefined;
    const nameLength = payload.readUInt16BE(at);
    at += 2;
    if (nameLength > MAX_HEADER_NAME_BYTES || !has(nameLength + 2))
      return undefined;
    const name = payload.toString('latin1', at, at + nameLength);
    at += nameLength;
    const valueLength = payload.readUInt16BE(at);
    at += 2;
    if (valueLength > MAX_HEADER_VALUE_BYTES || !has(valueLength))
      return undefined;
    headerBytes += nameLength + valueLength;
    if (headerBytes > MAX_HEADER_BYTES) return undefined;
    const value = payload.toString('latin1', at, at + valueLength);
    at += valueLength;
    if (name !== name.toLowerCase() || Object.hasOwn(headers, name))
      return undefined;
    try {
      // What Node's HTTP parser let through, checked again on this side.
      validateHeaderName(name);
      validateHeaderValue(name, value);
    } catch {
      return undefined;
    }
    headers[name] = value;
  }

  if (!has(1)) return undefined;
  const hasLocation = payload.readUInt8(at);
  at += 1;
  let location: string | undefined;
  if (hasLocation === 1) {
    if (!has(2)) return undefined;
    const length = payload.readUInt16BE(at);
    at += 2;
    if (length > MAX_LOCATION_BYTES || !has(length)) return undefined;
    location = payload.toString('latin1', at, at + length);
    at += length;
    try {
      validateHeaderValue('location', location);
    } catch {
      return undefined;
    }
  } else if (hasLocation !== 0) {
    return undefined;
  }

  // The group the handshake negotiated: a short ASCII name, or none.
  if (!has(1)) return undefined;
  const keyExchangeLength = payload.readUInt8(at);
  at += 1;
  let keyExchange: string | undefined;
  if (keyExchangeLength > 0) {
    if (keyExchangeLength > MAX_KEY_EXCHANGE_BYTES || !has(keyExchangeLength))
      return undefined;
    keyExchange = payload.toString('latin1', at, at + keyExchangeLength);
    at += keyExchangeLength;
    if (!KEY_EXCHANGE_NAME.test(keyExchange)) return undefined;
  }

  // The rest is the body.
  if (payload.length - at > job.maxResponseBytes) return undefined;
  return {
    type: 'outcome',
    id,
    outcome: {
      kind: 'response',
      status,
      headers,
      body: payload.subarray(at),
      location,
      keyExchange,
    },
  };
}

/**
 * Check a frame from the fetch process running `job` as exchange `id`,
 * trusting nothing in it: the id, the type, the status range, each header's
 * name and value, the failure reason (never `timeout`, and `size` only once
 * the process has reported the end of the TLS handshake, `secured`) and every
 * length against its bound. `undefined` for anything that is not a message the process may
 * send. The frame's length has passed {@link fetchProcessFrameLimit} already.
 *
 * @internal exported for its tests
 */
export function parseFetchProcessFrame(
  type: number,
  payload: Buffer,
  id: number,
  job: ExchangeJob,
  secured: boolean
): ExchangeMessage | undefined {
  if (payload.length < 4 || payload.readUInt32BE(0) !== id) return undefined;
  switch (type) {
    case FRAME.secured:
      return payload.length === SECURED_PAYLOAD_BYTES
        ? { type: 'secured', id }
        : undefined;
    case FRAME.failure:
      return parseFailure(payload, id, job, secured);
    case FRAME.response:
      return parseResponse(payload, id, job);
    default:
      return undefined;
  }
}

/** A set of calls that share a bound: the calls of a family, or those a client named. */
interface Share {
  /** What the pool counts the share under. */
  readonly key: string;
  readonly maxProcesses: number;
  readonly maxWaiting: number;
}

/** The key of the share of every call a client named. No family has a space in its name. */
const CLIENT_NAMED = 'client named';

/**
 * The shares a call counts in. A call a client named counts in the one of all
 * such calls and in a family of their own, so that it takes no slot from the
 * other calls to the same family. IP literals are one family there: an address
 * costs less than a domain.
 */
function sharesOf(
  job: ExchangeJob,
  limits: ProcessPoolLimits
): readonly Share[] {
  const family = (key: string): Share => ({
    key,
    maxProcesses: limits.maxProcessesPerFamily,
    maxWaiting: limits.maxWaitingPerFamily,
  });
  if (job.clientNamed !== true)
    return [family(hostFamily(job.hostname, job.literalFamily))];
  const name = job.literalFamily === 0 ? hostFamily(job.hostname, 0) : 'ip';
  return [
    family(`${CLIENT_NAMED} ${name}`),
    {
      key: CLIENT_NAMED,
      maxProcesses: limits.maxProcessesClientNamed,
      maxWaiting: limits.maxWaitingClientNamed,
    },
  ];
}

/** A call the pool has not answered yet. */
interface Call {
  readonly job: ExchangeJob;
  /** The job's origin ({@link exchangeOrigin}). */
  readonly origin: string;
  /** The shares it counts in ({@link sharesOf}). */
  readonly shares: readonly Share[];
  readonly signal: AbortSignal;
  /** Answers the call; only the first answer counts. */
  readonly settle: (outcome: ExchangeOutcome) => void;
  /** Ends the call while it waits for a process. */
  onWaitAbort?: () => void;
}

/** One fetch process. */
interface FetchProcess {
  readonly child: ChildProcess;
  /** The origin it was started for: the only one whose exchanges it is handed. */
  readonly origin: string;
  /** The pool's end of its channel; `undefined` when it never started. */
  readonly channel: Socket | undefined;
  /** The call it runs. */
  call: Call | undefined;
  /** The id of the exchange it runs. */
  id: number;
  /**
   * The shares whose slots it holds: from the start of a call to its end or,
   * when the process is killed, until it has exited.
   */
  shares: readonly Share[];
  /** Killed or told to exit: it takes no more calls. */
  ending: boolean;
  /** It has started and said so. */
  ready: boolean;
  /** It has reported the end of the TLS handshake of its call. */
  secured: boolean;
  /** Runs from the process being ready, or the call's start, to the end of the TLS handshake. */
  connectTimer: NodeJS.Timeout | undefined;
  onCallAbort: (() => void) | undefined;
  idleTimer: NodeJS.Timeout | undefined;
  /** Resolves when the process has exited. */
  readonly exited: Promise<void>;
}

function bump(
  counts: Map<string, number>,
  shares: readonly Share[],
  by: 1 | -1
): void {
  for (const { key } of shares) {
    const next = (counts.get(key) ?? 0) + by;
    if (next > 0) counts.set(key, next);
    else counts.delete(key);
  }
}

/**
 * A pool of fetch processes, started on demand. The egress client shares one
 * (see {@link sharedProcessPool}); tests create their own.
 */
export function createProcessPool(
  overrides: Partial<ProcessPoolLimits> = {}
): ProcessPool {
  const limits: ProcessPoolLimits = { ...DEFAULT_POOL_LIMITS, ...overrides };
  const processes = new Set<FetchProcess>();
  const idle: FetchProcess[] = [];
  /** Processes held per share. */
  const held = new Map<string, number>();
  const waiting: Call[] = [];
  const waitingByShare = new Map<string, number>();
  /**
   * Slots promised to waiting calls, per share, as the last {@link drain}
   * left them: those calls hold them once they start, so no call that comes
   * later may take them.
   */
  const promised = new Map<string, number>();
  let deadlineKills = 0;
  let nextId = 0;
  let closed = false;

  /** The idle process that last ran an exchange of `origin`, if any. */
  const idleFor = (origin: string): FetchProcess | undefined => {
    for (let i = idle.length - 1; i >= 0; i -= 1) {
      const proc = idle[i];
      if (proc?.origin === origin) return proc;
    }
    return undefined;
  };

  /** Whether every share of `call` has a slot that is neither held nor promised. */
  const hasRoom = (call: Call): boolean =>
    call.shares.every(
      ({ key, maxProcesses }) =>
        (held.get(key) ?? 0) + (promised.get(key) ?? 0) < maxProcesses
    );

  const canStart = (call: Call): boolean =>
    hasRoom(call) &&
    (idleFor(call.origin) !== undefined ||
      processes.size < limits.maxProcesses);

  const leaveIdle = (proc: FetchProcess): void => {
    clearTimeout(proc.idleTimer);
    proc.idleTimer = undefined;
    const index = idle.indexOf(proc);
    if (index !== -1) idle.splice(index, 1);
  };

  /** End the running call of `proc`, if any, with `outcome`. */
  const endCall = (
    proc: FetchProcess,
    outcome: ExchangeOutcome
  ): Call | undefined => {
    const { call } = proc;
    if (call === undefined) return undefined;
    proc.call = undefined;
    clearTimeout(proc.connectTimer);
    proc.connectTimer = undefined;
    if (proc.onCallAbort)
      call.signal.removeEventListener('abort', proc.onCallAbort);
    proc.onCallAbort = undefined;
    call.settle(outcome);
    return call;
  };

  const releaseShares = (proc: FetchProcess): void => {
    bump(held, proc.shares, -1);
    proc.shares = [];
  };

  /**
   * Kill `proc` at once, and read nothing more from it. Its call, if it still
   * runs one, ends with `outcome`; without one, when the process has exited.
   * The slots of its shares and its place in the pool are held until it has exited.
   */
  const kill = (
    proc: FetchProcess,
    outcome: ExchangeOutcome | undefined,
    atDeadline: boolean
  ): void => {
    if (atDeadline) deadlineKills += 1;
    proc.ending = true;
    leaveIdle(proc);
    proc.channel?.destroy();
    proc.child.kill('SIGKILL');
    if (outcome !== undefined) endCall(proc, outcome);
  };

  const onExit = (proc: FetchProcess): void => {
    if (!processes.delete(proc)) return;
    proc.ending = true;
    leaveIdle(proc);
    if (proc.call !== undefined) {
      endCall(
        proc,
        failed(
          proc.call.job,
          'network',
          'the fetch process ended without a result'
        )
      );
    }
    releaseShares(proc);
    drain();
  };

  /** Write the frame `encode` makes to `proc`. */
  const send = (
    proc: FetchProcess,
    encode: () => readonly Uint8Array[]
  ): void => {
    const unreachable = (): void => {
      if (proc.ending) return;
      kill(
        proc,
        proc.call &&
          failed(
            proc.call.job,
            'network',
            'the fetch process could not be reached'
          ),
        false
      );
    };
    const { channel } = proc;
    if (channel === undefined || channel.destroyed) {
      unreachable();
      return;
    }
    let parts: readonly Uint8Array[];
    try {
      parts = encode();
    } catch {
      // A job that cannot be framed (a body beyond what a frame can carry).
      unreachable();
      return;
    }
    for (const part of parts) {
      channel.write(part, (err?: Error | null) => {
        if (err) unreachable();
      });
    }
  };

  /**
   * The connect time of `call` runs while its process connects, not while the
   * process starts: from the call's start on a ready process, else from the
   * process saying it is ready. The call's total time covers both.
   */
  const startConnectTimer = (proc: FetchProcess, call: Call): void => {
    proc.connectTimer = setTimeout(
      () =>
        kill(
          proc,
          failed(call.job, 'timeout', 'the connection timed out'),
          true
        ),
      call.job.connectTimeoutMs
    );
  };

  /** Kill `proc` for a frame it should not have sent; its call fails with `what`. */
  const refuse = (proc: FetchProcess, what: string): void => {
    if (proc.ending) return;
    kill(proc, proc.call && failed(proc.call.job, 'network', what), false);
  };

  /** A whole frame from `proc`, of a type it may send now and within its cap. `false` stops the reading. */
  const onFrame = (
    proc: FetchProcess,
    type: number,
    payload: Buffer
  ): boolean => {
    if (type === FRAME.ready) {
      proc.ready = true;
      if (proc.call !== undefined) startConnectTimer(proc, proc.call);
      return true;
    }
    const { call } = proc;
    const message =
      call &&
      parseFetchProcessFrame(type, payload, proc.id, call.job, proc.secured);
    if (
      call === undefined ||
      message === undefined ||
      (message.type === 'secured' && proc.secured)
    ) {
      // Nothing is asked of an idle process, and a process that answers out
      // of turn or out of shape is not given another call.
      refuse(proc, 'the fetch process sent an invalid answer');
      return false;
    }
    if (message.type === 'secured') {
      proc.secured = true;
      clearTimeout(proc.connectTimer);
      proc.connectTimer = undefined;
      return true;
    }
    endCall(proc, message.outcome);
    releaseShares(proc);
    if (!proc.ending) {
      idle.push(proc);
      proc.idleTimer = setTimeout(() => {
        // Not killed at a deadline: it simply has nothing to do. SIGKILL all
        // the same: a process that ignored SIGTERM would hold its place.
        kill(proc, undefined, false);
      }, limits.idleTimeoutMs);
      proc.idleTimer.unref();
    }
    drain();
    return true;
  };

  /** Read the frames of `proc` from its channel, each checked before it is taken. */
  const readFrames = (proc: FetchProcess, channel: Socket): void => {
    const read = createFrameReader({
      limit: (type) =>
        fetchProcessFrameLimit(type, {
          ready: proc.ready,
          job: proc.call?.job,
          secured: proc.secured,
        }),
      frame: (type, payload) => onFrame(proc, type, payload),
      refuse: (_type, _length, oversized) =>
        refuse(
          proc,
          oversized
            ? 'the fetch process sent a frame above its size cap'
            : 'the fetch process sent an invalid answer'
        ),
    });
    channel.on('data', (chunk: Buffer) => {
      if (proc.ending) return;
      try {
        read(chunk);
      } catch {
        // Nothing a process sends may throw in the server's process.
        refuse(proc, 'the fetch process sent an invalid answer');
      }
    });
    // The process closed its end, or the channel failed: it can answer no
    // more. Its call ends when it has exited.
    const lost = (): void => {
      if (!proc.ending) kill(proc, undefined, false);
    };
    channel.on('error', lost);
    channel.on('close', lost);
  };

  const spawnProcess = (origin: string): FetchProcess => {
    const source = readProgram();
    const openssl = opensslSetup(
      process.execArgv,
      process.env['NODE_OPTIONS'],
      process.env
    );
    const inherited = inheritedDescriptors();
    const child = spawn(
      process.execPath,
      [
        ...FETCH_PROCESS_FLAGS,
        ...openssl.flags,
        `--input-type=${PROGRAM.inputType}`,
        '--eval',
        source,
        FETCH_PROCESS_TAG,
        // The descriptors the process closes first: what it would otherwise
        // hold of this process beside the channel.
        ...(inherited ? [inherited] : []),
      ],
      {
        // Nothing of the server's environment (database URL, key material,
        // proxy settings, NODE_OPTIONS) is the fetch's business. Without
        // Node's IPC channel, Node adds nothing to it either.
        env: {},
        // `/dev/null` for the standard streams and the channel, a socket, as
        // `stdio[3]` (FETCH_PROCESS_CHANNEL_FD). Any other descriptor the exec
        // keeps, the process closes before it reads a frame.
        stdio: ['ignore', 'ignore', 'ignore', 'pipe'],
        windowsHide: true,
      }
    );
    // `stdio` is null when the spawn failed before its descriptors were set
    // up (EMFILE); the process then never started, and 'error' says so.
    const channel = (child.stdio as ChildProcess['stdio'] | null)?.[
      FETCH_PROCESS_CHANNEL_FD
    ];
    let markExited: () => void = () => undefined;
    const proc: FetchProcess = {
      child,
      origin,
      channel: channel instanceof Socket ? channel : undefined,
      call: undefined,
      id: 0,
      shares: [],
      ending: false,
      ready: false,
      secured: false,
      connectTimer: undefined,
      onCallAbort: undefined,
      idleTimer: undefined,
      exited: new Promise<void>((resolve) => {
        markExited = resolve;
      }),
    };
    processes.add(proc);
    // The lowest CPU priority from its start, not only once Node has started
    // and the program sets it itself: a caller who names a new origin for
    // every call makes the pool start a process for each, and the server's
    // process stays first in line for the CPU meanwhile.
    if (child.pid !== undefined) {
      try {
        setPriority(child.pid, 19);
      } catch {
        // Gone already, or not permitted: the program still sets it itself.
      }
    }
    // An idle process never keeps the server's process alive; a call's own
    // timers do that for as long as the caller waits.
    child.unref();
    if (proc.channel !== undefined) {
      proc.channel.unref();
      readFrames(proc, proc.channel);
    }
    child.once('exit', () => {
      proc.channel?.destroy();
      onExit(proc);
      markExited();
    });
    child.on('error', () => {
      if (child.pid === undefined) {
        // It never started, so it never exits.
        onExit(proc);
        markExited();
      } else if (!proc.ending) {
        kill(
          proc,
          proc.call &&
            failed(proc.call.job, 'network', 'the fetch process failed'),
          false
        );
      }
    });
    // The trust store of this process, so an exchange there trusts exactly
    // what one here would: the bundled roots, NODE_EXTRA_CA_CERTS and the
    // system store when Node uses it, or OpenSSL's store. And its TLS
    // defaults, which flags such as --tls-min-v1.3 set and the empty
    // environment would drop.
    send(proc, () =>
      encodeInit({
        ca: openssl.opensslStore ? [] : tls.getCACertificates('default'),
        opensslStore: { certFile: openssl.certFile, certDir: openssl.certDir },
        tls: {
          ciphers: tls.DEFAULT_CIPHERS,
          minVersion: tls.DEFAULT_MIN_VERSION,
          maxVersion: tls.DEFAULT_MAX_VERSION,
        },
      })
    );
    return proc;
  };

  const start = (call: Call): void => {
    // A process is reused for its own origin only: one that a host has taken
    // over is never handed an exchange with another host.
    let proc = idleFor(call.origin);
    if (proc === undefined) {
      try {
        proc = spawnProcess(call.origin);
      } catch {
        call.settle(
          failed(call.job, 'network', 'no fetch process could be started')
        );
        return;
      }
    }
    const running = proc;
    leaveIdle(running);
    nextId = nextId >= MAX_EXCHANGE_ID ? 1 : nextId + 1;
    running.id = nextId;
    running.call = call;
    running.secured = false;
    running.shares = call.shares;
    bump(held, call.shares, 1);
    if (running.ready) startConnectTimer(running, call);
    running.onCallAbort = () =>
      kill(running, failed(call.job, 'timeout', 'the call timed out'), true);
    call.signal.addEventListener('abort', running.onCallAbort, { once: true });
    send(running, () => encodeExchange(running.id, call.job));
  };

  /**
   * The idle process to end for room: the one idle longest whose origin no
   * waiting call wants, else the one idle longest.
   */
  const toEnd = (): FetchProcess | undefined => {
    for (const proc of idle) {
      if (!waiting.some((call) => call.origin === proc.origin)) return proc;
    }
    return idle[0];
  };

  /**
   * Start every waiting call that may start now, in the order they came.
   *
   * A call whose shares have room may still find none in the pool: every
   * process is alive and none idle serves its origin. Such calls are given
   * room in the order they came too: each is promised the slot of a process
   * already on its way out or, when no slot is coming, of an idle process of
   * another origin, which is ended for it ({@link toEnd}); it starts in a
   * fresh process once that one has exited. A later call to an origin with an
   * idle process of its own may still start on it, but it takes no slot a
   * call before it waits for, so a busy origin cannot hold the calls to
   * another one off until they time out. An ended idle process is not counted
   * at a deadline: it simply had nothing to do.
   */
  function drain(): void {
    if (closed) return;
    let leaving = 0;
    for (const proc of processes) if (proc.ending) leaving += 1;
    promised.clear();
    for (let i = 0; i < waiting.length;) {
      const call = waiting[i];
      if (call === undefined) break;
      if (!hasRoom(call)) {
        i += 1;
        continue;
      }
      if (
        idleFor(call.origin) !== undefined ||
        processes.size < limits.maxProcesses
      ) {
        waiting.splice(i, 1);
        bump(waitingByShare, call.shares, -1);
        if (call.onWaitAbort)
          call.signal.removeEventListener('abort', call.onWaitAbort);
        start(call);
        continue;
      }
      const ending = leaving > 0 ? undefined : toEnd();
      if (leaving > 0) {
        leaving -= 1;
      } else if (ending !== undefined) {
        kill(ending, undefined, false);
      } else {
        // Nothing to promise: the first process to finish is ended for it.
        i += 1;
        continue;
      }
      bump(promised, call.shares, 1);
      i += 1;
    }
  }

  const exchange = (
    job: ExchangeJob,
    signal: AbortSignal
  ): Promise<ExchangeOutcome> =>
    new Promise((resolve) => {
      let answered = false;
      const call: Call = {
        job,
        origin: exchangeOrigin(job),
        shares: sharesOf(job, limits),
        signal,
        settle: (outcome) => {
          if (answered) return;
          answered = true;
          resolve(outcome);
        },
      };
      if (closed) {
        call.settle(failed(job, 'network', 'the egress client is closed'));
        return;
      }
      if (signal.aborted) {
        call.settle(failed(job, 'timeout', 'the call timed out'));
        return;
      }
      // Never ahead of a waiting call: after each drain, a waiting call whose
      // shares have room is promised a slot, or no process is idle and none is
      // free. So this call starts on an idle process of its own origin, which
      // no waiting call can use, or in a free slot no waiting call can take,
      // and only with room in its shares beside the slots promised there.
      if (canStart(call)) {
        start(call);
        return;
      }
      if (
        waiting.length >= limits.maxWaiting ||
        call.shares.some(
          ({ key, maxWaiting }) => (waitingByShare.get(key) ?? 0) >= maxWaiting
        )
      ) {
        call.settle({
          ...failed(job, 'busy', 'too many calls in progress'),
          unsent: true,
        });
        return;
      }
      waiting.push(call);
      bump(waitingByShare, call.shares, 1);
      call.onWaitAbort = () => {
        const index = waiting.indexOf(call);
        if (index !== -1) {
          waiting.splice(index, 1);
          bump(waitingByShare, call.shares, -1);
        }
        call.settle({
          ...failed(job, 'timeout', 'the call timed out'),
          unsent: true,
        });
      };
      signal.addEventListener('abort', call.onWaitAbort, { once: true });
      drain();
    });

  const stats = (): EgressPoolStats => {
    let busy = 0;
    for (const proc of processes) if (proc.call !== undefined) busy += 1;
    return {
      processes: processes.size,
      busy,
      waiting: waiting.length,
      deadlineKills,
      maxProcesses: limits.maxProcesses,
    };
  };

  const close = async (): Promise<void> => {
    closed = true;
    for (const call of waiting.splice(0)) {
      if (call.onWaitAbort)
        call.signal.removeEventListener('abort', call.onWaitAbort);
      call.settle(failed(call.job, 'network', 'the egress client is closed'));
    }
    waitingByShare.clear();
    promised.clear();
    const all = [...processes];
    for (const proc of all) {
      kill(
        proc,
        proc.call &&
          failed(proc.call.job, 'network', 'the egress client is closed'),
        false
      );
    }
    await Promise.all(all.map((proc) => proc.exited));
  };

  return { exchange, stats, close };
}

let shared: ProcessPool | undefined;

/** The pool every egress client of this process shares, started on first use. */
export function sharedProcessPool(): ProcessPool {
  shared ??= createProcessPool();
  return shared;
}

/**
 * What the egress client's pool of fetch processes is doing: the processes
 * alive, how many run an exchange, the calls waiting for one, and how many
 * were killed at a deadline. All zero until the first call.
 */
export function egressPoolStats(): EgressPoolStats {
  return (
    shared?.stats() ?? {
      processes: 0,
      busy: 0,
      waiting: 0,
      deadlineKills: 0,
      maxProcesses: DEFAULT_POOL_LIMITS.maxProcesses,
    }
  );
}
