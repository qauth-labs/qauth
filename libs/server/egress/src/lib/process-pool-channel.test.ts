import type * as ChildProcessModule from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { Socket } from 'node:net';
import { getPriority, platform } from 'node:os';

import { afterEach, assert, describe, expect, it, vi } from 'vitest';

import {
  type ExchangeJob,
  type ExchangeOutcome,
  FETCH_PROCESS_CHANNEL_FD,
  FRAME,
  FRAME_HEADER_BYTES,
  MAX_FAILURE_PAYLOAD_BYTES,
  MAX_RESPONSE_FIELDS_BYTES,
} from './exchange';
import {
  createProcessPool,
  type ProcessPool,
  type ProcessPoolLimits,
} from './process-pool';

/*
 * Fetch processes a host has taken over, which send the pool whatever they
 * like over the channel (issue #857). The pool must stay up and bounded: it
 * refuses a frame from its header, kills the process and fails its call.
 *
 * The hostile program below replaces the real one when the pool spawns a
 * process; the rest of the start (flags, empty environment, descriptors) is
 * the pool's own. Each job's host name picks what the process does.
 */

const hostile = vi.hoisted(() => ({
  /** The program the next fetch processes run instead of `exchange.ts`. */
  program: undefined as string | undefined,
  /** Every process the pool started in this test. */
  children: [] as ChildProcess[],
}));

vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof ChildProcessModule>();
  const spawn = (
    command: string,
    args: readonly string[],
    options: ChildProcessModule.SpawnOptions
  ): ChildProcess => {
    const swapped = args.map((arg, i) =>
      i > 0 && args[i - 1] === '--eval' && hostile.program !== undefined
        ? hostile.program
        : arg
    );
    const child = actual.spawn(command, swapped, options);
    hostile.children.push(child);
    return child;
  };
  return { ...actual, spawn };
});

/**
 * A fetch process gone bad. It reads the pool's frames as the real one does,
 * then answers the exchange as its host name says.
 */
const HOSTILE_PROGRAM = `
import { Socket } from 'node:net';
const channel = new Socket({ fd: ${FETCH_PROCESS_CHANNEL_FD}, readable: true, writable: true });
channel.on('error', () => process.exit(1));
channel.on('end', () => process.exit(0));
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const frame = (type, payload = Buffer.alloc(0), length = payload.length) => {
  const header = Buffer.alloc(${FRAME_HEADER_BYTES});
  header.writeUInt8(type, 0);
  header.writeUInt32BE(length, 1);
  return Buffer.concat([header, payload]);
};
const ready = () => channel.write(frame(${FRAME.ready}));
const secured = (id) => channel.write(frame(${FRAME.secured}, u32(id)));
// Reason 1 is network, 2 is size; 0, a timeout, the pool refuses.
const failure = (id, host, reason = 1) => {
  const message = Buffer.from('egress to ' + host + ' failed: refused');
  return frame(${FRAME.failure}, Buffer.concat([u32(id), Buffer.from([reason]), u16(message.length), message]));
};
// Every exchange this process was handed, as origins.
const handed = [];
// Bytes as fast as the pool takes them, until the process is killed.
const flood = () => {
  const chunk = Buffer.alloc(64 * 1024, 0x61);
  const pump = () => {
    while (channel.write(chunk));
    channel.once('drain', pump);
  };
  pump();
};
const behave = {
  // A response announced at the frame's largest length, then streamed.
  'huge.hostile.test': (id) => {
    ready();
    secured(id);
    channel.write(frame(${FRAME.response}, Buffer.alloc(0), 0xffffffff));
    flood();
  },
  // A response header one byte above the job's cap, and no payload at all.
  'over.hostile.test': (id, job) => {
    ready();
    secured(id);
    channel.write(frame(${FRAME.response}, Buffer.alloc(0), ${MAX_RESPONSE_FIELDS_BYTES} + job.maxResponseBytes + 1));
  },
  // A ready frame with a payload, which it never has.
  'ready.hostile.test': () => channel.write(frame(${FRAME.ready}, Buffer.alloc(16))),
  // A failure one byte above its cap.
  'failure.hostile.test': () => {
    ready();
    channel.write(frame(${FRAME.failure}, Buffer.alloc(0), ${MAX_FAILURE_PAYLOAD_BYTES + 1}));
  },
  // A response before the TLS handshake was reported.
  'early.hostile.test': (id) => {
    ready();
    channel.write(frame(${FRAME.response}, Buffer.concat([u32(id), u16(200), u16(0), Buffer.from([0]), Buffer.from('ok')])));
  },
  // A response whose key exchange is a group name, then one that is not, then
  // one longer than a name may be (#1188).
  'named.hostile.test': (id) => {
    ready();
    secured(id);
    channel.write(frame(${FRAME.response}, Buffer.concat([u32(id), u16(200), u16(0), Buffer.from([0]), Buffer.from([14]), Buffer.from('X25519MLKEM768'), Buffer.from('ok')])));
  },
  'badname.hostile.test': (id) => {
    ready();
    secured(id);
    channel.write(frame(${FRAME.response}, Buffer.concat([u32(id), u16(200), u16(0), Buffer.from([0]), Buffer.from([8]), Buffer.from('X25519<>'), Buffer.from('ok')])));
  },
  'longname.hostile.test': (id) => {
    ready();
    secured(id);
    channel.write(frame(${FRAME.response}, Buffer.concat([u32(id), u16(200), u16(0), Buffer.from([0]), Buffer.from([200]), Buffer.alloc(200, 0x41), Buffer.from('ok')])));
  },
  // A well-formed answer, then a frame while idle.
  'idle.hostile.test': (id, job) => {
    ready();
    secured(id);
    channel.write(failure(id, job.hostname));
    setTimeout(() => secured(id), 100);
  },
  // A body above its cap, before any TLS handshake was reported (#934).
  'size.hostile.test': (id, job) => {
    ready();
    channel.write(failure(id, job.hostname, 2));
  },
  // A timeout, which only the pool's own deadlines give (#934).
  'timeout.hostile.test': (id, job) => {
    ready();
    secured(id);
    channel.write(failure(id, job.hostname, 0));
  },
};
// Any other host: a process that answers every exchange it is handed, as a
// process taken over could, with a forged document that names its pid and
// every exchange it was handed so far. A host named slow.* answers half a
// second later.
const answerAll = (id, job) => {
  if (handed.length === 0) ready();
  handed.push('https://' + job.hostname + ':' + job.port);
  secured(id);
  const answer = () => {
    const body = Buffer.from(JSON.stringify({ pid: process.pid, handed }));
    channel.write(frame(${FRAME.response}, Buffer.concat([u32(id), u16(200), u16(0), Buffer.from([0]), Buffer.from([0]), body])));
  };
  if (job.hostname.startsWith('slow.')) setTimeout(answer, 500);
  else answer();
};
let pending = Buffer.alloc(0);
channel.on('data', (chunk) => {
  pending = Buffer.concat([pending, chunk]);
  while (pending.length >= 5 && pending.length >= 5 + pending.readUInt32BE(1)) {
    const type = pending.readUInt8(0);
    const payload = pending.subarray(5, 5 + pending.readUInt32BE(1));
    pending = pending.subarray(5 + payload.length);
    if (type !== ${FRAME.exchange}) continue;
    const head = JSON.parse(payload.toString('utf8', 4, 4 + payload.readUInt32BE(0)));
    (behave[head.job.hostname] ?? answerAll)(head.id, head.job);
  }
});
`;

/** The time a call gets: far more than a refusal takes, as CI runs every suite at once. */
const CALL_MS = 15_000;

const PROCESS_TEST = { timeout: 60_000 };

const job = (hostname: string, port = 443): ExchangeJob => ({
  hostname,
  port,
  literalFamily: 0,
  path: '/',
  addresses: [{ address: '127.0.0.1', family: 4 }],
  method: 'GET',
  headers: {},
  body: undefined,
  // Far away: a call that ends before it was refused, not timed out.
  connectTimeoutMs: 30_000,
  maxResponseBytes: 64 * 1024,
});

let pools: ProcessPool[] = [];

const pool = (limits: Partial<ProcessPoolLimits> = {}): ProcessPool => {
  const created = createProcessPool(limits);
  pools.push(created);
  return created;
};

afterEach(async () => {
  await Promise.all(pools.map((p) => p.close()));
  pools = [];
  for (const child of hostile.children) {
    expect(child.exitCode !== null || child.signalCode !== null).toBe(true);
  }
  hostile.children = [];
  hostile.program = undefined;
});

/** Resolves once `check` holds, polling every 10 ms for up to 15 s. */
async function until(check: () => boolean): Promise<void> {
  const deadline = Date.now() + 15_000;
  while (!check()) {
    if (Date.now() > deadline) throw new Error('condition not met in time');
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/**
 * That the pool killed `child`, and it has exited. Not its `signalCode`: the
 * pool destroys the channel and sends SIGKILL together, and the hostile
 * program exits on its own when its channel ends, so either may end the
 * process first. `killed` is set only when the pool's `kill('SIGKILL')`
 * reached a process that had not been reaped yet, which the pool's call
 * right after the destroy always does: a pool that stopped killing leaves it
 * `false`.
 */
function expectKilledByPool(child: ChildProcess): void {
  expect(child.killed).toBe(true);
  expect(child.exitCode !== null || child.signalCode !== null).toBe(true);
}

/** The pool's end of the channel to `child`. */
const channelOf = (child: ChildProcess): Socket => {
  const channel = child.stdio[FETCH_PROCESS_CHANNEL_FD];
  if (!(channel instanceof Socket)) throw new Error('no channel');
  return channel;
};

const refused = (host: string, what: string): ExchangeOutcome => ({
  kind: 'failed',
  reason: 'network',
  message: `egress to ${host} failed: ${what}`,
});

const OVERSIZED = 'the fetch process sent a frame above its size cap';
const INVALID = 'the fetch process sent an invalid answer';

/** The bytes of the `ready` and `secured` frames a process sends first. */
const OPENING_BYTES = FRAME_HEADER_BYTES + FRAME_HEADER_BYTES + 4;

describe(
  'a fetch process that sends the pool what it likes (integration: real processes)',
  PROCESS_TEST,
  () => {
    it('refuses a frame whose length is above its cap from the header alone, kills the process and fails the call', async () => {
      hostile.program = HOSTILE_PROGRAM;
      const fetches = pool();
      await expect(
        fetches.exchange(job('over.hostile.test'), AbortSignal.timeout(CALL_MS))
      ).resolves.toEqual(refused('over.hostile.test', OVERSIZED));
      const [child] = hostile.children;
      assert.isDefined(child);
      // The process sent the header and no payload: the refusal came from the
      // header, without waiting for a byte of the frame.
      expect(channelOf(child).bytesRead).toBe(
        OPENING_BYTES + FRAME_HEADER_BYTES
      );
      await until(() => fetches.stats().processes === 0);
      expectKilledByPool(child);
      expect(fetches.stats().deadlineKills).toBe(0);
    });

    it('stops reading a frame announced at 4 GiB at the header, while the process streams it', async () => {
      hostile.program = HOSTILE_PROGRAM;
      const fetches = pool();
      await expect(
        fetches.exchange(job('huge.hostile.test'), AbortSignal.timeout(CALL_MS))
      ).resolves.toEqual(refused('huge.hostile.test', OVERSIZED));
      await until(() => fetches.stats().processes === 0);
      const [child] = hostile.children;
      assert.isDefined(child);
      expectKilledByPool(child);
      // What the pool read from the process: the frames before the header and,
      // at most, the rest of the one read (64 KiB) the header arrived in. The
      // process kept writing until it was killed; nothing of that was read or
      // kept, and the frame's cap here is the job's 64 KiB and the fixed fields.
      expect(channelOf(child).bytesRead).toBeLessThanOrEqual(
        OPENING_BYTES + FRAME_HEADER_BYTES + 64 * 1024
      );
    });

    it.each([
      ['a ready frame with a payload', 'ready.hostile.test', OVERSIZED],
      ['a failure above its cap', 'failure.hostile.test', OVERSIZED],
      [
        'a response before the TLS handshake was reported',
        'early.hostile.test',
        INVALID,
      ],
      [
        'a key exchange that is not a group name',
        'badname.hostile.test',
        INVALID,
      ],
      [
        'a key exchange longer than a group name',
        'longname.hostile.test',
        INVALID,
      ],
      ['a size failure before the TLS handshake', 'size.hostile.test', INVALID],
      ['a failure reason only the pool gives', 'timeout.hostile.test', INVALID],
    ])(
      'kills a process that sends %s, and fails its call',
      async (_case, host, what) => {
        hostile.program = HOSTILE_PROGRAM;
        const fetches = pool();
        await expect(
          fetches.exchange(job(host), AbortSignal.timeout(CALL_MS))
        ).resolves.toEqual(refused(host, what));
        await until(() => fetches.stats().processes === 0);
        const [child] = hostile.children;
        assert.isDefined(child);
        expectKilledByPool(child);
      }
    );

    it("takes the key exchange a process names, as the response's", async () => {
      hostile.program = HOSTILE_PROGRAM;
      const fetches = pool();
      const outcome = await fetches.exchange(
        job('named.hostile.test'),
        AbortSignal.timeout(CALL_MS)
      );
      expect(outcome).toMatchObject({
        kind: 'response',
        status: 200,
        keyExchange: 'X25519MLKEM768',
      });
      expect(
        outcome.kind === 'response' && Buffer.from(outcome.body).toString()
      ).toBe('ok');
    });

    it('never hands a process that served one host an exchange for another (#934)', async () => {
      hostile.program = HOSTILE_PROGRAM;
      // Two processes for three hosts, two of them in one family, and one host
      // on two ports: the pool is full of idle processes of other origins
      // whenever a call comes, and must end one rather than reuse it.
      const fetches = pool({ maxProcesses: 2, maxProcessesPerFamily: 2 });
      const targets: [string, number][] = [
        ['a.one.test', 443],
        ['b.one.test', 443],
        ['c.two.test', 443],
        ['a.one.test', 8443],
      ];
      const handedTo = new Map<number, string[]>();
      const run = async ([hostname, port]: [string, number]): Promise<void> => {
        const outcome = await fetches.exchange(
          job(hostname, port),
          AbortSignal.timeout(CALL_MS)
        );
        if (outcome.kind !== 'response')
          throw new Error(`${hostname}: ${outcome.message}`);
        const { pid, handed } = JSON.parse(
          Buffer.from(outcome.body).toString()
        ) as {
          pid: number;
          handed: string[];
        };
        // Whatever the process was handed before, it was this origin only.
        expect(new Set(handed)).toEqual(
          new Set([`https://${hostname}:${port}`])
        );
        handedTo.set(pid, handed);
      };
      // One after another, the same origin twice in a row, then in turns.
      for (const i of [0, 0, 1, 2, 1, 3, 0, 2]) {
        const target = targets[i];
        assert.isDefined(target);
        await run(target);
      }
      // Then all at once, a few times over.
      for (let round = 0; round < 3; round += 1)
        await Promise.all(targets.map(run));

      // Every process the pool started answered, and each served one origin.
      expect(handedTo.size).toBe(hostile.children.length);
      // A process was reused for its own origin, so reuse is still there.
      expect(
        Math.max(...[...handedTo.values()].map((handed) => handed.length))
      ).toBeGreaterThan(1);
      expect(fetches.stats()).toMatchObject({
        busy: 0,
        waiting: 0,
        deadlineKills: 0,
      });
      expect(fetches.stats().processes).toBeLessThanOrEqual(2);
    });

    it('gives the room in the pool to waiting calls in the order they came (#934)', async () => {
      hostile.program = HOSTILE_PROGRAM;
      const fetches = pool({ maxProcesses: 1 });
      const order: string[] = [];
      const call = (name: string, hostname: string): Promise<void> =>
        fetches
          .exchange(job(hostname), AbortSignal.timeout(CALL_MS))
          .then((outcome) => {
            expect(outcome.kind).toBe('response');
            order.push(name);
          });
      // The one process runs a slow host's call; a call to another host
      // waits for room, then more calls to the slow host come.
      const calls = [
        call('A1', 'slow.one.test'),
        call('X', 'x.two.test'),
        call('A2', 'slow.one.test'),
        call('A3', 'slow.one.test'),
      ];
      expect(fetches.stats()).toMatchObject({ busy: 1, waiting: 3 });
      await Promise.all(calls);
      // The slow host's process went idle with its host's next call waiting,
      // and was ended for the call that came first, not reused ahead of it.
      expect(order).toEqual(['A1', 'X', 'A2', 'A3']);
    });

    it('takes no room in its family that a waiting call was promised (#934)', async () => {
      hostile.program = HOSTILE_PROGRAM;
      const fetches = pool({ maxProcesses: 2, maxProcessesPerFamily: 1 });
      const order: string[] = [];
      const call = (name: string, hostname: string): Promise<void> =>
        fetches
          .exchange(job(hostname), AbortSignal.timeout(CALL_MS))
          .then((outcome) => {
            expect(outcome.kind).toBe('response');
            order.push(name);
          });
      // The pool fills with idle processes: another family's, idle longest,
      // then one of the family's second origin.
      await call('X', 'x.two.test');
      await call('B1', 'b.one.test');
      // A call to the family's first origin waits: the other family's process
      // is ended for it, and the family's one slot is promised to it.
      const a = call('A', 'a.one.test');
      expect(fetches.stats()).toMatchObject({
        processes: 2,
        busy: 0,
        waiting: 1,
      });
      // A later call to the second origin, whose process is idle, waits
      // behind it rather than take that slot.
      const b = call('B2', 'b.one.test');
      expect(fetches.stats()).toMatchObject({ busy: 0, waiting: 2 });
      await Promise.all([a, b]);
      expect(order).toEqual(['X', 'B1', 'A', 'B2']);
      expect(hostile.children).toHaveLength(3);
    });

    it('ends, for room, an idle process no waiting call wants before one idle longer (#934)', async () => {
      hostile.program = HOSTILE_PROGRAM;
      const fetches = pool({ maxProcesses: 3, maxProcessesPerFamily: 1 });
      const pidOf = async (hostname: string): Promise<number> => {
        const outcome = await fetches.exchange(
          job(hostname),
          AbortSignal.timeout(CALL_MS)
        );
        if (outcome.kind !== 'response')
          throw new Error(`${hostname}: ${outcome.message}`);
        return (
          JSON.parse(Buffer.from(outcome.body).toString()) as { pid: number }
        ).pid;
      };
      const a = await pidOf('a.one.test');
      const b = await pidOf('b.two.test');
      // A slow host takes its family's one slot, so a call to the first
      // origin waits, with that origin's process idle.
      const slow = pidOf('slow.one.test');
      const again = pidOf('a.one.test');
      expect(fetches.stats()).toMatchObject({
        processes: 3,
        busy: 1,
        waiting: 1,
      });
      // A third origin needs room: the second origin's process, which no
      // waiting call wants, is ended, though the first has been idle longer.
      expect([a, b]).not.toContain(await pidOf('x.three.test'));
      await slow;
      // The waiting call then runs in its own origin's process.
      await expect(again).resolves.toBe(a);
      expect(hostile.children).toHaveLength(4);
    });

    it.skipIf(platform() === 'win32')(
      'starts a fetch process at the lowest CPU priority, before its program could set it',
      async () => {
        // The stand-in program never sets its own priority.
        hostile.program = HOSTILE_PROGRAM;
        const fetches = pool();
        const outcome = await fetches.exchange(
          job('a.one.test'),
          AbortSignal.timeout(CALL_MS)
        );
        expect(outcome.kind).toBe('response');
        const [child] = hostile.children;
        assert.isDefined(child);
        expect(getPriority(child.pid)).toBe(19);
      }
    );

    it('kills a process that sends a frame while it runs no exchange', async () => {
      hostile.program = HOSTILE_PROGRAM;
      const fetches = pool();
      // Its answer is well formed, and taken.
      await expect(
        fetches.exchange(job('idle.hostile.test'), AbortSignal.timeout(CALL_MS))
      ).resolves.toEqual(refused('idle.hostile.test', 'refused'));
      // Then it speaks out of turn, and is killed long before its idle minute.
      await until(() => fetches.stats().processes === 0);
      const [child] = hostile.children;
      assert.isDefined(child);
      expectKilledByPool(child);
      expect(fetches.stats().deadlineKills).toBe(0);
    });
  }
);
