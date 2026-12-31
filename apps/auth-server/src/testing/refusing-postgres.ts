import { createServer, type Socket } from 'node:net';

/**
 * A PostgreSQL server that takes every connection and refuses every query
 * that reads or writes, for a test of what a program says then. It speaks
 * the little of the wire protocol (version 3) a client needs to get there.
 */
export interface RefusingPostgres {
  /** The connection string of the server. */
  readonly url: string;
  /** The SQL of each query it refused, in order. */
  readonly refused: readonly string[];
  close(): Promise<void>;
}

/** The queries it answers: a connection check, and a transaction's own. */
const ANSWERED = /^\s*(select 1\s*$|begin|commit|rollback|set\b)/i;

/** One message of the backend: its type, its length and its body. */
function message(type: string, body: Buffer = Buffer.alloc(0)): Buffer {
  const head = Buffer.alloc(5);
  head.write(type, 0, 'latin1');
  head.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([head, body]);
}

const AUTHENTICATED = message('R', Buffer.alloc(4));
const READY = message('Z', Buffer.from('I'));
const COMPLETE = message('C', Buffer.from('OK\0'));

/**
 * Start the server on a free port of the loopback address.
 *
 * @param reason the message each refused query is answered with, as SQLSTATE
 *   42501 (insufficient privilege)
 */
export async function startRefusingPostgres(
  reason: string
): Promise<RefusingPostgres> {
  const refused: string[] = [];
  const sockets = new Set<Socket>();
  const refusal = message(
    'E',
    Buffer.from(`SERROR\0VERROR\0C42501\0M${reason}\0\0`)
  );

  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => socket.destroy());
    let pending: Buffer = Buffer.alloc(0);
    let started = false;
    socket.on('data', (chunk: Buffer) => {
      pending = Buffer.concat([pending, chunk]);
      for (;;) {
        // The startup message alone has no type byte.
        const typeBytes = started ? 1 : 0;
        if (pending.length < typeBytes + 4) return;
        const end = typeBytes + pending.readInt32BE(typeBytes);
        if (pending.length < end) return;
        const type = started ? pending.toString('latin1', 0, 1) : 'startup';
        const body = pending.subarray(typeBytes + 4, end);
        pending = pending.subarray(end);
        started = true;
        switch (type) {
          case 'startup':
            socket.write(Buffer.concat([AUTHENTICATED, READY]));
            break;
          case 'Q': {
            const sql = body.toString('utf8').replace(/\0$/, '');
            const answered = ANSWERED.test(sql);
            if (!answered) refused.push(sql);
            socket.write(Buffer.concat([answered ? COMPLETE : refusal, READY]));
            break;
          }
          // A query with values: its SQL is refused, the rest is skipped up
          // to the client's sync.
          case 'P':
            refused.push(body.toString('utf8').split('\0')[1] ?? '');
            socket.write(refusal);
            break;
          case 'S':
            socket.write(READY);
            break;
          case 'X':
            socket.end();
            break;
        }
      }
    });
  });
  await new Promise<void>((listening) => {
    server.listen(0, '127.0.0.1', listening);
  });
  const address = server.address();
  if (address === null || typeof address === 'string')
    throw new Error('no port');
  return {
    url: `postgresql://nobody@127.0.0.1:${address.port}/none`,
    refused,
    close: () =>
      new Promise((closed) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => closed());
      }),
  };
}
