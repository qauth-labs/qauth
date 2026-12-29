import {
  type AddressInfo,
  createServer,
  type Server,
  type Socket,
} from 'node:net';

import { afterEach, describe, expect, it } from 'vitest';

import { SmtpEmailProvider } from './smtp.provider';
import { createSmtpProcesses, type SmtpProcesses } from './smtp-process';

/**
 * Where a mail's lookup and SMTP session run, how long they may take and how
 * many run at once, against relays that never finish.
 */

const MAIL = { to: 'user@example.com', subject: 'Hi', text: 'Body' };

/**
 * An unsigned certificate whose key is spelled out over a curve that makes
 * OpenSSL take a slow modular square root to read it, before it verifies
 * anything: `explicitCurveCertificate` of the egress library's test support.
 */
const SLOW_CERTIFICATE = Buffer.from(
  'MIIB5TCCAZegAwIBAgIBATAFBgMrZXAwGjEYMBYGA1UEAwwPdW5zaWduZWQgaXNzdWVyMB4XDTI2MTIyNjE4NTQyN1' +
    'oXDTI2MTIyNjIwNTQyN1owGzEZMBcGA1UEAwwQdW5zaWduZWQgc3ViamVjdDCCASswgdEGByqGSM49AgEwgcUCAQEw' +
    'XgYHKoZIzj0BAQJTA8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' +
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEwBwQBAAQCAHkEVAMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' +
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIBBwNVAAMAAAAAAA' +
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' +
    'AAAAAAAAAAAAADAFBgMrZXADQQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' +
    'AAAAAAAAAAAAAAAAAAAAAA',
  'base64'
);

/** A server's first TLS 1.2 flight: a ServerHello, and a Certificate message of `count` of them. */
function slowFlight(count: number): Buffer {
  const uint = (value: number, bytes: number): Buffer => {
    const out = Buffer.alloc(bytes);
    out.writeUIntBE(value, 0, bytes);
    return out;
  };
  const message = (type: number, body: Buffer) =>
    Buffer.concat([uint(type, 1), uint(body.length, 3), body]);
  // ECDHE-RSA-AES128-GCM-SHA256, with an empty `renegotiation_info`.
  const serverHello = Buffer.concat([
    Buffer.from([3, 3]),
    Buffer.alloc(32, 7),
    Buffer.from([0, 0xc0, 0x2f, 0, 0, 5, 0xff, 1, 0, 1, 0]),
  ]);
  const list = Buffer.concat(
    Array.from({ length: count }, () =>
      Buffer.concat([uint(SLOW_CERTIFICATE.length, 3), SLOW_CERTIFICATE])
    )
  );
  const handshake = Buffer.concat([
    message(2, serverHello),
    message(11, Buffer.concat([uint(list.length, 3), list])),
  ]);
  return Buffer.concat([
    Buffer.from([22, 3, 3]),
    uint(handshake.length, 2),
    handshake,
  ]);
}

const servers: Server[] = [];
const sockets = new Set<Socket>();

afterEach(async () => {
  for (const socket of sockets) socket.destroy();
  await Promise.all(
    servers
      .splice(0)
      .map(
        (server) =>
          new Promise<void>((resolve) => server.close(() => resolve()))
      )
  );
});

async function listen(onConnection: (socket: Socket) => void): Promise<number> {
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on('error', () => undefined);
    socket.on('close', () => sockets.delete(socket));
    onConnection(socket);
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return (server.address() as AddressInfo).port;
}

function providerFor(
  host: string,
  port: number,
  processes: SmtpProcesses,
  { secure = false, resolve = true } = {}
): SmtpEmailProvider {
  return new SmtpEmailProvider({
    host,
    port,
    secure,
    auth: { user: 'mailer', pass: 'relay-password' },
    fromAddress: 'no-reply@example.com',
    connection: {
      allowPlaintext: true,
      allowedHosts: new Set([host]),
      ...(resolve ? { lookup: async () => [{ address: '127.0.0.1' }] } : {}),
    },
    processes,
  });
}

async function until(check: () => boolean): Promise<void> {
  while (!check()) await new Promise((resolve) => setTimeout(resolve, 10));
}

describe('the SMTP processes', () => {
  it('keeps the server responsive while a relay holds the TLS handshake, and ends the mail at its deadline', async () => {
    const flight = slowFlight(32);
    let flightSent = false;
    const port = await listen((socket) => {
      let received = Buffer.alloc(0);
      socket.on('data', (bytes: Buffer) => {
        if (flightSent) return;
        received = Buffer.concat([received, bytes]);
        // The whole ClientHello record, then the flight, once.
        if (
          received.length < 5 ||
          received.length < 5 + received.readUInt16BE(3)
        )
          return;
        flightSent = true;
        socket.write(flight);
      });
    });
    const processes = createSmtpProcesses({ deadlineMs: 6_000 });
    let last = performance.now();
    let longest = 0;
    const ticks = setInterval(() => {
      const now = performance.now();
      longest = Math.max(longest, now - last);
      last = now;
    }, 10);
    try {
      const result = await providerFor('slow.example.com', port, processes, {
        secure: true,
      }).sendEmail(MAIL);
      expect(flightSent).toBe(true);
      expect(result).toEqual({
        success: false,
        error:
          'SMTP connection error: ETIMEDOUT: the mail was not sent within 6 s',
      });
    } finally {
      clearInterval(ticks);
    }
    expect(longest).toBeLessThan(1_000);
    await until(() => processes.stats().processes === 0);
  }, 30_000);

  it('gives one relay’s mails a few places, and another’s goes out meanwhile', async () => {
    let connections = 0;
    const silent = await listen(() => {
      connections += 1;
    });
    const processes = createSmtpProcesses({
      maxProcesses: 3,
      maxProcessesPerFamily: 2,
      maxWaitingPerFamily: 1,
      deadlineMs: 4_000,
    });
    const stalled = ['a', 'b', 'c'].map((name) =>
      providerFor(`${name}.stalled.example`, silent, processes).sendEmail(MAIL)
    );
    await until(() => connections === 2);
    expect(processes.stats()).toEqual({ processes: 2, waiting: 1 });

    // Its queue is full: refused at once.
    expect(
      await providerFor('d.stalled.example', silent, processes).sendEmail(MAIL)
    ).toEqual({
      success: false,
      error: 'too many mails are waiting to be sent',
    });

    const refusing = await listen((socket) => socket.end('554 no service\r\n'));
    const other = await providerFor(
      'relay.other.example',
      refusing,
      processes
    ).sendEmail(MAIL);
    expect(other.error).toMatch(/554/);
    expect(connections).toBe(2);

    for (const result of await Promise.all(stalled)) {
      expect(result.error).toMatch(/ETIMEDOUT/);
    }
    await until(() => processes.stats().processes === 0);
  }, 30_000);

  it('resolves the relay’s name in the process', async () => {
    const refusing = await listen((socket) => socket.end('554 no service\r\n'));
    const processes = createSmtpProcesses();
    const found = await providerFor('localhost', refusing, processes, {
      resolve: false,
    }).sendEmail(MAIL);
    // `localhost` may name ::1 first, where nothing listens.
    expect(found.error).toMatch(/554|ECONNREFUSED/);

    const missing = await providerFor('nowhere.invalid', refusing, processes, {
      resolve: false,
    }).sendEmail(MAIL);
    expect(missing.error).toMatch(
      /getaddrinfo (?:ENOTFOUND|EAI_AGAIN) nowhere\.invalid/
    );
  }, 30_000);
});
