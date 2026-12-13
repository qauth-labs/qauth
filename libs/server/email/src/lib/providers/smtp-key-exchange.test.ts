import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { type AddressInfo, createServer as createPlainServer, type Server, Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  createSecureContext,
  createServer as createTlsServer,
  getCACertificates,
  type SecureContext,
  setDefaultCACertificates,
  TLSSocket,
} from 'node:tls';

import { createTlsKeyExchangeRecorder } from '@qauth-labs/core-crypto';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { SmtpEmailProvider } from './smtp.provider';

/**
 * The key exchange of each SMTP connection (#1210), against a local relay
 * over real TLS: implicit TLS, as on port 465, and STARTTLS, as on 587. The
 * relay's certificate is made with the host's `openssl` for each run, by a CA
 * this file adds to the process's default trust for its own run, so the
 * provider checks it as it checks a real relay's.
 */

const dir = mkdtempSync(join(tmpdir(), 'qauth-smtp-tls-'));

function openssl(...args: string[]): void {
  execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
}

/** The relay's host name: resolved to 127.0.0.1 by the test's lookup, and the certificate's name. */
const RELAY_HOST = 'relay.test';
/** A relay whose TLS library has ML-KEM: it picks the hybrid group QAuth offers first. */
const HYBRID_RELAY_GROUPS = 'X25519MLKEM768:X25519';
/** A relay without ML-KEM. */
const CLASSICAL_RELAY_GROUPS = 'X25519';

let key: string;
let cert: string;
let defaultCas: string[];

beforeAll(() => {
  openssl(
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:P-256',
    '-nodes',
    '-keyout',
    'ca.key',
    '-out',
    'ca.pem',
    '-days',
    '1',
    '-subj',
    '/CN=qauth-smtp-test-ca'
  );
  openssl(
    'req',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:P-256',
    '-nodes',
    '-keyout',
    'relay.key',
    '-out',
    'relay.csr',
    '-subj',
    `/CN=${RELAY_HOST}`
  );
  writeFileSync(join(dir, 'relay.ext'), `subjectAltName=DNS:${RELAY_HOST}\n`);
  openssl(
    'x509',
    '-req',
    '-in',
    'relay.csr',
    '-CA',
    'ca.pem',
    '-CAkey',
    'ca.key',
    '-CAcreateserial',
    '-out',
    'relay.pem',
    '-days',
    '1',
    '-extfile',
    'relay.ext'
  );
  key = readFileSync(join(dir, 'relay.key'), 'utf8');
  cert = readFileSync(join(dir, 'relay.pem'), 'utf8');
  defaultCas = getCACertificates('default');
  setDefaultCACertificates([...defaultCas, readFileSync(join(dir, 'ca.pem'), 'utf8')]);
});

const servers: Server[] = [];

afterAll(async () => {
  setDefaultCACertificates(defaultCas);
  await Promise.all(
    servers.map((server) => new Promise<void>((resolve) => server.close(() => resolve())))
  );
  rmSync(dir, { recursive: true, force: true });
});

/** What one session of the relay saw. */
interface Session {
  /** Whether the session was on TLS when the client logged in; `undefined` before a login. */
  loginOverTls: boolean | undefined;
  /** The messages the relay took, as their DATA lines. */
  readonly messages: string[];
}

interface Relay {
  readonly port: number;
  readonly sessions: Session[];
}

/**
 * One SMTP session on `socket`: enough of RFC 5321 for one mail, and
 * STARTTLS (RFC 3207) when `upgrade` holds the TLS context to upgrade with.
 * After STARTTLS the session goes on over the TLS socket with no new
 * greeting, as the client sends EHLO again.
 */
function converse(
  socket: Socket,
  session: Session,
  secure: boolean,
  upgrade: SecureContext | undefined,
  greet: boolean
): void {
  let buffer = '';
  let message: string | undefined;
  const write = (text: string) => socket.write(`${text}\r\n`);
  const onData = (chunk: Buffer) => {
    buffer += chunk.toString('latin1');
    for (let end = buffer.indexOf('\r\n'); end !== -1; end = buffer.indexOf('\r\n')) {
      const line = buffer.slice(0, end);
      buffer = buffer.slice(end + 2);
      if (message !== undefined) {
        if (line === '.') {
          session.messages.push(message);
          message = undefined;
          write('250 2.0.0 Queued');
        } else {
          message += `${line}\n`;
        }
        continue;
      }
      const verb = line.split(' ', 1)[0]?.toUpperCase();
      if (verb === 'EHLO') {
        const starttls = !secure && upgrade !== undefined ? ['250-STARTTLS'] : [];
        write([`250-${RELAY_HOST}`, ...starttls, '250 AUTH PLAIN'].join('\r\n'));
      } else if (verb === 'STARTTLS' && !secure && upgrade !== undefined) {
        write('220 2.0.0 Ready to start TLS');
        socket.removeListener('data', onData);
        const secured = new TLSSocket(socket, { isServer: true, secureContext: upgrade });
        converse(secured, session, true, undefined, false);
        return;
      } else if (verb === 'AUTH') {
        session.loginOverTls = secure;
        write('235 2.7.0 Authentication successful');
      } else if (verb === 'MAIL' || verb === 'RCPT' || verb === 'RSET' || verb === 'NOOP') {
        write('250 2.0.0 OK');
      } else if (verb === 'DATA') {
        message = '';
        write('354 End data with <CR><LF>.<CR><LF>');
      } else if (verb === 'QUIT') {
        write('221 2.0.0 Bye');
        socket.end();
      } else {
        write('502 5.5.2 Command not recognized');
      }
    }
  };
  socket.on('data', onData);
  socket.on('error', () => undefined);
  if (greet) write(`220 ${RELAY_HOST} ESMTP`);
}

/**
 * A local SMTP relay on 127.0.0.1: TLS from the start (`implicit`), STARTTLS
 * (`starttls`), or no TLS at all (`plain`), choosing its key exchange from
 * `groups`, an OpenSSL group list.
 */
async function startRelay(
  mode: 'implicit' | 'starttls' | 'plain',
  groups: string = HYBRID_RELAY_GROUPS
): Promise<Relay> {
  const context = createSecureContext({ key, cert, ecdhCurve: groups });
  const sessions: Session[] = [];
  const onConnection = (socket: Socket) => {
    const session: Session = { loginOverTls: undefined, messages: [] };
    sessions.push(session);
    converse(socket, session, mode === 'implicit', mode === 'starttls' ? context : undefined, true);
  };
  const server =
    mode === 'implicit'
      ? createTlsServer({ key, cert, ecdhCurve: groups }, onConnection)
      : createPlainServer(onConnection);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { port: (server.address() as AddressInfo).port, sessions };
}

/** The provider QAuth builds for a realm whose relay is `relay`, recording with `record`. */
function providerFor(
  relay: Relay,
  secure: boolean,
  record: (socket: unknown) => void,
  allowPlaintext = false
): SmtpEmailProvider {
  return new SmtpEmailProvider({
    host: RELAY_HOST,
    port: relay.port,
    secure,
    auth: { user: 'mailer', pass: 'relay-password' },
    fromAddress: `no-reply@${RELAY_HOST}`,
    connection: {
      allowPlaintext,
      allowedHosts: new Set([RELAY_HOST]),
      lookup: async () => [{ address: '127.0.0.1' }],
    },
    recordKeyExchange: record,
  });
}

function recorder() {
  const log = {
    info: vi.fn<(message: string) => void>(),
    warn: vi.fn<(message: string) => void>(),
  };
  return { log, record: createTlsKeyExchangeRecorder('SMTP relay', log) };
}

const MAIL = { to: 'user@example.com', subject: 'Hi', text: 'Body' };

describe('SmtpEmailProvider: the key exchange of each connection (#1210)', () => {
  const modes = [
    ['implicit TLS', 'implicit', true],
    ['STARTTLS', 'starttls', false],
  ] as const;

  it.each(modes)(
    'logs X25519MLKEM768 for a hybrid-capable relay over %s',
    async (_name, mode, secure) => {
      const relay = await startRelay(mode, HYBRID_RELAY_GROUPS);
      const { log, record } = recorder();

      const result = await providerFor(relay, secure, record).sendEmail(MAIL);

      expect(result).toEqual({ success: true, messageId: expect.any(String) });
      expect(log.info.mock.calls).toEqual([
        ['SMTP relay: TLS key exchange X25519MLKEM768, hybrid post-quantum'],
      ]);
      expect(log.warn).not.toHaveBeenCalled();
      // The mail went out, and the login only once TLS was up.
      expect(relay.sessions).toHaveLength(1);
      expect(relay.sessions[0]?.messages).toHaveLength(1);
      expect(relay.sessions[0]?.loginOverTls).toBe(true);
    }
  );

  it.each(modes)('warns of an X25519-only relay over %s', async (_name, mode, secure) => {
    const relay = await startRelay(mode, CLASSICAL_RELAY_GROUPS);
    const { log, record } = recorder();

    const result = await providerFor(relay, secure, record).sendEmail(MAIL);

    expect(result).toEqual({ success: true, messageId: expect.any(String) });
    expect(log.info).not.toHaveBeenCalled();
    expect(log.warn).toHaveBeenCalledTimes(1);
    expect(log.warn.mock.calls[0]?.[0]).toMatch(
      /^SMTP relay: TLS key exchange X25519, classical only: .*enable X25519MLKEM768 on the server/
    );
    expect(relay.sessions[0]?.messages).toHaveLength(1);
  });

  it('logs the first connection, and again only when the answer changes', async () => {
    const hybrid = await startRelay('starttls', HYBRID_RELAY_GROUPS);
    const classical = await startRelay('starttls', CLASSICAL_RELAY_GROUPS);
    const { log, record } = recorder();

    await providerFor(hybrid, false, record).sendEmail(MAIL);
    await providerFor(hybrid, false, record).sendEmail(MAIL);
    expect(log.info).toHaveBeenCalledTimes(1);
    expect(hybrid.sessions).toHaveLength(2);

    await providerFor(classical, false, record).sendEmail(MAIL);
    expect(log.info).toHaveBeenCalledTimes(1);
    expect(log.warn).toHaveBeenCalledTimes(1);
  });

  it('records nothing over a plaintext relay the operator allows', async () => {
    const relay = await startRelay('plain');
    const record = vi.fn<(socket: unknown) => void>();
    const { log, record: recordGroup } = recorder();

    const result = await providerFor(
      relay,
      false,
      (socket) => {
        record(socket);
        recordGroup(socket);
      },
      true
    ).sendEmail(MAIL);

    expect(result).toEqual({ success: true, messageId: expect.any(String) });
    // The socket is handed over, but a plain one has no key exchange to tell.
    expect(record).toHaveBeenCalledTimes(1);
    expect(record.mock.calls[0]?.[0]).toBeInstanceOf(Socket);
    expect(record.mock.calls[0]?.[0]).not.toBeInstanceOf(TLSSocket);
    expect(log.info).not.toHaveBeenCalled();
    expect(log.warn).not.toHaveBeenCalled();
    expect(relay.sessions[0]?.messages).toHaveLength(1);
  });

  it('sends the mail when the recorder throws', async () => {
    const relay = await startRelay('starttls');

    const result = await providerFor(relay, false, () => {
      throw new Error('recorder failed');
    }).sendEmail(MAIL);

    expect(result).toEqual({ success: true, messageId: expect.any(String) });
    expect(relay.sessions[0]?.messages).toHaveLength(1);
  });

  it('still refuses a relay whose certificate does not name the host', async () => {
    const relay = await startRelay('starttls');
    const { log, record } = recorder();
    const provider = new SmtpEmailProvider({
      host: 'other.test',
      port: relay.port,
      secure: false,
      auth: { user: 'mailer', pass: 'relay-password' },
      fromAddress: `no-reply@${RELAY_HOST}`,
      connection: {
        allowPlaintext: false,
        allowedHosts: new Set(['other.test']),
        lookup: async () => [{ address: '127.0.0.1' }],
      },
      recordKeyExchange: record,
    });

    const result = await provider.sendEmail(MAIL);

    expect(result.success).toBe(false);
    expect(log.info).not.toHaveBeenCalled();
    expect(log.warn).not.toHaveBeenCalled();
    expect(relay.sessions[0]?.loginOverTls).toBeUndefined();
    expect(relay.sessions[0]?.messages).toHaveLength(0);
  });
});
