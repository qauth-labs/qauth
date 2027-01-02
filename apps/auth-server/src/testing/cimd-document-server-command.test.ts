import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { createCimdDocumentCertificates } from './cimd-document-server';

/**
 * The command a delurio replay starts and stops the document server with. A walk
 * fails when it ends with another status than 0.
 */

const COMMAND = join(__dirname, 'cimd-document-server-command.ts');

/** Run it from this package, where `tsx` is found, whichever folder the tests run from. */
const command = (...args: string[]) =>
  promisify(execFile)(process.execPath, ['--import', 'tsx', COMMAND, ...args], {
    cwd: __dirname,
  });

describe('the command of the CIMD document server', () => {
  let directory: string;

  beforeEach(() => {
    directory = mkdtempSync(join(tmpdir(), 'cimd-document-server-'));
  });
  afterEach(() => {
    rmSync(directory, { recursive: true, force: true });
  });

  it('stops a server that resets a connection while it closes', async () => {
    const { ca, certificate, privateKey } =
      createCimdDocumentCertificates('127.0.0.1');
    writeFileSync(join(directory, 'ca.pem'), ca);
    const asked: string[] = [];
    const server = createServer(
      { cert: certificate, key: privateKey },
      (req, res) => {
        asked.push(`${req.method} ${req.url}`);
        res.writeHead(204, { connection: 'close' }).end();
      }
    );
    let resets = 0;
    // The connection after the one that asked it to stop meets the closing server.
    server.on('connection', (socket) => {
      if (asked.length === 0) return;
      resets += 1;
      socket.resetAndDestroy();
      server.close();
    });
    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve)
    );
    const { port } = server.address() as AddressInfo;

    await command('stop', directory, '127.0.0.1', String(port));

    expect(asked).toEqual(['POST /stop']);
    expect(resets).toBe(1);
    expect(server.listening).toBe(false);
  }, 30_000);
});
