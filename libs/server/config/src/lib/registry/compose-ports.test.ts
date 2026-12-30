import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * The published ports of the reference deployments: each names the host
 * address it listens on. One that names none is on every address, IPv6
 * included, and Docker relays an IPv6 client from the network's gateway.
 */

const WORKSPACE_ROOT = resolve(__dirname, '../../../../../..');

/** Every entry of a `ports:` list in `file`, with each `${NAME:-default}` as its default. */
function publishedPorts(file: string): string[] {
  const lines = readFileSync(join(WORKSPACE_ROOT, file), 'utf8').split(/\r?\n/);
  const ports: string[] = [];
  let inPorts = false;
  for (const line of lines) {
    if (/^\s*(#|$)/.test(line)) continue;
    if (/^ {4}ports:/.test(line)) inPorts = true;
    else if (inPorts && /^ {6}- /.test(line)) {
      ports.push(
        line
          .replace(/^ {6}- /, '')
          .replace(/^['"](.*)['"]$/, '$1')
          .replace(/\$\{[A-Z_]+:-([^}]*)\}/g, '$1')
      );
    } else inPorts = false;
  }
  return ports;
}

describe('the published ports of the reference deployments', () => {
  it('name an IPv4 address of the host in the distributed deployment', () => {
    const ports = publishedPorts(
      'deploy/reference/distributed/docker-compose.yml'
    );
    expect(ports).toEqual(['0.0.0.0:443:443']);
  });

  it('name one for the proxy of docker-compose.yml', () => {
    const ports = publishedPorts('docker-compose.yml').filter((port) =>
      port.endsWith(':443')
    );
    expect(ports).toEqual(['0.0.0.0:443:443']);
  });
});
