/**
 * The bindings of the protocol flows (#565), held to what they rely on: the clients of the seed
 * manifest, the key they sign with, and secrets that come from the environment only. delurio replays
 * them on a running QAuth (graphs/README.md, "Replaying a protocol flow").
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { readYaml } from '@delurio/cli/yaml';
import { describe, expect, it } from 'vitest';

const ROOT = resolve(__dirname, '../..');

/** What the tests read of the shared binding. */
interface SharedBinding {
  readonly vars: {
    readonly clients: Readonly<
      Record<
        string,
        { readonly id: string; readonly redirectUri?: string; readonly secret?: string }
      >
    >;
  };
}

describe('the shared binding', () => {
  interface Client {
    readonly client_id: string;
    readonly redirect_uris: readonly string[];
    readonly token_endpoint_auth_method: string;
    readonly jwks?: { readonly keys: readonly { readonly x: string }[] };
  }
  const manifest: { clients: Client[] } = JSON.parse(
    readFileSync(join(ROOT, 'graphs/fixtures/seed-manifest.json'), 'utf8')
  );
  const shared = readYaml(
    readFileSync(join(ROOT, 'graphs/bindings/server.binding.yaml'), 'utf8')
  ) as SharedBinding;

  it.each([
    ['public', 'none'],
    ['disabled', 'none'],
    ['basic', 'client_secret_basic'],
    ['post', 'client_secret_post'],
    ['key', 'private_key_jwt'],
  ])('names a %s client the seed makes, registered for %s', (guard, method) => {
    const { id, redirectUri } = shared.vars.clients[guard];
    const seeded = manifest.clients.find((client) => client.client_id === id);
    expect(seeded?.token_endpoint_auth_method).toBe(method);
    if (redirectUri !== undefined) expect(seeded?.redirect_uris).toContain(redirectUri);
  });

  it('signs with the key the seed gives its client', () => {
    const script = readFileSync(
      join(ROOT, 'scripts/graph-bindings/client-authentication.mjs'),
      'utf8'
    );
    const seeded = manifest.clients.find(
      ({ client_id }) => client_id === shared.vars.clients.key.id
    );
    expect(script).toContain(`x: '${seeded?.jwks?.keys[0]?.x}'`);
  });

  it('takes every secret of a client from the environment', () => {
    for (const { secret } of Object.values(shared.vars.clients)) {
      if (secret !== undefined) expect(secret).toMatch(/^\{env\.QAUTH_GRAPH_SECRET_[A-Z_]+\}$/);
    }
  });

  it('is what the binding of every flow extends', () => {
    const bindings = readdirSync(join(ROOT, 'graphs'), { recursive: true, withFileTypes: true })
      .filter((entry) => entry.name === 'binding.yaml')
      .map((entry) => join(entry.parentPath, entry.name));
    expect(bindings.length).toBeGreaterThan(6);
    for (const file of bindings) {
      const { extends: base } = readYaml(readFileSync(file, 'utf8')) as { extends?: string };
      expect(resolve(file, '..', base ?? ''), file).toBe(
        join(ROOT, 'graphs/bindings/server.binding.yaml')
      );
    }
  });
});
