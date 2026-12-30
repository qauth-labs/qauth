/**
 * The bindings of the protocol flows (#565), held to what they rely on: the clients of the seed
 * manifest, the key they sign with, and secrets that come from the environment only. delurio replays
 * them on a running QAuth (graphs/README.md, "Replaying a protocol flow"), which `graphs:replay`
 * starts only once the server is said to take writes.
 */
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import { readYaml } from '@delurio/cli/yaml';
import { describe, expect, it } from 'vitest';

import { boundRuns, flowsOf } from './flows.mjs';

const ROOT = resolve(__dirname, '../..');

/** What the tests read of the shared binding. */
interface SharedBinding {
  readonly vars: {
    readonly clients: Readonly<
      Record<
        string,
        {
          readonly id: string;
          readonly redirectUri?: string;
          readonly secret?: string;
        }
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
    if (redirectUri !== undefined)
      expect(seeded?.redirect_uris).toContain(redirectUri);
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
      if (secret !== undefined)
        expect(secret).toMatch(/^\{env\.QAUTH_GRAPH_SECRET_[A-Z_]+\}$/);
    }
  });

  it('is what the binding of every flow extends, or one of the apps', () => {
    const bindings = readdirSync(join(ROOT, 'graphs'), {
      recursive: true,
      withFileTypes: true,
    })
      .filter((entry) => entry.name === 'binding.yaml')
      .map((entry) => join(entry.parentPath, entry.name));
    expect(bindings.length).toBeGreaterThan(6);
    for (const file of bindings) {
      const { extends: base } = readYaml(readFileSync(file, 'utf8')) as {
        extends?: string;
      };
      const shared = [
        'server',
        'apps',
        'effects',
        'account-console',
        'developer-portal',
        'admin-console',
      ].map((name) => join(ROOT, `graphs/bindings/${name}.binding.yaml`));
      expect(shared, file).toContain(resolve(file, '..', base ?? ''));
    }
  });
});

describe('the binding of every flow replayed over HTTP', () => {
  type Step = Readonly<Record<string, unknown>>;
  /** Every step under a part of a binding: the maps that hold a `run` or a `request`. */
  const stepsOf = (part: unknown): Step[] => {
    if (typeof part !== 'object' || part === null) return [];
    const below = Object.values(part).flatMap(stepsOf);
    return 'run' in part || 'request' in part
      ? [part as Step, ...below]
      : below;
  };
  const read = (file: string) =>
    readYaml(readFileSync(file, 'utf8')) as Readonly<Record<string, unknown>>;
  const shared = read(join(ROOT, 'graphs/bindings/server.binding.yaml'));

  // delurio's engine sends the requests from delur.io, and the commands run on the machine that asked
  // for the replay, which is not told what the engine kept: such a command fails its walk.
  it.each(flowsOf().filter(({ replay }) => replay === 'http'))(
    'gives no command what a request kept of its answer: $id',
    ({ folder }) => {
      const steps = stepsOf({
        ...shared,
        ...read(join(folder, 'binding.yaml')),
      });
      const kept = new Set(
        steps
          .filter((step) => 'request' in step)
          .flatMap((step) =>
            Object.keys((step['keep'] as object | undefined) ?? {})
          )
      );
      const used = steps.flatMap(({ run }) =>
        [
          ...JSON.stringify(run ?? '').matchAll(
            /\{([A-Za-z_][\w-]*)[\w.-]*\}/g
          ),
        ].map(([, name]) => name)
      );
      expect(used.filter((name) => kept.has(name))).toEqual([]);
    }
  );
});

describe('flowsOf', () => {
  const flows = flowsOf();
  const replayOf = (id: string) => flows.find((flow) => flow.id === id)?.replay;

  it('says which replay walks a flow, by the shared binding its own extends', () => {
    expect(replayOf('core.token')).toBe('http');
    expect(replayOf('fixtures.health')).toBe('http');
    expect(replayOf('fixture.revoke-consent')).toBe('browser');
    expect(replayOf('account.console-texts')).toBeUndefined();
  });

  it('gives a flow with screens no HTTP replay, which delurio refuses', () => {
    const drawn = flows.filter(({ screens }) => screens);

    expect(drawn.map(({ id }) => id)).toContain('core.authorization');
    expect(drawn.filter(({ replay }) => replay === 'http')).toEqual([]);
    expect(replayOf('core.authorization')).toBe('browser');
  });
});

describe('boundRuns', () => {
  const flows = flowsOf();
  const runs = boundRuns(flows);

  it('walks every flow bound for HTTP once', () => {
    const bound = flows.filter(({ replay }) => replay === 'http');

    expect(runs.flat().sort()).toEqual(bound.map(({ id }) => id).sort());
  });

  it('walks the token flows before the registration flows (#1623)', () => {
    const order = runs.flat();

    for (const token of ['core.token', 'core.token-exchange']) {
      expect(order.indexOf(token), token).toBeGreaterThan(-1);
      expect(order.indexOf(token), token).toBeLessThan(
        order.indexOf('core.registration-dcr')
      );
    }
    // One run walks its flows in the order of their folders, not the one they are named in.
    expect(
      runs.find((run) => run.includes('core.registration-dcr'))
    ).not.toContain('core.token');
  });

  it('makes no run without a flow', () => {
    expect(boundRuns([])).toEqual([]);
  });
});

describe('graphs:replay', () => {
  /** Runs it with no project named, which delurio refuses before it opens a connection. */
  const replay = (
    confirmation: Record<string, string>,
    flows = 'fixtures.health'
  ) => {
    const { status, stdout, stderr } = spawnSync(
      process.execPath,
      [join(ROOT, 'scripts/graph-bindings/replay.mjs'), flows],
      {
        cwd: ROOT,
        encoding: 'utf8',
        env: { PATH: process.env['PATH'] ?? '', ...confirmation },
      }
    );
    return { status, output: stdout + stderr };
  };

  it.each([
    {},
    { QAUTH_GRAPH_ALLOW_WRITES: '' },
    { QAUTH_GRAPH_ALLOW_WRITES: 'true' },
  ])('does not start delurio with %o', (confirmation) => {
    const { status, output } = replay(confirmation);
    expect(status).toBe(2);
    expect(output).toContain('Set QAUTH_GRAPH_ALLOW_WRITES=1');
    expect(output).not.toContain('delurio replay:');
  });

  it('starts delurio with QAUTH_GRAPH_ALLOW_WRITES=1', () => {
    const { status, output } = replay({ QAUTH_GRAPH_ALLOW_WRITES: '1' });
    expect(output).toContain('delurio replay: --project <id> is missing');
    expect(status).toBe(2);
  });

  it('starts delurio once per run with --bound, and does not pass that on', () => {
    const { status, output } = replay(
      { QAUTH_GRAPH_ALLOW_WRITES: '1' },
      '--bound'
    );
    expect(
      output.match(/delurio replay: --project <id> is missing/g)
    ).toHaveLength(boundRuns(flowsOf()).length);
    expect(status).toBe(2);
  }, 30_000);

  it('is what the target runs', () => {
    const { targets } = JSON.parse(
      readFileSync(join(ROOT, 'graphs/project.json'), 'utf8')
    );
    expect(targets.replay.options).toEqual({
      script: 'scripts/graph-bindings/replay.mjs',
      cwd: '.',
    });
  });
});
