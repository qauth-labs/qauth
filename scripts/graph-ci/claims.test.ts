/**
 * `graphs:claims` (#569, ADR-021 §4) with the pinned delurio, in a small repository of its own: each
 * rule of the registry is broken once, and so is each thing a change must answer. The last part holds
 * graphs/claims.yaml to the documents and the route trees the repository has.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import {
  globSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';

import { readYaml } from '@delurio/cli/yaml';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '../..');
const DELURIO = join(
  dirname(createRequire(import.meta.url).resolve('@delurio/cli/package.json')),
  'js/cli.js'
);

const operation = { responses: { 200: { description: 'ok' } } };
const FILES = {
  'api/openapi.json': JSON.stringify({
    openapi: '3.1.0',
    info: { title: 'notes', version: '1' },
    paths: {
      '/health': { get: operation },
      '/notes': { get: operation, post: operation },
    },
  }),
  'src/routeTree.gen.ts': `export interface FileRoutesByTo {
  '/notes': typeof NotesRoute
}
`,
  'src/notes.ts': Array.from(
    { length: 9 },
    (_, line) => `line${line + 1}();\n`
  ).join(''),
  'graphs/domain/note.yaml': `schema: delurio-graph/0
kind: domain
id: notes
entities:
  Note:
    fields:
      id: { type: string }
`,
  'graphs/flows/write/flow.yaml': `schema: delurio-graph/0
kind: flow
id: notes.write
status: proposed
title: Write a note
claims:
  api: [POST /notes]
  web: [/notes]
initial: idle
states:
  idle:
    title: Wait for the note
    source: src/notes.ts:5
    on:
      SEND: { target: written, say: the person sends it }
  written:
    type: final
    title: Say it is written
`,
  'graphs/claims.yaml': `schema: delurio-graph/0
kind: claims
id: notes
sources:
  api: { openapi: api/openapi.json }
  web: { tanstack: src/routeTree.gen.ts }
claims:
  api:
    GET /health: { system: the liveness probe }
    GET /notes: { resource: Note }
    POST /notes: { flows: [notes.write] }
  web:
    /notes: { flows: [notes.write] }
`,
};
const REGISTRY = 'graphs/claims.yaml';
const FLOW = 'graphs/flows/write/flow.yaml';
const CODE = 'src/notes.ts';
const PENDING = 'pending: { issue: 7, until: 2027-01-31 }';

let directory = '';

const git = (...args: string[]) =>
  execFileSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args],
    {
      cwd: directory,
      encoding: 'utf8',
    }
  ).trim();

function write(path: string, text: string) {
  mkdirSync(dirname(join(directory, path)), { recursive: true });
  writeFileSync(join(directory, path), text);
}

function edit(path: string, from: string, to: string) {
  const text = readFileSync(join(directory, path), 'utf8');
  expect(text).toContain(from);
  write(path, text.replace(from, to));
}

function commit(message: string) {
  git('add', '--all');
  git('commit', '--quiet', '--no-verify', '--message', message);
  return git('rev-parse', 'HEAD');
}

function run(
  script: string,
  args: string[],
  environment: Record<string, string> = {}
) {
  const { status, stdout, stderr } = spawnSync(
    process.execPath,
    [script, ...args],
    {
      cwd: directory,
      encoding: 'utf8',
      env: { PATH: process.env['PATH'] ?? '', ...environment },
    }
  );
  return { status, output: stdout + stderr };
}

/** The part `graphs:claims` takes from `graphs:check`, on which it depends. */
const check = () => run(DELURIO, ['check', 'graphs', '--strict']);
const claims = (...args: string[]) =>
  run(join(import.meta.dirname, 'claims.mjs'), args);

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'graph-claims-'));
  for (const [path, text] of Object.entries(FILES)) write(path, text);
  git('init', '--quiet', '--initial-branch=main');
  commit('base');
});

afterEach(() => {
  rmSync(directory, { recursive: true, force: true });
});

describe('the registry', () => {
  it('passes when every operation and page has an entry its flow lists back', () => {
    const { status, output } = check();

    expect(status, output).toBe(0);
  });

  it.each([
    [
      'an operation with no entry',
      REGISTRY,
      /^ {4}GET \/health.*\n/m,
      '',
      'claim-missing',
    ],
    [
      'a page with no entry',
      'src/routeTree.gen.ts',
      /^}/m,
      "  '/new': typeof New\n}",
      'claim-missing',
    ],
    [
      'an entry whose operation is gone',
      'api/openapi.json',
      '/health',
      '/healthy',
      'claim-gone',
    ],
    [
      'a claim the flow does not list back',
      FLOW,
      '  api: [POST /notes]\n',
      '',
      'claim-unlisted',
    ],
    [
      'a claim the registry does not have',
      FLOW,
      '[POST',
      '[GET /notes, POST',
      'claim-unlisted',
    ],
    [
      'a resource no domain has',
      REGISTRY,
      'resource: Note',
      'resource: Page',
      'claim-entity-unknown',
    ],
  ])('fails on %s', (_what, path, from, to, rule) => {
    const text = readFileSync(join(directory, path), 'utf8');
    expect(text).toMatch(from);
    write(path, text.replace(from, to));

    const { status, output } = check();

    expect(status, output).toBe(2);
    expect(output).toContain(`[${rule}]`);
  });
});

describe('claims.mjs', () => {
  it('fails on a pending entry the base does not have', () => {
    edit(REGISTRY, 'resource: Note', PENDING);

    const { status, output } = claims('--base', 'HEAD');

    expect(status, output).toBe(2);
    expect(output).toContain('[claim-pending-added]');
  });

  it('passes when a pending entry goes', () => {
    edit(REGISTRY, 'resource: Note', PENDING);
    commit('a base with a pending entry');
    edit(REGISTRY, PENDING, 'resource: Note');

    const { status, output } = claims('--base', 'HEAD');

    expect(status, output).toBe(0);
  });

  it('fails on a change to anchored code that leaves the graph as it was', () => {
    edit(CODE, 'line5()', 'changed()');

    const { status, output } = claims('--base', 'HEAD');

    expect(status, output).toBe(2);
    expect(output).toContain('[graph-untouched]');
    expect(output).toContain('Graph: unchanged');
  });

  it('passes when the graph changes with the code, and when the code is not anchored', () => {
    edit(CODE, 'line9()', 'changed()');
    expect(claims('--base', 'HEAD').status).toBe(0);

    edit(CODE, 'line5()', 'changed()');
    edit(FLOW, 'Wait for the note', 'Wait for a note');
    expect(claims('--base', 'HEAD').status).toBe(0);
  });

  it.each([
    ['a reason', 'Graph: unchanged — the call only got a new name', 0],
    ['a reason of under 10 characters', 'Graph: unchanged — renamed', 2],
    [
      'the line of the template, a comment',
      '<!--\nGraph: unchanged — the call only got a new name\n-->',
      2,
    ],
  ])('reads %s in the description', (_what, line, expected) => {
    edit(CODE, 'line5()', 'changed()');
    write('description.md', `Why.\n\n${line}\n`);

    const { status, output } = claims(
      '--base',
      'HEAD',
      '--description',
      'description.md'
    );

    expect(status, output).toBe(expected);
  });

  it('takes the line of the pull request template for no reason until it has one', () => {
    const template = readFileSync(
      join(ROOT, '.github/pull_request_template.md'),
      'utf8'
    );
    const line = /^Graph: unchanged — .*$/m.exec(template)?.[0] ?? '';
    edit(CODE, 'line5()', 'changed()');

    write('description.md', `${line}\n`);
    expect(
      claims('--base', 'HEAD', '--description', 'description.md').status
    ).toBe(2);

    write(
      'description.md',
      `${line.replace('<reason>', 'the call only got a new name')}\n`
    );
    expect(
      claims('--base', 'HEAD', '--description', 'description.md').status
    ).toBe(0);
  });

  it('lets no line of the description answer for a pending entry', () => {
    edit(REGISTRY, 'resource: Note', PENDING);
    write('description.md', 'Graph: unchanged — the flow is drawn later\n');

    expect(
      claims('--base', 'HEAD', '--description', 'description.md').status
    ).toBe(2);
  });

  it('fails on a command or a job that is pending and was not in the base', () => {
    const debts = 'graphs/commands-and-jobs.yaml';
    write(debts, "jobs:\n  sweep: { pending: 'it owes a graph' }\n");
    // A file the base lacks starts with the debts it has.
    expect(claims('--base', 'HEAD').status).toBe(0);
    commit('a base with a debt');

    write(
      debts,
      "jobs:\n  sweep: { noGraph: 'one write' }\n  rotate: { pending: 'it owes one too' }\n"
    );
    const { status, output } = claims('--base', 'HEAD');

    expect(status, output).toBe(2);
    expect(output).toContain('“jobs: rotate” is pending');
    expect(output).not.toContain('sweep');
  });

  it('compares with origin/main by hand, and says when it is not there', () => {
    edit(CODE, 'line5()', 'changed()');
    expect(claims().status).toBe(1);

    git('update-ref', 'refs/remotes/origin/main', 'HEAD');
    expect(claims().status).toBe(2);
  });
});

describe('claims.mjs in CI', () => {
  const inCi = (event: string, payload: object) => {
    const file = join(
      directory,
      '..',
      `${directory.split('/').at(-1)}-event.json`
    );
    writeFileSync(file, JSON.stringify(payload));
    try {
      return run(join(import.meta.dirname, 'claims.mjs'), [], {
        GITHUB_EVENT_NAME: event,
        GITHUB_EVENT_PATH: file,
      });
    } finally {
      rmSync(file);
    }
  };
  const pullRequest = (head: string, body: string | null) =>
    inCi('pull_request', { pull_request: { head: { sha: head }, body } });

  /** The merge commit CI checks out: the pull request's head merged into a base that moved on. */
  function merged() {
    git('switch', '--quiet', '--create', 'topic');
    edit(CODE, 'line5()', 'changed()');
    const head = commit('change the code');
    git('switch', '--quiet', 'main');
    write('README.md', 'The base moved on.\n');
    commit('move on');
    git(
      'merge',
      '--quiet',
      '--no-ff',
      '--no-verify',
      '--message',
      'merge',
      'topic'
    );
    return head;
  }

  it('holds the pull request to its base branch, and reads its description from the event', () => {
    const head = merged();

    const silent = pullRequest(head, null);
    expect(silent.status, silent.output).toBe(2);
    expect(silent.output).toContain('[graph-untouched]');
    expect(silent.output).toContain('After you edit it, push');
    expect(
      pullRequest(head, 'Why.\r\n\r\nGraph: unchanged — a rename alone\r\n')
        .status
    ).toBe(0);
  });

  it('refuses a checkout that is not the merge of the head', () => {
    merged();
    const { status, output } = pullRequest(git('rev-parse', 'HEAD^1'), 'Why.');
    expect(status).toBe(1);
    expect(output).toContain('is not the merge');

    git('switch', '--quiet', 'topic');
    expect(pullRequest(git('rev-parse', 'HEAD'), 'Why.').status).toBe(1);
  });

  it('checks nothing on a push, which has no description', () => {
    edit(CODE, 'line5()', 'changed()');

    expect(inCi('push', {}).status).toBe(0);
  });
});

describe('graphs/claims.yaml', () => {
  const { sources, claims: entries } = readYaml(
    readFileSync(join(ROOT, REGISTRY), 'utf8')
  ) as {
    sources: Record<string, { openapi?: string[]; tanstack?: string }>;
    claims: Record<string, Record<string, object>>;
  };
  const files = (pattern: string) => globSync(pattern, { cwd: ROOT }).sort();

  it('reads every OpenAPI document the exporter writes for the whole API and for a family', () => {
    const documents = files('apps/docs-site/public/openapi*.json');

    expect(documents).toContain('apps/docs-site/public/openapi-admin.json');
    expect(sources['api']?.openapi?.toSorted()).toEqual([
      ...documents,
      'stable-surface/openapi.json',
    ]);
  });

  it('reads the route tree of every UI app that ships', () => {
    const trees = Object.values(sources).flatMap(
      ({ tanstack }) => tanstack ?? []
    );

    // The spike of ADR-020 §6 is a fixture: it has no image.
    expect(
      [...trees, 'apps/ceremony-spike/src/routeTree.gen.ts'].sort()
    ).toEqual(files('apps/*/src/routeTree.gen.ts'));
  });

  // Each runs behind an approval, so it has steps, and no plain write of one entity is one.
  it('gives every security operation of the admin API a flow, or says that it owes one', () => {
    const { paths } = JSON.parse(
      readFileSync(
        join(ROOT, 'apps/docs-site/public/openapi-admin.json'),
        'utf8'
      )
    ) as {
      paths: Record<string, Record<string, { 'x-qauth-class'?: string }>>;
    };
    const operations = Object.entries(paths).flatMap(([path, methods]) =>
      Object.entries(methods)
        .filter(([, { 'x-qauth-class': kind }]) => kind === 'security')
        .map(([method]) => `${method.toUpperCase()} ${path}`)
    );

    expect(operations.length).toBeGreaterThan(50);
    expect(
      operations.filter((operation) => {
        const [kind] = Object.keys(entries['api']?.[operation] ?? {});
        return kind !== 'flows' && kind !== 'pending';
      })
    ).toEqual([]);
  });

  // A hidden route is in no OpenAPI document, so nothing asks for its entry: a new one is decided here.
  it('knows every file that hides a route from the documents', () => {
    const hiding = [
      ...files('apps/auth-server/src/**/*.ts'),
      ...files('libs/**/src/**/*.ts'),
    ].filter(
      (file) =>
        !file.endsWith('.test.ts') &&
        /\bhide: true\b/.test(readFileSync(join(ROOT, file), 'utf8'))
    );

    expect(hiding).toEqual([
      // The admin API's own document, and the documents of the API families.
      'apps/auth-server/src/app/admin/listener.ts',
      // The files the server's own pages load.
      'apps/auth-server/src/app/routes/assets/ui.ts',
      'apps/auth-server/src/app/routes/family-documents.ts',
      // The callbacks of a deployment's sign-in providers: federation.upstream-sign-in draws one.
      'libs/fastify/plugins/federation/src/lib/auth-method-routes.ts',
    ]);
  });

  // delurio takes its settings from either, and one that says `app: false` or names a baseline lets
  // through what the target fails on. The pin is in pnpm-workspace.yaml, and there is no baseline.
  it('is checked with no settings but those of the target', () => {
    const settings = ['', 'graphs/'].flatMap((folder) => [
      ...files(`${folder}delurio.y*ml`),
      ...files(`${folder}*.sarif`),
    ]);

    expect(settings).toEqual([]);
  });
});
