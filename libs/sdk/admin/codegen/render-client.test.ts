import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { DOCUMENT_PATH, GENERATED } from './paths';
import {
  isStream,
  operationsOf,
  operationTree,
  renderClient,
  typeOf,
} from './render-client';

const REPO_ROOT = resolve(__dirname, '..', '..', '..', '..');
const read = (path: string) => readFileSync(join(REPO_ROOT, path), 'utf8');

/** Oxfmt's command line, which formats with the repository's `.oxfmtrc.json`. */
const OXFMT = join(
  dirname(createRequire(__filename).resolve('oxfmt/package.json')),
  'bin',
  'oxfmt'
);

const format = (path: string, source: string) =>
  execFileSync(
    process.execPath,
    [OXFMT, `--stdin-filepath=${join(REPO_ROOT, path)}`],
    {
      cwd: REPO_ROOT,
      input: source,
      encoding: 'utf8',
    }
  );

describe('the generated admin API client', () => {
  // The acceptance criterion: CI fails while the committed client differs from
  // what the generator writes from the published document. The typecheck
  // target then compiles it (its inputs include the document).
  it('equals what the generator writes from the published document', () => {
    const rendered = renderClient(
      JSON.parse(read(DOCUMENT_PATH)),
      DOCUMENT_PATH
    );
    for (const which of ['types', 'operations'] as const) {
      expect(
        read(GENERATED[which]),
        `${GENERATED[which]} is stale: run \`pnpm exec nx run admin:generate\` and commit the result`
      ).toBe(format(GENERATED[which], rendered[which]));
    }
  });

  it('declares one type per component and one function per operation', () => {
    const document = JSON.parse(read(DOCUMENT_PATH)) as {
      components: { schemas: Record<string, unknown> };
      paths: Record<string, Record<string, { operationId: string }>>;
    };
    const types = read(GENERATED.types);
    const operations = read(GENERATED.operations);
    for (const name of Object.keys(document.components.schemas)) {
      expect(types, name).toMatch(
        new RegExp(`export (?:interface|type) ${name}\\b`)
      );
    }
    for (const item of Object.values(document.paths)) {
      for (const { operationId } of Object.values(item)) {
        expect(operations).toContain(`call('${operationId}', request, init)`);
      }
    }
  });
});

describe('the generator', () => {
  it('types the JSON Schema the admin document uses', () => {
    expect(typeOf({ type: 'string' }, 'x')).toBe('string');
    expect(typeOf({ type: ['string', 'null'] }, 'x')).toBe('string | null');
    expect(typeOf({ type: 'integer', minimum: 1 }, 'x')).toBe('number');
    expect(typeOf({ const: 'dry-run' }, 'x')).toBe("'dry-run'");
    expect(typeOf({ type: 'string', enum: ['a', 'b'] }, 'x')).toBe("'a' | 'b'");
    expect(typeOf({ type: 'string', 'x-extensible-enum': ['a'] }, 'x')).toBe(
      "'a' | (string & {})"
    );
    expect(typeOf({ anyOf: [{ type: 'string' }, { type: 'null' }] }, 'x')).toBe(
      'string | null'
    );
    expect(typeOf({ $ref: '#/components/schemas/AdminRealm' }, 'x')).toBe(
      'AdminRealm'
    );
    expect(typeOf({ type: 'array', items: { type: 'string' } }, 'x')).toBe(
      'string[]'
    );
    expect(typeOf({}, 'x')).toBe('unknown');
    expect(typeOf({ description: 'anything' }, 'x')).toBe('unknown');
    expect(typeOf({ type: 'string', contentEncoding: 'base64' }, 'x')).toBe(
      'string'
    );
    expect(
      typeOf(
        {
          type: 'object',
          properties: { id: { type: 'string' }, note: { type: 'string' } },
          required: ['id'],
          additionalProperties: false,
        },
        'x'
      )
    ).toBe('{\n  id: string;\n  note?: string;\n}');
    expect(
      typeOf({ type: 'object', additionalProperties: { type: 'string' } }, 'x')
    ).toBe('{\n  [key: string]: string;\n}');
  });

  it('refuses a construct it cannot type, rather than widening it', () => {
    expect(() => typeOf({ oneOf: [{ type: 'string' }] }, 'x')).toThrow();
    expect(() => typeOf({ allOf: [{ type: 'string' }] }, 'x')).toThrow();
    expect(() => typeOf({ type: 'array' }, 'x')).toThrow(/needs items/);
    expect(() => typeOf({ type: ['string', 'integer'] }, 'x')).toThrow(
      /list of types/
    );
    expect(() => typeOf({ $ref: 'https://example.com/schema' }, 'x')).toThrow(
      /reference/
    );
    expect(() =>
      typeOf(
        {
          type: 'object',
          properties: { id: { type: 'string' } },
          additionalProperties: { type: 'integer' },
        },
        'x'
      )
    ).toThrow(/additionalProperties/);
  });

  it('groups the operations by the segments of their ids', () => {
    const document = JSON.parse(read(DOCUMENT_PATH));
    const tree = operationTree(operationsOf(document));
    expect(tree).toMatchObject({
      realms: {
        list: { id: 'realms.list' },
        imports: { apply: { id: 'realms.imports.apply' } },
      },
    });
  });

  it('names the streams: the lists whose cursor is never null', () => {
    const document = JSON.parse(read(DOCUMENT_PATH));
    const streams = operationsOf(document).filter((entry) =>
      isStream(entry, document.components.schemas)
    );
    expect(streams.map((entry) => entry.id)).toEqual(['events.list']);
  });

  it('refuses an id that is a group too, or a member of the client', () => {
    const entry = (id: string) => ({
      id,
      method: 'get',
      path: '/',
      operation: { operationId: id },
    });
    expect(() =>
      operationTree([entry('realms.get'), entry('realms.get.history')] as never)
    ).toThrow(/an operation and a group/);
    expect(() => operationTree([entry('call.run')] as never)).toThrow(
      /member of the client/
    );
  });
});
