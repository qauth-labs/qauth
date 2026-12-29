import { describe, expect, it } from 'vitest';

import type { ImportPlan } from './plan';
import {
  boundedPlan,
  MAX_IMPORT_ENTRIES,
  MAX_IMPORT_ITEMS,
  parsedFileOf,
} from './request-plan';

/** How much one import request may ask for (#518, #531). */

describe('the size of an import request', () => {
  it('is bounded over all sections together, before the file is parsed', () => {
    // Not one entry is valid: the refusal names the count and no entry.
    const half = Array.from({ length: MAX_IMPORT_ENTRIES / 2 }, () => 7);
    expect(() =>
      parsedFileOf({ file: { realm: 'r', roles: half, groups: [...half, 7] } })
    ).toThrow(
      expect.objectContaining({
        statusCode: 422,
        fields: [
          {
            pointer: '/file',
            message: expect.stringContaining(
              `${MAX_IMPORT_ENTRIES + 1} entries`
            ),
          },
        ],
      })
    );
  });

  it('is bounded over the lists inside the entries too, before the file is parsed', () => {
    // Not one item is valid: the refusal names the bound and no item.
    const clients = [1, 2].map((id) => ({
      client_id: `client-${id}`,
      redirect_uris: Array.from(
        { length: MAX_IMPORT_ITEMS / 2 + 1 },
        () => 'x'
      ),
    }));
    expect(() => parsedFileOf({ file: { realm: 'r', clients } })).toThrow(
      expect.objectContaining({
        statusCode: 422,
        fields: [
          {
            pointer: '/file',
            message: expect.stringContaining(`${MAX_IMPORT_ITEMS} items`),
          },
        ],
      })
    );
  });

  it('counts the texts a scope has by locale as items', () => {
    const texts = (count: number) =>
      Object.fromEntries(
        Array.from({ length: count }, (_, index) => [`x${index}`, 1])
      );
    const scopes = (count: number, each: number) =>
      Array.from({ length: count }, (_, id) => ({
        scope: `a:${id}`,
        text: texts(each),
      }));
    for (const list of [
      scopes(1, MAX_IMPORT_ITEMS + 1),
      scopes(MAX_IMPORT_ITEMS / 50, 50),
    ]) {
      expect(() =>
        parsedFileOf({
          file: {
            realm: 'r',
            resources: [{ resource: 'https://a.example', scopes: list }],
          },
        })
      ).toThrow(
        expect.objectContaining({
          statusCode: 422,
          fields: [
            {
              pointer: '/file',
              message: expect.stringContaining(`${MAX_IMPORT_ITEMS} items`),
            },
          ],
        })
      );
    }
  });

  it('leaves a file within it to the format', () => {
    expect(parsedFileOf({ file: { realm: 'r', clients: [] } }).clients).toEqual(
      []
    );
    for (const file of [undefined, null, 7, []]) {
      expect(() => parsedFileOf({ file })).toThrow(
        expect.objectContaining({ statusCode: 422 })
      );
    }
  });

  it('bounds the changes of the plan too: a pruning import deletes what the file leaves out', () => {
    const planOf = (count: number) =>
      ({
        changes: Array.from({ length: count }, () => ({})),
      }) as unknown as ImportPlan;
    expect(boundedPlan(planOf(MAX_IMPORT_ENTRIES)).changes).toHaveLength(
      MAX_IMPORT_ENTRIES
    );
    expect(() => boundedPlan(planOf(MAX_IMPORT_ENTRIES + 1))).toThrow(
      expect.objectContaining({ statusCode: 422 })
    );
  });
});
