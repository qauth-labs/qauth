import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { boundedArray, boundedRecord } from './bounded';

/**
 * Each failing member is an issue of its own, so a bound that is checked after
 * the members leaves their number to the caller. A 1 MB body of two-byte
 * elements once made ~490 000 issues, seconds of event-loop time on an
 * unauthenticated route and a 93 MB answer.
 */
describe('boundedArray', () => {
  const element = vi.fn((value: string) => value.length > 0);
  const schema = boundedArray(z.array(z.string().refine(element)), 3);
  const oversized = Array<string>(10_000).fill('');

  it('accepts an array up to the bound and still validates its elements', () => {
    expect(schema.parse(['a', 'b', 'c'])).toEqual(['a', 'b', 'c']);
    expect(schema.safeParse(['a', '']).error?.issues).toMatchObject([
      { path: [1] },
    ]);
    expect(schema.safeParse('a').error?.issues).toMatchObject([
      { code: 'invalid_type' },
    ]);
  });

  it('refuses an oversized array with ONE too_big issue, before looking at any element', () => {
    element.mockClear();
    expect(schema.safeParse(oversized).error?.issues).toEqual([
      expect.objectContaining({
        code: 'too_big',
        origin: 'array',
        maximum: 3,
        path: [],
      }),
    ]);
    expect(element).not.toHaveBeenCalled();
  });

  it('counts first whatever check is written before the bound, where `.max()` does not', () => {
    const items = z.array(z.string().min(1)).refine(() => true);
    expect(items.max(3).safeParse(oversized).error?.issues.length).toBe(
      oversized.length + 1
    );
    expect(boundedArray(items, 3).safeParse(oversized).error?.issues).toEqual([
      expect.objectContaining({ code: 'too_big' }),
    ]);
  });

  it('says what `.max()` says of an oversized array', () => {
    const plain = z.array(z.string()).max(3).safeParse(['a', 'b', 'c', 'd']);
    const counted = boundedArray(z.array(z.string()), 3).safeParse([
      'a',
      'b',
      'c',
      'd',
    ]);
    expect(counted.error?.issues).toEqual(plain.error?.issues);
  });

  it('keeps the bound, and runs no later check, on every copy and wherever it sits', () => {
    const check = vi.fn(() => false);
    const copy = boundedArray(z.array(z.string().refine(element)).min(1), 3)
      .refine(check, { message: 'never' })
      .meta({ description: 'A list.' });
    element.mockClear();
    for (const [held, value, path] of [
      [copy, oversized, []],
      [copy.optional(), oversized, []],
      [copy.nullable().optional(), oversized, []],
      [copy.prefault(['a']), oversized, []],
      [z.strictObject({ list: copy }), { list: oversized }, ['list']],
      [boundedArray(z.array(copy), 2), [oversized], [0]],
      [boundedRecord(z.record(z.string(), copy), 2), { a: oversized }, ['a']],
    ] as const) {
      expect(held.safeParse(value).error?.issues).toMatchObject([
        { code: 'too_big', path },
      ]);
    }
    expect(element).not.toHaveBeenCalled();
    expect(check).not.toHaveBeenCalled();
    expect(copy.safeParse(['a']).error?.issues).toMatchObject([
      { message: 'never' },
    ]);
  });

  it('encodes an answer, as a schema a request shares with it must', () => {
    expect(z.encode(schema, ['a', 'b'])).toEqual(['a', 'b']);
    expect(z.safeEncode(schema, oversized).success).toBe(false);
  });

  it('publishes the same JSON Schema as the plain array, both ways', () => {
    const element = z.string().min(1);
    const plain = z.array(element).min(1).max(3).meta({ description: 'A.' });
    const counted = boundedArray(
      z.array(element).min(1).meta({ description: 'A.' }),
      3
    );
    for (const io of ['input', 'output'] as const) {
      expect(z.toJSONSchema(counted, { io })).toEqual(
        z.toJSONSchema(plain, { io })
      );
    }
    expect(z.toJSONSchema(counted)).toMatchObject({ maxItems: 3 });
  });

  it('is still an array, with its element, to whatever reads the schema', () => {
    const element = z.string();
    const counted = boundedArray(z.array(element), 3);
    expect(counted).toBeInstanceOf(z.ZodArray);
    expect(counted._zod.def.type).toBe('array');
    expect(counted.element).toBe(element);
  });
});

describe('boundedRecord', () => {
  const member = vi.fn((value: string) => value.length > 0);
  const record = z.record(
    z.string().regex(/^[a-z]+$/),
    z.string().refine(member)
  );
  const schema = boundedRecord(record, 3);
  const oversized = Object.fromEntries(
    Array.from({ length: 10_000 }, (_, i) => [`${i}`, ''])
  );

  it('accepts an object up to the bound and still validates its members', () => {
    expect(schema.parse({ a: '1', b: '2', c: '3' })).toEqual({
      a: '1',
      b: '2',
      c: '3',
    });
    expect(schema.safeParse({ a: '1', b: '' }).error?.issues).toMatchObject([
      { path: ['b'] },
    ]);
    for (const other of ['a', null, ['a']]) {
      expect(schema.safeParse(other).error?.issues).toMatchObject([
        { code: 'invalid_type' },
      ]);
    }
  });

  it('refuses an oversized object with ONE issue, before looking at any member', () => {
    member.mockClear();
    expect(schema.safeParse(oversized).error?.issues).toEqual([
      expect.objectContaining({ message: 'At most 3 members', path: [] }),
    ]);
    expect(member).not.toHaveBeenCalled();
  });

  it('says what the caller asks it to of an oversized object', () => {
    expect(
      boundedRecord(record, 3, 'names at most 3 things').safeParse(oversized)
        .error?.issues
    ).toMatchObject([{ message: 'names at most 3 things' }]);
  });

  it('keeps the bound, and runs no later check, on every copy and wherever it sits', () => {
    const check = vi.fn(() => false);
    const copy = schema
      .refine(check, { message: 'never' })
      .meta({ description: 'An object.' });
    member.mockClear();
    for (const [held, value, path] of [
      [copy, oversized, []],
      [copy.nullable().optional(), oversized, []],
      [z.strictObject({ map: copy }), { map: oversized }, ['map']],
      [boundedRecord(z.record(z.string(), copy), 2), { a: oversized }, ['a']],
    ] as const) {
      expect(held.safeParse(value).error?.issues).toMatchObject([
        { message: 'At most 3 members', path },
      ]);
    }
    expect(member).not.toHaveBeenCalled();
    expect(check).not.toHaveBeenCalled();
  });

  it('encodes an answer, as a schema a request shares with it must', () => {
    expect(z.encode(schema, { a: '1' })).toEqual({ a: '1' });
  });

  it('publishes the JSON Schema of the plain record and its bound', () => {
    const plain = z.record(z.string(), z.string());
    const counted = boundedRecord(plain, 3)
      .optional()
      .meta({ description: 'An object.' });
    for (const io of ['input', 'output'] as const) {
      expect(z.toJSONSchema(counted, { io })).toEqual({
        ...z.toJSONSchema(plain, { io }),
        maxProperties: 3,
        description: 'An object.',
      });
    }
  });

  it('is still a record, with its value type, to whatever reads the schema', () => {
    const value = z.string();
    const counted = boundedRecord(z.record(z.string(), value), 3);
    expect(counted).toBeInstanceOf(z.ZodRecord);
    expect(counted._zod.def.type).toBe('record');
    expect(counted.valueType).toBe(value);
  });
});
