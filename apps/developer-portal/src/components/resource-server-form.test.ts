import { describe, expect, it } from 'vitest';

import {
  RESOURCE_SERVER_SCOPES_MAX,
  ResourceServerInputError,
  resourceServerInputOf,
  scopesOfLines,
} from './resource-server-form';

describe('the resource server form (#605)', () => {
  it('reads a scope and its consent text from each line, skipping blank ones', () => {
    expect(
      scopesOfLines(
        'notes:read Read your notes\n\n  notes:write   Change your notes  \r\n'
      )
    ).toEqual([
      { scope: 'notes:read', text: { en: 'Read your notes' } },
      { scope: 'notes:write', text: { en: 'Change your notes' } },
    ]);
  });

  it('refuses no scope, a scope with no text and too many scopes', () => {
    expect(() => scopesOfLines(' \n ')).toThrow('List one scope at least.');
    expect(() => scopesOfLines('notes:read Read\nnotes:write')).toThrow(
      /^Line 2:/
    );
    expect(() =>
      scopesOfLines(
        Array.from(
          { length: RESOURCE_SERVER_SCOPES_MAX + 1 },
          (_, i) => `s${i} Text`
        ).join('\n')
      )
    ).toThrow(ResourceServerInputError);
  });

  it('takes the form’s fields, trimmed', () => {
    expect(
      resourceServerInputOf({
        resource: ' https://mcp.example.com/notes ',
        name: ' Notes ',
        scopeLines: 'notes:read Read your notes',
      })
    ).toEqual({
      resource: 'https://mcp.example.com/notes',
      name: 'Notes',
      scopes: [{ scope: 'notes:read', text: { en: 'Read your notes' } }],
    });
  });

  it('takes scopes the page already split, checking each again', () => {
    expect(
      resourceServerInputOf({
        resource: 'https://mcp.example.com/notes',
        name: 'Notes',
        scopes: [
          {
            scope: 'notes:write',
            text: { en: 'Change your notes' },
            sensitive: true,
          },
        ],
      }).scopes
    ).toEqual([
      {
        scope: 'notes:write',
        text: { en: 'Change your notes' },
        sensitive: true,
      },
    ]);
    expect(() =>
      resourceServerInputOf({
        resource: 'https://mcp.example.com/notes',
        name: 'Notes',
        scopes: [{ scope: 'notes:write' }],
      })
    ).toThrow(ResourceServerInputError);
  });

  it('refuses a missing URL or name, and one too long', () => {
    expect(() =>
      resourceServerInputOf({ name: 'Notes', scopeLines: 'a:b C' })
    ).toThrow('Give the server’s URL.');
    expect(() =>
      resourceServerInputOf({
        resource: 'https://mcp.example.com',
        scopeLines: 'a:b C',
      })
    ).toThrow('Give the server a name.');
    expect(() =>
      resourceServerInputOf({
        resource: `https://mcp.example.com/${'a'.repeat(2048)}`,
        name: 'Notes',
        scopeLines: 'a:b C',
      })
    ).toThrow(ResourceServerInputError);
    expect(() => resourceServerInputOf(null)).toThrow(ResourceServerInputError);
  });
});
