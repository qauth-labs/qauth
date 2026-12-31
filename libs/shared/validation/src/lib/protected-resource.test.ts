import { describe, expect, it } from 'vitest';

import {
  ANY_CLIENT,
  consentTextFor,
  developerResourceIndicatorProblem,
  isQauthOwnScope,
  PROTECTED_RESOURCE_LIMITS,
  PROTECTED_RESOURCE_STATUSES,
  protectedResourceClientsSchema,
  protectedResourceIndicatorProblem,
  protectedResourceNameSchema,
  protectedResourceScopesSchema,
  protectedResourceScopeTextSchema,
  protectedResourceStatusSchema,
} from './protected-resource';

describe('protected resource rules (#1087)', () => {
  it('takes an absolute URI with no fragment as the indicator, and no QAuth API audience', () => {
    expect(
      protectedResourceIndicatorProblem('https://mcp.example.com/mcp')
    ).toBeUndefined();
    expect(
      protectedResourceIndicatorProblem('http://localhost:8088')
    ).toBeUndefined();
    expect(
      protectedResourceIndicatorProblem('urn:example:files')
    ).toBeUndefined();
    expect(protectedResourceIndicatorProblem('')).toBe('is empty');
    expect(protectedResourceIndicatorProblem('/mcp')).toMatch(/absolute URI/);
    expect(
      protectedResourceIndicatorProblem('https://mcp.example.com/#x')
    ).toMatch(/fragment/);
    expect(
      protectedResourceIndicatorProblem('https://mcp.example.com/a b')
    ).toMatch(/character/);
    expect(
      protectedResourceIndicatorProblem(`https://e.example/${'a'.repeat(2048)}`)
    ).toMatch(/longer/);
    expect(protectedResourceIndicatorProblem('urn:qauth:aud:admin')).toMatch(
      /QAuth API audience/
    );
  });

  it("never lets a resource define one of QAuth's own scopes, in any case", () => {
    for (const scope of [
      'openid',
      'Profile',
      'email',
      'offline_access',
      'agent:exec',
      'AGENT:x',
    ]) {
      expect(isQauthOwnScope(scope)).toBe(true);
    }
    expect(isQauthOwnScope('qauth:admin:read')).toBe(true);
    expect(isQauthOwnScope('QAuth:anything')).toBe(true);
    expect(isQauthOwnScope('files:read')).toBe(false);
    expect(isQauthOwnScope('write:files')).toBe(false);

    const refused = protectedResourceScopesSchema.safeParse([
      { scope: 'openid', text: { en: 'Your identity' } },
    ]);
    expect(refused.success).toBe(false);
  });

  it('needs English text, keys texts by BCP 47 tags and refuses text the consent step cannot show', () => {
    const ok = protectedResourceScopesSchema.safeParse([
      {
        scope: 'files:read',
        text: { en: 'Read your files', 'pt-BR': 'Ler seus arquivos' },
      },
      {
        scope: 'files:write',
        text: { en: 'Change your files' },
        sensitive: true,
      },
    ]);
    expect(ok.success).toBe(true);

    const cases: unknown[] = [
      [{ scope: 'files:read', text: { tr: 'Dosyalarınızı okuma' } }],
      [{ scope: 'files:read', text: { en: 'Read <b>files</b>' } }],
      [{ scope: 'files:read', text: { en: ' padded' } }],
      [{ scope: 'files:read', text: { en: 'zero​width' } }],
      [{ scope: 'files:read', text: { en: 'x'.repeat(281) } }],
      [{ scope: 'files:read', text: { en: 'Read', EN_us: 'Read' } }],
      [{ scope: 'files read', text: { en: 'Read' } }],
      [{ scope: 'files:read', text: { en: 'Read' }, extra: true }],
      [
        { scope: 'files:read', text: { en: 'Read' } },
        { scope: 'files:read', text: { en: 'Read again' } },
      ],
      [],
    ];
    for (const value of cases) {
      expect(
        protectedResourceScopesSchema.safeParse(value).success,
        JSON.stringify(value)
      ).toBe(false);
    }
  });

  it('opens a resource to every client or to listed clients, one at least, each once', () => {
    expect(protectedResourceClientsSchema.parse(ANY_CLIENT)).toBe(ANY_CLIENT);
    expect(
      protectedResourceClientsSchema.parse([
        'app',
        'https://agent.example/c.json',
      ])
    ).toEqual(['app', 'https://agent.example/c.json']);
    expect(protectedResourceClientsSchema.safeParse([]).success).toBe(false);
    expect(
      protectedResourceClientsSchema.safeParse(['app', 'app']).success
    ).toBe(false);
    expect(
      protectedResourceClientsSchema.safeParse('every_client').success
    ).toBe(false);
  });

  /** `count` locales, English first, each a tag of its own. */
  const locales = (count: number, text: string) =>
    Object.fromEntries(
      Array.from({ length: count }, (_, index) => [
        index === 0 ? 'en' : `en-x${index}`,
        text,
      ])
    );

  it('counts the locales, the scopes and the clients before it reads one (#1867)', () => {
    // Every member is wrong too: read one by one, each would be an issue.
    const text = protectedResourceScopeTextSchema.safeParse(
      locales(16_000, '')
    );
    expect(text.error?.issues).toMatchObject([
      {
        path: [],
        message: "a scope's consent text is given in at most 16 locales",
      },
    ]);

    const scopes = protectedResourceScopesSchema.safeParse(
      Array.from({ length: 16_000 }, () => ({}))
    );
    expect(scopes.error?.issues).toMatchObject([
      { code: 'too_big', maximum: PROTECTED_RESOURCE_LIMITS.scopes, path: [] },
    ]);

    const clients = protectedResourceClientsSchema.safeParse(
      Array.from({ length: 16_000 }, () => '')
    );
    expect(clients.error?.issues).toMatchObject([
      {
        code: 'invalid_union',
        errors: [
          [{ code: 'invalid_value' }],
          [{ code: 'too_big', maximum: PROTECTED_RESOURCE_LIMITS.clients }],
        ],
      },
    ]);
  });

  it('takes the most locales, scopes and clients it allows, and not one more', () => {
    const { locales: most, scopes, clients } = PROTECTED_RESOURCE_LIMITS;
    expect(
      protectedResourceScopeTextSchema.safeParse(locales(most, 'Read')).success
    ).toBe(true);
    expect(
      protectedResourceScopeTextSchema.safeParse(locales(most + 1, 'Read'))
        .success
    ).toBe(false);

    const scopeList = (count: number) =>
      Array.from({ length: count }, (_, index) => ({
        scope: `files:${index}`,
        text: locales(most, 'Read'),
      }));
    expect(
      protectedResourceScopesSchema.safeParse(scopeList(scopes)).success
    ).toBe(true);
    expect(
      protectedResourceScopesSchema.safeParse(scopeList(scopes + 1)).success
    ).toBe(false);

    const clientList = (count: number) =>
      Array.from({ length: count }, (_, index) => `client-${index}`);
    expect(
      protectedResourceClientsSchema.safeParse(clientList(clients)).success
    ).toBe(true);
    expect(
      protectedResourceClientsSchema.safeParse(clientList(clients + 1)).success
    ).toBe(false);
  });

  it('picks the text of the first matching locale, by tag then language, else English', () => {
    const text = {
      en: 'Read your files',
      tr: 'Dosyalarınızı okuma',
      'pt-BR': 'Ler arquivos',
    };
    expect(consentTextFor(text, ['tr'])).toBe('Dosyalarınızı okuma');
    expect(consentTextFor(text, ['tr-TR'])).toBe('Dosyalarınızı okuma');
    expect(consentTextFor(text, ['PT-br'])).toBe('Ler arquivos');
    expect(consentTextFor(text, ['de', 'tr'])).toBe('Dosyalarınızı okuma');
    expect(consentTextFor(text, ['de'])).toBe('Read your files');
    expect(consentTextFor(text, [])).toBe('Read your files');
  });
});

describe('a resource server a developer registers (#605)', () => {
  const production = { loopbackAllowed: false };
  const development = { loopbackAllowed: true };

  it('is an https URL, in every realm', () => {
    for (const options of [production, development]) {
      expect(
        developerResourceIndicatorProblem('https://mcp.example/mcp', options)
      ).toBeUndefined();
      expect(
        developerResourceIndicatorProblem('https://localhost:8443/mcp', options)
      ).toBeUndefined();
    }
  });

  it('has no trailing slash, which resource-guard takes off the audience it accepts', () => {
    for (const options of [production, development]) {
      for (const value of [
        'https://mcp.example/',
        'https://mcp.example/mcp/',
      ]) {
        expect(
          developerResourceIndicatorProblem(value, options),
          value
        ).toMatch(/ends with a slash/);
      }
      expect(
        developerResourceIndicatorProblem('https://mcp.example', options)
      ).toBeUndefined();
    }
    expect(
      developerResourceIndicatorProblem('http://localhost:3000/', development)
    ).toMatch(/ends with a slash/);
    expect(
      developerResourceIndicatorProblem('http://localhost:3000/', production)
    ).toMatch(/use https/);
  });

  it('is a plain http URL of a loopback host only in a development realm', () => {
    for (const value of [
      'http://localhost:3000/mcp',
      'http://127.0.0.1:3000/mcp',
      'http://127.1.2.3/mcp',
      'http://[::1]:3000/mcp',
    ]) {
      expect(
        developerResourceIndicatorProblem(value, development),
        value
      ).toBeUndefined();
      expect(
        developerResourceIndicatorProblem(value, production),
        value
      ).toMatch(/use https/);
    }
  });

  it('is never a plain http URL of another host, another scheme, a fragment or a bad URI', () => {
    for (const options of [production, development]) {
      expect(
        developerResourceIndicatorProblem('http://mcp.example/mcp', options)
      ).toMatch(/not an https URL/);
      expect(
        developerResourceIndicatorProblem(
          'http://127.0.0.1.example/mcp',
          options
        )
      ).toMatch(/not an https URL/);
      expect(
        developerResourceIndicatorProblem('urn:example:mcp', options)
      ).toMatch(/not an https URL/);
      expect(
        developerResourceIndicatorProblem('https://mcp.example/mcp#x', options)
      ).toMatch(/fragment/);
      expect(developerResourceIndicatorProblem('/mcp', options)).toMatch(
        /absolute URI/
      );
    }
  });

  it('takes the four statuses the column holds', () => {
    expect([...PROTECTED_RESOURCE_STATUSES]).toEqual([
      'pending',
      'approved',
      'rejected',
      'disabled',
    ]);
    expect(protectedResourceStatusSchema.safeParse('approved').success).toBe(
      true
    );
    expect(protectedResourceStatusSchema.safeParse('Approved').success).toBe(
      false
    );
  });

  it('has a name that is a display value of at most 200 characters', () => {
    expect(
      protectedResourceNameSchema.safeParse('Files MCP server').success
    ).toBe(true);
    for (const name of ['', ' padded', 'a<b', 'line\nbreak', 'x'.repeat(201)]) {
      expect(protectedResourceNameSchema.safeParse(name).success, name).toBe(
        false
      );
    }
  });
});
