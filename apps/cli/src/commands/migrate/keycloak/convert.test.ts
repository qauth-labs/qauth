import { describe, expect, it } from 'vitest';

import {
  clientLine,
  convertRealm as convert,
  realmLine,
} from '../../../testing/keycloak-realm';
import { clientAttributeRule, clientRule } from './client-rules';
import type { Conversion } from './convert';
import { BUILT_IN_FLOWS } from './flows';
import { realmRule } from './realm-rules';
import { codeSpan, renderReportMarkdown, type ReportLine } from './report';
import type { RuleLookup } from './rules';

/**
 * The edge cases of the converter's rules (#1337), each on a realm of its own.
 * `../migrate.test.ts` runs the command on whole exports.
 */

/** The public half of a 1024-bit RSA key made for this test, whose private half nobody kept. */
const SHORT_RSA_KEY = [
  'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDLNJW16149g3MABdTtjfEo0AoVWF5i0fIboZj9',
  'cxB2Z1oUIqssf0eAZVwfVy459i2qls8rg6tyWzyJgu4wXoP2nd4bBsxw+7ExfeZBAq3oNEOIU3EK',
  '5N5W+H6xfAcCxtIQSiU2SP5UV8rHU2JHij+lgd2rXRJCt3qsr8u3ULVPFQIDAQAB',
].join('');

/** Convert one client, `app`: confidential, with the code flow and one redirect URI unless `members` says otherwise. */
async function convertClient(members: Record<string, unknown>) {
  const { file, report } = await convert({
    clients: [
      { clientId: 'app', redirectUris: ['https://app.example/cb'], ...members },
    ],
  });
  const [client] = report.clients;
  if (client === undefined) throw new Error('no client in the report');
  const line = (element: string): ReportLine | undefined =>
    client.lines.find((entry) => entry.element === element);
  return { entry: file.clients?.[0], client, line };
}

describe('the realm settings', () => {
  it('holds a number to the bounds QAuth sets, and says what it became', async () => {
    const result = await convert({
      accessTokenLifespan: 172_800,
      ssoSessionMaxLifespan: 31_536_000,
      bruteForceProtected: true,
      failureFactor: 500,
      maxFailureWaitSeconds: 60,
    });
    expect(result.file.policies).toMatchObject({
      tokens: {
        accessTokenLifespanSeconds: 86_400,
        refreshTokenLifespanSeconds: 7_776_000,
      },
      bruteForce: { maxAttempts: 5, lockoutSeconds: 900 },
    });
    expect(realmLine(result, 'accessTokenLifespan')).toMatchObject({
      status: 'changed',
      value: 172_800,
      detail: expect.stringContaining('this became 86400'),
    });
    expect(realmLine(result, 'failureFactor')).toMatchObject({
      status: 'changed',
      value: 500,
      detail: expect.stringContaining('QAuth takes 1 to 5, so this became 5.'),
    });
    expect(realmLine(result, 'maxFailureWaitSeconds')).toMatchObject({
      status: 'changed',
      value: 60,
      detail: expect.stringContaining(
        'QAuth takes 900 to 86400, so this became 900.'
      ),
    });
  });

  it('carries a stricter lockout over onto the failure ladder, and says what its numbers rule (#1603)', async () => {
    const result = await convert({
      bruteForceProtected: true,
      failureFactor: 3,
      maxDeltaTimeSeconds: 43_200,
      maxFailureWaitSeconds: 3_600,
    });
    expect(result.file.policies?.bruteForce).toEqual({
      maxAttempts: 3,
      lockoutSeconds: 3_600,
    });
    expect(realmLine(result, 'bruteForceProtected')?.status).toBe('mapped');
    expect(realmLine(result, 'failureFactor')).toMatchObject({
      status: 'changed',
      target: 'policies.bruteForce.maxAttempts',
      detail: expect.stringContaining('first wait is one second'),
    });
    expect(realmLine(result, 'maxFailureWaitSeconds')).toMatchObject({
      status: 'changed',
      target: 'policies.bruteForce.lockoutSeconds',
      detail: expect.stringContaining('doubles from one second up to this'),
    });
    // The ladder has no window, so the setting carries nowhere, and says so.
    const window = realmLine(result, 'maxDeltaTimeSeconds');
    expect(window).toMatchObject({ status: 'dropped', value: 43_200 });
    expect(window?.target).toBeUndefined();
    expect(JSON.stringify(result.report)).not.toContain('no effect');
  });

  it('keeps the default, and asks the operator, for a number that is none', async () => {
    const result = await convert({
      accessTokenLifespan: 0,
      ssoSessionMaxLifespan: -1,
    });
    expect(result.file.policies).toMatchObject({
      tokens: {
        accessTokenLifespanSeconds: 900,
        refreshTokenLifespanSeconds: 604_800,
      },
    });
    expect(realmLine(result, 'accessTokenLifespan')?.status).toBe(
      'needs-operator'
    );
    expect(realmLine(result, 'ssoSessionMaxLifespan')?.status).toBe(
      'needs-operator'
    );
  });

  it('leaves the lockout settings at their defaults when the export’s are off', async () => {
    const result = await convert({
      bruteForceProtected: false,
      failureFactor: 30,
    });
    expect(result.file.policies).toMatchObject({
      bruteForce: { maxAttempts: 5, lockoutSeconds: 900 },
    });
    expect(realmLine(result, 'bruteForceProtected')?.status).toBe('changed');
    expect(realmLine(result, 'failureFactor')?.status).toBe('dropped');
  });

  it('carries verifyEmail over when it is off, as the same setting', async () => {
    const result = await convert({
      verifyEmail: false,
      registrationAllowed: false,
    });
    expect(result.file.policies).toMatchObject({
      accounts: { requireVerifiedAccount: false, allowSignUp: false },
    });
    expect(realmLine(result, 'verifyEmail')).toMatchObject({
      status: 'mapped',
      detail: expect.stringContaining('nobody verified'),
    });
    expect(realmLine(result, 'registrationAllowed')?.status).toBe('mapped');
  });

  it.each([
    ['length(14)', 15, 'dropped'],
    ['length(15)', 15, 'mapped'],
    ['length(20)', 20, 'mapped'],
    ['length(80)', 64, 'changed'],
    ['length', 15, 'dropped'],
    ['length(many)', 15, 'needs-operator'],
  ])(
    'takes the password policy %s as a length of %i, %s',
    async (policy, minLength, status) => {
      const result = await convert({
        passwordPolicy: `${policy} and digits(2)`,
      });
      expect(result.file.policies).toMatchObject({ password: { minLength } });
      expect(realmLine(result, 'passwordPolicy["length"]')?.status).toBe(
        status
      );
      expect(realmLine(result, 'passwordPolicy["digits"]')?.status).toBe(
        'dropped'
      );
    }
  );

  it('names a clause of the password policy it does not know, without its setting', async () => {
    const result = await convert({
      passwordPolicy: 'acmeCheck(s3cret-setting)',
    });
    expect(realmLine(result, 'passwordPolicy["acmeCheck"]')?.status).toBe(
      'needs-operator'
    );
    expect(JSON.stringify(result)).not.toContain('s3cret-setting');
  });

  describe('smtpServer', () => {
    const server = {
      host: 'smtp.example.com',
      from: 'a@example.com',
      auth: 'true',
      user: 'mailer',
      password: 'pw-in-clear',
    };

    it.each([
      ['true', 465, true],
      ['false', 25, false],
    ])(
      'takes the port Keycloak uses when there is none: with ssl %s, %i',
      async (ssl, port, secure) => {
        const result = await convert({ smtpServer: { ...server, ssl } });
        expect(result.file.policies?.mail).toMatchObject({
          provider: 'smtp',
          fromName: 'QAuth',
          smtp: { host: 'smtp.example.com', port, secure, user: 'mailer' },
        });
        expect(realmLine(result, 'smtpServer.port')).toMatchObject({
          status: 'changed',
          value: port,
        });
        expect(realmLine(result, 'smtpServer.fromDisplayName')?.status).toBe(
          'changed'
        );
        expect(JSON.stringify(result)).not.toContain('pw-in-clear');
      }
    );

    it('says that QAuth requires STARTTLS where Keycloak sends in clear', async () => {
      const result = await convert({ smtpServer: { ...server, port: 2525 } });
      expect(result.file.policies?.mail).toMatchObject({
        smtp: { port: 2525, secure: false },
      });
      expect(realmLine(result, 'smtpServer.starttls')?.status).toBe('changed');
    });

    it.each(['localhost', '10.0.0.5', '127.0.0.1', '::1', 'mail.localhost'])(
      'asks the operator to allow the host %s',
      async (host) => {
        const result = await convert({ smtpServer: { ...server, host } });
        expect(realmLine(result, 'smtpServer.host')).toMatchObject({
          status: 'needs-operator',
          detail: expect.stringContaining('SMTP_ALLOWED_HOSTS'),
        });
      }
    );

    it.each([
      ['no sign-in', { auth: 'false' }],
      [
        'a sign-in with a token',
        { authType: 'token', authTokenClientSecret: 'token-in-clear' },
      ],
      ['no sender', { from: '' }],
      ['a host that is a URL', { host: 'smtp://user:pw@smtp.example.com' }],
      ['a port that is none', { port: '0' }],
    ])(
      'sets no mail server for one with %s, and says why',
      async (_, members) => {
        const result = await convert({ smtpServer: { ...server, ...members } });
        expect(result.file.policies?.mail).toMatchObject({
          provider: 'mock',
          smtp: { host: null },
        });
        expect(realmLine(result, 'smtpServer')?.status).toBe('needs-operator');
        expect(realmLine(result, 'smtpServer.password')?.status).toBe(
          'needs-secret'
        );
        expect(JSON.stringify(result)).not.toMatch(/in-clear|user:pw/);
      }
    );

    it('has nothing to carry over from an empty one', async () => {
      const result = await convert({ smtpServer: {} });
      expect(realmLine(result, 'smtpServer')?.status).toBe('dropped');
      expect(result.file.policies?.mail).toMatchObject({ provider: 'mock' });
    });
  });
});

describe('the settings of a client that ask something of the deployment', () => {
  it('carries DPoP over, and names the switch without which it does nothing', async () => {
    const { entry, line } = await convertClient({
      attributes: { 'dpop.bound.access.tokens': 'true' },
    });
    expect(entry).toMatchObject({ dpop_bound_access_tokens: true });
    expect(line('attributes["dpop.bound.access.tokens"]')).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining('DPOP_ENABLED=true'),
    });
  });

  it('carries the algorithm of ID tokens over, and says that the realm needs its key', async () => {
    const { entry, line } = await convertClient({
      attributes: { 'id.token.signed.response.alg': 'RS256' },
    });
    expect(entry).toMatchObject({ id_token_signed_response_alg: 'RS256' });
    expect(line('attributes["id.token.signed.response.alg"]')?.status).toBe(
      'needs-operator'
    );
  });

  it.each([
    ['tls.client.certificate.bound.access.tokens', 'true', 409],
    ['require.pushed.authorization.requests', 'true', 726],
    ['request.object.signature.alg', 'RS256', 726],
    ['logoUri', 'https://app.example/logo.png', 1511],
  ])('names the issue that adds %s', async (name, value, issue) => {
    const { line } = await convertClient({ attributes: { [name]: value } });
    expect(line(`attributes["${name}"]`)).toMatchObject({
      status: 'unsupported',
      issue,
    });
  });

  it('names the issue that adds the sign-in with a certificate', async () => {
    const { line } = await convertClient({
      clientAuthenticatorType: 'client-x509',
    });
    expect(line('clientAuthenticatorType')).toMatchObject({
      status: 'unsupported',
      issue: 409,
    });
  });
});

describe('the rules for apps that register themselves', () => {
  const TYPE =
    'org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy';
  const ELEMENT = `components["${TYPE}"]`;
  const KEYS = { 'org.keycloak.keys.KeyProvider': [{ name: 'rsa' }] };

  it.each([
    [
      'holds them',
      { components: { ...KEYS, [TYPE]: [{ name: 'Trusted Hosts' }] } },
    ],
    ['holds no component at all, and so does not say', {}],
  ])('are the operator’s to decide when the export %s', async (_, members) => {
    const result = await convert(members);
    expect(realmLine(result, ELEMENT)).toMatchObject({
      status: 'needs-operator',
      target: 'policies.registration',
    });
  });

  it('are nothing to decide in a realm without them, which takes any app as QAuth does', async () => {
    expect(
      realmLine(await convert({ components: KEYS }), ELEMENT)
    ).toBeUndefined();
  });
});

describe('the second factor of the browser sign-in', () => {
  const step = (authenticator: string, requirement: string) => ({
    authenticator,
    requirement,
  });
  const within = (flowAlias: string, requirement: string) => ({
    flowAlias,
    requirement,
  });
  /** Keycloak's own flow, with the requirement of its second factor's flow and its steps. */
  const flows = (requirement: string, steps: object[]) => [
    {
      alias: 'browser',
      topLevel: true,
      builtIn: true,
      authenticationExecutions: [
        step('auth-cookie', 'ALTERNATIVE'),
        within('forms', 'ALTERNATIVE'),
      ],
    },
    {
      alias: 'forms',
      topLevel: false,
      builtIn: true,
      authenticationExecutions: [
        step('auth-username-password-form', 'REQUIRED'),
        within('Browser - Conditional OTP', requirement),
      ],
    },
    {
      alias: 'Browser - Conditional OTP',
      topLevel: false,
      builtIn: true,
      authenticationExecutions: [
        step('conditional-user-configured', 'REQUIRED'),
        ...steps,
      ],
    },
  ];

  it.each([
    ['asks everyone when its flow is required', 'REQUIRED', 'asks everyone'],
    [
      'asks those who have one when its flow is conditional',
      'CONDITIONAL',
      'when they have one',
    ],
  ])(
    '%s, and the report says that the file sets it to off',
    async (_, requirement, words) => {
      const result = await convert({
        browserFlow: 'browser',
        authenticationFlows: flows(requirement, [
          step('auth-otp-form', 'REQUIRED'),
        ]),
      });
      expect(result.file.policies).toMatchObject({ signIn: { mfa: 'off' } });
      expect(realmLine(result, 'browserFlow')).toMatchObject({
        status: 'needs-operator',
        target: 'policies.signIn.mfa',
        detail: expect.stringContaining(words),
      });
    }
  );

  it('is nothing to carry over when every step for it is disabled', async () => {
    const steps = [
      step('auth-otp-form', 'DISABLED'),
      step('webauthn-authenticator', 'DISABLED'),
    ];
    for (const [requirement, list] of [
      ['CONDITIONAL', steps],
      ['DISABLED', [step('auth-otp-form', 'REQUIRED')]],
    ] as const) {
      const result = await convert({
        browserFlow: 'browser',
        authenticationFlows: flows(requirement, [...list]),
      });
      expect(realmLine(result, 'browserFlow')?.status).toBe('dropped');
    }
  });

  it('is the operator’s to check in a flow of their own, whose steps may be anyone’s', async () => {
    const steps = [
      step('auth-username-password-form', 'REQUIRED'),
      step('sms-code', 'REQUIRED'),
    ];
    const result = await convert({
      browserFlow: 'with sms',
      authenticationFlows: [
        { alias: 'with sms', authenticationExecutions: steps },
      ],
    });
    expect(realmLine(result, 'browserFlow')).toMatchObject({
      status: 'needs-operator',
      target: 'policies.signIn.mfa',
      detail: expect.stringContaining('another provider'),
    });
  });

  it('is the operator’s to check when the export does not hold the flow, or it loops', async () => {
    const loop = {
      alias: 'a',
      authenticationExecutions: [within('a', 'REQUIRED')],
    };
    const missing = await convert({ browserFlow: 'browser' });
    expect(realmLine(missing, 'browserFlow')).toEqual({
      element: 'browserFlow',
      status: 'needs-operator',
      value: 'browser',
      target: 'policies.signIn.mfa',
      detail:
        'The export does not say which steps it has. If it asks for a second factor, set `signIn.mfa` to `required` before the import: realm.json sets `signIn.mfa` to `off`.',
    });
    const looping = await convert({
      browserFlow: 'a',
      authenticationFlows: [loop],
    });
    expect(realmLine(looping, 'browserFlow')?.status).toBe('needs-operator');
  });

  it('is the operator’s to check in a flow of their own that has the built-in name (#1872)', async () => {
    const withSms = (builtIn: boolean) => ({
      browserFlow: 'browser',
      authenticationFlows: [
        {
          alias: 'browser',
          topLevel: true,
          builtIn,
          authenticationExecutions: [
            step('auth-username-password-form', 'REQUIRED'),
            step('sms-code', 'REQUIRED'),
          ],
        },
      ],
    });
    expect(
      realmLine(await convert(withSms(false)), 'browserFlow')
    ).toMatchObject({
      status: 'needs-operator',
      value: 'browser',
      target: 'policies.signIn.mfa',
      detail: expect.stringMatching(
        /^A flow of your own, .*a step of another provider may be one\. If so, set `signIn\.mfa` to `required`/
      ),
    });
    expect(
      realmLine(await convert(withSms(true)), 'browserFlow')
    ).toMatchObject({ status: 'dropped' });
  });

  it('is said of Keycloak’s own flow without a word of a flow of your own', async () => {
    const result = await convert({
      browserFlow: 'browser',
      authenticationFlows: flows('REQUIRED', [
        step('auth-otp-form', 'REQUIRED'),
      ]),
    });
    expect(realmLine(result, 'browserFlow')?.detail).toBe(
      'It asks everyone for a second factor. realm.json sets `signIn.mfa` to `off`, so a password alone would sign a person in: set it to `required` before the import.'
    );
  });
});

describe('a flow of the realm that has the built-in name (#1872)', () => {
  it.each(
    Object.entries(BUILT_IN_FLOWS).filter(
      ([member]) => member !== 'browserFlow'
    )
  )(
    'is Keycloak’s own as %s, unless the export marks it',
    async (member, alias) => {
      const lineWith = async (authenticationFlows?: object[]) =>
        realmLine(
          await convert({
            [member]: alias,
            ...(authenticationFlows === undefined
              ? {}
              : { authenticationFlows }),
          }),
          member
        );
      const own = {
        status: 'needs-operator',
        detail: expect.stringContaining('A flow of your own'),
      };
      const builtIn = {
        status: 'dropped',
        detail: expect.stringContaining('Keycloak’s own flow'),
      };
      expect(await lineWith([{ alias, builtIn: false }])).toMatchObject(own);
      expect(await lineWith([{ alias, builtIn: true }])).toMatchObject(builtIn);
      expect(await lineWith([{ alias }])).toMatchObject(builtIn);
      expect(await lineWith()).toMatchObject(builtIn);
      // Another flow of the realm's own says nothing of this one.
      expect(
        await lineWith([{ alias: 'other', builtIn: false }])
      ).toMatchObject(builtIn);
    }
  );
});

describe('a secret where none belongs', () => {
  const SECRET = 'pw-in-clear-42';

  it('is not carried over as the user name of the mail server', async () => {
    const result = await convert({
      smtpServer: {
        host: 'smtp.example.com',
        from: 'a@example.com',
        auth: 'true',
        user: SECRET,
        password: SECRET,
      },
    });
    expect(JSON.stringify(result)).not.toContain(SECRET);
    expect(result.file.policies?.mail).toMatchObject({ provider: 'mock' });
    expect(realmLine(result, 'smtpServer.user')?.status).toBe('needs-secret');
  });

  it('is not shown in a value the converter refuses', async () => {
    const result = await convert({
      smtpServer: { host: `mailer:${SECRET}@smtp.example.com` },
    });
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });

  it.each([
    ['its own secret', `The secret is ${SECRET}.`],
    [
      'a URL with a password',
      `Sign in at https://bot:${SECRET}@wiki.example.com first.`,
    ],
    ['nothing but such a URL', `https://bot:${SECRET}@wiki.example.com`],
  ])(
    'leaves out a name and a description with %s, and keeps the client',
    async (_, text) => {
      const { entry, client, line } = await convertClient({
        secret: SECRET,
        name: text,
        description: text,
      });
      expect(entry).toMatchObject({ client_id: 'app', name: 'app' });
      expect(entry).not.toHaveProperty('description');
      expect(line('name')?.status).toBe('changed');
      expect(line('description')?.status).toBe('dropped');
      expect(JSON.stringify([client, entry])).not.toContain(SECRET);
    }
  );

  it('is not shown in a list, wherever in it the URL is', async () => {
    const { client, line } = await convertClient({
      webOrigins: [
        'https://a.example.com',
        `https://bot:${SECRET}@b.example.com`,
      ],
    });
    expect(line('webOrigins')).toBeDefined();
    expect(JSON.stringify(client)).not.toContain(SECRET);
  });

  it('keeps a client out whose client_id is a URL with a password, and the others in', async () => {
    const { file, report } = await convert({
      clients: ['https://u:p@app.example', 'app'].map((clientId) => ({
        clientId,
        redirectUris: ['https://app.example/cb'],
      })),
    });
    expect(file.clients?.map((client) => client.client_id)).toEqual(['app']);
    expect(report.clients[0]).toMatchObject({
      client_id: 'clients[0]',
      converted: false,
      lines: [{ element: 'clientId', status: 'needs-operator' }],
    });
    expect(JSON.stringify(report)).not.toContain('u:p@');
  });

  it('is not shown in a text of another client, whose report goes to someone else', async () => {
    const { file, report } = await convert({
      clients: [
        {
          clientId: 'one',
          secret: SECRET,
          redirectUris: ['https://one.example/cb'],
        },
        {
          clientId: 'two',
          description: `Signs in as one, with ${SECRET}.`,
          redirectUris: ['https://two.example/cb'],
        },
      ],
    });
    expect(file.clients).toHaveLength(2);
    expect(JSON.stringify([file, report])).not.toContain(SECRET);
  });

  it.each([
    [
      'redirectUris[1]',
      {
        redirectUris: [
          'https://app.example/cb',
          `https://app.example/${SECRET}`,
        ],
      },
    ],
    [
      'attributes["post.logout.redirect.uris"]',
      {
        attributes: {
          'post.logout.redirect.uris': `https://app.example/bye?key=${SECRET}`,
        },
      },
    ],
    [
      'attributes["backchannel.logout.url"]',
      {
        attributes: {
          'backchannel.logout.url': `https://app.example/logout?key=${SECRET}`,
        },
      },
    ],
  ])('is not carried over in the URI %s', async (element, members) => {
    const { entry, client, line } = await convertClient({
      secret: SECRET,
      ...members,
    });
    expect(entry).toMatchObject({ redirect_uris: ['https://app.example/cb'] });
    expect(line(element)?.status).toBe('needs-operator');
    expect(JSON.stringify([client, entry])).not.toContain(SECRET);
  });

  it.each([
    ['its id', { kid: SECRET }],
    ['a list in it', { key_ops: ['https://u:p@app.example'] }],
  ])(
    'keeps a client out whose key holds one in %s, and converts the rest',
    async (_, members) => {
      const { generateKeyPairSync } = await import('node:crypto');
      const jwk = generateKeyPairSync('ed25519').publicKey.export({
        format: 'jwk',
      });
      const { file, report } = await convert({
        clients: [
          {
            clientId: 'keyed',
            clientAuthenticatorType: 'client-jwt',
            redirectUris: ['https://keyed.example/cb'],
            attributes: {
              'use.jwks.string': 'true',
              'jwks.string': JSON.stringify({
                keys: [{ ...jwk, kid: 'k', ...members }],
              }),
            },
          },
          {
            clientId: 'app',
            secret: SECRET,
            redirectUris: ['https://app.example/cb'],
          },
        ],
      });
      expect(file.clients?.map((client) => client.client_id)).toEqual(['app']);
      expect(JSON.stringify([file, report])).not.toContain(SECRET);
      expect(JSON.stringify([file, report])).not.toContain('u:p@');
    }
  );

  it('may be as short as the client_id, which is public', async () => {
    const { entry } = await convertClient({
      clientId: 'web',
      secret: 'web',
      name: 'The web app',
    });
    expect(entry?.name).toBe('The web app');
  });
});

describe('whether the export is a partial one', () => {
  const masked = { clientId: 'masked', secret: '**********' };

  it.each([
    [
      'a secret in clear',
      { clients: [masked, { clientId: 'clear', secret: 'in-clear' }] },
    ],
    ['a person', { clients: [masked], users: [{ username: 'jane' }] }],
    [
      'a private key',
      {
        clients: [masked],
        components: {
          'org.keycloak.keys.KeyProvider': [
            { config: { privateKey: ['key'] } },
          ],
        },
      },
    ],
  ])('is never said of one with %s', async (_, members) => {
    expect((await convert(members)).report.source.export).toBe('full');
  });

  it('is said of one whose secrets are all masked', async () => {
    expect((await convert({ clients: [masked] })).report.source.export).toBe(
      'partial'
    );
  });
});

describe('the redirect URIs of a client', () => {
  it.each([
    ['*', 'A wildcard'],
    ['https://app.example/*', 'A wildcard'],
    ['https://*.app.example/cb', 'A wildcard'],
    ['http://app.example/cb', '`https`'],
    ['https://app.example/cb#here', 'fragment'],
    ['myapp:/cb', 'REDIRECT_URI_CUSTOM_SCHEMES'],
    ['https://app.example/cb?state=1', 'authorization response'],
    ['not a uri', 'space'],
    ['${env.APP_URL}/cb', 'only Keycloak can fill in'],
  ])('leaves out %s, and says why', async (uri, reason) => {
    const { entry, line } = await convertClient({
      redirectUris: ['https://app.example/ok', uri],
    });
    expect(entry?.redirect_uris).toEqual(['https://app.example/ok']);
    expect(line('redirectUris[1]')).toMatchObject({
      status: 'needs-operator',
      value: uri,
      detail: expect.stringContaining(reason),
    });
  });

  it('keeps an exact one as it is, a private-use scheme and a loopback one among them', async () => {
    const uris = [
      'com.example.app:/cb',
      'http://127.0.0.1:8080/cb',
      'https://app.example/cb?a=b',
    ];
    const { entry } = await convertClient({ redirectUris: uris });
    expect(new Set(entry?.redirect_uris)).toEqual(new Set(uris));
  });

  it('appends a relative one to rootUrl, as Keycloak does', async () => {
    const { entry } = await convertClient({
      rootUrl: 'https://app.example/shop',
      redirectUris: ['/cb', 'https://app.example/shop/cb'],
    });
    expect(entry?.redirect_uris).toEqual(['https://app.example/shop/cb']);
  });

  it.each([undefined, '', '${authBaseUrl}'])(
    'leaves out a relative one when rootUrl is %s',
    async (rootUrl) => {
      const { entry, line } = await convertClient({
        ...(rootUrl === undefined ? {} : { rootUrl }),
        redirectUris: ['https://app.example/ok', '/cb'],
      });
      expect(entry?.redirect_uris).toEqual(['https://app.example/ok']);
      expect(line('redirectUris[1]')?.status).toBe('needs-operator');
    }
  );

  it('never shows one with a user name and a password', async () => {
    const uri = 'https://user:pw-in-clear@app.example/cb';
    const { client, entry, line } = await convertClient({
      redirectUris: ['https://app.example/ok', uri],
      attributes: {
        'backchannel.logout.url': uri,
        'post.logout.redirect.uris': uri,
      },
    });
    expect(entry).toBeDefined();
    expect(JSON.stringify([client, entry])).not.toContain('pw-in-clear');
    expect(line('redirectUris[1]')?.status).toBe('needs-operator');
  });

  it('writes a client whose redirect URIs all fail with its other grants only', async () => {
    const { entry, client, line } = await convertClient({
      redirectUris: ['https://app.example/*'],
      serviceAccountsEnabled: true,
    });
    expect(client.converted).toBe(true);
    expect(entry).toMatchObject({
      grant_types: ['client_credentials'],
      response_types: [],
    });
    expect(line('standardFlowEnabled')?.status).toBe('needs-operator');
  });
});

describe('an address of a client that no file may hold (#1872)', () => {
  const SECRET = 'mail-pw-in-clear-42';
  const CREDENTIALS = 'https://user:pw-in-clear@app.example/cb';
  const WITH_SECRET = `https://app.example/cb?key=${SECRET}`;
  const POST_LOGOUT = 'post.logout.redirect.uris';
  const BACK_CHANNEL = 'backchannel.logout.url';

  /** The client `app` in a realm with a secret of its own, which is not the client's. */
  async function convertApp(members: Record<string, unknown>) {
    const result = await convert({
      smtpServer: { host: 'smtp.example.com', password: SECRET },
      clients: [
        {
          clientId: 'app',
          publicClient: true,
          redirectUris: ['https://app.example/ok'],
          ...members,
        },
      ],
    });
    const text = JSON.stringify([result.file, result.report]);
    expect(text).not.toContain(SECRET);
    expect(text).not.toContain('pw-in-clear');
    return result;
  }

  it.each([
    [
      'redirectUris[0]',
      (uri: string) => ({ redirectUris: [uri, 'https://app.example/ok'] }),
    ],
    [
      `attributes["${POST_LOGOUT}"]`,
      (uri: string) => ({ attributes: { [POST_LOGOUT]: uri } }),
    ],
    [
      `attributes["${POST_LOGOUT}"][1]`,
      (uri: string) => ({ attributes: { [POST_LOGOUT]: `+##${uri}` } }),
    ],
    [
      `attributes["${BACK_CHANNEL}"]`,
      (uri: string) => ({ attributes: { [BACK_CHANNEL]: uri } }),
    ],
    [
      'attributes["jwks.url"]',
      (uri: string) => ({
        publicClient: false,
        clientAuthenticatorType: 'client-jwt',
        attributes: { 'use.jwks.url': 'true', 'jwks.url': uri },
      }),
    ],
  ])(
    'has one line in the client’s part at %s, and its reason in the realm’s',
    async (element, members) => {
      const credentials = await convertApp(members(CREDENTIALS));
      const secret = await convertApp(members(WITH_SECRET));

      const line = clientLine(credentials, 'app', element);
      expect(line).toEqual({
        element,
        status: 'needs-operator',
        detail: expect.stringContaining('The value was withheld'),
      });
      expect(clientLine(secret, 'app', element)).toEqual(line);

      for (const [result, reason] of [
        [credentials, 'has a user name or a password'],
        [secret, 'holds a secret of the export'],
      ] as const) {
        const lines = result.report.realm.filter((entry) =>
          entry.element.startsWith('clients[')
        );
        expect(lines).toEqual([
          {
            element: `clients["app"].${element}`,
            status: 'needs-operator',
            detail: expect.stringContaining(reason),
          },
        ]);
      }
    }
  );

  it('is a relative one too, when `rootUrl` is what no file may hold', async () => {
    for (const [rootUrl, uri, reason] of [
      [
        'https://user:pw-in-clear@app.example',
        '/cb',
        'a user name or a password',
      ],
      [`https://app.example/${SECRET}`, '/cb', 'a secret of the export'],
      [`https://app.example/${SECRET}`, '/*', 'a secret of the export'],
    ] as const) {
      const result = await convertApp({
        rootUrl,
        redirectUris: ['https://app.example/ok', uri],
      });
      const line = clientLine(result, 'app', 'redirectUris[1]');
      expect(line?.detail).toContain('The value was withheld');
      expect(line).not.toHaveProperty('value');
      expect(
        realmLine(result, 'clients["app"].redirectUris[1]')?.detail
      ).toContain(reason);
    }
  });

  it.each([
    ['a wildcard', `https://app.example/${SECRET}/*`],
    ['a wildcard, and a password', 'https://user:pw-in-clear@app.example/*'],
    ['a property of Keycloak’s', `\${authBaseUrl}/cb?key=${SECRET}`],
    [
      'a URL with a password in it',
      'https://app.example/cb?next=https://user:pw-in-clear@other.example/',
    ],
  ])('is withheld first of all when it has %s', async (_, uri) => {
    const result = await convertApp({
      redirectUris: ['https://app.example/ok', uri],
      attributes: { [POST_LOGOUT]: uri, [BACK_CHANNEL]: uri },
    });
    const elements = [
      'redirectUris[1]',
      `attributes["${POST_LOGOUT}"]`,
      `attributes["${BACK_CHANNEL}"]`,
    ];
    for (const element of elements) {
      const line = clientLine(result, 'app', element);
      expect(line?.detail).toContain('The value was withheld');
      expect(line).not.toHaveProperty('value');
      expect(realmLine(result, `clients["app"].${element}`)?.status).toBe(
        'needs-operator'
      );
    }
  });

  it('adds nothing to the realm’s part for an address refused for another reason', async () => {
    const result = await convertApp({
      redirectUris: ['https://app.example/ok', 'https://app.example/*'],
    });
    expect(clientLine(result, 'app', 'redirectUris[1]')).toMatchObject({
      value: 'https://app.example/*',
    });
    expect(
      result.report.realm.filter(({ element }) =>
        element.startsWith('clients[')
      )
    ).toEqual([]);
  });
});

describe('a client that looks as if it registered itself (#1872)', () => {
  const ID = '5b0c1f0e-2f2c-4a55-9d0e-6b8f1f1f7a11';
  const LOOKS = 'looks as if it registered itself';

  it('is the operator’s to check when its id is its client_id', async () => {
    const { entry, client, line } = await convertClient({
      id: ID,
      clientId: ID,
    });
    expect(line('id')).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining(LOOKS),
    });
    // The operator decides: the client is in the file until they take it out.
    expect(entry?.client_id).toBe(ID);
    expect(client.converted).toBe(true);
  });

  it('is not one with another id, or with none', async () => {
    for (const members of [{ id: ID }, { id: null }, {}]) {
      const { client, line } = await convertClient(members);
      expect(JSON.stringify(client)).not.toContain(LOOKS);
      if ('id' in members) expect(line('id')?.status).toBe('dropped');
    }
  });

  it('is one with a registration access token too, which stays in the export', async () => {
    const token = 'registration-token-in-clear';
    const { entry, client, line } = await convertClient({
      id: ID,
      registrationAccessToken: token,
    });
    expect(line('id')).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining(LOOKS),
    });
    expect(line('registrationAccessToken')).toMatchObject({
      status: 'dropped',
      detail: expect.stringContaining('It stays in the export'),
    });
    expect(JSON.stringify([entry, client])).not.toContain(token);

    const none = await convertClient({ id: ID, registrationAccessToken: '' });
    expect(none.line('id')?.status).toBe('dropped');
  });

  it('has the line once, also when it is not converted', async () => {
    for (const members of [
      { registrationAccessToken: 'registration-token-in-clear' },
      { protocol: 'saml' },
      { redirectUris: ['https://app.example/*'] },
    ]) {
      const { client } = await convertClient({
        id: ID,
        clientId: ID,
        ...members,
      });
      expect(
        client.lines.filter(({ detail }) => detail.includes(LOOKS))
      ).toHaveLength(1);
    }
  });

  it('is never one of Keycloak’s own', async () => {
    const { client } = await convertClient({
      id: 'account',
      clientId: 'account',
      registrationAccessToken: 'registration-token-in-clear',
    });
    expect(client.lines).toHaveLength(1);
    expect(client.lines[0]).toMatchObject({
      element: 'clientId',
      status: 'dropped',
    });
  });
});

describe('the logout of a client', () => {
  const postLogout = (value: string | undefined) =>
    convertClient({
      rootUrl: 'https://app.example',
      attributes:
        value === undefined ? {} : { 'post.logout.redirect.uris': value },
    });

  it('takes the redirect URIs for +, and when Keycloak names none', async () => {
    for (const value of ['+', undefined, '']) {
      const { entry } = await postLogout(value);
      expect(entry?.post_logout_redirect_uris).toEqual([
        'https://app.example/cb',
      ]);
    }
  });

  it('takes none for -', async () => {
    expect(
      (await postLogout('-')).entry?.post_logout_redirect_uris
    ).toBeUndefined();
  });

  it('splits a list at ##, resolves it, and refuses a wildcard in it', async () => {
    const { entry, line } = await postLogout(
      '/bye##https://app.example/out/*##+'
    );
    expect(entry?.post_logout_redirect_uris).toEqual([
      'https://app.example/bye',
      'https://app.example/cb',
    ]);
    expect(line('attributes["post.logout.redirect.uris"][1]')?.status).toBe(
      'needs-operator'
    );
  });

  it('leaves out a back-channel logout URL that is not https', async () => {
    const { entry, line } = await convertClient({
      attributes: {
        'backchannel.logout.url': 'http://app.internal/logout',
        'backchannel.logout.session.required': 'true',
      },
    });
    expect(entry).not.toHaveProperty('backchannel_logout_uri');
    expect(entry).not.toHaveProperty('backchannel_logout_session_required');
    expect(line('attributes["backchannel.logout.url"]')).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining('must use https'),
    });
  });
});

describe('how a client signs in', () => {
  it('is client_secret_basic when Keycloak names nothing', async () => {
    const { entry, line } = await convertClient({});
    expect(entry?.token_endpoint_auth_method).toBe('client_secret_basic');
    expect(line('secret')?.status).toBe('needs-secret');
  });

  it('is none for a public client, whose secret stays in the export', async () => {
    const { entry, line, client } = await convertClient({
      publicClient: true,
      secret: 'old-secret-in-clear',
      serviceAccountsEnabled: true,
    });
    expect(entry).toMatchObject({
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
    });
    expect(line('secret')?.status).toBe('dropped');
    expect(line('serviceAccountsEnabled')?.status).toBe('needs-operator');
    expect(JSON.stringify(client)).not.toContain('old-secret-in-clear');
  });

  const signedJwt = (attributes: Record<string, string>) =>
    convertClient({ clientAuthenticatorType: 'client-jwt', attributes });

  it('keeps the id Keycloak gives the key of a certificate or a public key', async () => {
    const { generateKeyPairSync, createHash } = await import('node:crypto');
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const der = publicKey.export({ type: 'spki', format: 'der' });
    const attributes = { 'jwt.credential.public.key': der.toString('base64') };
    const { entry } = await signedJwt(attributes);
    expect(entry?.jwks?.keys).toEqual([
      expect.objectContaining({
        kty: 'EC',
        crv: 'P-256',
        kid: createHash('sha256').update(der).digest('base64url'),
      }),
    ]);
    const named = await signedJwt({
      ...attributes,
      'jwt.credential.kid': 'app-2026',
    });
    expect(named.entry?.jwks?.keys).toEqual([
      expect.objectContaining({ kid: 'app-2026' }),
    ]);
  });

  it('takes the public keys of a key set, and none that holds a private one', async () => {
    const { generateKeyPairSync } = await import('node:crypto');
    const { publicKey, privateKey } = generateKeyPairSync('ec', {
      namedCurve: 'P-256',
    });
    const set = (key: object) => ({
      'use.jwks.string': 'true',
      'jwks.string': JSON.stringify({
        keys: [{ ...key, kid: 'k', use: 'sig' }],
      }),
    });
    const { entry } = await signedJwt(set(publicKey.export({ format: 'jwk' })));
    expect(entry?.jwks?.keys).toEqual([
      expect.objectContaining({ kid: 'k', crv: 'P-256' }),
    ]);

    const jwk = privateKey.export({ format: 'jwk' });
    const refused = await signedJwt(set(jwk));
    expect(refused.entry).toBeUndefined();
    expect(refused.line('attributes["jwks.string"]')?.status).toBe(
      'needs-operator'
    );
    expect(JSON.stringify(refused.client)).not.toContain(jwk.d);
  });

  it('leaves out a client whose key it cannot use', async () => {
    const { generateKeyPairSync } = await import('node:crypto');
    const usable = generateKeyPairSync('ed25519')
      .publicKey.export({ type: 'spki', format: 'der' })
      .toString('base64');
    for (const [attributes, element] of [
      [{}, 'clientAuthenticatorType'],
      [
        { 'jwt.credential.certificate': 'bm9uZQ==' },
        'attributes["jwt.credential.certificate"]',
      ],
      [
        {
          'jwt.credential.public.key': SHORT_RSA_KEY,
        },
        'attributes["jwt.credential.public.key"]',
      ],
      [
        { 'use.jwks.url': 'true', 'jwks.url': 'http://app.example/jwks' },
        'attributes["jwks.url"]',
      ],
      [
        {
          'jwt.credential.public.key': usable,
          'jwt.credential.kid': 'https://u:p@app.example',
        },
        'attributes["jwt.credential.public.key"]',
      ],
      // Keycloak reads the source that is on, and only that one.
      [
        { 'use.jwks.url': 'false', 'jwks.url': 'https://old.example/jwks' },
        'attributes["jwks.url"]',
      ],
      [{ 'jwks.string': '{"keys":[]}' }, 'attributes["jwks.string"]'],
      [
        { 'use.jwks.url': 'true', 'jwt.credential.certificate': 'bm9uZQ==' },
        'attributes["jwks.url"]',
      ],
    ] as const) {
      const { entry, client, line } = await signedJwt(attributes);
      expect(entry).toBeUndefined();
      expect(client.converted).toBe(false);
      expect(line(element)?.status, element).toBe('needs-operator');
    }
  });
});

describe('a client the import would refuse', () => {
  it.each(['system', 'https://app.example/client.json', 'x'.repeat(256)])(
    'stays out of the file: %s',
    async (clientId) => {
      const { file, report } = await convert({
        clients: [{ clientId, redirectUris: ['https://app.example/cb'] }],
      });
      expect(file.clients).toEqual([]);
      expect(report.clients[0]).toMatchObject({
        converted: false,
        lines: [{ element: 'clientId', status: 'needs-operator' }],
      });
    }
  );

  it('is left out with a line when no grant remains', async () => {
    const { entry, line } = await convertClient({
      standardFlowEnabled: false,
      directAccessGrantsEnabled: true,
    });
    expect(entry).toBeUndefined();
    expect(line('clientId')?.status).toBe('needs-operator');
    expect(line('directAccessGrantsEnabled')?.detail).toContain(
      'authorization code flow'
    );
  });

  it('gets its client_id for a name, and a name or a description cut to what QAuth takes', async () => {
    const { entry, line } = await convertClient({
      name: ' ',
      description: '💡'.repeat(1001),
    });
    expect(entry?.name).toBe('app');
    expect(line('name')?.status).toBe('changed');
    expect(entry?.description).toBe('💡'.repeat(1000));
    expect(line('description')?.status).toBe('changed');
  });
});

describe('the report', () => {
  it('has a line for every member the export holds, known or not, and never an unknown value', async () => {
    const members = {
      futureSetting: 'value-of-a-future-setting',
      attributes: { 'future.attribute': 'value-of-a-future-attribute' },
      roles: null,
      clients: [
        {
          clientId: 'app',
          redirectUris: ['https://app.example/cb'],
          futureClientSetting: { token: 'value-of-a-client-setting' },
          attributes: {
            'future.client.attribute': 'value-of-a-client-attribute',
          },
        },
      ],
    };
    const result = await convert(members);
    const [client] = result.report.clients;
    for (const [lines, element] of [
      [result.report.realm, 'futureSetting'],
      [result.report.realm, 'attributes["future.attribute"]'],
      [client?.lines, 'futureClientSetting'],
      [client?.lines, 'attributes["future.client.attribute"]'],
    ] as const) {
      expect(
        lines?.find((line) => line.element === element)?.status,
        element
      ).toBe('needs-operator');
    }
    expect(JSON.stringify(result)).not.toMatch(/value-of-a/);
  });

  it('puts the realm’s lines for a client the export does not hold among the realm’s own', async () => {
    const result = await convert({
      roles: { client: { gone: [{ name: 'read' }] } },
      scopeMappings: [{ client: 'gone', roles: ['staff'] }],
      users: [{ serviceAccountClientId: 'gone', realmRoles: ['staff'] }],
    });
    for (const element of [
      'roles.client["gone"]["read"]',
      'scopeMappings["gone"]',
      'users["service-account-gone"]',
    ]) {
      expect(realmLine(result, element), element).toBeDefined();
    }
  });

  it('says to give an app’s owner that client’s part alone (#1872)', async () => {
    expect(renderReportMarkdown((await convert({})).report)).toContain(
      'Give the owner of an app the part of that client alone'
    );
  });

  it('says to import the file without --prune, since it leaves out what was not converted', async () => {
    const { report } = await convert({});
    expect(renderReportMarkdown(report)).toContain(
      'Import it without `--prune`'
    );
  });

  it('shows a name of the export as text: it cannot end its cell, its line or its code span', async () => {
    const clientId = 'a`b|c\n## Realm \u001b[31m<img src=x>';
    const { report } = await convert({
      clients: [{ clientId, redirectUris: ['https://app.example/`|x'] }],
    });
    const markdown = renderReportMarkdown(report);
    expect(markdown).not.toContain('\u001b');
    expect(
      markdown.split('\n').filter((line) => line.startsWith('## '))
    ).toEqual(['## Realm', '## Clients']);
    expect(markdown).toContain(
      '### ``a`b\\|c\\u{000A}## Realm \\u{001B}[31m<img src=x>``'
    );
    expect(codeSpan('`')).toBe('`` ` ``');
  });
});

/**
 * The members of Keycloak's own representations, so a member of 24 to 26 the
 * converter forgot fails here and not in an operator's report. From
 * `RealmRepresentation`, `ClientRepresentation` and `OIDCConfigAttributes` of
 * 24.0.5, 25.0.6 and 26.8.2.
 */
describe('Keycloak’s own settings', () => {
  const REALM_MEMBERS = `
    accessCodeLifespan accessCodeLifespanLogin accessCodeLifespanUserAction accessTokenLifespan
    accessTokenLifespanForImplicitFlow accountTheme actionTokenGeneratedByAdminLifespan
    actionTokenGeneratedByUserLifespan adminEventsDetailsEnabled adminEventsEnabled
    adminPermissionsClient adminPermissionsEnabled adminTheme applicationScopeMappings
    applications attributes authenticationFlows authenticatorConfig
    browserFlow browserSecurityHeaders bruteForceProtected bruteForceStrategy certificate
    clientAuthenticationFlow clientOfflineSessionIdleTimeout clientOfflineSessionMaxLifespan
    clientPolicies clientProfiles clientScopeMappings clientScopes clientSessionIdleTimeout
    clientSessionMaxLifespan clientTemplates codeSecret components defaultDefaultClientScopes
    defaultGroups defaultLocale defaultOptionalClientScopes defaultRole defaultRoles
    defaultSignatureAlgorithm directGrantFlow displayName displayNameHtml
    dockerAuthenticationFlow duplicateEmailsAllowed editUsernameAllowed emailTheme enabled
    enabledEventTypes eventsEnabled eventsExpiration eventsListeners failureFactor
    federatedUsers firstBrokerLoginFlow groups id identityProviderMappers identityProviders internationalizationEnabled localizationTexts
    loginTheme loginWithEmailAllowed maxDeltaTimeSeconds maxFailureWaitSeconds
    maxSecondaryAuthFailures maxTemporaryLockouts minimumQuickLoginWaitSeconds notBefore
    oauth2DeviceCodeLifespan
    oauth2DevicePollingInterval oauthClients offlineSessionIdleTimeout offlineSessionMaxLifespan
    offlineSessionMaxLifespanEnabled organizations organizationsEnabled otpPolicyAlgorithm
    otpPolicyCodeReusable otpPolicyDigits otpPolicyInitialCounter otpPolicyLookAheadWindow
    otpPolicyPeriod otpPolicyType otpSupportedApplications passwordCredentialGrantAllowed passwordPolicy permanentLockout
    privateKey protocolMappers publicKey quickLoginCheckMilliSeconds realmCacheEnabled
    refreshTokenMaxReuse registrationAllowed registrationEmailAsUsername registrationFlow
    rememberMe requiredActions requiredCredentials resetCredentialsFlow resetPasswordAllowed
    revokeRefreshToken roles scimApiEnabled scopeMappings smtpServer social socialProviders
    sslRequired ssoSessionIdleTimeout ssoSessionIdleTimeoutRememberMe ssoSessionMaxLifespan
    ssoSessionMaxLifespanRememberMe supportedLocales updateProfileOnInitialSocialLogin
    userCacheEnabled userFederationMappers userFederationProviders userManagedAccessAllowed
    users verifiableCredentialsEnabled verifyEmail waitIncrementSeconds
    webAuthnPolicyAcceptableAaguids webAuthnPolicyAttestationConveyancePreference
    webAuthnPolicyAuthenticatorAttachment webAuthnPolicyAvoidSameAuthenticatorRegister
    webAuthnPolicyCreateTimeout webAuthnPolicyExtraOrigins
    webAuthnPolicyPasswordlessAcceptableAaguids
    webAuthnPolicyPasswordlessAttestationConveyancePreference
    webAuthnPolicyPasswordlessAuthenticatorAttachment
    webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister
    webAuthnPolicyPasswordlessCreateTimeout webAuthnPolicyPasswordlessExtraOrigins
    webAuthnPolicyPasswordlessMediation webAuthnPolicyPasswordlessPasskeysEnabled
    webAuthnPolicyPasswordlessRequireResidentKey webAuthnPolicyPasswordlessResidentKey
    webAuthnPolicyPasswordlessRpEntityName webAuthnPolicyPasswordlessRpId
    webAuthnPolicyPasswordlessSignatureAlgorithms
    webAuthnPolicyPasswordlessUserVerificationRequirement webAuthnPolicyRequireResidentKey
    webAuthnPolicyResidentKey webAuthnPolicyRpEntityName webAuthnPolicyRpId
    webAuthnPolicySignatureAlgorithms webAuthnPolicyUserVerificationRequirement
  `;
  const CLIENT_MEMBERS = `
    access adminUrl alwaysDisplayInConsole authenticationFlowBindingOverrides
    authorizationServicesEnabled authorizationSettings baseUrl bearerOnly
    clientAuthenticatorType clientTemplate consentRequired defaultClientScopes defaultRoles
    description directAccessGrantsEnabled directGrantsOnly enabled frontchannelLogout
    fullScopeAllowed id implicitFlowEnabled name nodeReRegistrationTimeout notBefore
    optionalClientScopes origin protocol protocolMappers publicClient redirectUris
    registeredNodes registrationAccessToken rootUrl secret serviceAccountsEnabled
    standardFlowEnabled surrogateAuthRequired type useTemplateConfig useTemplateMappers
    useTemplateScope webOrigins
  `;
  const CLIENT_ATTRIBUTES = `
    access.token.header.type.rfc9068 access.token.lifespan access.token.signed.response.alg
    acr.loa.map acr.uri.map allow.oidc.params.in.redirect.uris
    allow.token.introspection.without.audience.check
    allow.userinfo.with.lightweight.access.token authorization.encrypted.response.alg
    authorization.encrypted.response.enc authorization.signed.response.alg
    backchannel.logout.revoke.offline.tokens backchannel.logout.session.required
    backchannel.logout.url client.offline.session.idle.timeout
    client.offline.session.max.lifespan client.secret.creation.time
    client.secret.expiration.time client.secret.remaining.expiration.time client.secret.rotated
    client.secret.rotated.creation.time client.secret.rotated.expiration.time
    client.secret.rotation.enabled client.session.idle.timeout client.session.max.lifespan
    client.use.lightweight.access.token.enabled client_credentials.use_refresh_token
    consent.screen.text default.acr.values display.on.consent.screen dpop.bound.access.tokens
    exclude.issuer.from.auth.response exclude.session.state.from.auth.response
    external.token.enabled external.token.idp frontchannel.logout.session.required
    frontchannel.logout.url id.token.as.detached.signature id.token.encrypted.response.alg
    id.token.encrypted.response.enc id.token.signed.response.alg jwks.string jwks.url
    jwt.credential.certificate jwt.credential.kid jwt.credential.private.key
    jwt.credential.public.key login_theme logoUri logout.confirmation.enabled minimum.acr.value
    oauth2.device.authorization.grant.enabled oauth2.jwt.authorization.grant.audience
    oauth2.jwt.authorization.grant.enabled oauth2.jwt.authorization.grant.idp
    oidc.ciba.grant.enabled pkce.code.challenge.method policyUri post.logout.redirect.uris
    realm_client request.object.encryption.alg request.object.encryption.enc
    request.object.required request.object.signature.alg request.uris
    require.pushed.authorization.requests saml.assertion.signature saml_name_id_format
    sectorIdentifierUri security.admin.console
    standard.token.exchange.allowTokenExpirationAfterSubjectTokenExpiration
    standard.token.exchange.enableRefreshRequestedTokenType standard.token.exchange.enabled
    tls.client.certificate.bound.access.tokens token.endpoint.auth.signing.alg
    token.endpoint.auth.signing.max.exp token.response.type.bearer.lower-case tosUri
    use.jwks.string use.jwks.url use.refresh.tokens user.info.encrypted.response.alg
    user.info.encrypted.response.enc user.info.response.signature.alg x509.subjectdn
  `;
  const names = (list: string) => list.trim().split(/\s+/);

  // The members with no rule of their own, since the converter reads them, each with a value.
  const REALM_READ = {
    accessTokenLifespan: 300,
    attributes: { frontendUrl: 'https://id.example' },
    authenticationFlows: [{ alias: 'mine', topLevel: true }],
    authenticatorConfig: [{ alias: 'mine' }],
    bruteForceProtected: true,
    clientPolicies: { policies: [{}] },
    clientProfiles: { profiles: [{}] },
    clientScopeMappings: { app: [{ client: 'app', roles: ['admin'] }] },
    clientScopes: [{ name: 'mine' }],
    components: { 'org.keycloak.keys.KeyProvider': [{ name: 'rsa' }] },
    defaultDefaultClientScopes: ['profile'],
    defaultGroups: ['/staff'],
    defaultOptionalClientScopes: ['address'],
    defaultRole: { name: 'default-roles-acme' },
    failureFactor: 30,
    federatedUsers: [{}],
    groups: [{ name: 'staff' }],
    identityProviderMappers: [
      { name: 'mine', identityProviderAlias: 'partner' },
    ],
    identityProviders: [{ alias: 'partner', providerId: 'oidc' }],
    maxDeltaTimeSeconds: 43_200,
    maxFailureWaitSeconds: 900,
    organizations: [{ name: 'Acme' }],
    passwordPolicy: 'length(15)',
    registrationAllowed: true,
    requiredActions: [
      { alias: 'VERIFY_EMAIL', enabled: true, defaultAction: true },
    ],
    roles: { realm: [{ name: 'admin' }] },
    scopeMappings: [{ clientScope: 'mine', roles: ['admin'] }],
    smtpServer: { host: 'smtp.example.com' },
    ssoSessionMaxLifespan: 36_000,
    users: [{ username: 'jane' }],
    verifyEmail: true,
  };
  const CLIENT_READ = {
    clientAuthenticatorType: 'client-secret',
    description: 'The storefront.',
    name: 'Acme Web',
    publicClient: false,
    redirectUris: ['https://app.example/cb'],
    secret: 'pw-in-clear-42',
    serviceAccountsEnabled: true,
    standardFlowEnabled: true,
  };
  const ATTRIBUTES_READ = {
    'backchannel.logout.session.required': 'true',
    'backchannel.logout.url': 'https://app.example/logout',
    'dpop.bound.access.tokens': 'true',
    'id.token.signed.response.alg': 'RS256',
    'oauth2.device.authorization.grant.enabled': 'true',
  };

  const unknownIn = ({ report }: Conversion): string[] =>
    [...report.realm, ...report.clients.flatMap((client) => client.lines)]
      .filter((line) => line.detail.includes('does not know'))
      .map((line) => line.element);

  it('have a rule each, or are read by the converter itself', async () => {
    // A member that is not set is no proof, since its line says so whether or not it is known.
    const ruleless = (list: string, rule: RuleLookup) =>
      names(list).filter((name) => rule(name) === undefined);
    expect(ruleless(REALM_MEMBERS, realmRule)).toEqual(Object.keys(REALM_READ));
    expect(ruleless(CLIENT_MEMBERS, clientRule)).toEqual(
      Object.keys(CLIENT_READ)
    );
    expect(ruleless(CLIENT_ATTRIBUTES, clientAttributeRule)).toEqual(
      Object.keys(ATTRIBUTES_READ)
    );

    const result = await convert({
      ...REALM_READ,
      clients: [
        { ...CLIENT_READ, clientId: 'app', attributes: ATTRIBUTES_READ },
      ],
    });
    expect(unknownIn(result)).toEqual([]);
  });

  it('are all known to the converter when they are not set', async () => {
    // A member of a wrong type is an error, so each is null: what it is when unset.
    const nulls = (list: string) =>
      Object.fromEntries(names(list).map((name) => [name, null]));
    const result = await convert({
      ...nulls(REALM_MEMBERS),
      clients: [
        {
          ...nulls(CLIENT_MEMBERS),
          clientId: 'app',
          attributes: Object.fromEntries(
            names(CLIENT_ATTRIBUTES).map((name) => [name, 'x'])
          ),
        },
      ],
    });
    expect(unknownIn(result)).toEqual([]);
  });
});
