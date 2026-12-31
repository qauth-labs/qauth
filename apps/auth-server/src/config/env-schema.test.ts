import {
  DEFAULT_KEY_PREPUBLISH_DAYS,
  DEFAULT_KEY_RETIRED_RETENTION_DAYS,
  DEFAULT_KEY_ROTATION_PERIOD_DAYS,
} from '@qauth-labs/fastify-plugin-signer';
import {
  AUTH_SERVER_KEYS,
  CONFIG_KEY_REGISTRY,
  cryptoEnvSchema,
  envSchemaShape,
  findRegistryDrift,
  jwtEnvSchema,
  SERVER_CONFIG_KEYS,
} from '@qauth-labs/server-config';
import { defined } from '@qauth-labs/shared-testing/defined';
import { describe, expect, it } from 'vitest';

import { envSchema } from './env-schema';

/**
 * The auth server's half of the configuration key registry contract
 * (ADR-018 §5). `server-config`'s own test covers the schemas it defines; it
 * cannot see this app, so the keys this app adds are checked here.
 */
describe('the auth server env schema and the configuration key registry', () => {
  const read = [
    ...Object.keys(envSchemaShape(envSchema)),
    ...Object.keys(envSchemaShape(jwtEnvSchema)),
    ...Object.keys(envSchemaShape(cryptoEnvSchema)),
  ];

  it('registers every key the auth server reads', () => {
    expect(findRegistryDrift(read, CONFIG_KEY_REGISTRY).unregistered).toEqual(
      []
    );
  });

  it("registers this app's own keys as AUTH_SERVER_KEYS, and nothing else there", () => {
    const library = new Set(SERVER_CONFIG_KEYS.map((key) => key.name));
    const own = read.filter((name) => !library.has(name));

    expect(findRegistryDrift(own, AUTH_SERVER_KEYS)).toEqual({
      unregistered: [],
      orphaned: [],
    });
  });
});

/**
 * The OTLP exporter variables (#541) are process-wide, so they are checked
 * only when the event export, which reads them, is on.
 */
describe('the OTLP exporter variables', () => {
  const env = (extra: Record<string, string>) => ({
    DATABASE_URL: 'postgresql://qauth@127.0.0.1:5432/qauth',
    JWT_ISSUER: 'https://auth.example.com',
    EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
    EMAIL_BASE_URL: 'https://auth.example.com',
    OTEL_EXPORTER_OTLP_HEADERS: 'x-api-key=s3cr3t;meta',
    ...extra,
  });
  const issuesOf = (extra: Record<string, string>) => {
    const result = envSchema.safeParse(env(extra));
    return result.success
      ? []
      : result.error.issues.map((issue) => issue.path.join('.'));
  };

  it('leaves them to their owner when the export is off', () => {
    expect(issuesOf({})).not.toContain('OTEL_EXPORTER_OTLP_HEADERS');
  });

  it('refuses a malformed one when the export is on, without its value', () => {
    expect(issuesOf({ OTEL_EVENTS_ENABLED: 'true' })).toContain(
      'OTEL_EXPORTER_OTLP_HEADERS'
    );
    const result = envSchema.safeParse(env({ OTEL_EVENTS_ENABLED: 'true' }));
    expect(JSON.stringify(result.error?.issues)).not.toContain('s3cr3t');
  });
});

/** A hosted bot-challenge provider (#643) needs every one of its settings. */
describe('the bot challenge’s provider', () => {
  const env = (extra: Record<string, string>) => ({
    DATABASE_URL: 'postgresql://qauth@127.0.0.1:5432/qauth',
    JWT_ISSUER: 'https://auth.example.com',
    EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
    EMAIL_BASE_URL: 'https://auth.example.com',
    ...extra,
  });
  const hosted = {
    BOT_CHALLENGE_PROVIDER: 'hosted',
    BOT_CHALLENGE_HOSTED_NAME: 'turnstile',
    BOT_CHALLENGE_HOSTED_SITE_KEY: '0x4AAAAAAA',
    BOT_CHALLENGE_HOSTED_SECRET: 'the-secret-value',
    BOT_CHALLENGE_HOSTED_VERIFY_URL:
      'https://challenges.cloudflare.com/turnstile/v0/siteverify',
  };
  const issuesOf = (extra: Record<string, string>) => {
    const result = envSchema.safeParse(env(extra));
    return result.success
      ? []
      : result.error.issues.map((issue) => issue.path.join('.'));
  };

  it('is the built-in proof of work by default, with no hosted setting', () => {
    const parsed = envSchema.parse(env({}));
    expect(parsed.BOT_CHALLENGE_PROVIDER).toBe('pow');
    expect(parsed.BOT_CHALLENGE_DIFFICULTY).toBe(18);
    expect(parsed.BOT_CHALLENGE_REQUIRED_AT_SIGN_UP).toBe(false);
  });

  it('takes a hosted provider with all four settings', () => {
    expect(issuesOf(hosted)).toEqual([]);
  });

  it('refuses a hosted provider without one of them, naming it and no value', () => {
    for (const key of Object.keys(hosted).filter(
      (name) => name !== 'BOT_CHALLENGE_PROVIDER'
    )) {
      const { [key as keyof typeof hosted]: _, ...rest } = hosted;
      expect(issuesOf(rest), key).toContain(key);
    }
    const result = envSchema.safeParse(
      env({
        ...hosted,
        BOT_CHALLENGE_HOSTED_VERIFY_URL: 'http://example.com/x',
      })
    );
    expect(result.success).toBe(false);
    expect(JSON.stringify(result.error?.issues)).not.toContain(
      'the-secret-value'
    );
  });

  it('refuses pow as a hosted provider’s name', () => {
    expect(issuesOf({ ...hosted, BOT_CHALLENGE_HOSTED_NAME: 'pow' })).toContain(
      'BOT_CHALLENGE_HOSTED_NAME'
    );
  });
});

/**
 * The admin API's listener (#511) is a second server of the same process, so
 * it cannot share the public port.
 */
describe('the admin listener port', () => {
  const issuesOf = (extra: Record<string, string>) => {
    const result = envSchema.safeParse({
      DATABASE_URL: 'postgresql://qauth@127.0.0.1:5432/qauth',
      JWT_ISSUER: 'https://auth.example.com',
      EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
      EMAIL_BASE_URL: 'https://auth.example.com',
      ...extra,
    });
    return result.success
      ? []
      : result.error.issues.map((issue) => issue.path.join('.'));
  };

  it('refuses ADMIN_API_PORT equal to PORT on a process that runs the admin listener', () => {
    expect(issuesOf({ PORT: '3002', ADMIN_API_ENABLED: 'true' })).toContain(
      'ADMIN_API_PORT'
    );
    expect(
      issuesOf({
        PORT: '4000',
        ADMIN_API_PORT: '4000',
        ADMIN_API_ENABLED: 'true',
      })
    ).toContain('ADMIN_API_PORT');
  });

  it('accepts it where no admin listener runs: off, as by default, or no admin role', () => {
    expect(issuesOf({ PORT: '3002' })).not.toContain('ADMIN_API_PORT');
    expect(
      issuesOf({ PORT: '3002', ADMIN_API_ENABLED: 'false' })
    ).not.toContain('ADMIN_API_PORT');
    expect(
      issuesOf({
        PORT: '3002',
        ADMIN_API_ENABLED: 'true',
        SERVICE_ROLES: 'web,api',
      })
    ).not.toContain('ADMIN_API_PORT');
  });

  it('accepts the defaults', () => {
    expect(issuesOf({})).not.toContain('ADMIN_API_PORT');
    expect(issuesOf({ ADMIN_API_ENABLED: 'true' })).not.toContain(
      'ADMIN_API_PORT'
    );
  });
});

/**
 * Admin tokens are DPoP-bound (#520): a process that runs the admin listener
 * needs DPoP and the base URL the proofs name, and listens wherever the
 * operator binds it, in production too (the loopback-only rule of #511 held
 * until then), behind an https base URL there.
 */
describe('the admin listener address, base URL and DPoP', () => {
  const parse = (extra: Record<string, string>) =>
    envSchema.safeParse({
      DATABASE_URL: 'postgresql://qauth@127.0.0.1:5432/qauth',
      JWT_ISSUER: 'https://auth.example.com',
      EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
      EMAIL_BASE_URL: 'https://auth.example.com',
      ...extra,
    });
  /** The issue on `variable`, if any. */
  const issueOn = (variable: string, extra: Record<string, string>) => {
    const result = parse(extra);
    return result.success
      ? undefined
      : result.error.issues.find((issue) => issue.path.join('.') === variable);
  };
  const listener = {
    ADMIN_API_ENABLED: 'true',
    ADMIN_API_BASE_URL: 'https://admin.auth.example.com',
    DPOP_ENABLED: 'true',
  };

  it.each(['0.0.0.0', '10.0.4.12', '::', 'admin.internal', '127.0.0.1'])(
    'accepts the address %s in production',
    (host) => {
      expect(
        issueOn('ADMIN_API_HOST', {
          ...listener,
          NODE_ENV: 'production',
          ADMIN_API_HOST: host,
        })
      ).toBeUndefined();
    }
  );

  it('refuses a plain http base URL in production, unless it and the listener are loopback', () => {
    const production = { ...listener, NODE_ENV: 'production' };
    for (const [baseUrl, host] of [
      ['http://admin.auth.example.com', '127.0.0.1'],
      ['http://10.0.4.12:3002', '0.0.0.0'],
      // A loopback URL names nothing a remote caller could not name too.
      ['http://127.0.0.1:3002', '0.0.0.0'],
    ]) {
      const issue = issueOn('ADMIN_API_BASE_URL', {
        ...production,
        ADMIN_API_BASE_URL: defined(baseUrl),
        ADMIN_API_HOST: defined(host),
      });
      expect(issue?.message).toContain(
        'must be an https URL in production (#520)'
      );
    }
    for (const [baseUrl, host] of [
      ['https://admin.auth.example.com', '0.0.0.0'],
      ['http://127.0.0.1:3002', '127.0.0.1'],
      ['http://localhost:3002', 'localhost'],
      ['http://[::1]:3002', '::1'],
    ]) {
      expect(
        issueOn('ADMIN_API_BASE_URL', {
          ...production,
          ADMIN_API_BASE_URL: defined(baseUrl),
          ADMIN_API_HOST: defined(host),
        })
      ).toBeUndefined();
    }
    // Outside production, any http base URL.
    expect(
      issueOn('ADMIN_API_BASE_URL', {
        ...listener,
        ADMIN_API_BASE_URL: 'http://admin.qauth.test',
        ADMIN_API_HOST: '0.0.0.0',
      })
    ).toBeUndefined();
  });

  it('accepts a process that runs the listener with DPoP on and a base URL', () => {
    expect(issueOn('ADMIN_API_BASE_URL', listener)).toBeUndefined();
    expect(issueOn('DPOP_ENABLED', listener)).toBeUndefined();
  });

  it('refuses a process that runs the listener without a base URL, naming the variable and #520', () => {
    const issue = issueOn('ADMIN_API_BASE_URL', {
      ...listener,
      ADMIN_API_BASE_URL: '',
    });
    expect(issue?.message).toContain(
      'ADMIN_API_BASE_URL is required where the admin API runs'
    );
    expect(issue?.message).toContain('#520');
  });

  it('refuses a process that runs the listener with DPoP off, naming the variable and #520', () => {
    for (const dpop of [{ DPOP_ENABLED: 'false' }, { DPOP_ENABLED: '' }]) {
      const issue = issueOn('DPOP_ENABLED', { ...listener, ...dpop });
      expect(issue?.message).toContain(
        'DPOP_ENABLED must be true where the admin API runs'
      );
      expect(issue?.message).toContain('#520');
    }
  });

  it('asks for neither with the listener off, as by default, or without the admin role', () => {
    for (const extra of [
      {},
      { ADMIN_API_ENABLED: 'false' },
      { ADMIN_API_ENABLED: 'true', SERVICE_ROLES: 'web,api,signer,delivery' },
    ] as Record<string, string>[]) {
      expect(issueOn('ADMIN_API_BASE_URL', extra)).toBeUndefined();
      expect(issueOn('DPOP_ENABLED', extra)).toBeUndefined();
    }
  });

  it('refuses a base URL that is not an absolute http or https URL', () => {
    expect(
      issueOn('ADMIN_API_BASE_URL', {
        ...listener,
        ADMIN_API_BASE_URL: 'admin.example.com',
      })?.message
    ).toContain('an absolute http or https URL');
  });
});

/** The Authority Tree's switch needs DPoP (#1660, ADR-017 "Phasing"). */
describe('AUTHORITY_TREE_ENABLED', () => {
  const problems = (extra: Record<string, string>) => {
    const result = envSchema.safeParse({
      DATABASE_URL: 'postgresql://qauth@127.0.0.1:5432/qauth',
      JWT_ISSUER: 'https://auth.example.com',
      EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
      EMAIL_BASE_URL: 'https://auth.example.com',
      ...extra,
    });
    return result.success
      ? []
      : result.error.issues.map(
          (issue) => `${issue.path.join('.')}: ${issue.message}`
        );
  };

  it('is refused while DPOP_ENABLED is off or unset, and the message names both keys', () => {
    for (const dpop of [
      {},
      { DPOP_ENABLED: 'false' },
      { DPOP_ENABLED: '' },
    ] as Record<string, string>[]) {
      expect(problems({ AUTHORITY_TREE_ENABLED: 'true', ...dpop })).toEqual([
        expect.stringMatching(
          /^AUTHORITY_TREE_ENABLED: AUTHORITY_TREE_ENABLED=true needs DPOP_ENABLED=true/
        ),
      ]);
    }
  });

  it.each(['web', 'api', 'signer', 'delivery', 'admin'])(
    'is refused without DPoP on a process that holds %s alone',
    (role) => {
      expect(
        problems({ AUTHORITY_TREE_ENABLED: 'true', SERVICE_ROLES: role })
      ).toContainEqual(expect.stringContaining('needs DPOP_ENABLED=true'));
    }
  );

  it('passes with DPOP_ENABLED=true, and DPoP does not need it', () => {
    expect(
      problems({ AUTHORITY_TREE_ENABLED: 'true', DPOP_ENABLED: 'true' })
    ).toEqual([]);
    expect(problems({ DPOP_ENABLED: 'true' })).toEqual([]);
    expect(problems({})).toEqual([]);
  });
});

/**
 * The ceremony app server's addresses and their cap (#982) are set together,
 * as ADR-017 Decision 7 has FIRST_PARTY_BACKEND_PEERS and its cap.
 */
describe('CEREMONY_APP_PEERS and CEREMONY_APP_PEER_RATE_LIMIT', () => {
  const env = (extra: Record<string, string>) => ({
    DATABASE_URL: 'postgresql://qauth@127.0.0.1:5432/qauth',
    JWT_ISSUER: 'https://auth.example.com',
    EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
    EMAIL_BASE_URL: 'https://auth.example.com',
    ...extra,
  });
  const ceremonyIssues = (extra: Record<string, string>) => {
    const result = envSchema.safeParse(env(extra));
    return result.success
      ? []
      : result.error.issues.filter((issue) =>
          String(issue.path[0]).startsWith('CEREMONY_APP_')
        );
  };

  it('boots with neither, as by default, or with both', () => {
    expect(ceremonyIssues({})).toEqual([]);
    expect(
      ceremonyIssues({
        CEREMONY_APP_PEERS: '10.0.4.12',
        CEREMONY_APP_PEER_RATE_LIMIT: '600',
      })
    ).toEqual([]);
    const parsed = envSchema.parse(
      env({
        CEREMONY_APP_PEERS: '10.0.4.12, 10.0.5.0/28',
        CEREMONY_APP_PEER_RATE_LIMIT: '600',
      })
    );
    expect(parsed.CEREMONY_APP_PEERS).toEqual(['10.0.4.12', '10.0.5.0/28']);
    expect(parsed.CEREMONY_APP_PEER_RATE_LIMIT).toBe(600);
  });

  it('refuses the list alone, or with a blank cap, with a message that names both settings', () => {
    for (const extra of [
      { CEREMONY_APP_PEERS: '10.0.4.12' },
      { CEREMONY_APP_PEERS: '10.0.4.12', CEREMONY_APP_PEER_RATE_LIMIT: '' },
    ] as Record<string, string>[]) {
      const issues = ceremonyIssues(extra);
      expect(issues.map((issue) => issue.path.join('.'))).toEqual([
        'CEREMONY_APP_PEER_RATE_LIMIT',
      ]);
      expect(issues[0]?.message).toContain(
        'CEREMONY_APP_PEERS and CEREMONY_APP_PEER_RATE_LIMIT'
      );
    }
  });

  it('boots with both blank, as a compose file that passes them through unset does', () => {
    expect(
      ceremonyIssues({
        CEREMONY_APP_PEERS: '',
        CEREMONY_APP_PEER_RATE_LIMIT: '',
      })
    ).toEqual([]);
  });

  it('refuses the cap alone, or with an empty list, with a message that names both settings', () => {
    for (const extra of [
      { CEREMONY_APP_PEER_RATE_LIMIT: '600' },
      { CEREMONY_APP_PEERS: '', CEREMONY_APP_PEER_RATE_LIMIT: '600' },
    ] as Record<string, string>[]) {
      const issues = ceremonyIssues(extra);
      expect(issues.map((issue) => issue.path.join('.'))).toEqual([
        'CEREMONY_APP_PEERS',
      ]);
      expect(issues[0]?.message).toContain(
        'CEREMONY_APP_PEERS and CEREMONY_APP_PEER_RATE_LIMIT'
      );
    }
  });
});

describe('first-party login (ADR-017, #646)', () => {
  const env = (extra: Record<string, string>) => ({
    DATABASE_URL: 'postgresql://qauth@127.0.0.1:5432/qauth',
    JWT_ISSUER: 'https://auth.example.com',
    EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
    EMAIL_BASE_URL: 'https://auth.example.com',
    ...extra,
  });
  const firstPartyIssues = (extra: Record<string, string>) => {
    const result = envSchema.safeParse(env(extra));
    return result.success
      ? []
      : result.error.issues.filter((issue) =>
          String(issue.path[0]).startsWith('FIRST_PARTY_')
        );
  };

  it('is off by default, with no backend listed', () => {
    const parsed = envSchema.parse(env({}));
    expect(parsed.FIRST_PARTY_LOGIN_ENABLED).toBe(false);
    expect(parsed.FIRST_PARTY_BACKEND_PEERS).toEqual([]);
    expect(parsed.FIRST_PARTY_BACKEND_PEER_RATE_LIMIT).toBeUndefined();
  });

  it('gives an auth_session 600 seconds by default, and takes 60 to 900 (#647)', () => {
    expect(envSchema.parse(env({})).FIRST_PARTY_AUTH_SESSION_TTL).toBe(600);
    for (const value of ['60', '900']) {
      expect(
        envSchema.parse(env({ FIRST_PARTY_AUTH_SESSION_TTL: value }))
      ).toMatchObject({
        FIRST_PARTY_AUTH_SESSION_TTL: Number(value),
      });
    }
    for (const value of ['59', '901', '600.5']) {
      expect(
        firstPartyIssues({ FIRST_PARTY_AUTH_SESSION_TTL: value }).map((issue) =>
          issue.path.join('.')
        )
      ).toEqual(['FIRST_PARTY_AUTH_SESSION_TTL']);
    }
  });

  // ADR-017 Phasing: the end-to-end suite of the first phase lifted the
  // refusal of the switch outside the test suites (#666).
  it.each(['development', 'production', 'test'])(
    'takes FIRST_PARTY_LOGIN_ENABLED=true when NODE_ENV is %s',
    (nodeEnv) => {
      expect(
        firstPartyIssues({
          FIRST_PARTY_LOGIN_ENABLED: 'true',
          NODE_ENV: nodeEnv,
        })
      ).toEqual([]);
      expect(
        envSchema.parse(
          env({ FIRST_PARTY_LOGIN_ENABLED: 'true', NODE_ENV: nodeEnv })
        )
      ).toMatchObject({ FIRST_PARTY_LOGIN_ENABLED: true });
    }
  );

  it('takes false anywhere, and refuses a value that is not a boolean', () => {
    expect(
      firstPartyIssues({
        FIRST_PARTY_LOGIN_ENABLED: 'false',
        NODE_ENV: 'production',
      })
    ).toEqual([]);
    expect(
      firstPartyIssues({ FIRST_PARTY_LOGIN_ENABLED: 'yes', NODE_ENV: 'test' })
    ).not.toEqual([]);
  });

  it('boots with the backend peers and their cap together, or both blank', () => {
    const parsed = envSchema.parse(
      env({
        FIRST_PARTY_BACKEND_PEERS: '198.51.100.7, 10.0.4.0/28',
        FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: '600',
      })
    );
    expect(parsed.FIRST_PARTY_BACKEND_PEERS).toEqual([
      '198.51.100.7',
      '10.0.4.0/28',
    ]);
    expect(parsed.FIRST_PARTY_BACKEND_PEER_RATE_LIMIT).toBe(600);
    expect(
      firstPartyIssues({
        FIRST_PARTY_BACKEND_PEERS: '',
        FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: '',
      })
    ).toEqual([]);
  });

  it('refuses one of the two without the other, naming the one to set', () => {
    for (const [extra, missing] of [
      [
        { FIRST_PARTY_BACKEND_PEERS: '198.51.100.7' },
        'FIRST_PARTY_BACKEND_PEER_RATE_LIMIT',
      ],
      [
        { FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: '600' },
        'FIRST_PARTY_BACKEND_PEERS',
      ],
      [
        {
          FIRST_PARTY_BACKEND_PEERS: '',
          FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: '600',
        },
        'FIRST_PARTY_BACKEND_PEERS',
      ],
    ] as [Record<string, string>, string][]) {
      const issues = firstPartyIssues(extra);
      expect(issues.map((issue) => issue.path.join('.'))).toEqual([missing]);
      expect(issues[0]?.message).toContain(
        'FIRST_PARTY_BACKEND_PEERS and FIRST_PARTY_BACKEND_PEER_RATE_LIMIT'
      );
    }
  });

  it.each(['localhost', 'loopback', '10.0.4.0/33', 'fe80::1%eth0'])(
    'refuses %s as a backend peer',
    (entry) => {
      expect(
        firstPartyIssues({
          FIRST_PARTY_BACKEND_PEERS: entry,
          FIRST_PARTY_BACKEND_PEER_RATE_LIMIT: '600',
        }).map((issue) => issue.path.join('.'))
      ).toContain('FIRST_PARTY_BACKEND_PEERS');
    }
  );
});

describe('the key rotation windows (#542)', () => {
  const parse = (extra: Record<string, string>) =>
    envSchema.safeParse({
      DATABASE_URL: 'postgresql://qauth@127.0.0.1:5432/qauth',
      JWT_ISSUER: 'https://auth.example.com',
      EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
      EMAIL_BASE_URL: 'https://auth.example.com',
      ...extra,
    });

  it('refuses at boot a period smaller than the pre-publication window', () => {
    const result = parse({
      KEY_ROTATION_PERIOD_DAYS: '5',
      KEY_PREPUBLISH_DAYS: '7',
    });
    expect(result.success).toBe(false);
    const issue = result.error?.issues.find(
      (candidate) => candidate.path.join('.') === 'KEY_ROTATION_PERIOD_DAYS'
    );
    expect(issue?.message).toContain('shorter than KEY_PREPUBLISH_DAYS');
  });

  it('boots with a period as long as the window, or with the defaults', () => {
    const equal = parse({
      KEY_ROTATION_PERIOD_DAYS: '7',
      KEY_PREPUBLISH_DAYS: '7',
    });
    expect(
      equal.error?.issues.map((issue) => issue.path.join('.')) ?? []
    ).not.toContain('KEY_ROTATION_PERIOD_DAYS');
    const defaults = parse({});
    expect(defaults.success).toBe(true);
  });

  it('refuses KEY_ROTATION_TEST_DAY_SECONDS unless NODE_ENV is test (#543)', () => {
    for (const nodeEnv of ['production', 'development']) {
      const result = parse({
        NODE_ENV: nodeEnv,
        KEY_ROTATION_TEST_DAY_SECONDS: '30',
      });
      expect(result.success).toBe(false);
      const issue = result.error?.issues.find(
        (candidate) =>
          candidate.path.join('.') === 'KEY_ROTATION_TEST_DAY_SECONDS'
      );
      expect(issue?.message).toContain('refused unless NODE_ENV is test');
    }
    const test = parse({
      NODE_ENV: 'test',
      KEY_ROTATION_TEST_DAY_SECONDS: '30',
    });
    expect(
      test.error?.issues.map((issue) => issue.path.join('.')) ?? []
    ).not.toContain('KEY_ROTATION_TEST_DAY_SECONDS');
    expect(test.data?.KEY_ROTATION_TEST_DAY_SECONDS).toBe(30);
  });

  it("defaults to the key library's windows", () => {
    const { data } = parse({});
    expect(data).toMatchObject({
      KEY_ROTATION_PERIOD_DAYS: DEFAULT_KEY_ROTATION_PERIOD_DAYS,
      KEY_PREPUBLISH_DAYS: DEFAULT_KEY_PREPUBLISH_DAYS,
      KEY_RETIRED_RETENTION_DAYS: DEFAULT_KEY_RETIRED_RETENTION_DAYS,
    });
  });
});
