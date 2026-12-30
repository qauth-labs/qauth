import { describe, expect, it } from 'vitest';

import { readConfiguredEnv } from './configured-env';
import { CONFIG_KEY_REGISTRY } from './keys';
import {
  refuseRemovedKeys,
  REMOVED_CONFIG_KEYS,
  RemovedConfigKeyError,
} from './removed';

/*
 * Removed configuration keys (issue #481). CIMD_ALLOW_PRIVATE_ADDRESSES and
 * ID_JAG_ALLOW_PRIVATE_ADDRESSES turned the SSRF guard off; the egress
 * allowlist (EGRESS_ALLOWLIST_PATH) and the test-only egress client replace
 * them. A deployment that still sets one must not boot believing it applies.
 */

const SWITCHES = [
  'CIMD_ALLOW_PRIVATE_ADDRESSES',
  'ID_JAG_ALLOW_PRIVATE_ADDRESSES',
] as const;

describe('refuseRemovedKeys', () => {
  it.each(
    SWITCHES.flatMap((name) =>
      ['true', 'false', '1'].map((value) => [name, value])
    )
  )(
    '%s=%s stops the boot with a message that names the replacement',
    (name, value) => {
      const refuse = () => refuseRemovedKeys({ [name]: value });
      expect(refuse).toThrow(RemovedConfigKeyError);
      expect(refuse).toThrow(`${name} was removed in 0.2.0 and is set.`);
      expect(refuse).toThrow('EGRESS_ALLOWLIST_PATH');
      expect(refuse).toThrow(`Unset ${name}.`);
    }
  );

  it('names every removed key that is set, at once', () => {
    let error: unknown;
    try {
      refuseRemovedKeys({
        CIMD_ALLOW_PRIVATE_ADDRESSES: 'true',
        ID_JAG_ALLOW_PRIVATE_ADDRESSES: 'true',
      });
    } catch (err) {
      error = err;
    }
    expect(error).toBeInstanceOf(RemovedConfigKeyError);
    expect((error as RemovedConfigKeyError).keys).toEqual([...SWITCHES]);
  });

  it.each(['', '   '])(
    'treats a blank value (%j) as unset, as docker-compose forwards one',
    (value) => {
      expect(() =>
        refuseRemovedKeys({
          CIMD_ALLOW_PRIVATE_ADDRESSES: value,
          ID_JAG_ALLOW_PRIVATE_ADDRESSES: value,
        })
      ).not.toThrow();
    }
  );

  it('runs before the schema, in readConfiguredEnv', () => {
    expect(() =>
      readConfiguredEnv(CONFIG_KEY_REGISTRY, {
        ID_JAG_ALLOW_PRIVATE_ADDRESSES: 'true',
      })
    ).toThrow('ID_JAG_ALLOW_PRIVATE_ADDRESSES was removed in 0.2.0');
  });
});

/*
 * PQC_SELF_CONTAINED_ACK (issue #875) acknowledged PQC_TOKEN_DELIVERY=
 * self-contained, which the server never built: hybrid tokens were delivered
 * by reference whatever it said. A deployment that still sets it must learn
 * that the setting it relies on did nothing.
 */
describe('refuseRemovedKeys (PQC_SELF_CONTAINED_ACK)', () => {
  it.each(['true', 'false', '1', '0'])(
    'PQC_SELF_CONTAINED_ACK=%s stops the boot, naming the delivery that applies',
    (value) => {
      const refuse = () => refuseRemovedKeys({ PQC_SELF_CONTAINED_ACK: value });
      expect(refuse).toThrow(RemovedConfigKeyError);
      expect(refuse).toThrow(
        'PQC_SELF_CONTAINED_ACK was removed in 0.2.4 and is set.'
      );
      expect(refuse).toThrow('GET /pqc/signature');
      expect(refuse).toThrow('Unset PQC_SELF_CONTAINED_ACK.');
    }
  );

  it('treats a blank value as unset, as docker-compose forwards one', () => {
    expect(() =>
      refuseRemovedKeys({ PQC_SELF_CONTAINED_ACK: '' })
    ).not.toThrow();
  });

  it('runs before the schema, in readConfiguredEnv', () => {
    expect(() =>
      readConfiguredEnv(CONFIG_KEY_REGISTRY, { PQC_SELF_CONTAINED_ACK: 'true' })
    ).toThrow('PQC_SELF_CONTAINED_ACK was removed in 0.2.4');
  });
});

/*
 * PQC_TOKEN_DELIVERY (issue #1232, ADR-022 §6) chose how a hybrid token's
 * ML-DSA-65 signature reached a verifier; `reference` was its only value.
 * Every way is always on now, so the setting chooses nothing, and a
 * deployment that sets it, to `reference` too, learns which ways apply.
 */
describe('refuseRemovedKeys (PQC_TOKEN_DELIVERY)', () => {
  it.each(['reference', 'self-contained'])(
    'PQC_TOKEN_DELIVERY=%s stops the boot, naming the ways the signature reaches a verifier',
    (value) => {
      const refuse = () => refuseRemovedKeys({ PQC_TOKEN_DELIVERY: value });
      expect(refuse).toThrow(RemovedConfigKeyError);
      expect(refuse).toThrow(
        'PQC_TOKEN_DELIVERY was removed in 0.2.11 and is set.'
      );
      expect(refuse).toThrow('introspection returns it as pqc_signature');
      expect(refuse).toThrow('GET /pqc/signature');
      expect(refuse).toThrow('Unset PQC_TOKEN_DELIVERY.');
    }
  );

  it('treats a blank value as unset, as docker-compose forwards one', () => {
    expect(() => refuseRemovedKeys({ PQC_TOKEN_DELIVERY: ' ' })).not.toThrow();
  });

  it('runs before the schema, in readConfiguredEnv', () => {
    expect(() =>
      readConfiguredEnv(CONFIG_KEY_REGISTRY, {
        PQC_TOKEN_DELIVERY: 'reference',
      })
    ).toThrow('PQC_TOKEN_DELIVERY was removed in 0.2.11');
  });
});

/** The rate limits only the routes #711 removed read. */
const AUTH_ROUTE_LIMITS = [
  'VERIFICATION_RATE_LIMIT',
  'VERIFICATION_RATE_WINDOW',
  'RESEND_VERIFICATION_RATE_LIMIT',
  'RESEND_VERIFICATION_RATE_WINDOW',
  'RESEND_VERIFICATION_EMAIL_LIMIT',
  'RESEND_VERIFICATION_EMAIL_WINDOW',
  'RESEND_VERIFICATION_MIN_INTERVAL',
  'LOGOUT_RATE_LIMIT',
  'LOGOUT_RATE_WINDOW',
];

/** What the lockout of those routes had, and the failure ladder has no use for. */
const LOCKOUT_SETTINGS = [
  'FAILED_LOGIN_TRACKING_ENABLED',
  'FAILED_LOGIN_WINDOW',
];

describe('REMOVED_CONFIG_KEYS', () => {
  it('names no key the registry still reads, under its name or an old one', () => {
    const read = new Set(
      CONFIG_KEY_REGISTRY.flatMap((key) => [
        key.name,
        ...key.aliases.map((alias) => alias.name),
      ])
    );
    for (const { name } of REMOVED_CONFIG_KEYS) {
      expect(read.has(name)).toBe(false);
    }
  });

  it('holds the two private-address switches, the two PQC delivery settings, the two portal session settings, the account chooser switch, the two switches of the hosted pages, the limits of the removed /auth routes and the two lockout settings the failure ladder has no use for', () => {
    expect(REMOVED_CONFIG_KEYS.map(({ name }) => name)).toEqual([
      ...SWITCHES,
      'PQC_SELF_CONTAINED_ACK',
      'PQC_TOKEN_DELIVERY',
      'PORTAL_SESSION_SECRET',
      'PORTAL_SESSION_TTL',
      'ACCOUNT_CHOOSER_ENABLED',
      'INTERACTION_UI_ENABLED',
      'CEREMONY_APP_DEPLOYED',
      ...AUTH_ROUTE_LIMITS,
      ...LOCKOUT_SETTINGS,
    ]);
  });
});

describe('the lockout settings the failure ladder has no use for (#1603)', () => {
  it.each(
    LOCKOUT_SETTINGS.flatMap((name) =>
      ['true', 'false', '900'].map((v) => [name, v])
    )
  )(
    '%s=%s stops the boot, naming the keys that seed the ladder',
    (name, value) => {
      const refuse = () => refuseRemovedKeys({ [name]: value });
      expect(refuse).toThrow(`${name} was removed in 0.4.0 and is set.`);
      expect(refuse).toThrow(
        'FAILED_LOGIN_MAX_ATTEMPTS and FAILED_LOGIN_LOCKOUT_DURATION'
      );
      expect(refuse).toThrow(`Unset ${name}.`);
    }
  );

  it('lets a blank one through, as a compose file forwards an unset variable', () => {
    expect(() =>
      refuseRemovedKeys(
        Object.fromEntries(LOCKOUT_SETTINGS.map((name) => [name, '']))
      )
    ).not.toThrow();
  });
});

describe('the limits of the removed /auth routes (#711)', () => {
  it.each(AUTH_ROUTE_LIMITS)(
    'refuses %s, naming the route that is gone',
    (name) => {
      const refuse = () => refuseRemovedKeys({ [name]: '10' });
      expect(refuse).toThrow(`${name} was removed in 0.4.0 and is set.`);
      expect(refuse).toThrow(
        /POST \/auth\/(verify|resend-verification|logout) is gone/
      );
      expect(refuse).toThrow(`Unset ${name}.`);
    }
  );

  it('lets a blank one through, as a compose file forwards an unset variable', () => {
    expect(() =>
      refuseRemovedKeys(
        Object.fromEntries(AUTH_ROUTE_LIMITS.map((name) => [name, '']))
      )
    ).not.toThrow();
  });
});

describe('the developer portal session settings (#710)', () => {
  it.each(['PORTAL_SESSION_SECRET', 'PORTAL_SESSION_TTL'])(
    'refuses %s, naming what the portal does now',
    (name) => {
      const refuse = () => refuseRemovedKeys({ [name]: 'set' });
      expect(refuse).toThrow(`${name} was removed in 0.3.1 and is set.`);
      expect(refuse).toThrow('developer portal');
      expect(refuse).toThrow(`Unset ${name}.`);
    }
  );
});

/*
 * ACCOUNT_CHOOSER_ENABLED (issue #658) held the account chooser back until the
 * bundled ceremony app had a screen for it. A deployment that sets it, to
 * `false` too, learns that `prompt=select_account` shows the chooser now.
 */
describe('refuseRemovedKeys (ACCOUNT_CHOOSER_ENABLED)', () => {
  it.each(['true', 'false'])(
    'ACCOUNT_CHOOSER_ENABLED=%s stops the boot, naming what serves the chooser now',
    (value) => {
      const refuse = () =>
        refuseRemovedKeys({ ACCOUNT_CHOOSER_ENABLED: value });
      expect(refuse).toThrow(RemovedConfigKeyError);
      expect(refuse).toThrow(
        'ACCOUNT_CHOOSER_ENABLED was removed in 0.4.0 and is set.'
      );
      expect(refuse).toThrow('The account chooser is always served');
      expect(refuse).toThrow('Unset ACCOUNT_CHOOSER_ENABLED.');
    }
  );

  it('treats a blank value as unset, as docker-compose forwards one', () => {
    expect(() =>
      refuseRemovedKeys({ ACCOUNT_CHOOSER_ENABLED: '' })
    ).not.toThrow();
  });
});

/*
 * INTERACTION_UI_ENABLED and CEREMONY_APP_DEPLOYED (issue #709) chose between
 * the server-rendered pages and the ceremony app. The pages are gone, so a
 * deployment that sets either, to `false` too, learns what must serve `/ui/`.
 */
describe('refuseRemovedKeys (the ceremony app cut-over, #709)', () => {
  it.each([
    ['INTERACTION_UI_ENABLED', 'true'],
    ['INTERACTION_UI_ENABLED', 'false'],
    ['CEREMONY_APP_DEPLOYED', 'true'],
    ['CEREMONY_APP_DEPLOYED', 'false'],
  ])(
    '%s=%s stops the boot, naming where the ceremony app is described',
    (name, value) => {
      const refuse = () => refuseRemovedKeys({ [name]: value });
      expect(refuse).toThrow(RemovedConfigKeyError);
      expect(refuse).toThrow(`${name} was removed in 0.4.0 and is set.`);
      expect(refuse).toThrow('operate/reverse-proxy.md');
      expect(refuse).toThrow(`Unset ${name}.`);
    }
  );

  it('treats a blank value as unset, as docker-compose forwards one', () => {
    expect(() =>
      refuseRemovedKeys({
        INTERACTION_UI_ENABLED: '',
        CEREMONY_APP_DEPLOYED: '',
      })
    ).not.toThrow();
  });
});
