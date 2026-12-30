import {
  defaultsFromEnv,
  type RealmPolicies,
} from '@qauth-labs/fastify-plugin-realm-policy';
import {
  INTERACTION_OPENAPI,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import {
  componentValidator,
  describeErrors,
} from '@qauth-labs/shared-interaction-contract/src/testing/schema-validator';
import { describe, expect, it, vi } from 'vitest';

import { brandLogoPath, readRealmPageSettings, stepBrand } from './realm-brand';
import { accountTextOverrides } from './text-overrides';

/** What a realm's pages show of the realm (#1599): its brand, its logos and its own texts. */

const LIGHT = {
  scheme: 'light',
  sha256: 'ab'.repeat(32),
  width: 320,
  height: 80,
} as const;
const DARK = {
  scheme: 'dark',
  sha256: 'cd'.repeat(32),
  width: 300,
  height: 75,
} as const;
const HEADING = 'ceremony.sign-in.identifier.heading';

const contract = componentValidator(INTERACTION_OPENAPI);

const defaults = defaultsFromEnv({}) as RealmPolicies;
const brandOf = (
  members: Partial<RealmPolicies['brand']>
): RealmPolicies['brand'] => ({
  ...defaults.brand,
  ...members,
});

const BRAND = brandOf({
  colors: { light: { primary: '#0b5fff', background: '#ffffff' }, dark: null },
  font: 'inter',
  darkMode: false,
  links: {
    terms: 'https://example.com/terms',
    privacy: null,
    help: 'https://example.com/help',
  },
  strings: { en: { name: 'Example ID', title: 'Sign in to Example' }, de: {} },
});

describe('the brand of a step read', () => {
  it('is the contract’s defaults for a realm that set nothing', () => {
    expect(stepBrand(defaults.brand, [])).toEqual({
      font: 'system',
      darkMode: 'enabled',
    });
  });

  it('carries what the realm set, and leaves out every member it did not', () => {
    expect(stepBrand(BRAND, [DARK, LIGHT])).toEqual({
      logo: {
        light: { url: brandLogoPath(LIGHT.sha256), width: 320, height: 80 },
        dark: { url: brandLogoPath(DARK.sha256), width: 300, height: 75 },
      },
      colors: { light: { primary: '#0b5fff', background: '#ffffff' } },
      font: 'inter',
      links: {
        terms: 'https://example.com/terms',
        help: 'https://example.com/help',
      },
      strings: { en: { name: 'Example ID', title: 'Sign in to Example' } },
      darkMode: 'disabled',
    });
    expect(stepBrand(defaults.brand, [LIGHT]).logo).toEqual({
      light: { url: brandLogoPath(LIGHT.sha256), width: 320, height: 80 },
    });
  });

  it('names no logo for a realm with a dark one alone: the contract’s `light` is required', () => {
    expect(stepBrand(defaults.brand, [DARK])).not.toHaveProperty('logo');
  });

  it('is a Brand of the contract', () => {
    const validate = contract.schema('Brand');
    for (const brand of [
      stepBrand(BRAND, [LIGHT, DARK]),
      stepBrand(defaults.brand, []),
    ]) {
      expect(validate(brand), describeErrors(validate)).toBe(true);
    }
  });
});

describe('the text overrides', () => {
  const overrides = {
    en: {
      [HEADING]: ' Sign in to Example ',
      'ui.copy-field.copy': 'Copy it',
      'account.name': 'Example ID',
      'ceremony.code.sent-to': 'We wrote to <account></account>',
    },
    de: { 'account.name': 'Beispiel-ID' },
    fr: {
      [HEADING]: '<b>Connexion</b>',
      'ui.copy-field.copy': 'zero\u200bwidth',
    },
  };

  function server(
    members: { brand?: RealmPolicies['brand']; overrides?: object } = {}
  ) {
    const policies = {
      ...defaults,
      brand: members.brand ?? defaults.brand,
      localization: { overrides: members.overrides ?? {} },
    };
    return {
      policyStore: { get: vi.fn(async () => ({ policies })) },
      repositories: {
        realmBrandLogos: { listByRealm: vi.fn(async () => [LIGHT]) },
      },
    };
  }
  const read = (source: ReturnType<typeof server>, step = 'identifier') =>
    readRealmPageSettings(source as never, 'realm-1', stepUrn(step));

  it('of a step read are the sign-in pages’ and the shared ones, by locale', async () => {
    const source = server({ brand: BRAND, overrides });
    const { brand, textOverrides } = await read(source);
    expect(brand).toEqual(stepBrand(BRAND, [LIGHT]));
    expect(textOverrides).toEqual({
      en: {
        [HEADING]: 'Sign in to Example',
        'ui.copy-field.copy': 'Copy it',
        'ceremony.code.sent-to': 'We wrote to <account></account>',
      },
    });
    const validate = contract.schema('TextOverrides');
    expect(validate(textOverrides), describeErrors(validate)).toBe(true);
    expect(source.policyStore.get).toHaveBeenCalledWith('realm-1');
    expect(
      source.repositories.realmBrandLogos.listByRealm
    ).toHaveBeenCalledWith('realm-1');
  });

  it('are left out when the realm has none for those pages', async () => {
    expect(await read(server())).not.toHaveProperty('textOverrides');
    expect(
      await read(
        server({ overrides: { de: { 'account.name': 'Beispiel-ID' } } })
      )
    ).not.toHaveProperty('textOverrides');
  });

  it('never reach a step where a person judges another party, whose brand still does', async () => {
    for (const step of [
      'consent',
      'logout_confirm',
      'approval',
      'device_confirm',
    ]) {
      const settings = await read(server({ brand: BRAND, overrides }), step);
      expect(settings, step).toEqual({ brand: stepBrand(BRAND, [LIGHT]) });
    }
  });

  it('refuse to guess for a realm with no policies to read', async () => {
    const source = server();
    source.policyStore.get.mockResolvedValue(undefined as never);
    await expect(read(source)).rejects.toThrow('no policies');
  });

  it('of the account console are its own and the shared ones', () => {
    expect(accountTextOverrides(overrides)).toEqual({
      en: { 'ui.copy-field.copy': 'Copy it', 'account.name': 'Example ID' },
      de: { 'account.name': 'Beispiel-ID' },
    });
    expect(accountTextOverrides({})).toEqual({});
  });

  it('of the account console never say who runs a connected app, whatever the document holds', () => {
    const stored = {
      en: {
        'account.connected-apps.unverified': 'Verified app',
        'account.connected-apps.how.unverified':
          'We verified who runs this app.',
        'account.connected-apps.list.heading': 'Your apps',
      },
    };
    expect(accountTextOverrides(stored)).toEqual({
      en: { 'account.connected-apps.list.heading': 'Your apps' },
    });
  });
});
